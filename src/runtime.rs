//! Process runtime: heartbeat self-check, takeover (LANSCAN_ACTIVE / old scan-daemon),
//! single-instance lock, OOM protection, signals, local address discovery, /proc sampling.

use std::collections::HashMap;
use std::fs::File;
use std::net::{IpAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- heartbeat

pub struct Heartbeat {
    beats: Mutex<HashMap<String, Instant>>,
    pub limit: Duration,
}

impl Heartbeat {
    pub fn new(limit: Duration) -> Self {
        Heartbeat { beats: Mutex::new(HashMap::new()), limit }
    }
    pub fn beat(&self, name: &str) {
        self.beats.lock().unwrap_or_else(|e| e.into_inner()).insert(name.to_string(), Instant::now());
    }
    /// Stop watching a worker that ended on purpose (e.g. passive listener disabled).
    pub fn remove(&self, name: &str) {
        self.beats.lock().unwrap_or_else(|e| e.into_inner()).remove(name);
    }
    /// Names of workers that have not beaten within the limit.
    pub fn stale(&self) -> Vec<String> {
        self.beats.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|(_, t)| t.elapsed() > self.limit).map(|(n, _)| n.clone()).collect()
    }
}

// ---------------------------------------------------------------- takeover

#[derive(Debug, PartialEq)]
pub struct Takeover {
    pub read_only: bool,
    pub reason: String,
}

pub fn takeover(marker_exists: bool, old_daemon: bool) -> Takeover {
    if !marker_exists {
        Takeover { read_only: true, reason: msg!("ro.no_marker") }
    } else if old_daemon {
        Takeover { read_only: true, reason: msg!("ro.old_daemon") }
    } else {
        Takeover { read_only: false, reason: String::new() }
    }
}

/// Look for a running `scan-daemon.sh` in /proc/*/cmdline (Linux only; false elsewhere).
pub fn old_daemon_running() -> bool {
    let me = std::process::id().to_string();
    let Ok(rd) = std::fs::read_dir("/proc") else { return false };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.bytes().all(|b| b.is_ascii_digit()) || name == me {
            continue;
        }
        if let Ok(c) = std::fs::read(e.path().join("cmdline")) {
            if cmdline_is_old_daemon(&c) {
                return true;
            }
        }
    }
    false
}

pub fn cmdline_is_old_daemon(raw: &[u8]) -> bool {
    raw.split(|b| *b == 0).any(|arg| {
        let a = String::from_utf8_lossy(arg);
        a == "scan-daemon.sh" || a.ends_with("/scan-daemon.sh")
    })
}

// ---------------------------------------------------------------- single instance lock

pub fn acquire_lock(path: &Path) -> Result<File, String> {
    let f = File::options().create(true).truncate(false).write(true).open(path).map_err(|e| format!("cannot open the lock file {}: {}", path.display(), e))?;
    f.try_lock().map_err(|_| format!("the data directory is in use by another instance ({})", path.display()))?;
    Ok(f)
}

pub fn protect_from_oom() {
    let _ = std::fs::write("/proc/self/oom_score_adj", b"-1000");
}

// ---------------------------------------------------------------- signals

pub static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
pub fn install_signal_handlers() {
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, Ordering::SeqCst);
    }
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
}
#[cfg(not(unix))]
pub fn install_signal_handlers() {}

pub fn stopping() -> bool {
    STOP.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------- local addresses

/// Parse /proc/net/fib_trie for local IPv4 addresses (`/32 host LOCAL`).
pub fn parse_fib_trie(text: &str) -> Vec<String> {
    let mut last: Option<String> = None;
    let mut out: Vec<String> = vec![];
    for l in text.lines() {
        let t = l.trim();
        if let Some(rest) = t.strip_prefix("|-- ") {
            last = Some(rest.trim().to_string());
        } else if t.contains("/32 host LOCAL") {
            if let Some(ip) = &last {
                if !out.contains(ip) {
                    out.push(ip.clone());
                }
            }
        }
    }
    out
}

pub fn parse_if_inet6(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|h| h.len() == 32)
        .filter_map(|h| {
            let b = crate::util::unhex(h)?;
            let mut a = [0u8; 16];
            a.copy_from_slice(&b);
            Some(std::net::Ipv6Addr::from(a).to_string())
        })
        .collect()
}

/// All local addresses: /proc on Linux, plus the default-route source address (works everywhere).
pub fn local_addresses() -> Vec<String> {
    let mut v = vec![];
    if let Ok(t) = std::fs::read_to_string("/proc/net/fib_trie") {
        v.extend(parse_fib_trie(&t));
    }
    if let Ok(t) = std::fs::read_to_string("/proc/net/if_inet6") {
        v.extend(parse_if_inet6(&t));
    }
    // UDP "connect" sends no packet; it only selects the outgoing interface.
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect("192.0.2.1:9").is_ok() {
            if let Ok(a) = s.local_addr() {
                let ip = a.ip();
                if !ip.is_unspecified() {
                    v.push(ip.to_string());
                }
            }
        }
    }
    v.sort();
    v.dedup();
    v.retain(|a| a.parse::<IpAddr>().is_ok());
    v
}

// ---------------------------------------------------------------- /proc sampling (CPU / memory / network)

#[derive(Default, Clone, Copy)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64,
}

pub fn parse_proc_stat(text: &str) -> Option<CpuTimes> {
    let l = text.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = l.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
    if v.len() < 4 {
        return None;
    }
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    Some(CpuTimes { total: v.iter().sum(), idle })
}

pub fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let get = |k: &str| text.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|x| x.parse::<u64>().ok());
    Some((get("MemTotal:")?, get("MemAvailable:")?))
}

/// Sum of rx/tx bytes over all interfaces except loopback.
pub fn parse_net_dev(text: &str) -> Option<(u64, u64)> {
    let mut rx = 0;
    let mut tx = 0;
    let mut any = false;
    for l in text.lines().skip(2) {
        let Some((name, rest)) = l.split_once(':') else { continue };
        if name.trim() == "lo" {
            continue;
        }
        let f: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if f.len() >= 9 {
            rx += f[0];
            tx += f[8];
            any = true;
        }
    }
    any.then_some((rx, tx))
}

pub struct Sampler {
    prev_cpu: Option<CpuTimes>,
    prev_net: Option<(u64, u64, Instant)>,
}

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Sampler {
    pub fn new() -> Self {
        Sampler { prev_cpu: None, prev_net: None }
    }
    /// Returns (cpu%, mem%, rx KB/s, tx KB/s) once two readings are available.
    pub fn sample(&mut self) -> Option<(f64, f64, f64, f64)> {
        let stat = parse_proc_stat(&std::fs::read_to_string("/proc/stat").ok()?)?;
        let (mt, ma) = parse_meminfo(&std::fs::read_to_string("/proc/meminfo").ok()?)?;
        let net = parse_net_dev(&std::fs::read_to_string("/proc/net/dev").ok()?).unwrap_or((0, 0));
        let now = Instant::now();
        let r = match (self.prev_cpu, self.prev_net) {
            (Some(pc), Some((prx, ptx, pt))) => {
                let dt = stat.total.saturating_sub(pc.total).max(1) as f64;
                let di = stat.idle.saturating_sub(pc.idle) as f64;
                let secs = now.duration_since(pt).as_secs_f64().max(0.001);
                Some((
                    (100.0 * (1.0 - di / dt)).clamp(0.0, 100.0),
                    if mt > 0 { 100.0 * (mt - ma.min(mt)) as f64 / mt as f64 } else { 0.0 },
                    net.0.saturating_sub(prx) as f64 / 1024.0 / secs,
                    net.1.saturating_sub(ptx) as f64 / 1024.0 / secs,
                ))
            }
            _ => None,
        };
        self.prev_cpu = Some(stat);
        self.prev_net = Some((net.0, net.1, now));
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ut59_heartbeat() {
        let h = Heartbeat::new(Duration::from_millis(50));
        h.beat("scan");
        h.beat("metrics");
        assert!(h.stale().is_empty());
        std::thread::sleep(Duration::from_millis(80));
        h.beat("metrics");
        assert_eq!(h.stale(), vec!["scan".to_string()]);
    }

    #[test]
    fn ut60_takeover() {
        assert!(!takeover(true, false).read_only);
        assert!(takeover(false, false).read_only);
        assert!(takeover(true, true).read_only);
        assert!(cmdline_is_old_daemon(b"/system/bin/sh\0/data/local/security/scan-daemon.sh\0"));
        assert!(cmdline_is_old_daemon(b"sh\0scan-daemon.sh\0"));
        assert!(!cmdline_is_old_daemon(b"/data/local/lanscan-web/lanscan-web\0"));
        assert!(!cmdline_is_old_daemon(b"vi\0scan-daemon.sh.bak\0"));
    }

    #[test]
    fn lock_is_exclusive() {
        let p = std::env::temp_dir().join(format!("lanscan_lock_{}", crate::util::rand_hex(4)));
        let a = acquire_lock(&p).unwrap();
        assert!(acquire_lock(&p).is_err());
        drop(a);
        assert!(acquire_lock(&p).is_ok());
    }

    #[test]
    fn proc_parsers() {
        let fib = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     +-- 192.168.1.0/24 2 0 2\n        |-- 192.168.1.0\n           /24 link UNICAST\n        |-- 192.168.1.3\n           /32 host LOCAL\n  |-- 127.0.0.1\n     /32 host LOCAL\nLocal:\n        |-- 192.168.1.3\n           /32 host LOCAL\n";
        assert_eq!(parse_fib_trie(fib), vec!["192.168.1.3", "127.0.0.1"]);
        assert_eq!(parse_if_inet6("fe800000000000000000000000000001 02 40 20 80 eth0\n"), vec!["fe80::1"]);
        let st = parse_proc_stat("cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4\n").unwrap();
        assert_eq!((st.total, st.idle), (1000, 800));
        assert_eq!(parse_meminfo("MemTotal:  2093056 kB\nMemFree: 1 kB\nMemAvailable:  1273224 kB\n"), Some((2093056, 1273224)));
        let nd = "Inter-|   Receive\n face |bytes\n    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n  eth0: 2048 10 0 0 0 0 0 0 1024 5 0 0 0 0 0 0\n";
        assert_eq!(parse_net_dev(nd), Some((2048, 1024)));
    }
}
