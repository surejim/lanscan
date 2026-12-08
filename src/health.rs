//! Local health (M6): process Top (F6.1), disk space (F6.4), key services (F6.5, monitor only —
//! the Route A watchdog does the restarting), reboot detection (F6.6), Route A status (F6.8)
//! and lanscan-web's own metrics (F6.9). Everything is best effort: an item that cannot be read
//! on this platform is reported as unsupported instead of failing.

use crate::util::{self, run_cmd};
use std::collections::HashMap;
use std::net::UdpSocket;
use std::path::Path;
use std::time::Duration;

// ---------------------------------------------------------------- /proc/<pid>/stat

#[derive(Debug, Clone, PartialEq)]
pub struct PidStat {
    pub pid: u32,
    pub comm: String,
    pub ticks: u64,
    pub rss_kb: u64,
}

/// Parse `/proc/<pid>/stat`. The command name is in parentheses and may contain spaces.
pub fn parse_pid_stat(pid: u32, s: &str) -> Option<PidStat> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let comm = s.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = s.get(close + 1..)?.split_whitespace().collect();
    // rest[0] = state (field 3) → utime field 14 = rest[11], stime = rest[12], rss field 24 = rest[21]
    let ut: u64 = rest.get(11)?.parse().ok()?;
    let st: u64 = rest.get(12)?.parse().ok()?;
    let rss: i64 = rest.get(21)?.parse().ok()?;
    Some(PidStat { pid, comm, ticks: ut + st, rss_kb: (rss.max(0) as u64) * 4 })
}

fn read_pids() -> Vec<u32> {
    std::fs::read_dir("/proc").map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok())).collect()).unwrap_or_default()
}

fn snapshot() -> HashMap<u32, PidStat> {
    let mut m = HashMap::new();
    for pid in read_pids() {
        if let Ok(s) = std::fs::read_to_string(format!("/proc/{}/stat", pid)) {
            if let Some(p) = parse_pid_stat(pid, &s) {
                m.insert(pid, p);
            }
        }
    }
    m
}

fn total_ticks() -> Option<u64> {
    crate::runtime::parse_proc_stat(&std::fs::read_to_string("/proc/stat").ok()?).map(|c| c.total)
}

#[derive(Debug, Clone)]
pub struct TopEntry {
    pub pid: u32,
    pub comm: String,
    /// Share of total CPU capacity (all cores), percent.
    pub cpu: f64,
    pub rss_kb: u64,
}

/// Two snapshots `gap` apart. None when /proc is not available.
pub fn top(n: usize, gap: Duration) -> Option<Vec<TopEntry>> {
    let t0 = total_ticks()?;
    let a = snapshot();
    std::thread::sleep(gap);
    let t1 = total_ticks()?;
    let b = snapshot();
    let dt = t1.saturating_sub(t0).max(1) as f64;
    let mut v: Vec<TopEntry> = b
        .values()
        .map(|p| {
            let prev = a.get(&p.pid).map(|x| x.ticks).unwrap_or(p.ticks);
            TopEntry { pid: p.pid, comm: p.comm.clone(), cpu: 100.0 * p.ticks.saturating_sub(prev) as f64 / dt, rss_kb: p.rss_kb }
        })
        .collect();
    v.sort_by(|x, y| y.cpu.partial_cmp(&x.cpu).unwrap_or(std::cmp::Ordering::Equal).then(y.rss_kb.cmp(&x.rss_kb)));
    v.truncate(n);
    Some(v)
}

/// Number of processes whose comm equals `name` (kernel truncates comm to 15 bytes).
pub fn proc_count(name: &str) -> Option<usize> {
    if !Path::new("/proc/self/comm").exists() {
        return None;
    }
    let want: String = name.chars().take(15).collect();
    let mut n = 0;
    for pid in read_pids() {
        if let Ok(c) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
            if c.trim_end() == want {
                n += 1;
            }
        }
    }
    Some(n)
}

// ---------------------------------------------------------------- disks

#[derive(Debug, Clone)]
pub struct Disk {
    pub path: String,
    pub total: u64,
    pub used: u64,
}

impl Disk {
    pub fn pct(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            100.0 * self.used as f64 / self.total as f64
        }
    }
}

#[cfg(unix)]
pub fn disk_usage(path: &str) -> Option<Disk> {
    let c = std::ffi::CString::new(path).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let bs = s.f_frsize as u64;
    let total = s.f_blocks as u64 * bs;
    let free = s.f_bavail as u64 * bs;
    if total == 0 {
        return None;
    }
    Some(Disk { path: path.into(), total, used: total.saturating_sub(free) })
}

#[cfg(not(unix))]
pub fn disk_usage(_path: &str) -> Option<Disk> {
    None
}

pub fn dir_size(p: &Path) -> u64 {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            if let Ok(m) = e.metadata() {
                n += if m.is_dir() { dir_size(&e.path()) } else { m.len() };
            }
        }
    }
    n
}

// ---------------------------------------------------------------- service probes

/// Send a DNS query for "localhost. A" and wait for any answer with the same id.
pub fn dns_probe(addr: &str, timeout: Duration) -> bool {
    let Ok(s) = UdpSocket::bind("0.0.0.0:0") else { return false };
    let _ = s.set_read_timeout(Some(timeout));
    let id = util::rand_bytes(2);
    let mut q = vec![id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend([9]);
    q.extend(b"localhost");
    q.extend([0, 0, 1, 0, 1]);
    if s.send_to(&q, addr).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    match s.recv_from(&mut buf) {
        Ok((n, _)) => n >= 2 && buf[0] == id[0] && buf[1] == id[1],
        Err(_) => false,
    }
}

pub fn parse_backend_state(json: &str) -> Option<String> {
    let i = json.find("\"BackendState\"")?;
    let rest = &json[i + 14..];
    let q1 = rest.find('"')?;
    let rest = &rest[q1 + 1..];
    let q2 = rest.find('"')?;
    Some(rest[..q2].to_string())
}

pub fn tailscale_state(path: &str) -> Option<String> {
    let p = if path.is_empty() { util::which("tailscale")?.to_string_lossy().into_owned() } else { path.to_string() };
    let o = run_cmd(&p, &["status", "--json"], None, Duration::from_secs(5)).ok()?;
    parse_backend_state(&o.stdout)
}

/// Leading timestamp of a log line: `YYYY-MM-DD HH:MM:SS` (local time) or epoch seconds.
pub fn line_time(l: &str) -> Option<i64> {
    let head: String = l.chars().take(19).collect();
    let b = head.as_bytes();
    if b.len() == 19 && b[4] == b'-' && b[7] == b'-' && (b[10] == b' ' || b[10] == b'T') && b[13] == b':' && b[16] == b':' {
        let n = |a: usize, z: usize| head.get(a..z)?.parse::<i64>().ok();
        let days = util::days_from_civil(n(0, 4)?, n(5, 7)?, n(8, 10)?);
        let ms = (days * 86_400 + n(11, 13)? * 3600 + n(14, 16)? * 60 + n(17, 19)?) * 1000;
        return Some(ms - util::tz_offset_ms());
    }
    let digits: String = l.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() == 10 {
        return digits.parse::<i64>().ok().map(|s| s * 1000);
    }
    None
}

/// How many times the watchdog log says `service` was (re)started in the last hour.
/// The log format is not fixed yet (⚠ verify on the box): lines need a leading timestamp,
/// the service name and one of the start keywords.
pub fn watchdog_restarts(log: &str, service: &str, now: i64) -> usize {
    let kw = ["拉起", "restart", "respawn", "start"];
    log.lines()
        .filter(|l| l.contains(service) && kw.iter().any(|k| l.to_lowercase().contains(k)))
        .filter_map(line_time)
        .filter(|t| now - t <= 3_600_000 && *t <= now + 60_000)
        .count()
}

// ---------------------------------------------------------------- boot / reboot detection

pub fn parse_btime(stat: &str) -> Option<i64> {
    stat.lines().find_map(|l| l.strip_prefix("btime ")).and_then(|v| v.trim().parse::<i64>().ok()).map(|s| s * 1000)
}

pub fn btime() -> Option<i64> {
    parse_btime(&std::fs::read_to_string("/proc/stat").ok()?)
}

#[derive(Debug, Clone, PartialEq)]
pub struct BootRec {
    pub t: i64,
    pub version: String,
    /// Device boot time at that start (0 = unknown).
    pub btime: i64,
    /// The run ended with a clean exit.
    pub clean: bool,
}

/// Parse boot.log (`start|t|ver[|btime]`, `clean_exit|t`) into runs, oldest first.
pub fn parse_boot_log(text: &str) -> Vec<BootRec> {
    let mut v: Vec<BootRec> = vec![];
    for l in text.lines() {
        let f: Vec<&str> = l.split('|').collect();
        match f.first() {
            Some(&"start") if f.len() >= 3 => v.push(BootRec {
                t: f[1].parse().unwrap_or(0),
                version: f[2].to_string(),
                btime: f.get(3).and_then(|x| x.parse().ok()).unwrap_or(0),
                clean: false,
            }),
            Some(&"clean_exit") => {
                if let Some(last) = v.last_mut() {
                    last.clean = true;
                }
            }
            _ => {}
        }
    }
    v
}

#[derive(Debug, Clone, PartialEq)]
pub enum RestartKind {
    FirstStart,
    /// Device rebooted; previous run exited cleanly.
    DeviceRebootClean,
    /// Device rebooted without a clean exit: power loss, crash, kernel panic … (alert)
    DeviceRebootUnexpected,
    /// Same boot, previous run did not exit cleanly: crashed / killed, restarted by the watchdog.
    ProgramRestart,
    /// Same boot, clean exit before (manual restart / upgrade).
    ProgramRestartClean,
}

/// `prev` = the previous run (before the current start), `cur_btime` = current device boot time.
pub fn classify_restart(prev: Option<&BootRec>, cur_btime: i64) -> RestartKind {
    let Some(p) = prev else { return RestartKind::FirstStart };
    // btime may wobble by a second between reads
    let same_boot = p.btime > 0 && cur_btime > 0 && (p.btime - cur_btime).abs() <= 2000;
    let unknown = p.btime == 0 || cur_btime == 0;
    match (same_boot || unknown, p.clean) {
        (true, true) => RestartKind::ProgramRestartClean,
        (true, false) if unknown => RestartKind::ProgramRestart,
        (true, false) => RestartKind::ProgramRestart,
        (false, true) => RestartKind::DeviceRebootClean,
        (false, false) => RestartKind::DeviceRebootUnexpected,
    }
}

// ---------------------------------------------------------------- Route A status (F6.8)

pub fn is_android() -> bool {
    Path::new("/system/bin/getprop").exists()
}

pub fn getprop(key: &str) -> Option<String> {
    if !is_android() {
        return None;
    }
    run_cmd("/system/bin/getprop", &[key], None, Duration::from_secs(3)).ok().map(|o| o.stdout.trim().to_string())
}

pub fn conf_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let l = l.trim();
        let rest = l.strip_prefix(key)?.strip_prefix('=')?;
        Some(rest.trim().trim_matches('"').to_string())
    })
}

#[derive(Debug, Clone, Default)]
pub struct Appliance {
    pub supported: bool,
    pub headless_prop: String,
    pub system_server: Option<bool>,
    pub fw_mode: String,
    pub fw_chain: Option<bool>,
    pub watchdog: String,
    pub bootfail: String,
    pub force_android: bool,
    pub safe_mode: bool,
}

pub fn appliance_status(appliance_dir: &str) -> Appliance {
    if !is_android() {
        return Appliance::default();
    }
    let dir = Path::new(appliance_dir);
    let conf = std::fs::read_to_string(dir.join("etc/appliance.conf")).unwrap_or_default();
    let chain = run_cmd("iptables", &["-n", "-L", "APPL_IN"], None, Duration::from_secs(5)).ok().map(|o| o.code == 0);
    Appliance {
        supported: true,
        headless_prop: getprop("persist.appliance.headless").unwrap_or_default(),
        system_server: proc_count("system_server").map(|n| n > 0),
        fw_mode: conf_value(&conf, "FW_MODE").unwrap_or_default(),
        fw_chain: chain,
        watchdog: getprop("init.svc.appliance_wd").unwrap_or_default(),
        bootfail: std::fs::read_to_string(dir.join("state/bootfail")).map(|s| s.trim().to_string()).unwrap_or_default(),
        force_android: dir.join("FORCE_ANDROID").exists(),
        safe_mode: getprop("persist.sys.safemode").as_deref() == Some("1") || getprop("ro.sys.safemode").as_deref() == Some("1"),
    }
}

/// Alerts implied by the Route A status: (level, type, detail).
pub fn appliance_alerts(a: &Appliance) -> Vec<(&'static str, &'static str, String)> {
    let mut v = vec![];
    if !a.supported {
        return v;
    }
    if !a.watchdog.is_empty() && a.watchdog != "running" {
        v.push(("crit", "看门狗未运行", format!("init.svc.appliance_wd = {}", a.watchdog)));
    }
    if a.force_android {
        v.push(("warn", "救援开关已打开", tr!("alert.force_android")));
    }
    if a.safe_mode {
        v.push(("warn", "安全模式", tr!("alert.safe_mode")));
    }
    if a.fw_mode == "on" && a.fw_chain == Some(false) {
        v.push(("crit", "防火墙链缺失", tr!("alert.fw_chain")));
    }
    v
}

// ---------------------------------------------------------------- own process (F6.9)

pub fn parse_self_status(s: &str) -> (u64, u64) {
    let get = |k: &str| s.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|x| x.parse().ok()).unwrap_or(0);
    (get("VmRSS:"), get("Threads:"))
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SelfStat {
    pub t: i64,
    pub rss_kb: u64,
    pub threads: u64,
    pub fds: u64,
    pub conns: u64,
    pub scan_ms: u64,
    pub scan_hosts: u64,
}

impl SelfStat {
    pub fn line(&self) -> String {
        format!("{}|{}|{}|{}|{}|{}|{}", self.t, self.rss_kb, self.threads, self.fds, self.conns, self.scan_ms, self.scan_hosts)
    }
    pub fn parse(l: &str) -> Option<SelfStat> {
        let f: Vec<i64> = l.split('|').filter_map(|x| x.parse().ok()).collect();
        if f.len() != 7 {
            return None;
        }
        Some(SelfStat { t: f[0], rss_kb: f[1] as u64, threads: f[2] as u64, fds: f[3] as u64, conns: f[4] as u64, scan_ms: f[5] as u64, scan_hosts: f[6] as u64 })
    }
}

pub fn self_stat(t: i64, conns: u64, scan_ms: u64, scan_hosts: u64) -> SelfStat {
    let (rss_kb, threads) = std::fs::read_to_string("/proc/self/status").map(|s| parse_self_status(&s)).unwrap_or((0, 0));
    let fds = std::fs::read_dir("/proc/self/fd").map(|rd| rd.count() as u64).unwrap_or(0);
    SelfStat { t, rss_kb, threads, fds, conns, scan_ms, scan_hosts }
}

// ---------------------------------------------------------------- alert state machines

/// Raises an alert once when a condition has held for `need` consecutive checks and
/// reports the recovery once.
#[derive(Default, Debug)]
pub struct Debounce {
    bad: HashMap<String, u32>,
    alerted: HashMap<String, bool>,
}

#[derive(Debug, PartialEq)]
pub enum Edge {
    None,
    Raise,
    Recover,
}

impl Debounce {
    pub fn update(&mut self, key: &str, bad: bool, need: u32) -> Edge {
        let alerted = *self.alerted.get(key).unwrap_or(&false);
        if bad {
            let c = self.bad.entry(key.to_string()).or_insert(0);
            *c += 1;
            if *c >= need && !alerted {
                self.alerted.insert(key.to_string(), true);
                return Edge::Raise;
            }
        } else {
            self.bad.remove(key);
            if alerted {
                self.alerted.insert(key.to_string(), false);
                return Edge::Recover;
            }
        }
        Edge::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_stat() {
        let s = "1234 (Adguard Home) S 1 1234 1234 0 -1 4194560 2000 0 0 0 150 50 0 0 20 0 12 0 5000 123456789 2500 18446744073709551615 0 0";
        let p = parse_pid_stat(1234, s).unwrap();
        assert_eq!(p.comm, "Adguard Home");
        assert_eq!(p.ticks, 200);
        assert_eq!(p.rss_kb, 10000);
        assert!(parse_pid_stat(1, "garbage").is_none());
        assert!(parse_pid_stat(1, "1 (x) S 1").is_none());
    }

    #[test]
    fn backend_state() {
        assert_eq!(parse_backend_state("{\"Version\":\"1.7\",\"BackendState\": \"Running\",\"x\":1}").as_deref(), Some("Running"));
        assert_eq!(parse_backend_state("{}"), None);
    }

    #[test]
    fn watchdog_log() {
        crate::util::set_tz_offset(480);
        let now = crate::util::days_from_civil(2026, 11, 17) * 86_400_000 + 12 * 3_600_000 - 8 * 3_600_000; // 12:00 local
        let log = "2026-11-17 11:10:00 appliance_wd: 拉起 AdGuardHome\n2026-11-17 11:40:00 restart AdGuardHome\n2026-11-17 11:50:00 respawn AdGuardHome\n2026-11-17 09:00:00 拉起 AdGuardHome\n2026-11-17 11:55:00 拉起 dropbear\nno time 拉起 AdGuardHome\n";
        assert_eq!(watchdog_restarts(log, "AdGuardHome", now), 3);
        assert_eq!(watchdog_restarts(log, "dropbear", now), 1);
        let epoch = format!("{} start tailscaled\n", now / 1000 - 60);
        assert_eq!(watchdog_restarts(&epoch, "tailscaled", now), 1);
    }

    #[test]
    fn boot_and_restart_kinds() {
        assert_eq!(parse_btime("cpu 1 2\nbtime 1794800000\nprocesses 5\n"), Some(1_794_800_000_000));
        let log = "start|100|0.1.0\nclean_exit|200\nstart|300|0.2.0|5000000\nstart|400|0.2.0|5000000\n";
        let v = parse_boot_log(log);
        assert_eq!(v.len(), 3);
        assert!(v[0].clean && !v[1].clean);
        assert_eq!(v[1].btime, 5_000_000);
        assert_eq!(classify_restart(None, 1), RestartKind::FirstStart);
        assert_eq!(classify_restart(Some(&v[1]), 5_000_000), RestartKind::ProgramRestart);
        assert_eq!(classify_restart(Some(&v[1]), 9_000_000), RestartKind::DeviceRebootUnexpected);
        let clean = BootRec { clean: true, ..v[1].clone() };
        assert_eq!(classify_restart(Some(&clean), 9_000_000), RestartKind::DeviceRebootClean);
        assert_eq!(classify_restart(Some(&clean), 5_001_000), RestartKind::ProgramRestartClean);
        assert_eq!(classify_restart(Some(&v[0]), 9_000_000), RestartKind::ProgramRestartClean, "phase-1 record without btime");
    }

    #[test]
    fn appliance_rules() {
        let a = Appliance { supported: true, watchdog: "stopped".into(), fw_mode: "on".into(), fw_chain: Some(false), force_android: true, ..Default::default() };
        let v = appliance_alerts(&a);
        assert_eq!(v.len(), 3);
        assert!(appliance_alerts(&Appliance::default()).is_empty(), "not Android: nothing");
        assert_eq!(conf_value("# x\nFW_MODE=\"on\"\nSVC_COUNT=4\n", "FW_MODE").as_deref(), Some("on"));
        assert_eq!(conf_value("FW_MODE_X=1\n", "FW_MODE"), None);
    }

    #[test]
    fn self_status_and_line() {
        assert_eq!(parse_self_status("Name:\tx\nVmRSS:\t  5120 kB\nThreads:\t9\n"), (5120, 9));
        let s = SelfStat { t: 1, rss_kb: 2, threads: 3, fds: 4, conns: 5, scan_ms: 6, scan_hosts: 7 };
        assert_eq!(SelfStat::parse(&s.line()), Some(s));
    }

    #[test]
    fn debounce() {
        let mut d = Debounce::default();
        assert_eq!(d.update("x", true, 2), Edge::None);
        assert_eq!(d.update("x", true, 2), Edge::Raise);
        assert_eq!(d.update("x", true, 2), Edge::None);
        assert_eq!(d.update("x", false, 2), Edge::Recover);
        assert_eq!(d.update("x", false, 2), Edge::None);
    }

    #[test]
    fn line_time_formats() {
        crate::util::set_tz_offset(480);
        assert_eq!(line_time("1794800000 x"), Some(1_794_800_000_000));
        assert!(line_time("2026-11-17T08:00:00 x").is_some());
        assert_eq!(line_time("hello"), None);
    }
}
