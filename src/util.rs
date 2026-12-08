//! Small shared helpers: JSON output, time, encoding, MAC/CIDR parsing, randomness, process execution, app log.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- time

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Local time offset in minutes (device runs Asia/Shanghai; std has no tz database).
static TZ_OFF_MIN: AtomicI32 = AtomicI32::new(480);
pub fn set_tz_offset(min: i32) {
    TZ_OFF_MIN.store(min, Ordering::Relaxed);
}
pub fn tz_offset_ms() -> i64 {
    TZ_OFF_MIN.load(Ordering::Relaxed) as i64 * 60_000
}

pub const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub struct Tm {
    pub y: i64,
    pub mo: u32,
    pub d: u32,
    pub h: u32,
    pub mi: u32,
    pub s: u32,
}

pub fn local_tm(ms: i64) -> Tm {
    let t = ms + tz_offset_ms();
    let days = t.div_euclid(86_400_000);
    let rem = t.rem_euclid(86_400_000) / 1000;
    let (y, mo, d) = civil_from_days(days);
    Tm { y, mo, d, h: (rem / 3600) as u32, mi: (rem % 3600 / 60) as u32, s: (rem % 60) as u32 }
}

pub fn fmt_dt(ms: i64) -> String {
    let t = local_tm(ms);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.y, t.mo, t.d, t.h, t.mi, t.s)
}
pub fn fmt_day(ms: i64) -> String {
    let t = local_tm(ms);
    format!("{:04}{:02}{:02}", t.y, t.mo, t.d)
}
pub fn fmt_month(ms: i64) -> String {
    let t = local_tm(ms);
    format!("{:04}{:02}", t.y, t.mo)
}
pub fn fmt_scan_stamp(ms: i64) -> String {
    let t = local_tm(ms);
    format!("{:04}{:02}{:02}_{:02}{:02}{:02}", t.y, t.mo, t.d, t.h, t.mi, t.s)
}
/// Start of the local day containing `ms`, as epoch ms.
pub fn local_day_start(ms: i64) -> i64 {
    let t = ms + tz_offset_ms();
    t.div_euclid(86_400_000) * 86_400_000 - tz_offset_ms()
}
/// Month key `n` months before the month of `ms`.
pub fn month_minus(ms: i64, n: i64) -> String {
    let t = local_tm(ms);
    let total = t.y * 12 + (t.mo as i64 - 1) - n;
    format!("{:04}{:02}", total.div_euclid(12), total.rem_euclid(12) + 1)
}

/// Build date used as the lower bound for a "trusted" wall clock (2026-11-16 00:00 CST).
pub const BUILD_EPOCH_MS: i64 = days_from_civil(2026, 11, 16) * 86_400_000 - 8 * 3_600_000;

// ---------------------------------------------------------------- JSON

pub fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '<' => o.push_str("\\u003c"),
            '>' => o.push_str("\\u003e"),
            '&' => o.push_str("\\u0026"),
            '\u{2028}' => o.push_str("\\u2028"),
            '\u{2029}' => o.push_str("\\u2029"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o
}

pub fn jstr(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

pub fn jfloat(f: f64) -> String {
    if f.is_finite() {
        format!("{:.1}", f)
    } else {
        "0".into()
    }
}

pub struct Obj {
    buf: String,
    first: bool,
}
impl Default for Obj {
    fn default() -> Self {
        Self::new()
    }
}
impl Obj {
    pub fn new() -> Self {
        Obj { buf: String::from("{"), first: true }
    }
    fn key(&mut self, k: &str) {
        if !self.first {
            self.buf.push(',');
        }
        self.first = false;
        self.buf.push_str(&jstr(k));
        self.buf.push(':');
    }
    pub fn str(mut self, k: &str, v: &str) -> Self {
        self.key(k);
        self.buf.push_str(&jstr(v));
        self
    }
    pub fn num<T: std::fmt::Display>(mut self, k: &str, v: T) -> Self {
        self.key(k);
        let _ = write!(self.buf, "{}", v);
        self
    }
    pub fn float(mut self, k: &str, v: f64) -> Self {
        self.key(k);
        self.buf.push_str(&jfloat(v));
        self
    }
    pub fn bool(mut self, k: &str, v: bool) -> Self {
        self.key(k);
        self.buf.push_str(if v { "true" } else { "false" });
        self
    }
    pub fn raw(mut self, k: &str, v: &str) -> Self {
        self.key(k);
        self.buf.push_str(v);
        self
    }
    pub fn end(mut self) -> String {
        self.buf.push('}');
        self.buf
    }
}

pub fn jarr<I: IntoIterator<Item = String>>(items: I) -> String {
    let v: Vec<String> = items.into_iter().collect();
    format!("[{}]", v.join(","))
}

pub fn jstr_arr<'a, I: IntoIterator<Item = &'a String>>(items: I) -> String {
    jarr(items.into_iter().map(|s| jstr(s)))
}

// ---------------------------------------------------------------- URL / form encoding

pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|x| u8::from_str_radix(x, 16).ok());
                match h {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn pct_encode(s: &str) -> String {
    let mut o = String::new();
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) {
            o.push(c as char);
        } else {
            let _ = write!(o, "%{:02X}", c);
        }
    }
    o
}

pub fn parse_query(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (pct_decode(k), pct_decode(v)),
            None => (pct_decode(p), String::new()),
        })
        .collect()
}

pub fn form_get<'a>(f: &'a [(String, String)], k: &str) -> Option<&'a str> {
    f.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
}

// ---------------------------------------------------------------- MAC / IP / CIDR

/// Normalise `aa:bb:..`, `aa-bb-..` or `aabbcc..` to `AA:BB:CC:DD:EE:FF`.
pub fn norm_mac(s: &str) -> Option<String> {
    let s = s.trim();
    let hex: String = if s.len() == 17 {
        let sep = s.as_bytes()[2];
        if sep != b':' && sep != b'-' {
            return None;
        }
        let parts: Vec<&str> = s.split(sep as char).collect();
        if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
            return None;
        }
        parts.concat()
    } else if s.len() == 12 {
        s.to_string()
    } else {
        return None;
    };
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let up = hex.to_ascii_uppercase();
    Some((0..6).map(|i| &up[i * 2..i * 2 + 2]).collect::<Vec<_>>().join(":"))
}

/// Locally administered (randomised) MAC: bit 1 of the first octet.
pub fn is_random_mac(mac: &str) -> bool {
    mac.get(0..2).and_then(|h| u8::from_str_radix(h, 16).ok()).map(|b| b & 0x02 != 0).unwrap_or(false)
}

pub fn is_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

pub fn ip_sort_key(ip: &str) -> u32 {
    ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX)
}

/// Parse a scan target. Only RFC1918 networks with prefix /22..=/30 are accepted.
pub fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u8), String> {
    let (a, p) = s.trim().split_once('/').ok_or_else(|| tr!("cidr.format"))?;
    let ip: Ipv4Addr = a.parse().map_err(|_| tr!("cidr.ip"))?;
    let p: u8 = p.parse().map_err(|_| tr!("cidr.prefix"))?;
    if !(22..=30).contains(&p) {
        return Err(tr!("cidr.prefix_range"));
    }
    let o = ip.octets();
    let private = o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168);
    if !private {
        return Err(tr!("cidr.private"));
    }
    let mask = u32::MAX << (32 - p);
    Ok((Ipv4Addr::from(u32::from(ip) & mask), p))
}

pub fn cidr_hosts(net: Ipv4Addr, p: u8) -> Vec<Ipv4Addr> {
    let base = u32::from(net);
    let size = 1u32 << (32 - p);
    (1..size.saturating_sub(1)).map(|i| Ipv4Addr::from(base + i)).collect()
}

pub fn cidr_contains(net: Ipv4Addr, p: u8, ip: Ipv4Addr) -> bool {
    let mask = u32::MAX << (32 - p);
    u32::from(ip) & mask == u32::from(net)
}

/// Strip separators/control chars so a value can be stored in a `|`-separated record.
pub fn clean_field(s: &str) -> String {
    s.chars().map(|c| if c == '|' || c.is_control() { ' ' } else { c }).collect::<String>().trim().to_string()
}

pub fn clean_text(s: &str, max_chars: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max_chars).collect::<String>().trim().to_string()
}

// ---------------------------------------------------------------- randomness / hashing

pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("OS random source unavailable");
    b
}
pub fn rand_hex(n: usize) -> String {
    hex(&rand_bytes(n))
}
pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{:02x}", x);
    }
    s
}
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
}
pub fn sha256_hex(d: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(Sha256::digest(d).as_slice())
}
/// Constant-time equality for secrets of equal length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

// ---------------------------------------------------------------- processes

pub struct CmdOut {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Run a program with arguments (never through a shell), optional stdin, and a hard timeout.
pub fn run_cmd(prog: &str, args: &[&str], stdin: Option<&[u8]>, timeout: Duration) -> Result<CmdOut, String> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut ch = cmd.spawn().map_err(|e| format!("{}: {}", prog, e))?;
    if let Some(data) = stdin {
        if let Some(mut si) = ch.stdin.take() {
            let data = data.to_vec();
            std::thread::spawn(move || {
                let _ = si.write_all(&data);
            });
        }
    }
    let mut so = ch.stdout.take().ok_or("no stdout")?;
    let mut se = ch.stderr.take().ok_or("no stderr")?;
    let t1 = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = so.read_to_end(&mut v);
        v
    });
    let t2 = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = se.read_to_end(&mut v);
        v
    });
    let start = Instant::now();
    loop {
        match ch.try_wait() {
            Ok(Some(st)) => {
                let o = t1.join().unwrap_or_default();
                let e = t2.join().unwrap_or_default();
                return Ok(CmdOut {
                    code: st.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&o).into_owned(),
                    stderr: String::from_utf8_lossy(&e).into_owned(),
                });
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = ch.kill();
                    let _ = ch.wait();
                    return Err(msg!("cmd.timeout", prog, timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Locate an executable in PATH.
pub fn which(prog: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(prog);
        if p.is_file() {
            return Some(p);
        }
        if cfg!(windows) {
            let pe = dir.join(format!("{}.exe", prog));
            if pe.is_file() {
                return Some(pe);
            }
        }
    }
    None
}

// ---------------------------------------------------------------- application log (512 KB rotation)

static LOG_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
static LOG_ECHO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub const LOG_MAX: u64 = 512 * 1024;

pub fn log_init(path: &Path, echo: bool) {
    *LOG_PATH.lock().unwrap() = Some(path.to_path_buf());
    LOG_ECHO.store(echo, Ordering::Relaxed);
}

pub fn log(msg: &str) {
    let line = format!("{} {}\n", fmt_dt(now_ms()), msg.replace('\n', " "));
    if LOG_ECHO.load(Ordering::Relaxed) {
        eprint!("{}", line);
    }
    let guard = LOG_PATH.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = guard.as_ref() {
        if std::fs::metadata(p).map(|m| m.len() > LOG_MAX).unwrap_or(false) {
            let _ = std::fs::rename(p, format!("{}.1", p.display()));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

#[macro_export]
macro_rules! applog {
    ($($t:tt)*) => { $crate::util::log(&format!($($t)*)) };
}

/// Mask a URL that may carry a secret: keep scheme+host, show only the last 4 chars.
pub fn mask_url(u: &str) -> String {
    if u.is_empty() {
        return String::new();
    }
    let after = u.find("://").map(|i| i + 3).unwrap_or(0);
    let host_end = u[after..].find('/').map(|i| after + i).unwrap_or(u.len());
    let tail: String = u.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{}/…****{}", &u[..host_end], tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ut01_json_escape() {
        let s = "a\"b\\c\nd\te\u{1}中文😀<x>";
        let e = json_escape(s);
        assert_eq!(e, "a\\\"b\\\\c\\nd\\te\\u0001中文😀\\u003cx\\u003e");
        let o = Obj::new().str("k", "v\"").num("n", 3).bool("b", true).float("f", f64::NAN).end();
        assert_eq!(o, "{\"k\":\"v\\\"\",\"n\":3,\"b\":true,\"f\":0}");
    }

    #[test]
    fn civil_roundtrip() {
        for d in [-1000i64, 0, 1, 20_000, 20_770, 30_000] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m as i64, dd as i64), d);
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 11, 13), 20_770);
        set_tz_offset(480);
        // 2026-11-13 21:02:52 CST
        let ms = (20_770 * 86_400 + 13 * 3600 + 2 * 60 + 52) * 1000;
        assert_eq!(fmt_dt(ms), "2026-11-13 21:02:52");
        assert_eq!(fmt_scan_stamp(ms), "20261113_210252");
        assert_eq!(fmt_day(local_day_start(ms)), "20261113");
        assert_eq!(month_minus(ms, 11), "202512");
    }

    #[test]
    fn ut08_10_mac() {
        assert_eq!(norm_mac("00-00-5e-00-53-01").unwrap(), "00:00:5E:00:53:01");
        assert_eq!(norm_mac("00005E005301").unwrap(), "00:00:5E:00:53:01");
        assert_eq!(norm_mac("00:00:5e:00:53:01").unwrap(), "00:00:5E:00:53:01");
        for bad in ["00:00:5E:00:53", "G0:00:5E:00:53:01", "", "00:00:5E:00:53:01:00", "00:00-5E:00:53:01", "00005E00530"] {
            assert!(norm_mac(bad).is_none(), "{}", bad);
        }
    }

    #[test]
    fn ut09_random_mac() {
        for m in ["02:00:5E:00:53:04", "AA:BB:CC:11:22:33", "DE:AD:BE:EF:00:01", "5A:00:00:00:00:01"] {
            assert!(is_random_mac(m), "{}", m);
        }
        for m in ["00:00:5E:00:53:01", "00:00:5E:00:53:07", "00:00:5E:00:53:03"] {
            assert!(!is_random_mac(m), "{}", m);
        }
    }

    #[test]
    fn ut11_12_cidr() {
        assert_eq!(parse_cidr("192.168.1.0/24").unwrap(), ("192.168.1.0".parse().unwrap(), 24));
        assert!(parse_cidr("192.168.0.0/22").is_ok());
        assert!(parse_cidr("172.16.5.0/30").is_ok());
        assert_eq!(parse_cidr("192.168.1.77/24").unwrap().0.to_string(), "192.168.1.0");
        for bad in ["8.8.8.0/24", "10.0.0.0/8", "192.168.1.0/31", "100.64.0.0/24", "192.168.1.0", "192.168.1.0/24; rm -rf /", "999.1.1.0/24"] {
            assert!(parse_cidr(bad).is_err(), "{}", bad);
        }
        assert_eq!(cidr_hosts("192.168.1.0".parse().unwrap(), 24).len(), 254);
    }

    #[test]
    fn pct() {
        assert_eq!(pct_decode("a+b%20c%E4%B8%AD"), "a b c中");
        assert_eq!(pct_decode("100%"), "100%");
        assert_eq!(pct_decode("%zz"), "%zz");
        assert_eq!(pct_encode("新 设备/x"), "%E6%96%B0%20%E8%AE%BE%E5%A4%87%2Fx");
        let q = parse_query("a=1&b=x%3Dy&c");
        assert_eq!(q, vec![("a".into(), "1".into()), ("b".into(), "x=y".into()), ("c".into(), "".into())]);
    }

    #[test]
    fn misc() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert_eq!(unhex(&hex(&[1, 2, 255])).unwrap(), vec![1, 2, 255]);
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(mask_url("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abcdc3d9"), "https://qyapi.weixin.qq.com/…****c3d9");
        assert_eq!(clean_field("a|b\nc"), "a b c");
    }
}
