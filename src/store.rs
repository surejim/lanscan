//! File storage: atomic writes, device registry, lists, alerts, history, series, metrics, audit, notes.
//! Principle: high-frequency data is appended to day/month-segmented files and old files are deleted —
//! nothing is rotated by reading and rewriting a whole file (eMMC wear, design N6).

use crate::config::{parse_kv, write_kv};
use crate::util::{self, clean_field};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Paths {
    pub app: PathBuf,
    pub sec: PathBuf,
}

impl Paths {
    pub fn a(&self, n: &str) -> PathBuf {
        self.app.join(n)
    }
    pub fn s(&self, n: &str) -> PathBuf {
        self.sec.join(n)
    }
    pub fn marker(&self) -> PathBuf {
        self.s("LANSCAN_ACTIVE")
    }
}

pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// Remove leftovers of interrupted atomic writes.
pub fn cleanup_tmp(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().ends_with(".tmp") {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

pub fn append_line(path: &Path, line: &str) -> io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")
}

pub fn append_lines(path: &Path, lines: &[String]) -> io::Result<()> {
    if lines.is_empty() {
        return Ok(());
    }
    let mut buf = lines.join("\n");
    buf.push('\n');
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(buf.as_bytes())
}

pub fn read_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path).map(|s| s.lines().map(String::from).collect()).unwrap_or_default()
}

// ---------------------------------------------------------------- current.list / baseline.list (shell-compatible)

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
}

pub fn parse_list(text: &str) -> Vec<Entry> {
    let mut v = vec![];
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut it = l.split_whitespace();
        let (Some(ip), Some(mac)) = (it.next(), it.next()) else { continue };
        let Some(mac) = util::norm_mac(mac) else { continue };
        if !util::is_ipv4(ip) {
            continue;
        }
        let vendor = it.collect::<Vec<_>>().join(" ");
        v.push(Entry { ip: ip.into(), mac, vendor: if vendor.is_empty() { "Unknown".into() } else { vendor } });
    }
    v
}

pub fn format_list(e: &[Entry]) -> String {
    let mut s = String::new();
    for x in e {
        s.push_str(&format!("{} {} {}\n", x.ip, x.mac, clean_field(&x.vendor)));
    }
    s
}

pub fn load_list(path: &Path) -> Vec<Entry> {
    parse_list(&fs::read_to_string(path).unwrap_or_default())
}

// ---------------------------------------------------------------- device registry (MAC is the key)

#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub mac: String,
    pub ip: String,
    pub vendor: String,
    pub hostname: String,
    pub first_ms: i64,
    pub last_ms: i64,
}

pub fn load_devices(path: &Path) -> BTreeMap<String, Device> {
    let mut m = BTreeMap::new();
    for l in read_lines(path) {
        let f: Vec<&str> = l.split('|').collect();
        if f.len() < 6 {
            continue;
        }
        let Some(mac) = util::norm_mac(f[0]) else { continue };
        m.insert(
            mac.clone(),
            Device {
                mac,
                ip: f[1].into(),
                vendor: f[2].into(),
                hostname: f[3].into(),
                first_ms: f[4].parse().unwrap_or(0),
                last_ms: f[5].parse().unwrap_or(0),
            },
        );
    }
    m
}

pub fn save_devices(path: &Path, m: &BTreeMap<String, Device>) -> io::Result<()> {
    let mut s = String::new();
    for d in m.values() {
        s.push_str(&format!(
            "{}|{}|{}|{}|{}|{}|{}\n",
            d.mac,
            clean_field(&d.ip),
            clean_field(&d.vendor),
            clean_field(&d.hostname),
            d.first_ms,
            d.last_ms,
            if util::is_random_mac(&d.mac) { 1 } else { 0 }
        ));
    }
    atomic_write(path, s.as_bytes())
}

/// Build the registry from existing shell-era lists (first start after migration).
pub fn devices_from_lists(lists: &[&[Entry]], now: i64) -> BTreeMap<String, Device> {
    let mut m = BTreeMap::new();
    for l in lists {
        for e in l.iter() {
            m.entry(e.mac.clone()).or_insert(Device {
                mac: e.mac.clone(),
                ip: e.ip.clone(),
                vendor: e.vendor.clone(),
                hostname: String::new(),
                first_ms: now,
                last_ms: now,
            });
        }
    }
    m
}

// ---------------------------------------------------------------- notes (MAC=note) + v1.0 migration

pub fn load_notes(path: &Path) -> BTreeMap<String, String> {
    parse_kv(&fs::read_to_string(path).unwrap_or_default())
        .into_iter()
        .filter_map(|(k, v)| util::norm_mac(&k).map(|m| (m, v)))
        .collect()
}

pub fn save_notes(path: &Path, n: &BTreeMap<String, String>) -> io::Result<()> {
    let pairs: Vec<(String, String)> = n.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.clone(), v.clone())).collect();
    atomic_write(path, write_kv(&pairs).as_bytes())
}

/// Convert v1.0 `IP=note` entries to `MAC=note` using the current IP→MAC mapping.
/// Unmappable entries are appended to `notes.unmapped`. Returns (migrated, unmapped).
pub fn migrate_notes(notes: &Path, unmapped: &Path, current: &[Entry]) -> io::Result<(usize, usize)> {
    let text = match fs::read_to_string(notes) {
        Ok(t) => t,
        Err(_) => return Ok((0, 0)),
    };
    let kv = parse_kv(&text);
    if !kv.iter().any(|(k, _)| util::is_ipv4(k)) {
        return Ok((0, 0));
    }
    let ipmap: HashMap<&str, &str> = current.iter().map(|e| (e.ip.as_str(), e.mac.as_str())).collect();
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut lost = vec![];
    let mut migrated = 0;
    for (k, v) in kv {
        if let Some(m) = util::norm_mac(&k) {
            out.insert(m, v);
        } else if let Some(m) = ipmap.get(k.as_str()) {
            out.entry(m.to_string()).or_insert(v);
            migrated += 1;
        } else {
            lost.push(format!("{}={}", k, v));
        }
    }
    if !lost.is_empty() {
        append_lines(unmapped, &lost)?;
    }
    save_notes(notes, &out)?;
    Ok((migrated, lost.len()))
}

// ---------------------------------------------------------------- alerts (append-only, monthly files)

#[derive(Clone, Debug, PartialEq)]
pub struct Alert {
    pub id: String,
    pub t: i64,
    pub level: String,
    pub typ: String,
    pub mac: String,
    pub ip: String,
    pub vendor: String,
    pub count: u32,
    pub status: String,
    pub extra: String,
}

impl Alert {
    pub fn to_line(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            self.id,
            self.t,
            self.level,
            clean_field(&self.typ),
            self.mac,
            clean_field(&self.ip),
            clean_field(&self.vendor),
            self.count,
            self.status,
            clean_field(&self.extra)
        )
    }
    pub fn from_line(l: &str) -> Option<Alert> {
        let f: Vec<&str> = l.splitn(10, '|').collect();
        if f.len() < 10 {
            return None;
        }
        Some(Alert {
            id: f[0].into(),
            t: f[1].parse().ok()?,
            level: f[2].into(),
            typ: f[3].into(),
            mac: f[4].into(),
            ip: f[5].into(),
            vendor: f[6].into(),
            count: f[7].parse().unwrap_or(1),
            status: f[8].into(),
            extra: f[9].into(),
        })
    }
}

pub struct AlertStore {
    dir: PathBuf,
    pub items: Vec<Alert>,
    /// 0.3.2 (F12.7): when an alert left the "open" state, by id. Kept in `alert_acks_YYYYMM.log`
    /// (`id|ms` per line) so the quiet period after acknowledging survives a restart.
    pub acked_at: HashMap<String, i64>,
}

pub const ALERT_KEEP: usize = 1000;

/// Every alert kept on disk (the alert files cover 6 months), oldest first; later records of
/// the same id (status / count updates) replace the earlier ones.
pub fn alerts_all(dir: &Path, now: i64) -> Vec<Alert> {
    let mut items: Vec<Alert> = vec![];
    let mut pos: HashMap<String, usize> = HashMap::new();
    for back in (0..6).rev() {
        for l in read_lines(&dir.join(format!("alerts_{}.log", util::month_minus(now, back)))) {
            if let Some(a) = Alert::from_line(&l) {
                match pos.get(&a.id) {
                    Some(&i) => items[i] = a, // later record = update
                    None => {
                        pos.insert(a.id.clone(), items.len());
                        items.push(a);
                    }
                }
            }
        }
    }
    items
}

impl AlertStore {
    pub fn load(dir: &Path, now: i64) -> AlertStore {
        let mut items = alerts_all(dir, now);
        let skip = items.len().saturating_sub(ALERT_KEEP);
        let mut acked_at = HashMap::new();
        for back in (0..6).rev() {
            for l in read_lines(&dir.join(format!("alert_acks_{}.log", util::month_minus(now, back)))) {
                if let Some((id, t)) = l.split_once('|') {
                    if let Ok(t) = t.trim().parse::<i64>() {
                        acked_at.insert(id.to_string(), t);
                    }
                }
            }
        }
        AlertStore { dir: dir.to_path_buf(), items: items.split_off(skip), acked_at }
    }

    fn file(&self, t: i64) -> PathBuf {
        self.dir.join(format!("alerts_{}.log", util::fmt_month(t)))
    }

    pub fn add(&mut self, a: Alert, now: i64) {
        let _ = append_line(&self.file(now), &a.to_line());
        self.items.push(a);
        if self.items.len() > ALERT_KEEP {
            self.items.remove(0);
        }
    }

    /// Persist an update (count/status) as a new record with the same id.
    pub fn update(&mut self, a: Alert, now: i64) {
        let _ = append_line(&self.file(now), &a.to_line());
        if a.status != "open" && !self.acked_at.contains_key(&a.id) {
            let was_open = self.items.iter().find(|x| x.id == a.id).map(|x| x.status == "open").unwrap_or(true);
            if was_open {
                self.acked_at.insert(a.id.clone(), now);
                let _ = append_line(&self.dir.join(format!("alert_acks_{}.log", util::fmt_month(now))), &format!("{}|{}", a.id, now));
            }
        }
        if let Some(x) = self.items.iter_mut().find(|x| x.id == a.id) {
            *x = a;
        }
    }

    pub fn get(&self, id: &str) -> Option<&Alert> {
        self.items.iter().find(|a| a.id == id)
    }
}

// ---------------------------------------------------------------- history (monthly files)

pub fn history_append(dir: &Path, t: i64, online: usize, new: usize, changed: usize, offline: usize) {
    let _ = append_line(&dir.join(format!("history_{}.log", util::fmt_month(t))), &format!("{}|{}|{}|{}|{}", t, online, new, changed, offline));
}

pub fn history_recent(dir: &Path, now: i64, n: usize) -> Vec<[i64; 5]> {
    let mut v = vec![];
    for back in (0..2).rev() {
        for l in read_lines(&dir.join(format!("history_{}.log", util::month_minus(now, back)))) {
            let f: Vec<i64> = l.split('|').filter_map(|x| x.parse().ok()).collect();
            if f.len() == 5 {
                v.push([f[0], f[1], f[2], f[3], f[4]]);
            }
        }
    }
    let skip = v.len().saturating_sub(n);
    v.split_off(skip)
}

// ---------------------------------------------------------------- audit (monthly files)

pub fn audit(dir: &Path, t: i64, ip: &str, action: &str, detail: &str) {
    let _ = append_line(
        &dir.join(format!("audit_{}.log", util::fmt_month(t))),
        &format!("{}|{}|{}|{}", t, clean_field(ip), clean_field(action), clean_field(detail)),
    );
}

pub fn audit_recent(dir: &Path, now: i64, n: usize) -> Vec<Vec<String>> {
    let mut v = vec![];
    for back in (0..2).rev() {
        for l in read_lines(&dir.join(format!("audit_{}.log", util::month_minus(now, back)))) {
            let f: Vec<String> = l.splitn(4, '|').map(String::from).collect();
            if f.len() == 4 {
                v.push(f);
            }
        }
    }
    let skip = v.len().saturating_sub(n);
    v.split_off(skip)
}

// ---------------------------------------------------------------- day-segmented time series

fn days_in_range(from: i64, to: i64) -> Vec<String> {
    let mut v = vec![];
    let mut d = util::local_day_start(from);
    while d <= to && v.len() < 40 {
        v.push(util::fmt_day(d));
        d += 86_400_000;
    }
    v
}

/// One record per scan: `t|mac1,mac2,…`; `t|#gap` marks a clock jump / untrusted period.
pub fn series_append(dir: &Path, t: i64, macs: &[String]) {
    let _ = append_line(&dir.join(format!("series_{}.log", util::fmt_day(t))), &format!("{}|{}", t, macs.join(",")));
}
pub fn series_gap(dir: &Path, t: i64) {
    let _ = append_line(&dir.join(format!("series_{}.log", util::fmt_day(t))), &format!("{}|#gap", t));
}

/// Returns (t, None=gap | Some(macs)) sorted by time within [from, to].
pub fn series_query(dir: &Path, from: i64, to: i64) -> Vec<(i64, Option<Vec<String>>)> {
    let mut v = vec![];
    for day in days_in_range(from, to) {
        for l in read_lines(&dir.join(format!("series_{}.log", day))) {
            let Some((t, rest)) = l.split_once('|') else { continue };
            let Ok(t) = t.parse::<i64>() else { continue };
            if t < from || t > to {
                continue;
            }
            if rest == "#gap" {
                v.push((t, None));
            } else {
                v.push((t, Some(rest.split(',').filter(|s| !s.is_empty()).map(String::from).collect())));
            }
        }
    }
    v.sort_by_key(|x| x.0);
    v
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sample {
    pub t: i64,
    pub cpu: f64,
    pub mem: f64,
    pub rx: f64,
    pub tx: f64,
}

impl Sample {
    fn line(&self) -> String {
        format!("{}|{:.1}|{:.1}|{:.1}|{:.1}", self.t, self.cpu, self.mem, self.rx, self.tx)
    }
    fn parse(l: &str) -> Option<Sample> {
        let f: Vec<&str> = l.split('|').collect();
        if f.len() != 5 {
            return None;
        }
        Some(Sample { t: f[0].parse().ok()?, cpu: f[1].parse().ok()?, mem: f[2].parse().ok()?, rx: f[3].parse().ok()?, tx: f[4].parse().ok()? })
    }
}

/// Metrics: samples buffered in memory and flushed in batches (every 10 minutes by the caller).
pub struct MetricsStore {
    dir: PathBuf,
    pub pending: Vec<Sample>,
}

impl MetricsStore {
    pub fn new(dir: &Path) -> Self {
        MetricsStore { dir: dir.to_path_buf(), pending: vec![] }
    }
    pub fn push(&mut self, s: Sample) {
        self.pending.push(s);
    }
    pub fn flush(&mut self) -> io::Result<usize> {
        let n = self.pending.len();
        let mut by_day: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for s in self.pending.drain(..) {
            by_day.entry(util::fmt_day(s.t)).or_default().push(s.line());
        }
        for (day, lines) in by_day {
            append_lines(&self.dir.join(format!("metrics_{}.log", day)), &lines)?;
        }
        Ok(n)
    }
    pub fn query(&self, from: i64, to: i64) -> Vec<Sample> {
        let mut v = vec![];
        for day in days_in_range(from, to) {
            for l in read_lines(&self.dir.join(format!("metrics_{}.log", day))) {
                if let Some(s) = Sample::parse(&l) {
                    if s.t >= from && s.t <= to {
                        v.push(s);
                    }
                }
            }
        }
        v.extend(self.pending.iter().filter(|s| s.t >= from && s.t <= to).copied());
        v.sort_by_key(|s| s.t);
        downsample(v, from, to, 2000)
    }
}

/// Average samples into at most `max` buckets.
pub fn downsample(v: Vec<Sample>, from: i64, to: i64, max: usize) -> Vec<Sample> {
    if v.len() <= max || to <= from {
        return v;
    }
    let w = ((to - from) as f64 / max as f64).ceil() as i64;
    let mut out: Vec<Sample> = vec![];
    let mut acc: Option<(i64, Sample, f64)> = None;
    for s in v {
        let b = (s.t - from) / w;
        match &mut acc {
            Some((bb, a, n)) if *bb == b => {
                a.cpu += s.cpu;
                a.mem += s.mem;
                a.rx += s.rx;
                a.tx += s.tx;
                *n += 1.0;
            }
            _ => {
                if let Some((_, a, n)) = acc.take() {
                    out.push(Sample { t: a.t, cpu: a.cpu / n, mem: a.mem / n, rx: a.rx / n, tx: a.tx / n });
                }
                acc = Some((b, s, 1.0));
            }
        }
    }
    if let Some((_, a, n)) = acc {
        out.push(Sample { t: a.t, cpu: a.cpu / n, mem: a.mem / n, rx: a.rx / n, tx: a.tx / n });
    }
    out
}

// ---------------------------------------------------------------- raw scan files & retention

pub fn valid_scan_name(f: &str) -> bool {
    let b = f.as_bytes();
    f.len() == 24
        && f.starts_with("scan_")
        && f.ends_with(".txt")
        && b[5..13].iter().all(u8::is_ascii_digit)
        && b[13] == b'_'
        && b[14..20].iter().all(u8::is_ascii_digit)
}

pub fn list_scans(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| valid_scan_name(n)).collect())
        .unwrap_or_default();
    v.sort();
    v.reverse();
    v
}

/// Delete files `prefix<key>.log` whose key sorts before `keep_from`.
pub fn prune(dir: &Path, prefix: &str, keep_from: &str) -> usize {
    let mut n = 0;
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(key) = name.strip_prefix(prefix).and_then(|r| r.strip_suffix(".log")) {
                if key.chars().all(|c| c.is_ascii_digit()) && key < keep_from && fs::remove_file(e.path()).is_ok() {
                    n += 1;
                }
            }
        }
    }
    n
}

pub fn retention(p: &Paths, now: i64) {
    let day7 = util::fmt_day(now - 7 * 86_400_000);
    prune(&p.sec, "series_", &day7);
    prune(&p.app, "metrics_", &day7);
    prune(&p.sec, "history_", &util::month_minus(now, 2));
    prune(&p.sec, "alerts_", &util::month_minus(now, 5));
    prune(&p.sec, "alert_acks_", &util::month_minus(now, 5));
    prune(&p.app, "audit_", &util::month_minus(now, 5));
    prune(&p.app, "changes_", &util::month_minus(now, 11));
    prune(&p.app, "selfstat_", &day7);
    for old in list_scans(&p.sec).into_iter().skip(30) {
        let _ = fs::remove_file(p.s(&old));
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lanscan_test_{}_{}", name, util::rand_hex(4)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ut07_atomic_write_keeps_old_on_interrupt() {
        let d = tmpdir("atomic");
        let p = d.join("config.conf");
        atomic_write(&p, b"old").unwrap();
        // simulate a crash after writing the tmp file but before rename
        fs::write(format!("{}.tmp", p.display()), b"half").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"old");
        cleanup_tmp(&d);
        assert!(!PathBuf::from(format!("{}.tmp", p.display())).exists());
        atomic_write(&p, b"new").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"new");
    }

    #[test]
    fn lists() {
        let t = "192.168.1.2 00:00:5e:00:53:01 TP-Link Technologies\n# c\nbad line\n192.168.1.9 AA:BB:CC:11:22:33\n";
        let l = parse_list(t);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].vendor, "TP-Link Technologies");
        assert_eq!(l[1].vendor, "Unknown");
        assert_eq!(parse_list(&format_list(&l)), l);
    }

    #[test]
    fn ut23_migrate_notes() {
        let d = tmpdir("notes");
        let notes = d.join("notes.conf");
        fs::write(&notes, "192.168.1.2=主路由器\n192.168.1.5=打印机\n00:00:5E:00:53:07=台式机\n").unwrap();
        let cur = parse_list("192.168.1.2 00:00:5E:00:53:01 TP-Link\n");
        let (m, u) = migrate_notes(&notes, &d.join("notes.unmapped"), &cur).unwrap();
        assert_eq!((m, u), (1, 1));
        let n = load_notes(&notes);
        assert_eq!(n.get("00:00:5E:00:53:01").unwrap(), "主路由器");
        assert_eq!(n.get("00:00:5E:00:53:07").unwrap(), "台式机");
        assert!(fs::read_to_string(d.join("notes.unmapped")).unwrap().contains("192.168.1.5=打印机"));
        // second run: nothing to migrate
        assert_eq!(migrate_notes(&notes, &d.join("notes.unmapped"), &cur).unwrap(), (0, 0));
    }

    #[test]
    fn alerts_update_records() {
        let d = tmpdir("alerts");
        let now = util::now_ms();
        let mut s = AlertStore::load(&d, now);
        let a = Alert { id: "a1".into(), t: now, level: "warn".into(), typ: "新设备".into(), mac: "AA:BB:CC:11:22:33".into(), ip: "192.168.1.9".into(), vendor: "Un|known".into(), count: 1, status: "open".into(), extra: "x".into() };
        s.add(a.clone(), now);
        let mut b = a.clone();
        b.count = 3;
        b.status = "ack".into();
        s.update(b, now);
        let s2 = AlertStore::load(&d, now);
        assert_eq!(s2.items.len(), 1);
        assert_eq!(s2.items[0].count, 3);
        assert_eq!(s2.items[0].status, "ack");
        assert_eq!(s2.items[0].vendor, "Un known");
    }

    #[test]
    fn ut25_scan_names() {
        assert!(valid_scan_name("scan_20261113_210252.txt"));
        for bad in ["../config.conf", "..%2fconfig.conf", "scan_20261113_210252.txt/../x", "/etc/passwd", "scan_*.txt", "scan_20261113_210252.txt\0", "scan_2026111a_210252.txt", "scan_20261113／210252.txt", "SCAN_20261113_210252.txt"] {
            assert!(!valid_scan_name(bad), "{}", bad);
        }
    }

    #[test]
    fn ut26_series_query() {
        let d = tmpdir("series");
        let day = util::days_from_civil(2026, 11, 13) * 86_400_000 - 8 * 3_600_000; // local midnight
        series_append(&d, day + 23 * 3_600_000, &["A".into()]);
        series_gap(&d, day + 23 * 3_600_000 + 1);
        series_append(&d, day + 25 * 3_600_000, &["A".into(), "B".into()]); // next day file
        let all = series_query(&d, day, day + 48 * 3_600_000);
        assert_eq!(all.len(), 3);
        assert!(all[1].1.is_none());
        assert_eq!(all[2].1.as_ref().unwrap().len(), 2);
        assert_eq!(series_query(&d, day + 24 * 3_600_000, day + 26 * 3_600_000).len(), 1);
        assert!(series_query(&d, day + 30 * 3_600_000, day + 20 * 3_600_000).is_empty());
    }

    #[test]
    fn ut27_metrics_flush_and_query() {
        let d = tmpdir("metrics");
        let mut m = MetricsStore::new(&d);
        let t0 = util::now_ms() - 3_600_000;
        for i in 0..10 {
            m.push(Sample { t: t0 + i * 30_000, cpu: i as f64, mem: 50.0, rx: 1.0, tx: 2.0 });
        }
        assert_eq!(m.flush().unwrap(), 10);
        m.push(Sample { t: t0 + 400_000, cpu: 99.0, mem: 50.0, rx: 1.0, tx: 2.0 });
        let q = m.query(t0, t0 + 3_600_000);
        assert_eq!(q.len(), 11, "disk + pending, no duplicates");
        let ds = downsample(q, t0, t0 + 3_600_000, 2);
        assert!(ds.len() <= 3);
    }

    #[test]
    fn prune_keeps_recent() {
        let d = tmpdir("prune");
        for k in ["20261101", "20261110", "20261115"] {
            fs::write(d.join(format!("series_{}.log", k)), "").unwrap();
        }
        assert_eq!(prune(&d, "series_", "20261109"), 1);
        assert!(d.join("series_20261110.log").exists());
    }
}
