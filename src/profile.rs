//! Phase 2 device profiles (F2.10 / F2.11 / F2.15) and the device change log (F2.12).
//!
//! `profiles.conf` is separate from `devices.conf` on purpose: phase 1 rewrites `devices.conf`
//! with its own 7 columns, so extra columns there would be lost after a downgrade (design N10).
//! Line format: `MAC|k=v&k=v…` (values percent-encoded), so new fields can be added freely.

use crate::store::{append_line, atomic_write, read_lines};
use crate::util::{self, clean_field, pct_encode};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

/// Device types (code, Chinese name). Codes are stored; names are shown.
pub const TYPES: [(&str, &str); 17] = [
    ("phone", "手机"),
    ("pc", "电脑"),
    ("tablet", "平板"),
    ("tv", "电视"),
    ("stb", "机顶盒"),
    ("camera", "摄像头"),
    ("router", "路由器"),
    ("switch", "交换机"),
    ("ap", "无线 AP"),
    ("nas", "NAS"),
    ("server", "服务器"),
    ("printer", "打印机"),
    ("speaker", "音箱"),
    ("console", "游戏机"),
    ("smarthome", "智能家居"),
    ("iot", "物联网模块"),
    ("other", "其他"),
];

pub fn valid_type(t: &str) -> bool {
    TYPES.iter().any(|(c, _)| *c == t)
}

/// What the change log stores for "no type yet".
pub const UNKNOWN_TYPE: &str = "未知";

/// Chinese type name, as written into the change log (shown translated, see `web::change_text`).
pub fn type_name(t: &str) -> &'static str {
    TYPES.iter().find(|(c, _)| *c == t).map(|x| x.1).unwrap_or(UNKNOWN_TYPE)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Profile {
    /// Device type code; empty = unknown.
    pub dtype: String,
    /// "manual" (locked, F2.11) or "auto" (from F2.16) or "" (none).
    pub type_src: String,
    /// Why the automatic classifier chose the type.
    pub type_reason: String,
    pub owner: String,
    pub group: String,
    pub location: String,
    /// "Must stay online" device (F4.9).
    pub key: bool,
    pub archived: bool,
    /// Manual vendor override (locked; scans never overwrite it).
    pub vendor_override: String,
    /// DHCP option 60 vendor class seen by the passive listener (F7.7).
    pub dhcp_vc: String,
}

impl Profile {
    pub fn is_empty(&self) -> bool {
        *self == Profile::default()
    }

    fn to_query(&self) -> String {
        let mut v: Vec<(&str, String)> = vec![];
        let mut s = |k: &'static str, x: &str| {
            if !x.is_empty() {
                v.push((k, x.to_string()))
            }
        };
        s("type", &self.dtype);
        s("type_src", &self.type_src);
        s("type_reason", &self.type_reason);
        s("owner", &self.owner);
        s("group", &self.group);
        s("location", &self.location);
        s("vendor", &self.vendor_override);
        s("dhcp_vc", &self.dhcp_vc);
        if self.key {
            v.push(("key", "1".into()));
        }
        if self.archived {
            v.push(("archived", "1".into()));
        }
        v.iter().map(|(k, x)| format!("{}={}", k, pct_encode(x))).collect::<Vec<_>>().join("&")
    }

    fn from_query(q: &str) -> Profile {
        let mut p = Profile::default();
        for (k, v) in util::parse_query(q) {
            let v = util::clean_text(&v, 200);
            match k.as_str() {
                "type" if valid_type(&v) => p.dtype = v,
                "type_src" if v == "manual" || v == "auto" => p.type_src = v,
                "type_reason" => p.type_reason = v,
                "owner" => p.owner = v,
                "group" => p.group = v,
                "location" => p.location = v,
                "vendor" => p.vendor_override = v,
                "dhcp_vc" => p.dhcp_vc = v,
                "key" => p.key = v == "1",
                "archived" => p.archived = v == "1",
                _ => {}
            }
        }
        p
    }
}

pub fn load_profiles(path: &Path) -> BTreeMap<String, Profile> {
    let mut m = BTreeMap::new();
    for l in read_lines(path) {
        let Some((mac, q)) = l.split_once('|') else { continue };
        let Some(mac) = util::norm_mac(mac) else { continue };
        let p = Profile::from_query(q);
        if !p.is_empty() {
            m.insert(mac, p);
        }
    }
    m
}

pub fn save_profiles(path: &Path, m: &BTreeMap<String, Profile>) -> io::Result<()> {
    let mut s = String::new();
    for (mac, p) in m {
        if !p.is_empty() {
            s.push_str(&format!("{}|{}\n", mac, p.to_query()));
        }
    }
    atomic_write(path, s.as_bytes())?;
    crate::auth::restrict_perms(path);
    Ok(())
}

// ---------------------------------------------------------------- change log (F2.12)

#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub t: i64,
    pub mac: String,
    pub field: String,
    pub old: String,
    pub new: String,
    /// scan / passive / system / user:<ip>
    pub source: String,
}

pub fn change_append(dir: &Path, changes: &[Change]) {
    for c in changes {
        let _ = append_line(
            &dir.join(format!("changes_{}.log", util::fmt_month(c.t))),
            &format!("{}|{}|{}|{}|{}|{}", c.t, c.mac, clean_field(&c.field), clean_field(&c.old), clean_field(&c.new), clean_field(&c.source)),
        );
    }
}

/// Most recent `n` changes for a MAC (newest first), from the last 12 months.
pub fn change_query(dir: &Path, mac: &str, now: i64, n: usize) -> Vec<Change> {
    let mut v = vec![];
    for back in (0..12).rev() {
        for l in read_lines(&dir.join(format!("changes_{}.log", util::month_minus(now, back)))) {
            let f: Vec<&str> = l.splitn(6, '|').collect();
            if f.len() == 6 && f[1] == mac {
                if let Ok(t) = f[0].parse() {
                    v.push(Change { t, mac: f[1].into(), field: f[2].into(), old: f[3].into(), new: f[4].into(), source: f[5].into() });
                }
            }
        }
    }
    v.reverse();
    v.truncate(n);
    v
}

/// All changes with `from <= t <= to`, oldest first; only the monthly files the range covers.
pub fn change_range(dir: &Path, from: i64, to: i64) -> Vec<Change> {
    let mut months: Vec<String> = vec![];
    let mut t = from;
    while t <= to {
        let m = util::fmt_month(t);
        if !months.contains(&m) {
            months.push(m);
        }
        t += 86_400_000;
    }
    let last = util::fmt_month(to);
    if !months.contains(&last) {
        months.push(last);
    }
    let mut v = vec![];
    for m in months {
        for l in read_lines(&dir.join(format!("changes_{}.log", m))) {
            let f: Vec<&str> = l.splitn(6, '|').collect();
            if f.len() == 6 {
                if let Ok(t) = f[0].parse::<i64>() {
                    if t >= from && t <= to {
                        v.push(Change { t, mac: f[1].into(), field: f[2].into(), old: f[3].into(), new: f[4].into(), source: f[5].into() });
                    }
                }
            }
        }
    }
    v.sort_by_key(|c| c.t);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::tests::tmpdir;

    #[test]
    fn change_range_filters_by_time() {
        let d = tmpdir("chgrange");
        let base = 1_790_000_000_000i64;
        let mk = |t: i64, f: &str| Change { t, mac: "AA:BB:CC:DD:EE:01".into(), field: f.into(), old: "a".into(), new: "b".into(), source: "scan".into() };
        change_append(&d, &[mk(base, "ip"), mk(base + 3_600_000, "hostname"), mk(base + 90 * 86_400_000, "ip")]);
        let v = change_range(&d, base - 1, base + 7_200_000);
        assert_eq!(v.iter().map(|c| c.field.as_str()).collect::<Vec<_>>(), vec!["ip", "hostname"]);
        assert_eq!(crate::i18n::tl(crate::i18n::Lang::Zh, "field.baseline"), "基线");
    }

    #[test]
    fn profile_roundtrip_and_escaping() {
        let d = tmpdir("prof");
        let p = d.join("profiles.conf");
        let mut m = BTreeMap::new();
        let a = Profile {
            dtype: "camera".into(),
            type_src: "manual".into(),
            type_reason: "厂商含 Hikvision".into(),
            owner: "爸爸|&=%".into(),
            group: "家人".into(),
            location: "客厅\n二楼".into(),
            key: true,
            archived: false,
            vendor_override: String::new(),
            dhcp_vc: "android-dhcp-11".into(),
        };
        m.insert("AA:BB:CC:00:00:01".to_string(), a.clone());
        m.insert("AA:BB:CC:00:00:02".to_string(), Profile::default()); // empty: not stored
        save_profiles(&p, &m).unwrap();
        let back = load_profiles(&p);
        assert_eq!(back.len(), 1);
        let b = &back["AA:BB:CC:00:00:01"];
        assert_eq!(b.owner, "爸爸|&=%");
        assert_eq!(b.location, "客厅二楼", "control characters are stripped");
        assert!(b.key && b.dtype == "camera" && b.type_src == "manual");
        // unknown type codes and junk lines are ignored
        std::fs::write(&p, "AA:BB:CC:00:00:03|type=spaceship&owner=x\nnot a line\nZZ|type=pc\n").unwrap();
        let m2 = load_profiles(&p);
        assert_eq!(m2["AA:BB:CC:00:00:03"].dtype, "");
        assert_eq!(m2.len(), 1);
    }

    #[test]
    fn change_log() {
        let d = tmpdir("chg");
        let now = crate::util::now_ms();
        let c = |f: &str, t: i64| Change { t, mac: "AA:BB:CC:00:00:01".into(), field: f.into(), old: "a|b".into(), new: "c".into(), source: "scan".into() };
        change_append(&d, &[c("ip", now - 2000), c("hostname", now - 1000)]);
        change_append(&d, &[Change { mac: "AA:BB:CC:00:00:02".into(), ..c("ip", now) }]);
        let v = change_query(&d, "AA:BB:CC:00:00:01", now, 10);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].field, "hostname", "newest first");
        assert_eq!(v[1].old, "a b", "pipe removed");
        assert_eq!(change_query(&d, "AA:BB:CC:00:00:01", now, 1).len(), 1);
    }
}
