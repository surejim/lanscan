//! Alert rule engine (MAC is the device key) and de-duplication.

use crate::scan::Host;
use crate::store::Entry;
use crate::util;
use std::collections::{HashMap, HashSet};

pub struct RuleCfg {
    pub new: bool,
    pub macchg: bool,
    pub offline: bool,
    pub offline_n: u32,
    pub gateway: bool,
    pub gateway_ip: String,
    pub ignore: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub level: &'static str,
    pub typ: &'static str,
    pub mac: String,
    pub ip: String,
    pub vendor: String,
    pub extra: String,
    /// Never merged by the de-dup window (gateway MAC change).
    pub no_dedupe: bool,
}

impl Event {
    /// De-dup subject: MAC-change alerts are about an IP; everything else about a device.
    pub fn dedupe_key(&self) -> String {
        match self.typ {
            T_MACCHG | T_GATEWAY | T_CONFLICT | T_FLIP | T_BOGON => format!("{}|{}", self.typ, self.ip),
            _ => format!("{}|{}", self.typ, self.mac),
        }
    }
}

/// 0.3.2 (F12.7): the "MAC变更" detail text, in the current language. The previous MAC is the
/// first MAC address in it, so it can be read back from stored alerts in any language (also from
/// alerts written by older versions: "原 <MAC>，…").
pub fn macchg_extra(old: &str) -> String {
    tr!("alert.macchg", old)
}

/// The previous MAC of a "MAC变更" alert: the first `XX:XX:XX:XX:XX:XX` in its detail text.
pub fn macchg_old(extra: &str) -> Option<&str> {
    let b = extra.as_bytes();
    (0..b.len().saturating_sub(16)).find_map(|i| {
        let w = &b[i..i + 17];
        let ok = w.iter().enumerate().all(|(k, c)| if k % 3 == 2 { *c == b':' } else { c.is_ascii_hexdigit() });
        let edge = i == 0 || !b[i - 1].is_ascii_hexdigit();
        if ok && edge { Some(&extra[i..i + 17]) } else { None }
    })
}

pub const T_NEW: &str = "新设备";
/// 0.3.3 (F13.1)
pub const T_SCAN: &str = "内网扫描";
pub const T_MACCHG: &str = "MAC变更";
pub const T_GATEWAY: &str = "网关MAC变更";
pub const T_OFFLINE: &str = "离线";
// phase 2
pub const T_IPCHG: &str = "IP变化";
pub const T_DOWN: &str = "重点设备掉线";
pub const T_RECON: &str = "已恢复";
pub const T_CONFLICT: &str = "IP冲突";
pub const T_FLIP: &str = "MAC来回切换";
pub const T_MISMATCH: &str = "ARP报文不一致";
pub const T_BOGON: &str = "网段外IP";
pub const T_UNARCH: &str = "归档设备重新出现";

#[derive(Default)]
pub struct RuleState {
    pub prev_online: HashSet<String>,
    pub ip_mac: HashMap<String, String>,
    pub offline_cnt: HashMap<String, u32>,
    pub initialized: bool,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub events: Vec<Event>,
    pub new: usize,
    pub changed: usize,
    pub offline: usize,
}

pub fn evaluate(cfg: &RuleCfg, hosts: &[Host], baseline: &[Entry], st: &mut RuleState) -> Outcome {
    let mut out = Outcome::default();
    let base_macs: HashSet<&str> = baseline.iter().map(|e| e.mac.as_str()).collect();
    let base_ip_mac: HashMap<&str, &str> = baseline.iter().map(|e| (e.ip.as_str(), e.mac.as_str())).collect();
    let cur_macs: HashSet<&str> = hosts.iter().map(|h| h.mac.as_str()).collect();
    let ignored = |mac: &str, ip: &str| cfg.ignore.iter().any(|x| x == mac || x == ip);

    for h in hosts {
        if ignored(&h.mac, &h.ip) {
            continue;
        }
        let reference = base_ip_mac.get(h.ip.as_str()).map(|s| s.to_string()).or_else(|| st.ip_mac.get(&h.ip).cloned());
        let mut changed_here = false;
        if let Some(r) = reference.as_deref() {
            if r != h.mac {
                if cfg.gateway && h.ip == cfg.gateway_ip {
                    out.events.push(Event {
                        level: "crit",
                        typ: T_GATEWAY,
                        mac: h.mac.clone(),
                        ip: h.ip.clone(),
                        vendor: h.vendor.clone(),
                        extra: tr!("alert.gateway", r),
                        no_dedupe: true,
                    });
                    out.changed += 1;
                    changed_here = true;
                } else if cfg.macchg && !cur_macs.contains(r) {
                    // the previous holder of this IP is gone and another MAC answers on it
                    out.events.push(Event {
                        level: "crit",
                        typ: T_MACCHG,
                        mac: h.mac.clone(),
                        ip: h.ip.clone(),
                        vendor: h.vendor.clone(),
                        extra: macchg_extra(r),
                        no_dedupe: false,
                    });
                    out.changed += 1;
                    changed_here = true;
                }
            }
        }
        if cfg.new && !changed_here && !base_macs.contains(h.mac.as_str()) && !st.prev_online.contains(&h.mac) {
            let random = util::is_random_mac(&h.mac);
            out.events.push(Event {
                level: if random { "info" } else { "warn" },
                typ: T_NEW,
                mac: h.mac.clone(),
                ip: h.ip.clone(),
                vendor: h.vendor.clone(),
                extra: if random { tr!("alert.new_random") } else { String::new() },
                no_dedupe: false,
            });
            out.new += 1;
        }
    }

    for e in baseline {
        if cur_macs.contains(e.mac.as_str()) {
            st.offline_cnt.remove(&e.mac);
            continue;
        }
        let c = st.offline_cnt.entry(e.mac.clone()).or_insert(0);
        *c += 1;
        if cfg.offline && *c == cfg.offline_n && !ignored(&e.mac, &e.ip) {
            out.events.push(Event {
                level: "info",
                typ: T_OFFLINE,
                mac: e.mac.clone(),
                ip: e.ip.clone(),
                vendor: e.vendor.clone(),
                extra: tr!("alert.offline", cfg.offline_n),
                no_dedupe: false,
            });
            out.offline += 1;
        }
    }

    st.prev_online = hosts.iter().map(|h| h.mac.clone()).collect();
    st.ip_mac = hosts.iter().map(|h| (h.ip.clone(), h.mac.clone())).collect();
    st.initialized = true;
    out
}

/// De-dup window: key → (alert id, first time).
#[derive(Default)]
pub struct Dedupe {
    pub map: HashMap<String, (String, i64)>,
}

pub enum DedupeResult {
    New,
    Merge(String),
}

impl Dedupe {
    pub fn check(&mut self, e: &Event, now: i64, window_ms: i64) -> DedupeResult {
        if e.no_dedupe {
            return DedupeResult::New;
        }
        match self.map.get(&e.dedupe_key()) {
            Some((id, first)) if now - first < window_ms => DedupeResult::Merge(id.clone()),
            _ => DedupeResult::New,
        }
    }
    pub fn record(&mut self, e: &Event, id: &str, now: i64) {
        self.map.insert(e.dedupe_key(), (id.to_string(), now));
    }
    pub fn gc(&mut self, now: i64, window_ms: i64) {
        self.map.retain(|_, (_, t)| now - *t < window_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::parse_nmap_output;
    use crate::store::parse_list;

    const SAMPLE: &str = include_str!("../assets/scan_sample.txt");

    fn cfg() -> RuleCfg {
        RuleCfg { new: true, macchg: true, offline: true, offline_n: 2, gateway: true, gateway_ip: "192.168.1.1".into(), ignore: vec![] }
    }
    fn baseline() -> Vec<Entry> {
        parse_list("192.168.1.1 00:00:5E:00:53:01 TP-Link\n192.168.1.3 00:00:5E:00:53:03 x\n192.168.1.4 02:00:5E:00:53:04 x\n192.168.1.7 00:00:5E:00:53:07 Intel\n")
    }
    fn s1() -> Vec<Host> {
        parse_nmap_output(SAMPLE).0
    }

    #[test]
    fn ut13_14_new_devices() {
        let mut st = RuleState::default();
        let o = evaluate(&cfg(), &s1(), &baseline(), &mut st);
        let news: Vec<_> = o.events.iter().filter(|e| e.typ == T_NEW).collect();
        assert_eq!(news.len(), 2, "{:?}", o.events);
        assert!(news.iter().all(|e| e.level == "info"), "AA:.. and DE:.. are random MACs");
        // same scan again: no repeat
        let o2 = evaluate(&cfg(), &s1(), &baseline(), &mut st);
        assert!(o2.events.is_empty(), "{:?}", o2.events);
        // non-random new device -> warn
        let mut h = s1();
        h.push(Host { ip: "192.168.1.40".into(), mac: "00:1A:2B:3C:4D:5E".into(), vendor: "X".into() });
        let o3 = evaluate(&cfg(), &h, &baseline(), &mut st);
        assert_eq!(o3.events.len(), 1);
        assert_eq!(o3.events[0].level, "warn");
    }

    #[test]
    fn ut15_mac_change_and_ut16_ip_change() {
        let mut st = RuleState::default();
        evaluate(&cfg(), &s1(), &baseline(), &mut st);
        // s3: .9 answers with a different MAC
        let mut h = s1();
        h.iter_mut().find(|x| x.ip == "192.168.1.9").unwrap().mac = "AA:BB:CC:11:22:44".into();
        let o = evaluate(&cfg(), &h, &baseline(), &mut st);
        assert_eq!(o.events.len(), 1, "{:?}", o.events);
        assert_eq!((o.events[0].typ, o.events[0].level), (T_MACCHG, "crit"));
        // s4: baseline device moves to another IP -> silent
        let mut st = RuleState::default();
        evaluate(&cfg(), &s1(), &baseline(), &mut st);
        let mut h = s1();
        h.iter_mut().find(|x| x.ip == "192.168.1.4").unwrap().ip = "192.168.1.20".into();
        let o = evaluate(&cfg(), &h, &baseline(), &mut st);
        assert!(o.events.is_empty(), "{:?}", o.events);
    }

    #[test]
    fn ut20_gateway() {
        let mut st = RuleState::default();
        evaluate(&cfg(), &s1(), &baseline(), &mut st);
        let mut h = s1();
        h[0].mac = "00:11:22:33:44:55".into();
        let o = evaluate(&cfg(), &h, &baseline(), &mut st);
        assert_eq!(o.events.len(), 1, "no extra new-device alert: {:?}", o.events);
        assert_eq!(o.events[0].typ, T_GATEWAY);
        assert!(o.events[0].no_dedupe);
    }

    #[test]
    fn ut17_offline() {
        let mut st = RuleState::default();
        evaluate(&cfg(), &s1(), &baseline(), &mut st);
        let without: Vec<Host> = s1().into_iter().filter(|h| h.ip != "192.168.1.7").collect();
        assert!(evaluate(&cfg(), &without, &baseline(), &mut st).events.iter().all(|e| e.typ != T_OFFLINE));
        let o = evaluate(&cfg(), &without, &baseline(), &mut st);
        assert_eq!(o.events.iter().filter(|e| e.typ == T_OFFLINE).count(), 1);
        assert_eq!(o.offline, 1);
        // third absence: no repeat; back online resets the counter
        assert_eq!(evaluate(&cfg(), &without, &baseline(), &mut st).offline, 0);
        evaluate(&cfg(), &s1(), &baseline(), &mut st);
        evaluate(&cfg(), &without, &baseline(), &mut st);
        assert_eq!(evaluate(&cfg(), &without, &baseline(), &mut st).offline, 1);
    }

    #[test]
    fn ut18_19_ignore_and_switches() {
        let mut c = cfg();
        c.ignore = vec!["AA:BB:CC:11:22:33".into(), "192.168.1.15".into()];
        let o = evaluate(&c, &s1(), &baseline(), &mut RuleState::default());
        assert!(o.events.is_empty(), "{:?}", o.events);
        let mut c = cfg();
        c.new = false;
        assert!(evaluate(&c, &s1(), &baseline(), &mut RuleState::default()).events.is_empty());
        let mut c = cfg();
        c.offline = false;
        let mut st = RuleState::default();
        for _ in 0..3 {
            assert_eq!(evaluate(&c, &[], &baseline(), &mut st).offline, 0);
        }
    }

    #[test]
    fn ut21_22_dedupe() {
        let mut d = Dedupe::default();
        let e = Event { level: "crit", typ: T_MACCHG, mac: "A".into(), ip: "192.168.1.9".into(), vendor: String::new(), extra: String::new(), no_dedupe: false };
        assert!(matches!(d.check(&e, 0, 1_800_000), DedupeResult::New));
        d.record(&e, "id1", 0);
        let mut e2 = e.clone();
        e2.mac = "B".into(); // same IP, different MAC -> same subject
        assert!(matches!(d.check(&e2, 600_000, 1_800_000), DedupeResult::Merge(ref id) if id == "id1"));
        assert!(matches!(d.check(&e2, 1_800_001, 1_800_000), DedupeResult::New));
        let mut g = e.clone();
        g.no_dedupe = true;
        assert!(matches!(d.check(&g, 1, 1_800_000), DedupeResult::New));
    }
}
