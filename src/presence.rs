//! Online sessions derived from the series data (F3.16) and the must-online presence engine
//! (F4.9 down with grace period, F4.11 reconnected). Sessions are computed on demand and never
//! written to disk (design N6).

use std::collections::{HashMap, HashSet};

pub type Series = Vec<(i64, Option<Vec<String>>)>;

#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub start: i64,
    pub end: i64,
    /// Still online at the latest record.
    pub open: bool,
    /// Ended by a clock gap: the real end is unknown.
    pub unknown_end: bool,
}

/// Same semantics as the swim-lane chart: an online record covers [t, min(next t, t + step)].
pub fn sessions(recs: &Series, mac: &str, step: i64, now: i64) -> Vec<Session> {
    let mut out: Vec<Session> = vec![];
    let mut cur: Option<Session> = None;
    for (k, (t, m)) in recs.iter().enumerate() {
        match m {
            None => {
                if let Some(mut s) = cur.take() {
                    s.unknown_end = true;
                    out.push(s);
                }
            }
            Some(on) => {
                if !on.iter().any(|x| x == mac) {
                    if let Some(s) = cur.take() {
                        out.push(s);
                    }
                    continue;
                }
                let end = match recs.get(k + 1) {
                    Some(n) => n.0.min(t + step),
                    None => (t + step).min(now.max(*t)),
                };
                match cur.as_mut() {
                    Some(s) if *t <= s.end => s.end = s.end.max(end),
                    _ => {
                        if let Some(s) = cur.take() {
                            out.push(s);
                        }
                        cur = Some(Session { start: *t, end, open: false, unknown_end: false });
                    }
                }
            }
        }
    }
    if let Some(mut s) = cur {
        s.open = matches!(recs.last(), Some((_, Some(on))) if on.iter().any(|x| x == mac));
        out.push(s);
    }
    out
}

/// Online milliseconds per MAC within [from, to], one pass over the records.
pub fn online_totals(recs: &Series, step: i64, from: i64, to: i64) -> HashMap<String, i64> {
    let mut tot: HashMap<String, i64> = HashMap::new();
    for (k, (t, m)) in recs.iter().enumerate() {
        let Some(on) = m else { continue };
        let next = recs.get(k + 1).map(|r| r.0);
        let end = match next {
            Some(n) => n.min(t + step),
            None => (t + step).min(to),
        };
        let (a, b) = ((*t).max(from), end.min(to));
        if b <= a {
            continue;
        }
        for mac in on {
            *tot.entry(mac.clone()).or_insert(0) += b - a;
        }
    }
    tot
}

// ---------------------------------------------------------------- must-online presence engine

#[derive(Debug, Clone, PartialEq)]
pub enum PState {
    Online,
    /// Absent since `since`; waiting for the grace period to end.
    Pending { since: i64 },
    /// Down alert raised.
    Down { since: i64, alert_id: String },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Transition {
    /// Grace period over and still absent → raise a down alert.
    Down { mac: String, since: i64 },
    /// Back online after a down alert.
    Reconnected { mac: String, alert_id: String, down_ms: i64 },
}

#[derive(Default)]
pub struct Presence {
    pub map: HashMap<String, PState>,
}

impl Presence {
    /// Called after each scan with the merged online set and the current must-online devices.
    pub fn on_scan(&mut self, online: &HashSet<String>, keys: &HashSet<String>, now: i64) -> Vec<Transition> {
        self.map.retain(|m, _| keys.contains(m));
        let mut out = vec![];
        for mac in keys {
            let st = self.map.get(mac).cloned();
            if online.contains(mac) {
                if let Some(PState::Down { since, alert_id }) = st {
                    out.push(Transition::Reconnected { mac: mac.clone(), alert_id, down_ms: now - since });
                }
                self.map.insert(mac.clone(), PState::Online);
            } else {
                match st {
                    None | Some(PState::Online) => {
                        self.map.insert(mac.clone(), PState::Pending { since: now });
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// Periodic check: devices whose grace period is over are re-checked with `seen_since`
    /// (passive ARP, ARP table, or the latest scan). Returns the resulting transitions.
    pub fn on_tick(&mut self, now: i64, grace_ms: i64, seen_since: &dyn Fn(&str, i64) -> bool) -> Vec<Transition> {
        let mut out = vec![];
        for (mac, st) in self.map.iter_mut() {
            if let PState::Pending { since } = *st {
                if now - since < grace_ms {
                    continue;
                }
                if seen_since(mac, since) {
                    *st = PState::Online;
                } else {
                    out.push(Transition::Down { mac: mac.clone(), since });
                    // alert id is filled in by the caller via set_down
                    *st = PState::Down { since, alert_id: String::new() };
                }
            }
        }
        out
    }

    pub fn set_down(&mut self, mac: &str, since: i64, alert_id: &str) {
        self.map.insert(mac.to_string(), PState::Down { since, alert_id: alert_id.to_string() });
    }

    /// Short state label for the UI.
    pub fn label(&self, mac: &str) -> &'static str {
        match self.map.get(mac) {
            Some(PState::Pending { .. }) => "pending",
            Some(PState::Down { .. }) => "down",
            _ => "",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(t: i64, macs: &[&str]) -> (i64, Option<Vec<String>>) {
        (t, Some(macs.iter().map(|s| s.to_string()).collect()))
    }

    #[test]
    fn sessions_basic() {
        let step = 10;
        let r: Series = vec![rec(0, &["A"]), rec(10, &["A"]), rec(20, &[]), rec(30, &["A"]), (40, None), rec(50, &["A"])];
        let s = sessions(&r, "A", step, 55);
        assert_eq!(s.len(), 3, "{:?}", s);
        assert_eq!((s[0].start, s[0].end, s[0].open), (0, 20, false));
        assert_eq!((s[1].start, s[1].end, s[1].unknown_end), (30, 40, true));
        assert_eq!((s[2].start, s[2].end, s[2].open), (50, 55, true));
        assert!(sessions(&r, "B", step, 55).is_empty());
    }

    #[test]
    fn sessions_respect_step_when_records_are_sparse() {
        // a 2-hour hole (lanscan was stopped) is not counted as online
        let r: Series = vec![rec(0, &["A"]), rec(7200, &["A"])];
        let s = sessions(&r, "A", 1800, 9000);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].end, 1800);
    }

    #[test]
    fn totals() {
        let r: Series = vec![rec(0, &["A", "B"]), rec(10, &["A"]), (20, None), rec(30, &["B"])];
        let t = online_totals(&r, 10, 5, 35);
        assert_eq!(t["A"], 15, "5..10 + 10..20");
        assert_eq!(t["B"], 5 + 5, "5..10 + 30..35");
    }

    #[test]
    fn presence_down_and_reconnect() {
        let keys: HashSet<String> = ["K".to_string()].into();
        let mut p = Presence::default();
        let on: HashSet<String> = ["K".to_string()].into();
        let off: HashSet<String> = HashSet::new();
        assert!(p.on_scan(&on, &keys, 0).is_empty());
        assert!(p.on_scan(&off, &keys, 100).is_empty());
        assert_eq!(p.label("K"), "pending");
        // within grace: nothing
        assert!(p.on_tick(150, 100, &|_, _| false).is_empty());
        // grace over, seen again (e.g. passive ARP) → silently online
        assert!(p.on_tick(200, 100, &|_, _| true).is_empty());
        assert_eq!(p.label("K"), "");
        // absent again, grace over, not seen → down
        p.on_scan(&off, &keys, 300);
        let t = p.on_tick(400, 100, &|_, _| false);
        assert_eq!(t, vec![Transition::Down { mac: "K".into(), since: 300 }]);
        p.set_down("K", 300, "a1");
        assert!(p.on_tick(500, 100, &|_, _| false).is_empty(), "no repeat");
        assert!(p.on_scan(&off, &keys, 600).is_empty());
        let t = p.on_scan(&on, &keys, 700);
        assert_eq!(t, vec![Transition::Reconnected { mac: "K".into(), alert_id: "a1".into(), down_ms: 400 }]);
        // un-marking the device forgets its state
        p.on_scan(&off, &HashSet::new(), 800);
        assert!(p.map.is_empty());
    }
}
