//! Wall-clock trust (design §3.5): chrony first (Route A), build-date/last-alive fallback,
//! and jump detection against the monotonic clock.

use crate::util::{self, run_cmd};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq)]
pub struct Chrony {
    pub synced: bool,
    pub offset_ms: f64,
    pub leap: String,
}

/// Parse `chronyc -c tracking` (CSV). Field 5 = system time offset (s), last field = leap status.
pub fn parse_chrony_csv(out: &str) -> Option<Chrony> {
    let line = out.lines().find(|l| !l.trim().is_empty())?;
    let f: Vec<&str> = line.split(',').collect();
    if f.len() < 14 {
        return None;
    }
    let leap = f[f.len() - 1].trim().to_string();
    let offset_ms = f[4].trim().parse::<f64>().map(|s| s * 1000.0).unwrap_or(0.0);
    Some(Chrony { synced: leap == "Normal", offset_ms, leap })
}

/// Run chronyc inside the Route A chroot. None = chrony not available (fall back).
pub fn query_chrony(chroot_dir: &str) -> Option<Chrony> {
    if !Path::new(chroot_dir).join("usr/bin/chronyc").exists() {
        return None;
    }
    let o = run_cmd("chroot", &[chroot_dir, "/usr/bin/chronyc", "-c", "tracking"], None, Duration::from_secs(5)).ok()?;
    if o.code != 0 {
        return Some(Chrony { synced: false, offset_ms: 0.0, leap: "chronyc failed".into() });
    }
    parse_chrony_csv(&o.stdout).or(Some(Chrony { synced: false, offset_ms: 0.0, leap: "no output".into() }))
}

/// Fallback rule: not earlier than the build date and not earlier than the last time we were alive.
pub fn fallback_trusted(now: i64, last_alive: i64) -> bool {
    now >= util::BUILD_EPOCH_MS && now + 60_000 >= last_alive
}

pub struct JumpDetector {
    wall0: i64,
    mono0: Instant,
}

impl JumpDetector {
    pub fn new(now: i64) -> Self {
        JumpDetector { wall0: now, mono0: Instant::now() }
    }
    /// Returns the jump size in ms when wall clock and monotonic clock diverge by > 60 s.
    pub fn check(&mut self, now: i64) -> Option<i64> {
        self.check_at(now, self.mono0.elapsed().as_millis() as i64)
    }
    pub fn check_at(&mut self, now: i64, mono_elapsed_ms: i64) -> Option<i64> {
        let drift = (now - self.wall0) - mono_elapsed_ms;
        if drift.abs() > 60_000 {
            self.wall0 = now;
            self.mono0 = Instant::now();
            Some(drift)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ut56_chrony() {
        let ok = "A9FEA97B,169.254.169.123,4,1763038000.123,0.000003210,-0.000001,0.000020,-12.345,0.001,0.010,0.000500,0.000100,64.5,Normal\n";
        let c = parse_chrony_csv(ok).unwrap();
        assert!(c.synced);
        assert!((c.offset_ms - 0.00321).abs() < 1e-9);
        let bad = ok.replace("Normal", "Not synchronised");
        assert!(!parse_chrony_csv(&bad).unwrap().synced);
        assert!(parse_chrony_csv("").is_none());
        assert!(parse_chrony_csv("garbage").is_none());
        assert!(query_chrony("/nonexistent/chroot").is_none(), "missing chrony -> fallback");
    }

    #[test]
    fn ut49_fallback() {
        let now = util::BUILD_EPOCH_MS + 86_400_000;
        assert!(fallback_trusted(now, now - 1000));
        assert!(!fallback_trusted(util::days_from_civil(2020, 1, 1) * 86_400_000, 0), "before build date");
        assert!(!fallback_trusted(now, now + 3_600_000), "earlier than last alive");
    }

    #[test]
    fn ut50_jump() {
        let mut j = JumpDetector::new(1_000_000);
        assert!(j.check_at(1_030_000, 30_000).is_none());
        assert!(j.check_at(1_030_000 + 3_600_000, 31_000).is_some(), "wall jumped 1h forward");
        let mut j = JumpDetector::new(10_000_000);
        assert_eq!(j.check_at(10_000_000 - 3_600_000, 1_000), Some(-3_601_000));
    }
}
