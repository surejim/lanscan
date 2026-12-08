//! Application state, the scan pipeline and background loops.

use crate::auth::{AuthStore, PreTokens, RateLimit, Sessions};
use crate::classify;
use crate::clock::{self, JumpDetector};
use crate::config::Config;
use crate::health::{self, Debounce, Edge, SelfStat};
use crate::passive::{self, PEvent, RawSock};
use crate::presence::{PState, Presence, Transition};
use crate::profile::{self, Change, Profile};
use crate::push::{self, PushMode};
use crate::rules::{self, Dedupe, DedupeResult, Event, RuleCfg, RuleState};
use crate::runtime::{self, Heartbeat};
use crate::scan::{self, Host, Mode};
use crate::store::{self, Alert, AlertStore, Device, MetricsStore, Paths, Sample};
use crate::util::{self, now_ms};
use crate::applog;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

pub struct Flags {
    pub dev: bool,
    pub first_scan_delay: Duration,
    pub mock_dir: Option<PathBuf>,
    pub stall: Option<String>,
    /// Dev-only overrides (seconds) so integration tests do not wait minutes.
    pub grace_secs: Option<u64>,
    pub presence_tick_secs: Option<u64>,
    pub health_secs: Option<u64>,
    /// 0.3.2 dev-only: de-dup window (the MAC change quiet period lives in `Data::macchg_quiet_ms`).
    pub dedupe_secs: Option<u64>,
    /// 0.3.3 dev-only: length of the ARP scan counting window (F13.1).
    pub scan_window_secs: Option<u64>,
}

pub enum PushMsg {
    /// Send immediately (critical events, system alerts, tests).
    Now { title: String, body: String },
    /// Collected and merged into one message (F5.11).
    Batch(Alert, String),
    /// Send the collected batch now (end of a scan).
    Flush,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum PushHow {
    No,
    Batch,
    Now,
}

pub struct Data {
    pub devices: BTreeMap<String, Device>,
    pub alerts: AlertStore,
    pub dedupe: Dedupe,
    /// F12.7: after a MAC change alert is acknowledged, the same IP + MAC pair stays quiet this long.
    pub macchg_quiet_ms: i64,
    pub rules: RuleState,
    pub notes: BTreeMap<String, String>,
    pub profiles: BTreeMap<String, Profile>,
    pub presence: Presence,
    /// Latest presence evidence per MAC: (source, time) — scan / passive / arp.
    pub evidence: HashMap<String, (&'static str, i64)>,
}

#[derive(Clone)]
pub struct Status {
    pub scan_mode: Mode,
    pub push_mode: PushMode,
    pub scan_failures: u32,
    pub degraded: String,
    pub read_only: bool,
    pub ro_reason: String,
    pub time_trusted: bool,
    pub time_source: String,
    pub chrony: Option<clock::Chrony>,
    pub local_ips: Vec<String>,
    pub last_scan_ms: i64,
    pub last_scan_err: String,
    /// a deferred message (see i18n::m)
    pub passive_state: String,
    pub passive_ok: bool,
    /// off / starting / ok / err
    pub passive_code: &'static str,
    pub scan_dur_ms: u64,
    pub scan_hosts: u64,
}

#[derive(Clone, Default)]
pub struct SvcView {
    pub name: String,
    /// ok / bad / unknown
    pub state: &'static str,
    pub detail: String,
    pub restarts_1h: usize,
}

#[derive(Clone, Default)]
pub struct HealthView {
    pub services: Vec<SvcView>,
    pub disks: Vec<health::Disk>,
    pub appliance: health::Appliance,
    pub data_size: u64,
    pub checked_ms: i64,
    pub cpu_high_now: bool,
}

#[derive(Default)]
pub struct SelfStats {
    pub ring: VecDeque<SelfStat>,
    pub pending: Vec<SelfStat>,
}

pub struct App {
    pub paths: Paths,
    pub flags: Flags,
    pub version: &'static str,
    pub started: Instant,
    pub cfg: RwLock<Config>,
    pub auth: Mutex<AuthStore>,
    pub sessions: Mutex<Sessions>,
    pub pre: Mutex<PreTokens>,
    pub rl: Mutex<RateLimit>,
    pub data: Mutex<Data>,
    pub metrics: Mutex<MetricsStore>,
    pub status: Mutex<Status>,
    pub scanning: AtomicBool,
    pub mock_idx: AtomicUsize,
    pub hb: Heartbeat,
    pub push_tx: Mutex<Sender<PushMsg>>,
    /// MAC → (IP, last time) seen by the passive listener.
    pub passive_seen: Mutex<HashMap<String, (String, i64)>>,
    pub health: Mutex<HealthView>,
    pub selfstats: Mutex<SelfStats>,
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lock order: data → passive_seen / status / selfstats. Never take data while holding another.
impl App {
    pub fn cfg(&self) -> Config {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn status(&self) -> Status {
        lock(&self.status).clone()
    }

    pub fn save_cfg(&self, c: &Config) -> std::io::Result<()> {
        let p = self.paths.a("config.conf");
        store::atomic_write(&p, c.to_kv().as_bytes())?;
        crate::auth::restrict_perms(&p);
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = c.clone();
        util::set_tz_offset(c.tz_offset_min);
        crate::i18n::set(crate::i18n::Lang::parse(&c.ui_lang).unwrap_or(crate::i18n::Lang::Zh));
        Ok(())
    }

    pub fn audit(&self, ip: &str, action: &str, detail: &str) {
        store::audit(&self.paths.app, now_ms(), ip, action, detail);
    }

    /// F10.4 / F10.5: mark every open "new device" alert of these MACs as handled.
    pub fn ack_new_alerts(&self, macs: &HashSet<String>) -> usize {
        if macs.is_empty() {
            return 0;
        }
        let now = now_ms();
        let mut d = lock(&self.data);
        let hit: Vec<Alert> = d.alerts.items.iter().filter(|a| a.status == "open" && a.typ == rules::T_NEW && macs.contains(&a.mac)).cloned().collect();
        for mut a in hit.clone() {
            a.status = "ack".into();
            d.alerts.update(a, now);
        }
        hit.len()
    }

    pub fn is_mock(&self) -> bool {
        matches!(lock(&self.status).scan_mode, Mode::Mock { .. })
    }

    /// Start a scan in the background unless one is already running.
    pub fn trigger_scan(self: &Arc<Self>) -> bool {
        if self.scanning.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return false;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            me.scan_now();
            me.scanning.store(false, Ordering::SeqCst);
        });
        true
    }

    /// Runs one scan synchronously. Caller must hold the SCANNING flag.
    fn scan_now(&self) {
        let st = self.status();
        if st.read_only {
            return;
        }
        let cfg = self.cfg();
        let idx = self.mock_idx.load(Ordering::SeqCst);
        let t0 = Instant::now();
        match scan::run(&st.scan_mode, &cfg.cidr, &self.paths.sec, idx) {
            Err(e) => {
                applog!("scan failed ({}): {}", st.scan_mode.name(), crate::i18n::render_in(crate::i18n::Lang::En, &e));
                let mut s = lock(&self.status);
                s.scan_failures += 1;
                s.last_scan_err = e;
                if s.scan_failures >= 2 && !matches!(s.scan_mode, Mode::Mock { .. }) {
                    let failed = s.scan_mode.name();
                    let next = scan::detect(&cfg.nmap_path, None, &[failed]);
                    applog!("scan method {} failed twice in a row, switching to {}", failed, next.name());
                    s.degraded = msg!("scan.degraded", failed, next.name());
                    s.scan_mode = next;
                    s.scan_failures = 0;
                }
            }
            Ok(r) => {
                {
                    let mut s = lock(&self.status);
                    s.scan_failures = 0;
                    s.last_scan_err.clear();
                }
                let mock = matches!(st.scan_mode, Mode::Mock { .. });
                let n = self.process(r, &cfg, st.time_trusted, mock);
                let mut s = lock(&self.status);
                s.scan_dur_ms = t0.elapsed().as_millis() as u64;
                s.scan_hosts = n as u64;
            }
        }
    }

    fn rule_cfg(cfg: &Config) -> RuleCfg {
        RuleCfg {
            new: cfg.rule_new,
            macchg: cfg.rule_macchg,
            offline: cfg.rule_offline,
            offline_n: cfg.offline_n,
            gateway: cfg.rule_gateway,
            gateway_ip: cfg.gateway_ip.clone(),
            ignore: cfg.ignore.clone(),
        }
    }

    /// F1.8: scan result + recent passive sightings + ARP table (known devices only).
    /// Passive sightings may add unknown devices; the ARP table never does.
    fn merge_evidence(&self, scan_hosts: &[Host], cfg: &Config, mock: bool, now: i64) -> (Vec<Host>, HashMap<String, &'static str>) {
        let mut hosts = scan_hosts.to_vec();
        let mut src: HashMap<String, &'static str> = hosts.iter().map(|h| (h.mac.clone(), "scan")).collect();
        if mock {
            return (hosts, src);
        }
        let window = cfg.interval_min as i64 * 60_000;
        let seen = lock(&self.passive_seen).clone();
        let known: HashMap<String, String> = lock(&self.data).devices.iter().map(|(m, d)| (m.clone(), d.vendor.clone())).collect();
        let taken_ips: HashSet<String> = hosts.iter().map(|h| h.ip.clone()).collect();
        for (mac, (ip, t)) in seen {
            if now - t <= window && !src.contains_key(&mac) && !taken_ips.contains(&ip) {
                let vendor = known.get(&mac).cloned().unwrap_or_else(|| "Unknown".into());
                hosts.push(Host { ip, mac: mac.clone(), vendor });
                src.insert(mac, "passive");
            }
        }
        // BUG-01: only REACHABLE neighbours count; STALE entries linger after a device powers off.
        if let (Some(nb), Ok((net, p))) = (crate::neigh::dump_for_evidence(), util::parse_cidr(&cfg.cidr)) {
            for (ip, mac) in crate::neigh::reachable_in(&nb, net, p) {
                if !src.contains_key(&mac) && known.contains_key(&mac) && !hosts.iter().any(|x| x.ip == ip) {
                    let vendor = known.get(&mac).cloned().unwrap_or_default();
                    src.insert(mac.clone(), "arp");
                    hosts.push(Host { ip, mac, vendor });
                }
            }
        }
        (hosts, src)
    }

    /// Recompute the automatic type of one device (F2.16). Manual types are locked (F2.11).
    fn reclassify(d: &mut Data, mac: &str, cfg: &Config, local_ips: &[String], user: &[classify::UserRule], now: i64) -> Option<Change> {
        let dev = d.devices.get(mac)?;
        let prof = d.profiles.get(mac).cloned().unwrap_or_default();
        if prof.type_src == "manual" {
            return None;
        }
        let input = classify::Input {
            vendor: if prof.vendor_override.is_empty() { &dev.vendor } else { &prof.vendor_override },
            hostname: &dev.hostname,
            dhcp_vc: &prof.dhcp_vc,
            random_mac: util::is_random_mac(mac),
            is_gateway: dev.ip == cfg.gateway_ip,
            is_self: local_ips.contains(&dev.ip),
        };
        let g = classify::classify(&input, user);
        let (t, reason) = match &g {
            Some(g) => (g.dtype.to_string(), g.reason.clone()),
            None => (String::new(), String::new()),
        };
        if t == prof.dtype && reason == prof.type_reason {
            return None;
        }
        let old = prof.dtype.clone();
        let p = d.profiles.entry(mac.to_string()).or_default();
        p.dtype = t.clone();
        p.type_src = if t.is_empty() { String::new() } else { "auto".into() };
        p.type_reason = reason;
        if old == t {
            return None;
        }
        Some(Change { t: now, mac: mac.to_string(), field: "type".into(), old: profile::type_name(&old).into(), new: profile::type_name(&t).into(), source: "system".into() })
    }

    pub fn reclassify_all(&self) {
        let cfg = self.cfg();
        let local = self.local_ips();
        let user = classify::parse_user_rules(&cfg.type_rules).unwrap_or_default();
        let now = now_ms();
        let mut changes = vec![];
        {
            let mut d = lock(&self.data);
            let macs: Vec<String> = d.devices.keys().cloned().collect();
            for m in macs {
                if let Some(c) = Self::reclassify(&mut d, &m, &cfg, &local, &user, now) {
                    changes.push(c);
                }
            }
            let _ = profile::save_profiles(&self.paths.a("profiles.conf"), &d.profiles);
        }
        profile::change_append(&self.paths.app, &changes);
    }

    /// De-dup window in ms (config; dev mode may shorten it for tests).
    pub fn dedupe_window(&self, cfg: &Config) -> i64 {
        match self.flags.dedupe_secs {
            Some(s) => s as i64 * 1000,
            None => cfg.dedupe_min as i64 * 60_000,
        }
    }

    /// Turn events into alerts (with de-duplication). Returns the new alerts to push.
    fn record(d: &mut Data, evs: Vec<(Event, PushHow)>, now: i64, window: i64) -> Vec<(Alert, String, PushHow)> {
        let mut out = vec![];
        for (ev, how) in evs {
            // F12.7 (BUG-03): one MAC change alert per IP + (old MAC → new MAC) pair while it is open,
            // whatever the de-dup window; after it is acknowledged the pair stays quiet for a while.
            if ev.typ == rules::T_MACCHG {
                if let Some(old) = rules::macchg_old(&ev.extra) {
                    let prev = d.alerts.items.iter().rev().find(|a| a.typ == rules::T_MACCHG && a.ip == ev.ip && a.mac == ev.mac && rules::macchg_old(&a.extra) == Some(old)).cloned();
                    if let Some(mut a) = prev {
                        if a.status == "open" {
                            a.count += 1;
                            d.dedupe.record(&ev, &a.id, now);
                            d.alerts.update(a, now);
                            continue;
                        }
                        // acknowledged before 0.3.2 (no ack time recorded): count from the alert itself
                        let acked = d.alerts.acked_at.get(&a.id).copied().unwrap_or(a.t);
                        if now - acked < d.macchg_quiet_ms {
                            continue;
                        }
                    }
                }
            }
            match d.dedupe.check(&ev, now, window) {
                DedupeResult::Merge(id) => {
                    if let Some(mut a) = d.alerts.get(&id).cloned() {
                        a.count += 1;
                        d.alerts.update(a, now);
                    }
                }
                DedupeResult::New => {
                    let a = Alert {
                        id: util::rand_hex(4),
                        t: now,
                        level: ev.level.into(),
                        typ: ev.typ.into(),
                        mac: ev.mac.clone(),
                        ip: ev.ip.clone(),
                        vendor: ev.vendor.clone(),
                        count: 1,
                        status: "open".into(),
                        extra: ev.extra.clone(),
                    };
                    d.dedupe.record(&ev, &a.id, now);
                    let note = d.notes.get(&a.mac).cloned().unwrap_or_default();
                    d.alerts.add(a.clone(), now);
                    if how != PushHow::No {
                        out.push((a, note, how));
                    }
                }
            }
        }
        out
    }

    fn send_pushes(&self, items: Vec<(Alert, String, PushHow)>, cfg: &Config, flush: bool) {
        if !cfg.push_enabled {
            return;
        }
        let tx = lock(&self.push_tx);
        for (a, note, how) in items {
            match how {
                PushHow::Now => {
                    let (title, body) = push::compose(&a.level, &a.typ, a.t, &a.ip, &a.mac, &a.vendor, &note, &a.extra, &cfg.public_base_url, cfg.push_mask);
                    let _ = tx.send(PushMsg::Now { title, body });
                }
                PushHow::Batch => {
                    let _ = tx.send(PushMsg::Batch(a, note));
                }
                PushHow::No => {}
            }
        }
        if flush {
            let _ = tx.send(PushMsg::Flush);
        }
    }

    fn ev(level: &'static str, typ: &'static str, mac: &str, ip: &str, vendor: &str, extra: String, no_dedupe: bool) -> Event {
        Event { level, typ, mac: mac.into(), ip: ip.into(), vendor: vendor.into(), extra, no_dedupe }
    }

    /// Returns the number of online hosts after the evidence merge.
    fn process(&self, r: scan::ScanResult, cfg: &Config, trusted: bool, mock: bool) -> usize {
        let now = now_ms();
        let raw_name = format!("scan_{}.txt", util::fmt_scan_stamp(now));
        let _ = std::fs::write(self.paths.s(&raw_name), &r.raw);
        if r.skipped_no_mac > 0 {
            applog!("{} hosts in the scan result have no MAC, skipped", r.skipped_no_mac);
        }
        let baseline = store::load_list(&self.paths.s("baseline.list"));
        let rc = Self::rule_cfg(cfg);
        let window = self.dedupe_window(cfg);
        let local_ips = self.local_ips();
        let user_rules = classify::parse_user_rules(&cfg.type_rules).unwrap_or_default();
        let (hosts, src) = self.merge_evidence(&r.hosts, cfg, mock, now);
        // F10.6: the box itself counts as a baseline device, so it never raises "new device"
        let mut baseline = baseline;
        for h in hosts.iter().filter(|h| local_ips.contains(&h.ip)) {
            if !baseline.iter().any(|b| b.mac == h.mac) {
                baseline.push(store::Entry { ip: h.ip.clone(), mac: h.mac.clone(), vendor: h.vendor.clone() });
            }
        }
        let mut changes: Vec<Change> = vec![];
        let outcome;
        let pushes;
        {
            let mut d = lock(&self.data);
            outcome = rules::evaluate(&rc, &hosts, &baseline, &mut d.rules);
            let archived = |d: &Data, m: &str| d.profiles.get(m).map(|p| p.archived).unwrap_or(false);
            let mut evs: Vec<(Event, PushHow)> = vec![];
            for e in outcome.events.iter() {
                if e.typ == rules::T_OFFLINE && archived(&d, &e.mac) {
                    continue; // archived devices take no part in offline alerts (F2.15)
                }
                let how = if e.typ == rules::T_GATEWAY { PushHow::Now } else { PushHow::Batch };
                evs.push((e.clone(), how));
            }
            let mut prof_changed = false;
            for h in &hosts {
                let source = src.get(&h.mac).copied().unwrap_or("scan");
                let existed = d.devices.contains_key(&h.mac);
                let old_ip = d.devices.get(&h.mac).map(|x| x.ip.clone()).unwrap_or_default();
                let e = d.devices.entry(h.mac.clone()).or_insert(Device {
                    mac: h.mac.clone(),
                    ip: h.ip.clone(),
                    vendor: h.vendor.clone(),
                    hostname: String::new(),
                    first_ms: now,
                    last_ms: now,
                });
                e.ip = h.ip.clone();
                if h.vendor != "Unknown" || e.vendor.is_empty() {
                    e.vendor = h.vendor.clone();
                }
                e.last_ms = now;
                let vendor = e.vendor.clone();
                d.evidence.insert(h.mac.clone(), (source, now));
                if existed && old_ip != h.ip {
                    // F4.12: always recorded; an alert only for must-online devices
                    changes.push(Change { t: now, mac: h.mac.clone(), field: "ip".into(), old: old_ip.clone(), new: h.ip.clone(), source: source.into() });
                    if d.profiles.get(&h.mac).map(|p| p.key).unwrap_or(false) {
                        evs.push((Self::ev("info", rules::T_IPCHG, &h.mac, &h.ip, &vendor, tr!("alert.ipchg", old_ip), false), PushHow::Batch));
                    }
                }
                if archived(&d, &h.mac) {
                    if let Some(p) = d.profiles.get_mut(&h.mac) {
                        p.archived = false;
                    }
                    prof_changed = true;
                    changes.push(Change { t: now, mac: h.mac.clone(), field: "archived".into(), old: "是".into(), new: "否".into(), source: "system".into() });
                    evs.push((Self::ev("info", rules::T_UNARCH, &h.mac, &h.ip, &vendor, tr!("alert.unarch"), false), PushHow::No));
                }
            }
            let _ = store::save_devices(&self.paths.a("devices.conf"), &d.devices);
            for h in &hosts {
                if let Some(c) = Self::reclassify(&mut d, &h.mac, cfg, &local_ips, &user_rules, now) {
                    changes.push(c);
                    prof_changed = true;
                }
            }
            if prof_changed {
                let _ = profile::save_profiles(&self.paths.a("profiles.conf"), &d.profiles);
            }
            // must-online presence (F4.9 / F4.11)
            let online: HashSet<String> = hosts.iter().map(|h| h.mac.clone()).collect();
            let keys: HashSet<String> = d.profiles.iter().filter(|(_, p)| p.key && !p.archived).map(|(m, _)| m.clone()).collect();
            for t in d.presence.on_scan(&online, &keys, now) {
                if let Transition::Reconnected { mac, alert_id, down_ms } = t {
                    let (ip, vendor) = d.devices.get(&mac).map(|x| (x.ip.clone(), x.vendor.clone())).unwrap_or_default();
                    evs.push((Self::ev("info", rules::T_RECON, &mac, &ip, &vendor, tr!("alert.recon", (down_ms / 60_000).max(1)), true), PushHow::Batch));
                    if let Some(mut a) = d.alerts.get(&alert_id).cloned() {
                        a.status = "recovered".into();
                        d.alerts.update(a, now);
                    }
                }
            }
            pushes = Self::record(&mut d, evs, now, window);
        }
        let mut sorted = hosts.clone();
        sorted.sort_by_key(|h| util::ip_sort_key(&h.ip));
        let entries: Vec<store::Entry> = sorted.iter().map(|h| store::Entry { ip: h.ip.clone(), mac: h.mac.clone(), vendor: h.vendor.clone() }).collect();
        let _ = store::atomic_write(&self.paths.s("current.list"), store::format_list(&entries).as_bytes());
        if trusted {
            store::history_append(&self.paths.sec, now, hosts.len(), outcome.new, outcome.changed, outcome.offline);
            let macs: Vec<String> = sorted.iter().map(|h| h.mac.clone()).collect();
            store::series_append(&self.paths.sec, now, &macs);
        }
        profile::change_append(&self.paths.app, &changes);
        lock(&self.status).last_scan_ms = now;
        self.send_pushes(pushes, cfg, true);
        hosts.len()
    }

    pub fn enqueue_alert_push(&self, a: &Alert, note: &str, cfg: &Config) {
        let (title, body) = push::compose(&a.level, &a.typ, a.t, &a.ip, &a.mac, &a.vendor, note, &a.extra, &cfg.public_base_url, cfg.push_mask);
        let _ = lock(&self.push_tx).send(PushMsg::Now { title, body });
    }

    pub fn add_system_alert(&self, level: &str, typ: &str, extra: &str) {
        self.add_system_alert_ex(level, typ, extra, true);
    }

    pub fn add_system_alert_ex(&self, level: &str, typ: &str, extra: &str, push: bool) {
        let now = now_ms();
        let a = Alert {
            id: util::rand_hex(4),
            t: now,
            level: level.into(),
            typ: typ.into(),
            mac: String::new(),
            ip: String::new(),
            vendor: tr!("dev.self"),
            count: 1,
            status: "open".into(),
            extra: extra.into(),
        };
        lock(&self.data).alerts.add(a.clone(), now);
        applog!("system alert [{}] {}: {}", level, crate::i18n::alert_type_in(crate::i18n::Lang::En, typ), extra);
        let cfg = self.cfg();
        if push && cfg.push_enabled {
            self.enqueue_alert_push(&a, "", &cfg);
        }
    }

    pub fn refresh_takeover(&self) {
        let marker = self.paths.marker().exists();
        let old = runtime::old_daemon_running();
        let t = runtime::takeover(marker, old);
        let mut s = lock(&self.status);
        if s.read_only != t.read_only {
            applog!("{}", if t.read_only { format!("read-only mode: {}", crate::i18n::render_in(crate::i18n::Lang::En, &t.reason)) } else { "takeover conditions met, leaving read-only mode".into() });
        }
        s.read_only = t.read_only;
        s.ro_reason = t.reason;
    }

    pub fn local_ips(&self) -> Vec<String> {
        lock(&self.status).local_ips.clone()
    }

    /// F13.1: what the settings and health pages show for LAN scan detection.
    pub fn scan_detect_state(&self, cfg: &Config) -> String {
        let st = self.status();
        match self.scan_detect_code(cfg) {
            "off" => tr!("scandet.off"),
            "on" => tr!("scandet.on", self.flags.scan_window_secs.unwrap_or(60), cfg.scan_detect_ips),
            _ if !cfg.passive_enabled => tr!("scandet.na_passive_off"),
            _ => tr!("scandet.na", st.passive_state),
        }
    }

    /// off / on / na (needs the passive listener, which is not running)
    pub fn scan_detect_code(&self, cfg: &Config) -> &'static str {
        if !cfg.scan_detect {
            "off"
        } else if cfg.passive_enabled && lock(&self.status).passive_ok {
            "on"
        } else {
            "na"
        }
    }

    /// `s` is a deferred message (shown in the language current when it is read);
    /// `code`: off / starting / ok / err
    fn set_passive_state(&self, code: &'static str, s: &str) {
        let mut st = lock(&self.status);
        if st.passive_state != s {
            applog!("passive listener: {}", crate::i18n::render_in(crate::i18n::Lang::En, s));
        }
        st.passive_state = s.to_string();
        st.passive_ok = code == "ok";
        st.passive_code = code;
    }

    /// Handle events from the passive listener (F1.7, F7.3, F7.6, F7.7).
    pub fn on_passive(&self, evs: Vec<PEvent>) {
        let now = now_ms();
        {
            let mut ps = lock(&self.passive_seen);
            for e in &evs {
                if let PEvent::Seen { mac, ip } = e {
                    ps.insert(mac.clone(), (ip.clone(), now));
                }
            }
        }
        let st = self.status();
        if st.read_only {
            return;
        }
        let mock = matches!(st.scan_mode, Mode::Mock { .. });
        let cfg = self.cfg();
        let ignored = |mac: &str, ip: &str| cfg.ignore.iter().any(|x| x == mac || x == ip);
        let window = self.dedupe_window(&cfg);
        let user_rules = classify::parse_user_rules(&cfg.type_rules).unwrap_or_default();
        let mut baseline: Option<HashSet<String>> = None;
        let mut changes = vec![];
        let mut evs2: Vec<(Event, PushHow)> = vec![];
        let (mut dev_changed, mut prof_changed) = (false, false);
        let pushes = {
            let mut d = lock(&self.data);
            let vendor_of = |d: &Data, m: &str| d.devices.get(m).map(|x| x.vendor.clone()).unwrap_or_else(|| "Unknown".into());
            for e in evs {
                match e {
                    PEvent::Seen { mac, ip } => {
                        if d.devices.contains_key(&mac) {
                            d.evidence.insert(mac, ("passive", now));
                        } else if !mock && !ignored(&mac, &ip) {
                            // a new device found between scans
                            d.devices.insert(mac.clone(), Device { mac: mac.clone(), ip: ip.clone(), vendor: "Unknown".into(), hostname: String::new(), first_ms: now, last_ms: now });
                            dev_changed = true;
                            d.rules.prev_online.insert(mac.clone());
                            d.evidence.insert(mac.clone(), ("passive", now));
                            let base = baseline.get_or_insert_with(|| store::load_list(&self.paths.s("baseline.list")).into_iter().map(|e| e.mac).collect());
                            if cfg.rule_new && !base.contains(&mac) {
                                let random = util::is_random_mac(&mac);
                                let extra = if random { tr!("alert.passive_new_random") } else { tr!("alert.passive_new") };
                                evs2.push((Self::ev(if random { "info" } else { "warn" }, rules::T_NEW, &mac, &ip, "Unknown", extra, false), PushHow::Batch));
                            }
                        }
                    }
                    PEvent::Conflict { ip, mac_a, mac_b } => {
                        if !ignored(&mac_b, &ip) && !ignored(&mac_a, &ip) {
                            let v = vendor_of(&d, &mac_b);
                            evs2.push((Self::ev("warn", rules::T_CONFLICT, &mac_b, &ip, &v, tr!("alert.conflict", mac_a), false), PushHow::Batch));
                        }
                    }
                    PEvent::FlipFlop { ip, from, to } => {
                        if !ignored(&to, &ip) {
                            let v = vendor_of(&d, &to);
                            evs2.push((Self::ev("crit", rules::T_FLIP, &to, &ip, &v, tr!("alert.flip", from, to), false), PushHow::Now));
                        }
                    }
                    PEvent::Mismatch { eth, sha, ip } => {
                        if !ignored(&eth, &ip) {
                            let v = vendor_of(&d, &eth);
                            evs2.push((Self::ev("warn", rules::T_MISMATCH, &eth, &ip, &v, tr!("alert.mismatch", eth, sha), false), PushHow::Batch));
                        }
                    }
                    PEvent::Scan { mac, ip, count, lo, hi, secs } => {
                        // F13.1: the box itself, baseline devices (D22) and ignored devices are not reported
                        if !cfg.scan_detect || st.local_ips.contains(&ip) || ignored(&mac, &ip) {
                            continue;
                        }
                        if d.devices.get(&mac).map(|x| st.local_ips.contains(&x.ip)).unwrap_or(false) {
                            continue;
                        }
                        let base = baseline.get_or_insert_with(|| store::load_list(&self.paths.s("baseline.list")).into_iter().map(|e| e.mac).collect());
                        if base.contains(&mac) {
                            continue;
                        }
                        let v = vendor_of(&d, &mac);
                        // D21: every window that reaches the threshold is a new alert (never merged)
                        evs2.push((Self::ev("warn", rules::T_SCAN, &mac, &ip, &v, tr!("alert.scan", secs, count, lo, hi), true), PushHow::Now));
                    }
                    PEvent::Bogon { mac, ip } => {
                        if !ignored(&mac, &ip) {
                            let v = vendor_of(&d, &mac);
                            evs2.push((Self::ev("info", rules::T_BOGON, &mac, &ip, &v, tr!("alert.bogon", cfg.cidr), false), PushHow::No));
                        }
                    }
                    PEvent::Hostname { mac, name, vendor_class } => {
                        if mock || !d.devices.contains_key(&mac) {
                            continue;
                        }
                        if let Some(dev) = d.devices.get_mut(&mac) {
                            if !name.is_empty() && dev.hostname != name {
                                changes.push(Change { t: now, mac: mac.clone(), field: "hostname".into(), old: dev.hostname.clone(), new: name.clone(), source: "passive".into() });
                                dev.hostname = name;
                                dev_changed = true;
                            }
                        }
                        let p = d.profiles.entry(mac.clone()).or_default();
                        if !vendor_class.is_empty() && p.dhcp_vc != vendor_class {
                            p.dhcp_vc = vendor_class;
                            prof_changed = true;
                        }
                        let local = st.local_ips.clone();
                        if let Some(c) = Self::reclassify(&mut d, &mac, &cfg, &local, &user_rules, now) {
                            changes.push(c);
                            prof_changed = true;
                        }
                    }
                }
            }
            if dev_changed {
                let _ = store::save_devices(&self.paths.a("devices.conf"), &d.devices);
            }
            if prof_changed {
                let _ = profile::save_profiles(&self.paths.a("profiles.conf"), &d.profiles);
            }
            Self::record(&mut d, evs2, now, window)
        };
        profile::change_append(&self.paths.app, &changes);
        self.send_pushes(pushes, &cfg, false);
    }
}

fn beat_sleep(app: &App, name: &str, total: Duration) {
    let end = Instant::now() + total;
    while Instant::now() < end && !runtime::stopping() {
        app.hb.beat(name);
        std::thread::sleep(Duration::from_millis(500).min(end.saturating_duration_since(Instant::now())));
    }
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().name(name.into()).spawn(f).expect("spawn thread");
}

fn send_push(a: &App, title: &str, body: &str) {
    let cfg = a.cfg();
    let mode = a.status().push_mode;
    if cfg.push_url.is_empty() && !matches!(mode, PushMode::DryRun(_)) {
        applog!("push skipped: no webhook URL configured");
        return;
    }
    let req = push::render(&cfg.push_channel, &cfg.push_url, &cfg.push_template, title, body);
    match push::send(&mode, &req) {
        Ok(s) => applog!("push sent ({}): {} -> {}", mode.name(), title, s),
        Err(e) => applog!("push failed ({}, {}): {}", mode.name(), util::mask_url(&cfg.push_url), crate::i18n::render_in(crate::i18n::Lang::En, &e)),
    }
}

/// This machine's addresses; in dev mode `LANSCAN_TEST_LOCAL_IPS` adds pretend ones (F10.6 tests).
pub fn local_ips_now(dev: bool) -> Vec<String> {
    let mut ips = runtime::local_addresses();
    if dev {
        if let Ok(v) = std::env::var("LANSCAN_TEST_LOCAL_IPS") {
            ips.extend(v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()));
        }
    }
    ips
}

/// MACs among `due` (mac, ip) whose neighbour entry is REACHABLE at the same IP.
pub fn recheck_reachable(due: &[(String, String)], nb: &[crate::neigh::Neigh]) -> Vec<String> {
    due.iter().filter(|(m, ip)| nb.iter().any(|n| n.reachable() && n.mac == *m && n.ip.to_string() == *ip)).map(|(m, _)| m.clone()).collect()
}

/// Re-check must-online devices whose grace period is over: was the device seen since it went
/// missing? In real mode it is also probed (a TCP connection attempt; "refused" means alive)
/// and the neighbour table is polled for a REACHABLE entry for up to 8 seconds.
fn presence_tick(a: &App) {
    let cfg = a.cfg();
    let now = now_ms();
    let grace = a.flags.grace_secs.map(|s| s as i64 * 1000).unwrap_or(cfg.down_grace_min as i64 * 60_000);
    let mock = a.is_mock();
    let due: Vec<(String, String)> = {
        let d = lock(&a.data);
        d.presence
            .map
            .iter()
            .filter_map(|(m, s)| match s {
                PState::Pending { since } if now - since >= grace => Some((m.clone(), d.devices.get(m).map(|x| x.ip.clone()).unwrap_or_default())),
                _ => None,
            })
            .collect()
    };
    if due.is_empty() {
        return;
    }
    let mut alive: HashSet<String> = HashSet::new();
    if !mock {
        for (m, ip) in &due {
            if let Ok(ip4) = ip.parse::<std::net::Ipv4Addr>() {
                match TcpStream::connect_timeout(&SocketAddr::from((ip4, 80)), Duration::from_secs(1)) {
                    Ok(_) => {
                        alive.insert(m.clone());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        alive.insert(m.clone());
                    }
                    Err(_) => {}
                }
            }
        }
        // BUG-01: the probe moves a STALE entry to DELAY (still flag 0x2 in /proc/net/arp), so
        // only a REACHABLE state counts. The kernel's own unicast ARP probe follows ~5 s after
        // DELAY, so poll for up to 8 s.
        for _ in 0..8 {
            if due.iter().all(|(m, _)| alive.contains(m)) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
            match crate::neigh::dump_for_evidence() {
                Some(nb) => alive.extend(recheck_reachable(&due, &nb)),
                None => break,
            }
        }
    }
    let passive = lock(&a.passive_seen).clone();
    let window = a.dedupe_window(&cfg);
    let pushes = {
        let mut d = lock(&a.data);
        let ev = d.evidence.clone();
        let trans = d.presence.on_tick(now, grace, &|m: &str, since: i64| {
            alive.contains(m) || passive.get(m).map(|x| x.1 > since).unwrap_or(false) || ev.get(m).map(|x| x.1 > since).unwrap_or(false)
        });
        let mut out = vec![];
        for t in trans {
            if let Transition::Down { mac, since } = t {
                let (ip, vendor) = d.devices.get(&mac).map(|x| (x.ip.clone(), x.vendor.clone())).unwrap_or_default();
                let extra = tr!("alert.down", ((now - since) / 60_000).max(1), (grace / 60_000).max(1));
                let p = App::record(&mut d, vec![(App::ev("warn", rules::T_DOWN, &mac, &ip, &vendor, extra, true), PushHow::Now)], now, window);
                let id = d.alerts.items.iter().rev().find(|x| x.mac == mac && x.typ == rules::T_DOWN).map(|x| x.id.clone()).unwrap_or_default();
                d.presence.set_down(&mac, since, &id);
                out.extend(p);
            }
        }
        out
    };
    a.send_pushes(pushes, &cfg, false);
}

/// Passive listener loop (F1.7). Stays off when disabled, unsupported or failing; it is retried
/// only after the settings change (or a restart).
fn passive_loop(a: Arc<App>) {
    let mut sock: Option<RawSock> = None;
    let mut an: Option<passive::Analyzer> = None;
    let mut active_key = String::new();
    let mut blocked_key = String::new();
    let mut errs = 0;
    let mut buf = vec![0u8; 2048];
    let mut last_check = Instant::now() - Duration::from_secs(60);
    let mut last_flush = Instant::now();
    while !runtime::stopping() {
        if last_check.elapsed() >= Duration::from_secs(5) {
            last_check = Instant::now();
            let cfg = a.cfg();
            let key = format!("{}|{}|{}", cfg.passive_enabled, cfg.passive_iface, cfg.cidr);
            if let Some(z) = an.as_mut() {
                z.scan_threshold = cfg.scan_detect_ips as usize;
            }
            if !cfg.passive_enabled {
                sock = None;
                active_key.clear();
                a.hb.remove("passive");
                a.set_passive_state("off", &msg!("passive.off"));
            } else if key != active_key && key != blocked_key {
                sock = None;
                match (RawSock::open(&cfg.passive_iface), util::parse_cidr(&cfg.cidr)) {
                    (Ok(s), Ok((net, p))) => {
                        sock = Some(s);
                        let mut z = passive::Analyzer::new(net, p);
                        if let Some(w) = a.flags.scan_window_secs {
                            z.scan_window_ms = w.max(1) as i64 * 1000;
                        }
                        an = Some(z);
                        active_key = key;
                        blocked_key.clear();
                        errs = 0;
                        a.set_passive_state("ok", &msg!("passive.running", cfg.passive_iface));
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        active_key.clear();
                        blocked_key = key;
                        a.hb.remove("passive");
                        a.set_passive_state("err", &msg!("passive.not_running", e));
                    }
                }
            }
        }
        let (Some(s), Some(analyzer)) = (&sock, an.as_mut()) else {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        a.hb.beat("passive");
        // F13.1: report ARP scan windows that have ended, also when the network is quiet
        if last_flush.elapsed() >= Duration::from_secs(1) {
            last_flush = Instant::now();
            let evs = analyzer.flush_scans(now_ms());
            if !evs.is_empty() {
                a.on_passive(evs);
            }
        }
        match s.recv(&mut buf) {
            Ok(None) => {}
            Ok(Some(n)) => {
                errs = 0;
                if let Some(p) = passive::parse_frame(&buf[..n]) {
                    let evs = analyzer.feed(&p, now_ms());
                    if !evs.is_empty() {
                        a.on_passive(evs);
                    }
                }
            }
            Err(e) => {
                errs += 1;
                if errs >= 10 {
                    blocked_key = active_key.clone();
                    active_key.clear();
                    sock = None;
                    a.hb.remove("passive");
                    a.set_passive_state("err", &msg!("passive.stopped", e));
                }
            }
        }
    }
}

/// Health checks (F6.4 / F6.5 / F6.8 / F6.9), once a minute.
fn health_loop(a: Arc<App>) {
    let tick = Duration::from_secs(a.flags.health_secs.unwrap_or(60));
    let mut deb = Debounce::default();
    let mut seen_ok: HashSet<String> = HashSet::new();
    let mut last_size: Option<Instant> = None;
    let mut data_size = 0;
    let mut chrony_bad_since: Option<i64> = None;
    while !runtime::stopping() {
        let cfg = a.cfg();
        let now = now_ms();
        let dev = a.flags.dev;
        let alert = |level: &str, typ: &str, extra: &str| a.add_system_alert_ex(level, typ, extra, true);
        // key services: monitor only, the Route A watchdog restarts them
        let wlog = std::fs::read_to_string(std::path::Path::new(&cfg.appliance_dir).join("log/watchdog.log")).unwrap_or_default();
        let mut svcs = vec![];
        for name in &cfg.health_services {
            let (state, detail): (&'static str, String) = match health::proc_count(name) {
                None => ("unknown", msg!("svc.no_proc")),
                Some(0) => ("bad", msg!("svc.not_running")),
                Some(_) if name == "AdGuardHome" => {
                    if health::dns_probe("127.0.0.1:53", Duration::from_secs(2)) {
                        ("ok", msg!("svc.dns_ok"))
                    } else {
                        ("bad", msg!("svc.dns_bad"))
                    }
                }
                Some(_) if name == "tailscaled" => match health::tailscale_state(&cfg.tailscale_path) {
                    Some(s) if s == "Running" => ("ok", msg!("svc.ts_ok")),
                    Some(s) => ("bad", msg!("svc.ts_bad", s)),
                    None => ("ok", msg!("svc.ts_nocmd")),
                },
                Some(_) => ("ok", msg!("svc.running")),
            };
            if state == "ok" {
                seen_ok.insert(name.clone());
            }
            let restarts = health::watchdog_restarts(&wlog, name, now);
            // in the dev profile only services that were seen running can alert
            if state != "unknown" && (!dev || seen_ok.contains(name)) {
                match deb.update(&format!("svc:{}", name), state == "bad", 2) {
                    Edge::Raise => alert("crit", "关键服务异常", &tr!("alert.svc_bad", name, detail)),
                    Edge::Recover => alert("info", "关键服务恢复", &tr!("alert.svc_ok", name)),
                    Edge::None => {}
                }
            }
            if deb.update(&format!("flap:{}", name), restarts >= 3, 1) == Edge::Raise {
                alert("warn", "服务反复重启", &tr!("alert.svc_flap", name, restarts));
            }
            svcs.push(SvcView { name: name.clone(), state, detail, restarts_1h: restarts });
        }
        // disks: one entry per filesystem
        let data_dir = a.paths.app.to_string_lossy().into_owned();
        let mut disks: Vec<health::Disk> = vec![];
        for p in ["/data", "/", "/cache", data_dir.as_str()] {
            if let Some(dk) = health::disk_usage(p) {
                if !disks.iter().any(|x| x.total == dk.total && x.used == dk.used) {
                    disks.push(dk);
                }
            }
        }
        for dk in &disks {
            match deb.update(&format!("disk:{}", dk.path), dk.pct() > cfg.health_disk_pct as f64, 1) {
                Edge::Raise => alert("warn", "磁盘使用率高", &tr!("alert.disk_high", dk.path, format!("{:.0}", dk.pct()), cfg.health_disk_pct)),
                Edge::Recover => alert("info", "磁盘使用率恢复", &tr!("alert.disk_ok", dk.path, format!("{:.0}", dk.pct()))),
                Edge::None => {}
            }
        }
        if last_size.map(|t| t.elapsed() > Duration::from_secs(3600)).unwrap_or(true) {
            last_size = Some(Instant::now());
            data_size = health::dir_size(&a.paths.app) + health::dir_size(&a.paths.sec);
        }
        // Route A status
        let ap = health::appliance_status(&cfg.appliance_dir);
        let ap_alerts = health::appliance_alerts(&ap);
        for typ in ["看门狗未运行", "救援开关已打开", "安全模式", "防火墙链缺失"] {
            let hit = ap_alerts.iter().find(|x| x.1 == typ);
            match deb.update(&format!("ap:{}", typ), hit.is_some(), 1) {
                Edge::Raise => {
                    if let Some((lv, t, d)) = hit {
                        alert(lv, t, d)
                    }
                }
                Edge::Recover => alert("info", "改造状态恢复", &tr!("alert.appl_ok", crate::i18n::alert_type(typ))),
                Edge::None => {}
            }
        }
        let st = a.status();
        if let Some(c) = &st.chrony {
            let bad = if c.synced {
                chrony_bad_since = None;
                false
            } else {
                now - *chrony_bad_since.get_or_insert(now) > 30 * 60_000
            };
            match deb.update("chrony", bad, 1) {
                Edge::Raise => alert("warn", "时间未同步", &tr!("alert.time_bad")),
                Edge::Recover => alert("info", "时间已同步", &tr!("alert.time_ok")),
                Edge::None => {}
            }
        }
        // own metrics (F6.9)
        let ss = health::self_stat(now, crate::http::OPEN_CONNS.load(Ordering::Relaxed) as u64, st.scan_dur_ms, st.scan_hosts);
        {
            let mut s = lock(&a.selfstats);
            s.ring.push_back(ss);
            while s.ring.len() > 1440 {
                s.ring.pop_front();
            }
            if st.time_trusted {
                s.pending.push(ss);
            }
        }
        {
            let mut h = lock(&a.health);
            let cpu_high = h.cpu_high_now;
            *h = HealthView { services: svcs, disks, appliance: ap, data_size, checked_ms: now, cpu_high_now: cpu_high };
        }
        beat_sleep(&a, "health", tick);
    }
}

/// Reload the last 24 hours of self metrics after a restart (health page charts).
pub fn load_selfstats(p: &Paths, now: i64) -> SelfStats {
    let mut ring = VecDeque::new();
    for day in [util::fmt_day(now - 86_400_000), util::fmt_day(now)] {
        for l in store::read_lines(&p.a(&format!("selfstat_{}.log", day))) {
            if let Some(s) = SelfStat::parse(&l) {
                if now - s.t <= 86_400_000 && ring.back().map(|b: &SelfStat| b.t < s.t).unwrap_or(true) {
                    ring.push_back(s);
                }
            }
        }
    }
    while ring.len() > 1440 {
        ring.pop_front();
    }
    SelfStats { ring, pending: vec![] }
}

pub fn flush_selfstats(a: &App) {
    let pending: Vec<SelfStat> = std::mem::take(&mut lock(&a.selfstats).pending);
    let mut by_day: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for s in pending {
        by_day.entry(util::fmt_day(s.t)).or_default().push(s.line());
    }
    for (day, lines) in by_day {
        let _ = store::append_lines(&a.paths.a(&format!("selfstat_{}.log", day)), &lines);
    }
}

pub fn start_background(app: Arc<App>, push_rx: Receiver<PushMsg>) {
    // --- scheduler
    let a = app.clone();
    spawn("scheduler", move || {
        a.hb.beat("scheduler");
        if a.flags.stall.as_deref() == Some("scheduler") {
            applog!("debug: scheduler thread stops its heartbeat (LANSCAN_DEBUG_STALL)");
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        beat_sleep(&a, "scheduler", a.flags.first_scan_delay);
        let mut last_run: Option<Instant> = None;
        let mut last_probe = Instant::now();
        while !runtime::stopping() {
            let interval = Duration::from_secs(a.cfg().interval_min as u64 * 60);
            if last_run.map(|t| t.elapsed() >= interval).unwrap_or(true) {
                if a.scanning.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                    a.scan_now();
                    a.scanning.store(false, Ordering::SeqCst);
                }
                last_run = Some(Instant::now());
            }
            // every 6 h try to return to a better scan mode after a downgrade
            if last_probe.elapsed() > Duration::from_secs(6 * 3600) {
                last_probe = Instant::now();
                let cur = a.status().scan_mode;
                if matches!(cur, Mode::TcpSweep | Mode::Unavailable) {
                    let best = scan::detect(&a.cfg().nmap_path, None, &[]);
                    if best != cur {
                        applog!("scan method back to {}", best.name());
                        let mut s = lock(&a.status);
                        s.scan_mode = best;
                        s.degraded.clear();
                    }
                }
            }
            beat_sleep(&a, "scheduler", Duration::from_secs(1));
        }
    });

    // --- metrics sampler + batched flush + CPU-high alert (F6.1)
    let a = app.clone();
    spawn("metrics", move || {
        let mut sampler = runtime::Sampler::new();
        let mut last_flush = Instant::now();
        let mut high = 0u32;
        while !runtime::stopping() {
            if let Some((cpu, mem, rx, tx)) = sampler.sample() {
                if a.status().time_trusted {
                    lock(&a.metrics).push(Sample { t: now_ms(), cpu, mem, rx, tx });
                }
                let limit = a.cfg().health_cpu_pct as f64;
                if cpu > limit {
                    high += 1;
                    if high == 10 {
                        // 10 samples × 30 s = 5 minutes
                        let top = health::top(5, Duration::from_millis(500)).unwrap_or_default();
                        let list = top.iter().map(|t| format!("{}({}) {:.0}%", t.comm, t.pid, t.cpu)).collect::<Vec<_>>().join("，");
                        a.add_system_alert_ex("warn", "CPU 持续过高", &tr!("alert.cpu_high", limit, list), true);
                        lock(&a.health).cpu_high_now = true;
                    }
                } else {
                    if high >= 10 {
                        lock(&a.health).cpu_high_now = false;
                    }
                    high = 0;
                }
            }
            if last_flush.elapsed() >= Duration::from_secs(600) {
                last_flush = Instant::now();
                let _ = lock(&a.metrics).flush();
                flush_selfstats(&a);
            }
            beat_sleep(&a, "metrics", Duration::from_secs(30));
        }
    });

    // --- clock trust
    let a = app.clone();
    spawn("clock", move || {
        let mut jd = JumpDetector::new(now_ms());
        let mut last_alive_write = Instant::now() - Duration::from_secs(3600);
        while !runtime::stopping() {
            update_clock(&a);
            let now = now_ms();
            if let Some(j) = jd.check(now) {
                applog!("system time jumped by {} s, a gap is inserted in the charts", j / 1000);
                store::series_gap(&a.paths.sec, now);
            }
            if a.status().time_trusted && last_alive_write.elapsed() > Duration::from_secs(600) {
                last_alive_write = Instant::now();
                let _ = store::atomic_write(&a.paths.a("state.conf"), format!("last_alive_ms={}\n", now).as_bytes());
            }
            beat_sleep(&a, "clock", Duration::from_secs(30));
        }
    });

    // --- maintenance: local addresses, takeover, retention, today's online time
    let a = app.clone();
    spawn("maintenance", move || {
        let mut last_ret = Instant::now() - Duration::from_secs(7200);
        while !runtime::stopping() {
            lock(&a.status).local_ips = local_ips_now(a.flags.dev);
            a.refresh_takeover();
            let w = a.dedupe_window(&a.cfg());
            lock(&a.data).dedupe.gc(now_ms(), w);
            if last_ret.elapsed() > Duration::from_secs(3600) {
                last_ret = Instant::now();
                store::retention(&a.paths, now_ms());
            }
            beat_sleep(&a, "maintenance", Duration::from_secs(300));
        }
    });

    // --- must-online presence checks
    let a = app.clone();
    spawn("presence", move || {
        let tick = Duration::from_secs(a.flags.presence_tick_secs.unwrap_or(60));
        while !runtime::stopping() {
            presence_tick(&a);
            beat_sleep(&a, "presence", tick);
        }
    });

    // --- passive listener and health
    let a = app.clone();
    spawn("passive", move || passive_loop(a));
    let a = app.clone();
    spawn("health", move || health_loop(a));

    // --- push worker: immediate messages, or batches merged for up to 30 s (F5.11)
    let a = app.clone();
    spawn("push", move || {
        let mut batch: Vec<(Alert, String)> = vec![];
        let mut first: Option<Instant> = None;
        let window = Duration::from_secs(30);
        loop {
            a.hb.beat("push");
            let wait = first.map(|f| window.saturating_sub(f.elapsed()).max(Duration::from_millis(10))).unwrap_or(window);
            let mut flush = false;
            match push_rx.recv_timeout(wait) {
                Ok(PushMsg::Now { title, body }) => send_push(&a, &title, &body),
                Ok(PushMsg::Batch(al, note)) => {
                    batch.push((al, note));
                    first.get_or_insert_with(Instant::now);
                }
                Ok(PushMsg::Flush) => flush = true,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if !batch.is_empty() && (flush || first.map(|f| f.elapsed() >= window).unwrap_or(false)) {
                let cfg = a.cfg();
                let items: Vec<push::BatchItem> = batch
                    .iter()
                    .map(|(x, note)| push::BatchItem { level: &x.level, typ: &x.typ, t: x.t, ip: &x.ip, mac: &x.mac, vendor: &x.vendor, note, extra: &x.extra })
                    .collect();
                let (title, body) = push::compose_batch(&items, &cfg.public_base_url, cfg.push_mask);
                send_push(&a, &title, &body);
                batch.clear();
                first = None;
            }
        }
    });

    // --- heartbeat monitor: a stuck worker makes the process exit so the watchdog restarts it
    let a = app;
    spawn("heartbeat", move || loop {
        std::thread::sleep(Duration::from_secs(5));
        let stale = a.hb.stale();
        if !stale.is_empty() {
            applog!("heartbeat timeout ({} s): {}; exiting so that the watchdog restarts the process", a.hb.limit.as_secs(), stale.join(","));
            let _ = lock(&a.metrics).flush();
            flush_selfstats(&a);
            std::process::exit(1);
        }
    });
}

pub fn update_clock(a: &App) {
    let cfg = a.cfg();
    let now = now_ms();
    let (trusted, source, chrony) = match clock::query_chrony(&cfg.chroot_dir) {
        Some(c) => (c.synced, "chrony".to_string(), Some(c)),
        None => {
            let last_alive = std::fs::read_to_string(a.paths.a("state.conf"))
                .ok()
                .and_then(|t| crate::config::parse_kv(&t).into_iter().find(|(k, _)| k == "last_alive_ms").and_then(|(_, v)| v.parse().ok()))
                .unwrap_or(0);
            (clock::fallback_trusted(now, last_alive), "fallback".to_string(), None)
        }
    };
    let mut s = lock(&a.status);
    if s.time_trusted != trusted {
        applog!("system time {} (source: {})", if trusted { "trusted" } else { "not trusted, time series writes paused" }, source);
    }
    s.time_trusted = trusted;
    s.time_source = source;
    s.chrony = chrony;
}

pub fn new_push_channel() -> (Sender<PushMsg>, Receiver<PushMsg>) {
    channel()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::neigh::*;

    #[test]
    fn bug01_recheck_needs_reachable() {
        let n = |ip: &str, mac: &str, state: u16| Neigh { ip: ip.parse().unwrap(), mac: mac.into(), state, ifindex: 2 };
        let due = vec![("AA:00:00:00:00:01".to_string(), "192.168.1.11".to_string()), ("AA:00:00:00:00:02".to_string(), "192.168.1.12".to_string()), ("AA:00:00:00:00:03".to_string(), "192.168.1.13".to_string())];
        let nb = vec![n("192.168.1.11", "AA:00:00:00:00:01", NUD_DELAY), n("192.168.1.12", "AA:00:00:00:00:02", NUD_REACHABLE), n("192.168.1.99", "AA:00:00:00:00:03", NUD_REACHABLE)];
        assert_eq!(recheck_reachable(&due, &nb), vec!["AA:00:00:00:00:02".to_string()], "DELAY after the probe is not proof; a different IP is not proof");
    }
}
