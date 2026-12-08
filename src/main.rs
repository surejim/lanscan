//! lanscan-web — LAN scan monitor for the E900V20D set-top box.
//! Runs in the foreground (Route A watchdog keeps it alive); logs only to app.log.

#[macro_use]
mod i18n;
mod alertq;
mod app;
mod auth;
mod classify;
mod clock;
mod config;
mod health;
mod http;
mod neigh;
mod passive;
mod presence;
mod profile;
mod push;
mod rules;
mod runtime;
mod scan;
mod store;
mod util;
mod web;

use app::{App, Data, Flags, Status};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const SAMPLE: &str = include_str!("../assets/scan_sample.txt");

struct Args {
    data: PathBuf,
    security: PathBuf,
    dev: bool,
    listen: Option<String>,
    first_scan_delay: Option<u64>,
}

fn usage() -> ! {
    eprintln!(
        "lanscan-web {VERSION}\n\
         usage: lanscan-web [--data DIR] [--security-dir DIR] [--profile dev] [--listen ADDR] [--first-scan-delay SECS]\n\
         defaults: --data /data/local/lanscan-web  --security-dir /data/local/security\n\
         --profile dev: development mode (replayed mock scans, pushes only written to push_outbox.log, a banner on every page)"
    );
    std::process::exit(2)
}

fn parse_args() -> Args {
    let mut a = Args { data: "/data/local/lanscan-web".into(), security: "/data/local/security".into(), dev: false, listen: None, first_scan_delay: None };
    let mut it = std::env::args().skip(1);
    let mut sec_given = false;
    while let Some(x) = it.next() {
        match x.as_str() {
            "--version" | "-V" => {
                println!("lanscan-web {}", VERSION);
                std::process::exit(0)
            }
            "--help" | "-h" => usage(),
            "--data" => a.data = it.next().unwrap_or_else(|| usage()).into(),
            "--security-dir" => {
                a.security = it.next().unwrap_or_else(|| usage()).into();
                sec_given = true;
            }
            "--profile" => match it.next().as_deref() {
                Some("dev") => a.dev = true,
                Some("prod") => a.dev = false,
                _ => usage(),
            },
            "--listen" => a.listen = Some(it.next().unwrap_or_else(|| usage())),
            "--first-scan-delay" => a.first_scan_delay = Some(it.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage())),
            _ => usage(),
        }
    }
    if a.dev && !sec_given {
        a.security = a.data.join("security");
    }
    a
}

fn fatal(code: i32, msg: &str) -> ! {
    util::log(msg);
    eprintln!("{}", msg);
    std::process::exit(code)
}

fn main() {
    let args = parse_args();
    let dev = args.dev;
    let sec_existed = args.security.exists();
    for d in [&args.data, &args.security] {
        if let Err(e) = std::fs::create_dir_all(d) {
            eprintln!("cannot create directory {}: {}", d.display(), e);
            std::process::exit(2);
        }
    }
    let paths = store::Paths { app: args.data.clone(), sec: args.security.clone() };
    util::log_init(&paths.a("app.log"), dev);
    store::cleanup_tmp(&paths.app);
    store::cleanup_tmp(&paths.sec);

    // configuration
    let cfg_path = paths.a("config.conf");
    let mut cfg = config::Config::from_kv(&std::fs::read_to_string(&cfg_path).unwrap_or_default());
    if !cfg_path.exists() {
        if let Err(e) = store::atomic_write(&cfg_path, cfg.to_kv().as_bytes()) {
            fatal(2, &format!("cannot write {}: {}", cfg_path.display(), e));
        }
        auth::restrict_perms(&cfg_path);
    }
    if let Some(l) = &args.listen {
        cfg.listen = vec![l.clone()];
    }
    util::set_tz_offset(cfg.tz_offset_min);
    i18n::set(i18n::Lang::parse(&cfg.ui_lang).unwrap_or(i18n::Lang::Zh));

    // multi-instance guard: bind first, then the data-directory lock
    let listeners = match http::bind_all(&cfg.listen) {
        Ok(l) => l,
        Err(e) => fatal(3, &format!("startup failed: {} (another instance may be running)", e)),
    };
    let _lock = match runtime::acquire_lock(&paths.a(".lanscan.lock")) {
        Ok(f) => f,
        Err(e) => fatal(4, &format!("startup failed: {}", e)),
    };
    runtime::protect_from_oom();
    runtime::install_signal_handlers();
    // reboot detection (F6.6): look at the previous run before recording this start
    let prev_run = health::parse_boot_log(&std::fs::read_to_string(paths.a("boot.log")).unwrap_or_default()).pop();
    let cur_btime = health::btime().unwrap_or(0);
    let restart_kind = health::classify_restart(prev_run.as_ref(), cur_btime);
    let _ = store::append_line(&paths.a("boot.log"), &format!("start|{}|{}|{}", util::now_ms(), VERSION, cur_btime));
    applog!("lanscan-web {} started, data {}, scan data {}, listening on {}{}", VERSION, paths.app.display(), paths.sec.display(), cfg.listen.join(","), if dev { " (development mode)" } else { "" });

    // dev profile helpers
    let mut mock_dir = None;
    let mut dry_run = None;
    if dev {
        let md = paths.a("mock");
        if scan::mock_sample_names(&md).is_empty() {
            let _ = scan::write_mock_samples(&md, SAMPLE);
        }
        mock_dir = Some(md);
        if std::env::var("LANSCAN_REAL_PUSH").ok().as_deref() != Some("1") {
            dry_run = Some(paths.a("push_outbox.log"));
        }
        if !sec_existed {
            let _ = std::fs::write(paths.marker(), b"");
            applog!("development mode: new scan data directory, LANSCAN_ACTIVE marker created");
        }
    }

    // data + migration
    let now = util::now_ms();
    let current = store::load_list(&paths.s("current.list"));
    let baseline = store::load_list(&paths.s("baseline.list"));
    let mut devices = store::load_devices(&paths.a("devices.conf"));
    if devices.is_empty() && (!current.is_empty() || !baseline.is_empty()) {
        devices = store::devices_from_lists(&[&baseline, &current], now);
        let _ = store::save_devices(&paths.a("devices.conf"), &devices);
        applog!("device registry built from current.list / baseline.list: {} devices", devices.len());
    }
    let (migrated, unmapped) = store::migrate_notes(&paths.a("notes.conf"), &paths.a("notes.unmapped"), &current).unwrap_or((0, 0));
    if migrated + unmapped > 0 {
        applog!("notes migrated: {} now kept by MAC, {} could not be matched and went to notes.unmapped", migrated, unmapped);
    }
    let notes = store::load_notes(&paths.a("notes.conf"));

    let iter = if dev { std::env::var("LANSCAN_PBKDF2_ITER").ok().and_then(|v| v.parse().ok()).unwrap_or(auth::DEFAULT_ITER) } else { auth::DEFAULT_ITER };
    let auth_store = auth::AuthStore::load_or_init(&paths.a("auth.conf"), iter);
    let sessions = auth::Sessions::load(&paths.a("sessions"), now);

    // capabilities
    let scan_mode = scan::detect(&cfg.nmap_path, mock_dir.as_deref(), &[]);
    let push_mode = push::detect(dry_run.as_deref(), &cfg.chroot_dir, &[]);
    applog!("capabilities: scan = {}, push = {}", scan_mode.name(), push_mode.name());

    let env_secs = |k: &str| if dev { std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok()) } else { None };
    let hb_secs = if dev { std::env::var("LANSCAN_HEARTBEAT_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(180) } else { 180 };
    let stall = if dev { std::env::var("LANSCAN_DEBUG_STALL").ok() } else { None };
    let (push_tx, push_rx) = app::new_push_channel();
    let app = Arc::new(App {
        paths: paths.clone(),
        flags: Flags {
            dev,
            first_scan_delay: Duration::from_secs(args.first_scan_delay.unwrap_or(if dev { 5 } else { 60 })),
            mock_dir,
            stall,
            grace_secs: env_secs("LANSCAN_GRACE_SECS"),
            presence_tick_secs: env_secs("LANSCAN_PRESENCE_TICK_SECS"),
            health_secs: env_secs("LANSCAN_HEALTH_SECS"),
            dedupe_secs: env_secs("LANSCAN_DEDUPE_SECS"),
            scan_window_secs: env_secs("LANSCAN_SCAN_WINDOW_SECS"),
        },
        version: VERSION,
        started: Instant::now(),
        cfg: RwLock::new(cfg.clone()),
        auth: Mutex::new(auth_store),
        sessions: Mutex::new(sessions),
        pre: Mutex::new(auth::PreTokens::default()),
        rl: Mutex::new(auth::RateLimit::default()),
        data: Mutex::new(Data {
            devices,
            alerts: store::AlertStore::load(&paths.sec, now),
            dedupe: rules::Dedupe::default(),
            macchg_quiet_ms: env_secs("LANSCAN_MACCHG_QUIET_SECS").map(|s| s as i64 * 1000).unwrap_or(24 * 3_600_000),
            rules: rules::RuleState::default(),
            notes,
            profiles: profile::load_profiles(&paths.a("profiles.conf")),
            presence: presence::Presence::default(),
            evidence: Default::default(),
        }),
        metrics: Mutex::new(store::MetricsStore::new(&paths.app)),
        status: Mutex::new(Status {
            scan_mode,
            push_mode,
            scan_failures: 0,
            degraded: String::new(),
            read_only: true,
            ro_reason: String::new(),
            time_trusted: false,
            time_source: String::new(),
            chrony: None,
            local_ips: app::local_ips_now(dev),
            last_scan_ms: 0,
            last_scan_err: String::new(),
            passive_state: msg!("passive.starting"),
            passive_code: "starting",
            passive_ok: false,
            scan_dur_ms: 0,
            scan_hosts: 0,
        }),
        scanning: AtomicBool::new(false),
        mock_idx: AtomicUsize::new(0),
        hb: runtime::Heartbeat::new(Duration::from_secs(hb_secs)),
        push_tx: Mutex::new(push_tx),
        passive_seen: Mutex::new(Default::default()),
        health: Mutex::new(Default::default()),
        selfstats: Mutex::new(app::load_selfstats(&paths, util::now_ms())),
    });
    app.refresh_takeover();
    app::update_clock(&app);
    app.reclassify_all();
    match restart_kind {
        health::RestartKind::DeviceRebootUnexpected => app.add_system_alert_ex("warn", "非预期重启", &tr!("alert.boot_unexpected"), true),
        health::RestartKind::ProgramRestart => app.add_system_alert_ex("info", "程序被重新拉起", &tr!("alert.boot_respawn"), false),
        health::RestartKind::DeviceRebootClean => app.add_system_alert_ex("info", "设备重启", &tr!("alert.boot_reboot"), false),
        _ => {}
    }

    let h_app = app.clone();
    http::serve(listeners, Arc::new(move |req: &http::Request| web::handle(&h_app, req)), web::error_page);
    app::start_background(app.clone(), push_rx);

    while !runtime::stopping() {
        std::thread::sleep(Duration::from_millis(500));
    }
    // graceful shutdown (SIGTERM / SIGINT)
    let _ = app::lock(&app.metrics).flush();
    app::flush_selfstats(&app);
    let _ = store::atomic_write(&paths.a("state.conf"), format!("last_alive_ms={}\n", util::now_ms()).as_bytes());
    let _ = store::append_line(&paths.a("boot.log"), &format!("clean_exit|{}", util::now_ms()));
    applog!("stop signal received; data flushed, exiting cleanly");
    std::process::exit(0);
}
