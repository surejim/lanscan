//! Routes and security middleware: Host allowlist → session → must-change gate → CSRF (Origin + token).

use crate::app::{lock, App};
use crate::auth;
use crate::http::{Request, Response};
use crate::push::{self, PushMode};
use crate::store::{self, Entry};
use crate::util::{self, jarr, now_ms, Obj};
use crate::applog;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const INDEX: &str = include_str!("../assets/index.html");
const SETTINGS: &str = include_str!("../assets/settings.html");
const HEALTH: &str = include_str!("../assets/health.html");
const LOGIN: &str = include_str!("../assets/login.html");
const APP_JS: &str = include_str!("../assets/app.js");
const STYLE: &str = include_str!("../assets/style.css");

const PALETTE: [&str; 8] = ["#3ddc97", "#5ea8ff", "#ffd166", "#c792ea", "#ff9d5e", "#f778ba", "#4dd0e1", "#a5d6a7"];

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'";

pub fn error_page(code: u16) -> Response {
    secure(Response::json(code, Obj::new().str("error", crate::http::reason(code)).end()), true)
}

fn secure(mut r: Response, api: bool) -> Response {
    r.headers.push(("Content-Security-Policy".into(), CSP.into()));
    r.headers.push(("X-Frame-Options".into(), "DENY".into()));
    r.headers.push(("X-Content-Type-Options".into(), "nosniff".into()));
    r.headers.push(("Referrer-Policy".into(), "same-origin".into()));
    if api {
        r.headers.push(("Cache-Control".into(), "no-store".into()));
    }
    r
}

fn forbidden(reason: &str) -> Response {
    Response::json(403, Obj::new().str("error", "forbidden").str("reason", reason).end())
}

fn err_json(code: u16, e: &str) -> Response {
    Response::json(code, Obj::new().str("error", e).end())
}

fn ok_json() -> Response {
    Response::json(200, "{\"ok\":true}")
}

/// Allowed methods per route; None = unknown route.
fn route_methods(path: &str) -> Option<&'static [&'static str]> {
    Some(match path {
        "/" | "/settings" | "/health" | "/healthz" | "/api" | "/api/series" | "/api/metrics" | "/api/audit" | "/static/app.js" | "/static/style.css" | "/static/i18n.js" | "/api/devices" | "/api/device/sessions" | "/api/health" | "/api/health/top" | "/api/alerts" | "/api/alerts/export" => &["GET", "HEAD"],
        "/login" | "/api/config" | "/api/device" | "/api/baseline" => &["GET", "HEAD", "POST"],
        "/logout" | "/scan" | "/api/push/test" | "/api/password" | "/api/alerts/action" | "/api/alerts/ack-all" | "/api/dev/mock-next" | "/api/device/archive" | "/api/device/delete" | "/api/lang" => &["POST"],
        _ => return None,
    })
}

fn is_page(path: &str) -> bool {
    matches!(path, "/" | "/settings" | "/health")
}

/// Host header without port, lower-case, IPv6 brackets removed, trailing dot removed.
pub fn host_only(h: &str) -> String {
    let h = h.trim().to_ascii_lowercase();
    let h = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else if let Some((a, p)) = h.rsplit_once(':') {
        if p.bytes().all(|b| b.is_ascii_digit()) && !a.contains(':') {
            a.to_string()
        } else {
            h.clone()
        }
    } else {
        h.clone()
    };
    h.trim_end_matches('.').to_string()
}

pub fn host_allowed(host_hdr: Option<&str>, local: &[String], extra: &[String]) -> Result<(), String> {
    let Some(raw) = host_hdr else { return Err(tr!("err.no_host")) };
    let h = host_only(raw);
    if h.is_empty() {
        return Err(tr!("err.no_host"));
    }
    let fixed = ["localhost", "127.0.0.1", "::1"];
    if fixed.contains(&h.as_str()) || local.iter().any(|l| l.to_ascii_lowercase() == h) || extra.iter().any(|e| host_only(e) == h) {
        Ok(())
    } else {
        Err(tr!("err.host", util::clean_text(raw, 80)))
    }
}

/// Origin/Referer must be same-origin with the Host header, or listed in trusted_origins.
pub fn origin_ok(origin: Option<&str>, referer: Option<&str>, host_hdr: &str, https: bool, trusted: &[String]) -> Result<(), String> {
    let scheme = if https { "https" } else { "http" };
    let expected = format!("{}://{}", scheme, host_hdr.trim().to_ascii_lowercase());
    let check = |o: &str, what: &str| -> Result<(), String> {
        let o = o.trim().trim_end_matches('/').to_ascii_lowercase();
        if o == expected || trusted.iter().any(|t| t.trim_end_matches('/') == o) {
            Ok(())
        } else {
            Err(tr!("err.origin", what, util::clean_text(&o, 80), expected))
        }
    };
    if let Some(o) = origin {
        if o.trim() == "null" {
            return Err(tr!("err.origin_null"));
        }
        return check(o, "Origin");
    }
    if let Some(r) = referer {
        let after = r.find("://").map(|i| i + 3).unwrap_or(0);
        let end = r[after..].find('/').map(|i| after + i).unwrap_or(r.len());
        return check(&r[..end], "Referer");
    }
    Ok(()) // neither header: rely on the CSRF token
}

fn api_like(path: &str) -> bool {
    !is_page(path)
}

pub fn handle(app: &Arc<App>, req: &Request) -> Response {
    let api = api_like(&req.path);
    let r = handle_inner(app, req);
    secure(r, api)
}

fn handle_inner(app: &Arc<App>, req: &Request) -> Response {
    let cfg = app.cfg();
    let peer = req.peer.to_string();
    // 1. Host allowlist (DNS rebinding)
    if let Err(reason) = host_allowed(req.header("host"), &app.local_ips(), &cfg.allowed_hosts) {
        applog!("request rejected [Host] {} {} from {}: {}", req.method, req.path, peer, reason);
        return forbidden(&reason);
    }
    // 2. routing / methods
    let Some(methods) = route_methods(&req.path) else {
        return err_json(404, "not found");
    };
    if !methods.contains(&req.method.as_str()) {
        return err_json(405, "method not allowed");
    }
    if req.path == "/api/dev/mock-next" && !app.flags.dev {
        return err_json(404, "not found");
    }
    // 3. public routes
    match req.path.as_str() {
        "/healthz" => return Response::text(200, "ok"),
        "/static/app.js" => return Response::new(200, "application/javascript; charset=utf-8", APP_JS),
        "/static/style.css" => return Response::new(200, "text/css; charset=utf-8", STYLE),
        // 0.3.5 (M16): the texts for app.js; public, the login page needs them too
        "/static/i18n.js" => {
            let l = req.q("lang").and_then(crate::i18n::Lang::parse).unwrap_or_else(crate::i18n::cur);
            return Response::new(200, "application/javascript; charset=utf-8", crate::i18n::js(l));
        }
        "/login" => return if req.method == "POST" { do_login(app, req, &cfg) } else { login_page(app, req, &cfg) },
        _ => {}
    }
    // 4. session
    let sid = req.cookie("lanscan_sid").unwrap_or_default();
    let csrf = if sid.is_empty() { None } else { lock(&app.sessions).check(&sid, now_ms()) };
    let Some(csrf) = csrf else {
        return if is_page(&req.path) { Response::redirect("/login") } else { err_json(401, "unauthorized") };
    };
    // 5. default-password gate
    let must_change = lock(&app.auth).must_change;
    if must_change {
        let allowed = matches!((req.method.as_str(), req.path.as_str()), ("GET", "/settings") | ("HEAD", "/settings") | ("GET", "/api/config") | ("POST", "/api/password") | ("POST", "/api/lang") | ("POST", "/logout"));
        if !allowed {
            return if is_page(&req.path) {
                Response::redirect("/settings#password")
            } else {
                Response::json(403, Obj::new().str("error", "must_change_password").str("reason", &tr!("err.must_change")).end())
            };
        }
    }
    // 6. CSRF for state-changing requests
    if req.method == "POST" {
        if let Err(reason) = origin_ok(req.header("origin"), req.header("referer"), req.header("host").unwrap_or(""), cfg.behind_https, &cfg.trusted_origins) {
            applog!("request rejected [Origin] {} {} from {}: {}", req.method, req.path, peer, reason);
            return forbidden(&reason);
        }
        let form = req.form();
        let tok = req.header("x-csrf-token").map(String::from).or_else(|| util::form_get(&form, "csrf").map(String::from));
        match tok {
            None => {
                applog!("request rejected [Token] {} {} from {}: CSRF token missing", req.method, req.path, peer);
                return forbidden(&tr!("err.csrf_missing"));
            }
            Some(t) if !util::ct_eq(t.as_bytes(), csrf.as_bytes()) => {
                applog!("request rejected [Token] {} {} from {}: wrong CSRF token", req.method, req.path, peer);
                return forbidden(&tr!("err.csrf_bad"));
            }
            _ => {}
        }
    }
    // 7. dispatch
    match (req.method.as_str(), req.path.as_str()) {
        ("GET" | "HEAD", "/") => page(INDEX, app, req, &csrf),
        ("GET" | "HEAD", "/settings") => page(SETTINGS, app, req, &csrf),
        ("GET" | "HEAD", "/health") => page(HEALTH, app, req, &csrf),
        ("POST", "/api/lang") => api_lang(app, req, &peer),
        ("GET" | "HEAD", "/api/devices") => Response::json(200, api_devices(app, &cfg)),
        ("GET" | "HEAD", "/api/device") => api_device_get(app, req, &cfg),
        ("GET" | "HEAD", "/api/device/sessions") => api_device_sessions(app, req, &cfg),
        ("GET" | "HEAD", "/api/health") => Response::json(200, api_health(app, &cfg)),
        ("GET" | "HEAD", "/api/health/top") => api_health_top(),
        ("POST", "/api/device") => api_device_post(app, req, &peer, &cfg),
        ("POST", "/api/device/archive") => api_device_archive(app, req, &peer),
        ("POST", "/api/device/delete") => api_device_delete(app, req, &peer),
        ("GET" | "HEAD", "/api") => Response::json(200, api_main(app, &cfg)),
        ("GET" | "HEAD", "/api/series") => api_series(app, req, &cfg),
        ("GET" | "HEAD", "/api/metrics") => api_metrics(app, req),
        ("GET" | "HEAD", "/api/config") => Response::json(200, api_config_get(app, &cfg)),
        ("GET" | "HEAD", "/api/audit") => api_audit(app),
        ("POST", "/scan") => {
            if app.status().read_only {
                return err_json(409, "read_only");
            }
            let started = app.trigger_scan();
            Response::json(200, Obj::new().bool("started", started).end())
        }
        ("POST", "/api/config") => api_config_post(app, req, &peer),
        ("GET" | "HEAD", "/api/baseline") => Response::json(200, api_baseline_get(app, &cfg)),
        ("POST", "/api/baseline") => api_baseline(app, req, &peer),
        ("POST", "/api/push/test") => api_push_test(app, &cfg),
        ("POST", "/api/password") => api_password(app, req, &peer, &cfg),
        ("POST", "/api/alerts/action") => api_alert_action(app, req, &peer),
        ("GET" | "HEAD", "/api/alerts") => api_alerts(app, req),
        ("GET" | "HEAD", "/api/alerts/export") => api_alerts_export(app, req, &peer),
        ("POST", "/api/alerts/ack-all") => api_alerts_ack_all(app, req, &peer),
        ("POST", "/logout") => {
            lock(&app.sessions).remove(&sid);
            app.audit(&peer, "退出登录", "");
            ok_json().with("Set-Cookie", auth::clear_session_cookie(cfg.behind_https))
        }
        ("POST", "/api/dev/mock-next") => {
            let i = app.mock_idx.fetch_add(1, Ordering::SeqCst) + 1;
            let names = app.flags.mock_dir.as_deref().map(crate::scan::mock_sample_names).unwrap_or_default();
            let name = if names.is_empty() { String::new() } else { names[i % names.len()].clone() };
            Response::json(200, Obj::new().num("index", i).str("sample", &name).end())
        }
        _ => err_json(405, "method not allowed"),
    }
}

/// 0.3.5 (D25 / F16.1): pages use the box's `ui_lang`. The browser's own choice (cookie
/// `lanscan_lang`) is used on the login page, and on every page in read-only mode, where
/// `ui_lang` cannot be saved.
fn page_lang(app: &App, req: &Request, login: bool) -> crate::i18n::Lang {
    let ck = req.cookie("lanscan_lang").and_then(|v| crate::i18n::Lang::parse(&v));
    match ck {
        Some(l) if login || app.status().read_only => l,
        _ => crate::i18n::cur(),
    }
}

/// The 🌐 language switch in the top bar (language names are always shown in their own language).
fn lang_select(l: crate::i18n::Lang) -> String {
    let opts: String = crate::i18n::LANG_NAMES.iter().map(|(c, n)| format!("<option value=\"{}\"{}>{}</option>", c, if *c == l.code() { " selected" } else { "" }, n)).collect();
    format!("<label class=\"lang-sw\"><span aria-hidden=\"true\">🌐</span><select id=\"lang-sel\" aria-label=\"{}\">{}</select></label>", crate::i18n::tl(l, "nav.lang"), opts)
}

fn render_page(tpl: &str, l: crate::i18n::Lang, app: &App) -> String {
    crate::i18n::render_tpl(tpl, l).replace("{{LANGSEL}}", &lang_select(l)).replace("{{LANG}}", l.code()).replace("{{VERSION}}", app.version)
}

fn page(tpl: &str, app: &App, req: &Request, csrf: &str) -> Response {
    let l = page_lang(app, req, false);
    Response::html(render_page(tpl, l, app).replace("{{CSRF}}", csrf).replace("{{DEV}}", if app.flags.dev { "1" } else { "0" })).with("Cache-Control", "no-store")
}

/// F16.1: the 🌐 switch saves `ui_lang` for the whole box (not in read-only mode: 409, the
/// browser then keeps its own choice in a cookie).
fn api_lang(app: &App, req: &Request, peer: &str) -> Response {
    let f = req.form();
    let Some(l) = util::form_get(&f, "lang").and_then(crate::i18n::Lang::parse) else {
        return err_json(400, &tr!("lang.bad"));
    };
    if app.status().read_only {
        return Response::json(409, Obj::new().str("error", "read_only").str("reason", &tr!("lang.ro")).end());
    }
    let mut c = app.cfg();
    let old = c.ui_lang.clone();
    if old != l.code() {
        c.ui_lang = l.code().into();
        if let Err(e) = app.save_cfg(&c) {
            return err_json(500, &tr!("common.save_fail_e", e));
        }
        app.audit(peer, "切换语言", &format!("{} → {}", old, l.code()));
    }
    Response::json(200, Obj::new().bool("ok", true).str("lang", l.code()).end())
}

fn login_page(app: &App, req: &Request, cfg: &crate::config::Config) -> Response {
    // already logged in → home
    if let Some(sid) = req.cookie("lanscan_sid") {
        if lock(&app.sessions).check(&sid, now_ms()).is_some() {
            return Response::redirect("/");
        }
    }
    let t = lock(&app.pre).issue(now_ms());
    Response::html(render_page(LOGIN, page_lang(app, req, true), app).replace("{{PRE}}", &t))
        .with("Set-Cookie", auth::pre_cookie(&t, cfg.behind_https))
        .with("Cache-Control", "no-store")
}

fn do_login(app: &Arc<App>, req: &Request, cfg: &crate::config::Config) -> Response {
    let peer = req.peer.to_string();
    if let Err(reason) = origin_ok(req.header("origin"), req.header("referer"), req.header("host").unwrap_or(""), cfg.behind_https, &cfg.trusted_origins) {
        applog!("login rejected [Origin] from {}: {}", peer, reason);
        return forbidden(&reason);
    }
    let form = req.form();
    let now = now_ms();
    let cookie = req.cookie("lanscan_pre");
    if !lock(&app.pre).check(cookie.as_deref(), util::form_get(&form, "csrf"), now) {
        applog!("login rejected [Token] from {}: pre-login token check failed", peer);
        return forbidden(&tr!("err.login_csrf"));
    }
    if let Err(wait) = lock(&app.rl).check(req.peer, now) {
        return Response::json(429, Obj::new().str("error", "locked").num("retry_after_s", wait).end());
    }
    let user = util::form_get(&form, "user").unwrap_or("");
    let pass = util::form_get(&form, "pass").unwrap_or("");
    let ok = lock(&app.auth).verify(user, pass);
    if !ok {
        let o = lock(&app.rl).fail(req.peer, now);
        app.audit(&peer, "登录失败", &util::clean_text(user, 32));
        if o.global_alert {
            app.add_system_alert("crit", "疑似暴力破解", &tr!("alert.brute"));
        }
        if let Some(s) = o.locked_for_s {
            app.audit(&peer, "登录锁定", &tr!("fmt.sec", s));
            return Response::json(429, Obj::new().str("error", "locked").num("retry_after_s", s).end());
        }
        return Response::json(401, Obj::new().str("error", "bad").num("left", o.left).end());
    }
    lock(&app.rl).success(req.peer);
    if let Some(c) = cookie {
        lock(&app.pre).consume(&c);
    }
    let (sid, _) = lock(&app.sessions).issue(now);
    let must = lock(&app.auth).must_change;
    app.audit(&peer, "登录成功", "");
    Response::json(200, Obj::new().bool("ok", true).str("redirect", if must { "/settings#password" } else { "/" }).end())
        .with("Set-Cookie", auth::session_cookie(&sid, cfg.behind_https))
}

fn api_password(app: &App, req: &Request, peer: &str, cfg: &crate::config::Config) -> Response {
    let f = req.form();
    let g = |k: &str| util::form_get(&f, k).unwrap_or("").to_string();
    let r = lock(&app.auth).change(&g("old"), &g("new"), &g("confirm"));
    match r {
        Err(e) => Response::json(400, Obj::new().str("error", &e).end()),
        Ok(()) => {
            lock(&app.sessions).clear();
            app.audit(peer, "修改密码", &tr!("audit.sessions_cleared"));
            ok_json().with("Set-Cookie", auth::clear_session_cookie(cfg.behind_https))
        }
    }
}

fn device_json(e: &Entry, d: Option<&store::Device>, note: &str, base: bool, local: &[String], gw: &str) -> String {
    Obj::new()
        .str("mac", &e.mac)
        .str("ip", &e.ip)
        .str("vendor", &e.vendor)
        .str("hostname", d.map(|d| d.hostname.as_str()).unwrap_or(""))
        .str("note", note)
        .bool("baseline", base)
        .bool("self", local.contains(&e.ip))
        .bool("random", util::is_random_mac(&e.mac))
        .bool("gateway", e.ip == gw)
        .num("first_seen_ms", d.map(|d| d.first_ms).unwrap_or(0))
        .end()
}

fn alert_json(a: &store::Alert) -> String {
    Obj::new()
        .str("id", &a.id)
        .num("t", a.t)
        .str("level", &a.level)
        .str("type", &a.typ)
        .str("type_code", crate::i18n::alert_type_code(&a.typ))
        .str("type_name", &crate::i18n::alert_type(&a.typ))
        .str("mac", &a.mac)
        .str("ip", &a.ip)
        .str("vendor", &a.vendor)
        .num("count", a.count)
        .str("status", &a.status)
        .str("extra", &a.extra)
        .end()
}

fn api_main(app: &App, cfg: &crate::config::Config) -> String {
    let st = app.status();
    let mut cur = store::load_list(&app.paths.s("current.list"));
    cur.sort_by_key(|e| util::ip_sort_key(&e.ip));
    let base = store::load_list(&app.paths.s("baseline.list"));
    let base_macs: HashSet<&str> = base.iter().map(|e| e.mac.as_str()).collect();
    let now = now_ms();
    let (devices, alerts, open, bv) = {
        let d = lock(&app.data);
        let bv = view_of(&d, &cur, &base, &st.local_ips);
        let devs = jarr(cur.iter().map(|e| device_json(e, d.devices.get(&e.mac), d.notes.get(&e.mac).map(String::as_str).unwrap_or(""), base_macs.contains(e.mac.as_str()) || st.local_ips.contains(&e.ip), &st.local_ips, &cfg.gateway_ip)));
        let alerts = jarr(d.alerts.items.iter().rev().take(50).map(alert_json));
        let open_lv = |lv: &str| d.alerts.items.iter().filter(|a| a.status == "open" && a.level == lv).count();
        let open = (d.alerts.items.iter().filter(|a| a.status == "open").count(), open_lv("crit"), open_lv("warn"), open_lv("info"));
        (devs, alerts, open, bv)
    };
    let history = jarr(store::history_recent(&app.paths.sec, now, 20).into_iter().rev().map(|h| {
        Obj::new().num("t", h[0]).num("online", h[1]).num("new", h[2]).num("changed", h[3]).num("offline", h[4]).end()
    }));
    let must = lock(&app.auth).must_change;
    Obj::new()
        .str("version", app.version)
        .num("now_ms", now)
        .num("uptime_s", app.started.elapsed().as_secs())
        .bool("time_trusted", st.time_trusted)
        .str("time_source", &st.time_source)
        .bool("read_only", st.read_only)
        .str("read_only_reason", &crate::i18n::render(&st.ro_reason))
        .bool("scanning", app.scanning.load(Ordering::SeqCst))
        .str("scan_mode", st.scan_mode.name())
        .str("push_mode", st.push_mode.name())
        .bool("push_enabled", cfg.push_enabled)
        .str("degraded", &crate::i18n::render(&st.degraded))
        .str("last_scan_error", &crate::i18n::render(&st.last_scan_err))
        .num("last_scan_ms", st.last_scan_ms)
        .num("interval_min", cfg.interval_min)
        .bool("must_change_password", must)
        .bool("dev", app.flags.dev)
        .str("passive_state", &crate::i18n::render(&st.passive_state))
        .str("passive_code", st.passive_code)
        .bool("passive_ok", st.passive_ok)
        .raw("counts", &Obj::new().num("online", cur.len()).num("baseline", bv.base.len()).num("baseline_online", bv.base_online()).num("outside", bv.outside.len()).num("outside_online", bv.outside_online()).num("open_alerts", open.0).num("open_crit", open.1).num("open_warn", open.2).num("open_info", open.3).end())
        .raw("devices", &devices)
        .raw("alerts", &alerts)
        .raw("history", &history)
        .end()
}

fn range(req: &Request, max_days: i64) -> Result<(i64, i64), Response> {
    let now = now_ms();
    let to = req.q("to").and_then(|v| v.parse::<i64>().ok()).unwrap_or(now);
    let from = req.q("from").and_then(|v| v.parse::<i64>().ok()).unwrap_or(to - 86_400_000);
    if from >= to {
        return Err(err_json(400, "from must be earlier than to"));
    }
    if to - from > max_days * 86_400_000 {
        return Err(err_json(400, "range too large"));
    }
    Ok((from, to))
}

pub fn color_for(mac: &str) -> &'static str {
    let h = util::sha256_hex(mac.as_bytes());
    PALETTE[usize::from_str_radix(&h[..2], 16).unwrap_or(0) % PALETTE.len()]
}

fn api_series(app: &App, req: &Request, cfg: &crate::config::Config) -> Response {
    let (from, to) = match range(req, 8) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let recs = store::series_query(&app.paths.sec, from, to);
    let cur = store::load_list(&app.paths.s("current.list"));
    let mut macs: Vec<String> = vec![];
    for (_, m) in &recs {
        for x in m.iter().flatten() {
            if !macs.contains(x) {
                macs.push(x.clone());
            }
        }
    }
    for e in &cur {
        if !macs.contains(&e.mac) {
            macs.push(e.mac.clone());
        }
    }
    let (devs, ordered) = {
        let d = lock(&app.data);
        let mut v: Vec<(u32, String)> = macs.iter().map(|m| (d.devices.get(m).map(|x| util::ip_sort_key(&x.ip)).unwrap_or(u32::MAX), m.clone())).collect();
        v.sort();
        let ordered: Vec<String> = v.into_iter().map(|x| x.1).collect();
        let devs = jarr(ordered.iter().map(|m| {
            let dev = d.devices.get(m);
            Obj::new()
                .str("mac", m)
                .str("ip", dev.map(|x| x.ip.as_str()).unwrap_or(""))
                .str("vendor", dev.map(|x| x.vendor.as_str()).unwrap_or(""))
                .str("note", d.notes.get(m).map(String::as_str).unwrap_or(""))
                .bool("random", util::is_random_mac(m))
                .str("color", color_for(m))
                .end()
        }));
        (devs, ordered)
    };
    let points = jarr(recs.iter().map(|(t, m)| match m {
        None => Obj::new().num("t", *t).bool("gap", true).end(),
        Some(on) => {
            let mut o = Obj::new();
            for mac in &ordered {
                o = o.num(mac, if on.contains(mac) { 1 } else { 0 });
            }
            Obj::new().num("t", *t).raw("v", &o.end()).end()
        }
    }));
    let marks = match req.q("marks").unwrap_or("1") {
        "0" => 0,
        "2" => 2,
        "1" => 1,
        _ => return err_json(400, &tr!("err.marks")),
    };
    let (events, truncated) = if marks == 0 { (vec![], false) } else { series_events(app, &ordered, from, to, marks == 2) };
    Response::json(
        200,
        Obj::new()
            .num("from", from)
            .num("to", to)
            .num("step", cfg.interval_min as i64 * 60_000)
            .raw("devices", &devs)
            .raw("points", &points)
            .raw("events", &jarr(events.into_iter().map(|e| e.1)))
            .bool("events_truncated", truncated)
            .end(),
    )
}

const SERIES_EVENTS_PER_DEVICE: usize = 200;

/// F10.12: change markers for the swimlane chart — device changes, device alerts and
/// must-online presence events in [from, to], at most 200 (newest) per device.
fn series_events(app: &App, macs: &[String], from: i64, to: i64, with_user: bool) -> (Vec<(i64, String)>, bool) {
    use crate::rules::*;
    let mut per: std::collections::HashMap<&str, Vec<(i64, String)>> = std::collections::HashMap::new();
    for c in crate::profile::change_range(&app.paths.app, from, to) {
        let Some(m) = macs.iter().find(|m| **m == c.mac) else { continue };
        let user = c.source.starts_with("user:");
        if (user && !with_user) || c.field == "type_src" {
            continue;
        }
        if !user && c.field == "type" && (c.old.is_empty() || c.old == crate::profile::UNKNOWN_TYPE) {
            continue; // the first automatic classification is not a change of the device
        }
        let kind = if user { "user" } else { "change" };
        let (old, new) = (change_text(&c.field, &c.old), change_text(&c.field, &c.new));
        let f = crate::i18n::field_name(&c.field);
        // Chinese puts a space only after a Latin field name: "IP 变化", "名称变化"
        let f2 = if crate::i18n::cur() == crate::i18n::Lang::Zh && f.is_ascii() { format!("{} ", f) } else { f.clone() };
        let text = if user { tr!("ev.user_change", f, old, new) } else { tr!("ev.change", f2, old, new) };
        let j = Obj::new().num("t", c.t).str("mac", m).str("kind", kind).str("level", "info").str("text", &text).str("src", &c.source).str("alert_id", "").end();
        per.entry(m.as_str()).or_default().push((c.t, j));
    }
    {
        let d = lock(&app.data);
        for a in d.alerts.items.iter().filter(|a| a.t >= from && a.t <= to) {
            let Some(m) = macs.iter().find(|m| **m == a.mac) else { continue };
            if a.typ == T_OFFLINE || a.typ == T_IPCHG {
                continue; // a gap in the lane already shows offline; IP changes come from the change log
            }
            let kind = if a.typ == T_DOWN || a.typ == T_RECON { "presence" } else { "alert" };
            let typ = crate::i18n::alert_type(&a.typ);
            let mut text = if a.extra.is_empty() { typ } else { tr!("ev.alert", typ, a.extra) };
            if a.count > 1 {
                text.push_str(&tr!("ev.merged", a.count));
            }
            let level = if a.typ == T_RECON { "ok" } else { a.level.as_str() };
            let j = Obj::new().num("t", a.t).str("mac", m).str("kind", kind).str("level", level).str("text", &text).str("src", "alert").str("alert_id", &a.id).end();
            per.entry(m.as_str()).or_default().push((a.t, j));
        }
    }
    let mut truncated = false;
    let mut all: Vec<(i64, String)> = vec![];
    for (_, mut v) in per {
        v.sort_by_key(|x| x.0);
        if v.len() > SERIES_EVENTS_PER_DEVICE {
            truncated = true;
            v.drain(..v.len() - SERIES_EVENTS_PER_DEVICE);
        }
        all.extend(v);
    }
    all.sort_by_key(|x| x.0);
    (all, truncated)
}

fn api_metrics(app: &App, req: &Request) -> Response {
    let (from, to) = match range(req, 8) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let v = lock(&app.metrics).query(from, to);
    let pts = jarr(v.iter().map(|s| Obj::new().num("t", s.t).float("cpu", s.cpu).float("mem", s.mem).float("rx", s.rx).float("tx", s.tx).end()));
    Response::json(200, Obj::new().num("from", from).num("to", to).num("step", 30_000).raw("points", &pts).end())
}

fn api_config_get(app: &App, cfg: &crate::config::Config) -> String {
    let st = app.status();
    let base = store::load_list(&app.paths.s("baseline.list"));
    let cur = store::load_list(&app.paths.s("current.list"));
    let (devices, bv) = {
        let d = lock(&app.data);
        let bv = view_of(&d, &cur, &base, &st.local_ips);
        let mut v: Vec<&store::Device> = d.devices.values().collect();
        v.sort_by_key(|x| util::ip_sort_key(&x.ip));
        let devs = jarr(v.into_iter().map(|x| {
            Obj::new()
                .str("mac", &x.mac)
                .str("ip", &x.ip)
                .str("vendor", &x.vendor)
                .bool("random", util::is_random_mac(&x.mac))
                .str("note", d.notes.get(&x.mac).map(String::as_str).unwrap_or(""))
                .end()
        }));
        (devs, bv)
    };
    let mut auto_hosts = vec!["localhost".to_string(), "127.0.0.1".into(), "[::1]".into()];
    auto_hosts.extend(st.local_ips.iter().cloned());
    let unmapped = store::read_lines(&app.paths.a("notes.unmapped"));
    Obj::new()
        .raw("config", &cfg.to_json_masked())
        .bool("must_change_password", lock(&app.auth).must_change)
        .raw("devices", &devices)
        .num("baseline_count", bv.base.len())
        .num("outside_count", bv.outside.len())
        .num("outside_online", bv.outside_online())
        .raw("auto_hosts", &util::jstr_arr(&auto_hosts))
        .raw("unmapped_notes", &util::jstr_arr(&unmapped))
        .str("scan_mode", st.scan_mode.name())
        .str("push_mode", st.push_mode.name())
        .str("time_source", &st.time_source)
        .bool("time_trusted", st.time_trusted)
        .bool("dev", app.flags.dev)
        .str("version", app.version)
        .str("passive_state", &crate::i18n::render(&st.passive_state))
        .str("scan_detect_state", &app.scan_detect_state(cfg))
        .str("ui_lang", crate::i18n::cur().code())
        .end()
}

fn api_config_post(app: &App, req: &Request, peer: &str) -> Response {
    let form: Vec<(String, String)> = req.form().into_iter().filter(|(k, _)| k != "csrf").collect();
    let (notes, kv): (Vec<_>, Vec<_>) = form.into_iter().partition(|(k, _)| k.starts_with("note."));
    let mut errors: BTreeMap<String, String> = BTreeMap::new();
    let mut new_notes: Vec<(String, String)> = vec![];
    for (k, v) in notes {
        match util::norm_mac(&k["note.".len()..]) {
            Some(m) => new_notes.push((m, util::clean_text(&v, 32))),
            None => {
                errors.insert(k.clone(), tr!("err.note_mac"));
            }
        }
    }
    let mut c = app.cfg();
    let old_listen = c.listen.clone();
    let changed = match c.apply(&kv, false) {
        Ok(ch) => ch,
        Err(e) => {
            errors.extend(e);
            vec![]
        }
    };
    if !errors.is_empty() {
        let mut o = Obj::new();
        for (k, v) in &errors {
            o = o.str(k, v);
        }
        return Response::json(400, Obj::new().str("error", "invalid").raw("errors", &o.end()).end());
    }
    if let Err(e) = app.save_cfg(&c) {
        return err_json(500, &tr!("common.save_fail_e", e));
    }
    if changed.iter().any(|k| k == "type_rules" || k == "gateway_ip") {
        app.reclassify_all();
    }
    let mut notes_changed = 0;
    if !new_notes.is_empty() {
        let mut d = lock(&app.data);
        for (m, v) in new_notes {
            if d.notes.get(&m).map(String::as_str).unwrap_or("") != v {
                notes_changed += 1;
                if v.is_empty() {
                    d.notes.remove(&m);
                } else {
                    d.notes.insert(m, v);
                }
            }
        }
        let _ = store::save_notes(&app.paths.a("notes.conf"), &d.notes);
    }
    let mut detail = changed.join(",");
    if notes_changed > 0 {
        detail = format!("{}{}{}", detail, if detail.is_empty() { "" } else { "," }, tr!("audit.notes_changed", notes_changed));
    }
    if !detail.is_empty() {
        app.audit(peer, "修改配置", &detail);
    }
    Response::json(200, Obj::new().bool("ok", true).raw("changed", &util::jstr_arr(&changed)).bool("restart_required", c.listen != old_listen).end())
}

/// 0.3.1 (F11.1–F11.3): the one definition of "baseline" and "outside" used by the cards, the
/// dialogs, the settings page and (mirrored in app.js) the device-list filters.
/// - baseline = `baseline.list` entries + the box itself (F10.6), online or not; entries without a
///   device record still count (D9);
/// - outside = known or online devices not in the baseline and not the box, online or not;
/// - archived devices are in neither (D7). `baseline.list` itself is not changed by archiving.
struct BaseView {
    /// (entry, online, is the box itself)
    base: Vec<(Entry, bool, bool)>,
    /// (entry, online)
    outside: Vec<(Entry, bool)>,
    /// baseline entries that have no device record (counted, but the device list cannot show them)
    unrecorded: usize,
}

impl BaseView {
    fn base_online(&self) -> usize {
        self.base.iter().filter(|r| r.1).count()
    }
    fn outside_online(&self) -> usize {
        self.outside.iter().filter(|r| r.1).count()
    }
}

fn entry_of(x: &store::Device) -> Entry {
    Entry { ip: x.ip.clone(), mac: x.mac.clone(), vendor: x.vendor.clone() }
}

fn base_view(devices: &BTreeMap<String, store::Device>, archived: &dyn Fn(&str) -> bool, cur: &[Entry], base: &[Entry], local: &[String]) -> BaseView {
    let on: HashSet<&str> = cur.iter().map(|e| e.mac.as_str()).collect();
    let in_base: HashSet<&str> = base.iter().map(|e| e.mac.as_str()).collect();
    let is_self = |m: &str| cur.iter().any(|e| e.mac == m && local.contains(&e.ip)) || devices.get(m).map(|x| local.contains(&x.ip)).unwrap_or(false);
    let mut seen: HashSet<String> = HashSet::new();
    let mut v = BaseView { base: vec![], outside: vec![], unrecorded: 0 };
    for e in base {
        if !seen.insert(e.mac.clone()) || archived(&e.mac) {
            continue;
        }
        if !devices.contains_key(&e.mac) {
            v.unrecorded += 1;
        }
        v.base.push((e.clone(), on.contains(e.mac.as_str()), is_self(&e.mac)));
    }
    // the current list first, so an online device shows its current IP
    let candidates = || cur.iter().cloned().chain(devices.values().map(entry_of));
    for e in candidates().filter(|e| local.contains(&e.ip)) {
        if in_base.contains(e.mac.as_str()) || archived(&e.mac) || !seen.insert(e.mac.clone()) {
            continue;
        }
        let online = on.contains(e.mac.as_str());
        v.base.push((e, online, true));
    }
    for e in candidates() {
        if seen.contains(&e.mac) || archived(&e.mac) || is_self(&e.mac) {
            continue;
        }
        seen.insert(e.mac.clone());
        let online = on.contains(e.mac.as_str());
        v.outside.push((e, online));
    }
    v
}

fn view_of(d: &crate::app::Data, cur: &[Entry], base: &[Entry], local: &[String]) -> BaseView {
    let archived = |m: &str| d.profiles.get(m).map(|p| p.archived).unwrap_or(false);
    base_view(&d.devices, &archived, cur, base, local)
}

const BASELINE_MAX_MACS: usize = 256;

fn baseline_row(d: &crate::app::Data, e: &Entry, online: bool, is_self: bool, gw: &str) -> (bool, i64, String) {
    let dev = d.devices.get(&e.mac);
    let p = d.profiles.get(&e.mac);
    let note = d.notes.get(&e.mac).cloned().unwrap_or_default();
    let hostname = dev.map(|x| x.hostname.clone()).unwrap_or_default();
    let name = if !note.is_empty() { note.clone() } else if !hostname.is_empty() { hostname.clone() } else if dev.is_some() { tr!("dev.unnamed") } else { tr!("common.unknown") };
    let ip = dev.map(|x| x.ip.clone()).filter(|x| !x.is_empty()).unwrap_or_else(|| e.ip.clone());
    let vendor = match (p.map(|p| p.vendor_override.as_str()).unwrap_or(""), dev) {
        (o, _) if !o.is_empty() => o.to_string(),
        (_, Some(x)) if !x.vendor.is_empty() => x.vendor.clone(),
        _ => e.vendor.clone(),
    };
    let dtype = p.map(|p| p.dtype.clone()).unwrap_or_default();
    let last = dev.map(|x| x.last_ms).unwrap_or(0);
    let first = dev.map(|x| x.first_ms).unwrap_or(0);
    let json = Obj::new()
        .str("mac", &e.mac)
        .str("ip", &ip)
        .str("vendor", &vendor)
        .str("name", &name)
        .str("note", &note)
        .str("hostname", &hostname)
        .str("type", &dtype)
        .str("type_name", &if dtype.is_empty() { String::new() } else { crate::i18n::type_name(&dtype) })
        .bool("online", online)
        .bool("self", is_self)
        .bool("gateway", ip == gw)
        .bool("known", dev.is_some())
        .bool("random", util::is_random_mac(&e.mac))
        .num("last_seen_ms", last)
        .num("first_seen_ms", first)
        .end();
    (online, if online { first } else { last }, json)
}

/// F10.1 / F10.3 / F11.1: baseline devices (plus the box itself) and devices outside the
/// baseline, online and offline; archived devices are left out (D7).
fn api_baseline_get(app: &App, cfg: &crate::config::Config) -> String {
    let st = app.status();
    let cur = store::load_list(&app.paths.s("current.list"));
    let base = store::load_list(&app.paths.s("baseline.list"));
    let d = lock(&app.data);
    let bv = view_of(&d, &cur, &base, &st.local_ips);
    let mut brows: Vec<(bool, String, String)> = vec![];
    for (e, online, me) in &bv.base {
        let (_, _, j) = baseline_row(&d, e, *online, *me, &cfg.gateway_ip);
        brows.push((*online, e.ip.clone(), j));
    }
    brows.sort_by(|a, b| b.0.cmp(&a.0).then(util::ip_sort_key(&a.1).cmp(&util::ip_sort_key(&b.1))));
    // online first, then by first seen, newest first
    let mut orows: Vec<(bool, i64, String)> = vec![];
    for (e, online) in &bv.outside {
        let first = d.devices.get(&e.mac).map(|x| x.first_ms).unwrap_or(0);
        let (_, _, j) = baseline_row(&d, e, *online, false, &cfg.gateway_ip);
        orows.push((*online, first, j));
    }
    orows.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    Obj::new()
        .bool("read_only", st.read_only)
        .str("read_only_reason", &crate::i18n::render(&st.ro_reason))
        .raw(
            "counts",
            &Obj::new()
                .num("baseline", bv.base.len())
                .num("baseline_online", bv.base_online())
                .num("baseline_unrecorded", bv.unrecorded)
                .num("outside", bv.outside.len())
                .num("outside_online", bv.outside_online())
                .end(),
        )
        .raw("baseline", &jarr(brows.into_iter().map(|r| r.2)))
        .raw("outside", &jarr(orows.into_iter().map(|r| r.2)))
        .raw("types", &types_json())
        .end()
}

fn skip_json(v: &[(String, &str)]) -> String {
    jarr(v.iter().map(|(m, r)| Obj::new().str("mac", m).str("reason", &crate::i18n::t(r)).end()))
}

/// Baseline edits: `add` (mac= or macs=), `remove` (macs=), `reset`, `merge`.
/// Adding acknowledges the devices' open "new device" alerts (F10.4 / F10.5).
fn api_baseline(app: &App, req: &Request, peer: &str) -> Response {
    let st = app.status();
    if st.read_only {
        return Response::json(409, Obj::new().str("error", "read_only").str("reason", &tr!("common.ro_reason", st.ro_reason)).end());
    }
    let f = req.form();
    let action = util::form_get(&f, "action").unwrap_or("");
    if !matches!(action, "add" | "remove" | "reset" | "merge") {
        return err_json(400, &tr!("err.bl_action"));
    }
    // MAC list: macs= (comma separated) and/or the legacy single mac=
    let single = util::form_get(&f, "mac").filter(|v| !v.is_empty());
    let mut raw: Vec<&str> = util::form_get(&f, "macs").unwrap_or("").split(',').map(str::trim).filter(|v| !v.is_empty()).collect();
    if let Some(m) = single {
        raw.push(m);
    }
    let mut macs: Vec<String> = vec![];
    if matches!(action, "add" | "remove") {
        if raw.is_empty() {
            return err_json(400, &tr!("err.need_mac"));
        }
        if raw.len() > BASELINE_MAX_MACS {
            return err_json(400, &tr!("err.too_many_macs", BASELINE_MAX_MACS));
        }
        for r in &raw {
            match util::norm_mac(r) {
                Some(m) if !macs.contains(&m) => macs.push(m),
                Some(_) => {}
                None => return err_json(400, &tr!("err.bad_mac_v", util::clean_text(r, 40))),
            }
        }
    }
    let cur = store::load_list(&app.paths.s("current.list"));
    let mut base = store::load_list(&app.paths.s("baseline.list"));
    let local = &st.local_ips;
    let old: HashSet<String> = base.iter().map(|e| e.mac.clone()).collect();
    let is_self = |m: &str| cur.iter().any(|e| e.mac == m && local.contains(&e.ip)) || lock(&app.data).devices.get(m).map(|x| local.contains(&x.ip)).unwrap_or(false);
    let mut skipped: Vec<(String, &str)> = vec![];
    match action {
        "add" => {
            for m in &macs {
                if old.contains(m) {
                    skipped.push((m.clone(), "skip.in_baseline"));
                    continue;
                }
                if is_self(m) {
                    skipped.push((m.clone(), "skip.self_in"));
                    continue;
                }
                let e = cur.iter().find(|e| e.mac == *m).cloned().or_else(|| lock(&app.data).devices.get(m).map(|d| Entry { ip: d.ip.clone(), mac: d.mac.clone(), vendor: d.vendor.clone() }));
                match e {
                    Some(e) => base.push(e),
                    None => skipped.push((m.clone(), "skip.no_device")),
                }
            }
            if single.is_some() && macs.len() == 1 && skipped.iter().any(|s| s.1 == "skip.no_device") {
                return err_json(404, &tr!("err.no_device"));
            }
        }
        "remove" => {
            for m in &macs {
                if is_self(m) && !old.contains(m) {
                    skipped.push((m.clone(), "skip.self_remove"));
                } else if is_self(m) {
                    // a stale self entry in baseline.list: drop the line, the box still counts as baseline
                    base.retain(|e| e.mac != *m);
                } else if !old.contains(m) {
                    skipped.push((m.clone(), "skip.not_in_baseline"));
                } else {
                    base.retain(|e| e.mac != *m);
                }
            }
        }
        "reset" => base = cur.iter().filter(|e| !local.contains(&e.ip)).cloned().collect(),
        _ => {
            // D8: every device outside the baseline, offline ones included (same set as the card)
            let outside = view_of(&lock(&app.data), &cur, &base, local).outside;
            base.extend(outside.into_iter().map(|r| r.0));
        }
    }
    base.sort_by_key(|e| util::ip_sort_key(&e.ip));
    let new: HashSet<String> = base.iter().map(|e| e.mac.clone()).collect();
    let added: HashSet<String> = new.difference(&old).cloned().collect();
    let removed: Vec<String> = old.difference(&new).cloned().collect();
    if !added.is_empty() || !removed.is_empty() {
        if let Err(e) = store::atomic_write(&app.paths.s("baseline.list"), store::format_list(&base).as_bytes()) {
            return err_json(500, &e.to_string());
        }
    }
    // re-adding a device that is already in the baseline still clears its stale alerts
    let ack_set: HashSet<String> = match action {
        "add" => macs.iter().filter(|m| new.contains(*m)).cloned().collect(),
        "remove" => HashSet::new(),
        _ => new.clone(),
    };
    let acked = app.ack_new_alerts(&ack_set);
    let now = now_ms();
    let src = format!("user:{}", peer);
    let mut changes: Vec<crate::profile::Change> = vec![];
    for m in &added {
        changes.push(crate::profile::Change { t: now, mac: m.clone(), field: "baseline".into(), old: "否".into(), new: "是".into(), source: src.clone() });
    }
    for m in &removed {
        changes.push(crate::profile::Change { t: now, mac: m.clone(), field: "baseline".into(), old: "是".into(), new: "否".into(), source: src.clone() });
    }
    crate::profile::change_append(&app.paths.app, &changes);
    let list = |v: &mut Vec<String>| {
        v.sort();
        let n = v.len();
        let head: Vec<String> = v.iter().take(20).cloned().collect();
        format!("{}{}", head.join(","), if n > 20 { tr!("audit.and_more", n) } else { String::new() })
    };
    let mut av: Vec<String> = added.iter().cloned().collect();
    let mut rv = removed.clone();
    let (what, detail) = match action {
        "remove" => ("设备移出基线", tr!("audit.bl_remove", rv.len(), list(&mut rv))),
        "add" => ("设备加入基线", tr!("audit.bl_add", av.len(), list(&mut av), acked)),
        "reset" => ("重置基线", tr!("audit.bl_reset", base.len(), av.len(), rv.len(), acked)),
        _ => ("并入基线外设备", tr!("audit.bl_merge", av.len(), base.len(), acked)),
    };
    app.audit(peer, what, &detail);
    let bcount = view_of(&lock(&app.data), &cur, &base, local).base.len();
    Response::json(
        200,
        Obj::new()
            .bool("ok", true)
            .num("baseline", bcount)
            .num("changed", added.len() + removed.len())
            .raw("skipped", &skip_json(&skipped))
            .num("acked_alerts", acked)
            .end(),
    )
}

fn api_push_test(app: &App, cfg: &crate::config::Config) -> Response {
    let mode = app.status().push_mode;
    if mode == PushMode::Disabled {
        return Response::json(409, Obj::new().str("error", "push_disabled").str("reason", &tr!("err.push_none")).end());
    }
    if cfg.push_url.is_empty() && !matches!(mode, PushMode::DryRun(_)) {
        return Response::json(400, Obj::new().str("error", "no_url").str("reason", &tr!("err.push_no_url")).end());
    }
    let (title, body) = push::compose("info", &tr!("push.test_type"), now_ms(), "192.168.1.3", "00:00:5E:00:53:03", "lanscan-web", &tr!("push.test_note"), &tr!("push.test_extra"), &cfg.public_base_url, cfg.push_mask);
    let req = push::render(&cfg.push_channel, &cfg.push_url, &cfg.push_template, &title, &body);
    match push::send(&mode, &req) {
        Ok(s) => Response::json(200, Obj::new().bool("ok", true).str("mode", mode.name()).str("result", &s).end()),
        Err(e) => Response::json(502, Obj::new().str("error", "send_failed").str("reason", &util::clean_text(&crate::i18n::render(&e), 300)).end()),
    }
}

fn api_alert_action(app: &App, req: &Request, peer: &str) -> Response {
    let f = req.form();
    let id = util::form_get(&f, "id").unwrap_or("");
    let action = util::form_get(&f, "action").unwrap_or("");
    if !matches!(action, "ack" | "baseline" | "ignore") {
        return err_json(400, &tr!("err.alert_action"));
    }
    let now = now_ms();
    let alert = {
        let d = lock(&app.data);
        match d.alerts.get(id) {
            Some(a) => a.clone(),
            None => return err_json(404, "alert not found"),
        }
    };
    if action != "ack" && util::norm_mac(&alert.mac).is_none() {
        return err_json(400, &tr!("err.alert_no_device"));
    }
    match action {
        "baseline" => {
            let mut base = store::load_list(&app.paths.s("baseline.list"));
            if app.status().read_only {
                return Response::json(409, Obj::new().str("error", "read_only").str("reason", &tr!("err.ro_baseline")).end());
            }
            if !base.iter().any(|b| b.mac == alert.mac) && !app.local_ips().contains(&alert.ip) {
                base.push(Entry { ip: alert.ip.clone(), mac: alert.mac.clone(), vendor: alert.vendor.clone() });
                base.sort_by_key(|e| util::ip_sort_key(&e.ip));
                let _ = store::atomic_write(&app.paths.s("baseline.list"), store::format_list(&base).as_bytes());
                crate::profile::change_append(&app.paths.app, &[crate::profile::Change { t: now, mac: alert.mac.clone(), field: "baseline".into(), old: "否".into(), new: "是".into(), source: format!("user:{}", peer) }]);
            }
            // F10.5: all of this device's open "new device" alerts, not only the clicked one
            app.ack_new_alerts(&HashSet::from([alert.mac.clone()]));
        }
        "ignore" => {
            let mut c = app.cfg();
            if !c.ignore.contains(&alert.mac) {
                c.ignore.push(alert.mac.clone());
                let _ = app.save_cfg(&c);
            }
        }
        _ => {}
    }
    {
        let mut d = lock(&app.data);
        let mut a = alert.clone();
        a.status = "ack".into();
        d.alerts.update(a, now);
    }
    app.audit(peer, "告警处置", &format!("{} {}", id, action));
    ok_json()
}

// ================================================================ 0.3.2: alert filter / export / clear (M12)

/// Alerts on disk matching the filter, newest first, each with the device's current name
/// (note, else host name). Also returns every alert type seen, for the type drop-down.
fn alerts_filtered(app: &App, f: &crate::alertq::Filter) -> (Vec<(store::Alert, String)>, Vec<String>) {
    let all = store::alerts_all(&app.paths.sec, now_ms());
    let d = lock(&app.data);
    let name = |m: &str| d.notes.get(m).cloned().filter(|x| !x.is_empty()).or_else(|| d.devices.get(m).map(|x| x.hostname.clone())).unwrap_or_default();
    let mut types: Vec<String> = all.iter().map(|a| a.typ.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    types.retain(|t| !t.is_empty());
    let mut v: Vec<(store::Alert, String)> = all
        .into_iter()
        .filter_map(|a| {
            let n = name(&a.mac);
            if f.matches(&a, &n) {
                Some((a, n))
            } else {
                None
            }
        })
        .collect();
    v.sort_by(|a, b| b.0.t.cmp(&a.0.t));
    (v, types)
}

fn alert_filter(get: &dyn Fn(&str) -> Option<String>) -> Result<crate::alertq::Filter, Response> {
    crate::alertq::Filter::parse(get).map_err(|e| err_json(400, &e))
}

/// F12.1 / F12.2: `GET /api/alerts?level=&status=&type=&q=&from=&to=&offset=&limit=`
fn api_alerts(app: &App, req: &Request) -> Response {
    let f = match alert_filter(&|k: &str| req.q(k).map(String::from)) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let offset = req.q("offset").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
    let limit = req.q("limit").and_then(|v| v.parse::<usize>().ok()).unwrap_or(100).clamp(1, 500);
    let (v, types) = alerts_filtered(app, &f);
    let open = v.iter().filter(|r| r.0.status == "open").count();
    let open_lv = |l: &str| v.iter().filter(|r| r.0.status == "open" && r.0.level == l).count();
    let items = jarr(v.iter().skip(offset).take(limit).map(|(a, n)| {
        let j = alert_json(a);
        format!("{},\"name\":\"{}\"}}", &j[..j.len() - 1], util::json_escape(n))
    }));
    let mut names = Obj::new();
    for t in &types {
        names = names.str(t, &crate::i18n::alert_type(t));
    }
    Response::json(200, Obj::new().num("total", v.len()).num("open", open).num("open_crit", open_lv("crit")).num("open_warn", open_lv("warn")).num("open_info", open_lv("info")).num("offset", offset).raw("items", &items).raw("types", &util::jstr_arr(&types)).raw("type_names", &names.end()).end())
}

/// F12.3: CSV of the whole filtered result (not just the loaded page).
fn api_alerts_export(app: &App, req: &Request, peer: &str) -> Response {
    let f = match alert_filter(&|k: &str| req.q(k).map(String::from)) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let (v, _) = alerts_filtered(app, &f);
    if v.len() > crate::alertq::EXPORT_MAX {
        return Response::json(400, Obj::new().str("error", "too_many").str("reason", &tr!("err.export_too_many", v.len(), crate::alertq::EXPORT_MAX)).num("total", v.len()).end());
    }
    let now = now_ms();
    let cond = f.describe();
    app.audit(peer, "导出告警", &tr!("audit.alert_export", v.len(), cond));
    let name = format!("lanscan-alerts-{}.csv", util::fmt_scan_stamp(now).replace('_', "-"));
    Response::new(200, "text/csv; charset=utf-8", crate::alertq::csv(&v, &cond, now).into_bytes()).with("Content-Disposition", format!("attachment; filename=\"{}\"", name))
}

/// F12.4 / F12.5 "Clear": mark the open alerts of the filtered result as handled.
fn api_alerts_ack_all(app: &App, req: &Request, peer: &str) -> Response {
    if app.status().read_only {
        return Response::json(409, Obj::new().str("error", "read_only").str("reason", &tr!("al.clear_ro")).end());
    }
    let form = req.form();
    let f = match alert_filter(&|k: &str| util::form_get(&form, k).map(String::from)) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let (v, _) = alerts_filtered(app, &f);
    let hit: Vec<store::Alert> = v.into_iter().map(|r| r.0).filter(|a| a.status == "open").collect();
    if hit.len() > crate::alertq::ACK_MAX {
        return err_json(400, &tr!("err.ack_too_many", hit.len(), crate::alertq::ACK_MAX));
    }
    let now = now_ms();
    {
        let mut d = lock(&app.data);
        for mut a in hit.clone() {
            a.status = "ack".into();
            d.alerts.update(a, now);
        }
    }
    let lv = |l: &str| hit.iter().filter(|a| a.level == l).count();
    app.audit(peer, "清除告警", &tr!("audit.alert_clear", hit.len(), lv("crit"), lv("warn"), lv("info"), f.describe()));
    Response::json(200, Obj::new().bool("ok", true).num("acked", hit.len()).end())
}

fn api_audit(app: &App) -> Response {
    let v = store::audit_recent(&app.paths.app, now_ms(), 50);
    Response::json(200, jarr(v.iter().rev().map(|f| Obj::new().num("t", f[0].parse::<i64>().unwrap_or(0)).str("ip", &f[1]).str("action", &f[2]).str("action_name", &crate::i18n::audit_action(&f[2])).str("detail", &f[3]).end())))
}

// ================================================================ phase 2: devices (F2.10–F2.16, F3.14, F3.16, F3.18)

fn mac_param(v: Option<&str>) -> Result<String, Response> {
    v.and_then(util::norm_mac).ok_or_else(|| err_json(400, &tr!("err.bad_mac")))
}

struct DevCtx {
    today: std::collections::HashMap<String, i64>,
    online: HashSet<String>,
    base: HashSet<String>,
    local: Vec<String>,
    gw: String,
}

fn dev_ctx(app: &App, cfg: &crate::config::Config) -> DevCtx {
    let now = now_ms();
    let from = util::local_day_start(now);
    let recs = store::series_query(&app.paths.sec, from, now);
    DevCtx {
        today: crate::presence::online_totals(&recs, cfg.interval_min as i64 * 60_000, from, now),
        online: store::load_list(&app.paths.s("current.list")).into_iter().map(|e| e.mac).collect(),
        base: store::load_list(&app.paths.s("baseline.list")).into_iter().map(|e| e.mac).collect(),
        local: app.local_ips(),
        gw: cfg.gateway_ip.clone(),
    }
}

fn device_full(d: &crate::app::Data, x: &store::Device, c: &DevCtx) -> String {
    let p = d.profiles.get(&x.mac).cloned().unwrap_or_default();
    let ev = d.evidence.get(&x.mac);
    let vendor = if p.vendor_override.is_empty() { x.vendor.clone() } else { p.vendor_override.clone() };
    Obj::new()
        .str("mac", &x.mac)
        .str("ip", &x.ip)
        .str("vendor", &vendor)
        .str("vendor_scan", &x.vendor)
        .bool("vendor_locked", !p.vendor_override.is_empty())
        .str("hostname", &x.hostname)
        .str("note", d.notes.get(&x.mac).map(String::as_str).unwrap_or(""))
        .str("type", &p.dtype)
        .str("type_name", &if p.dtype.is_empty() { String::new() } else { crate::i18n::type_name(&p.dtype) })
        .str("type_src", &p.type_src)
        .str("type_reason", &p.type_reason)
        .str("owner", &p.owner)
        .str("group", &p.group)
        .str("location", &p.location)
        .bool("key", p.key)
        .bool("archived", p.archived)
        .str("dhcp_vc", &p.dhcp_vc)
        .bool("online", c.online.contains(&x.mac))
        .str("presence", d.presence.label(&x.mac))
        .str("evidence", ev.map(|e| e.0).unwrap_or(""))
        .num("evidence_ms", ev.map(|e| e.1).unwrap_or(0))
        .num("first_seen_ms", x.first_ms)
        .num("last_seen_ms", x.last_ms)
        .num("today_ms", c.today.get(&x.mac).copied().unwrap_or(0))
        .bool("baseline", c.base.contains(&x.mac) || c.local.contains(&x.ip))
        .bool("self", c.local.contains(&x.ip))
        .bool("gateway", x.ip == c.gw)
        .bool("random", util::is_random_mac(&x.mac))
        .end()
}

fn types_json() -> String {
    jarr(crate::profile::TYPES.iter().map(|(c, _)| Obj::new().str("code", c).str("name", &crate::i18n::type_name(c)).end()))
}

fn api_devices(app: &App, cfg: &crate::config::Config) -> String {
    let c = dev_ctx(app, cfg);
    let d = lock(&app.data);
    let mut v: Vec<&store::Device> = d.devices.values().collect();
    v.sort_by_key(|x| util::ip_sort_key(&x.ip));
    let list = jarr(v.into_iter().map(|x| device_full(&d, x, &c)));
    let down = d.presence.map.values().filter(|s| matches!(s, crate::presence::PState::Down { .. })).count();
    // D9: baseline entries the device list cannot show (no device record)
    let unrecorded = c.base.iter().filter(|m| !d.devices.contains_key(*m)).count();
    Obj::new().num("now_ms", now_ms()).num("key_down", down).num("baseline_unrecorded", unrecorded).raw("types", &types_json()).raw("devices", &list).end()
}

fn api_device_get(app: &App, req: &Request, cfg: &crate::config::Config) -> Response {
    let mac = match mac_param(req.q("mac")) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let c = dev_ctx(app, cfg);
    let dev = {
        let d = lock(&app.data);
        match d.devices.get(&mac) {
            Some(x) => device_full(&d, x, &c),
            None => return err_json(404, &tr!("err.no_device")),
        }
    };
    let changes = jarr(crate::profile::change_query(&app.paths.app, &mac, now_ms(), 50).into_iter().map(|x| {
        Obj::new()
            .num("t", x.t)
            .str("field", &x.field)
            .str("field_name", &crate::i18n::field_name(&x.field))
            .str("old", &x.old)
            .str("new", &x.new)
            .str("old_text", &change_text(&x.field, &x.old))
            .str("new_text", &change_text(&x.field, &x.new))
            .str("source", &x.source)
            .end()
    }));
    Response::json(200, Obj::new().raw("device", &dev).raw("changes", &changes).raw("types", &types_json()).end())
}

fn api_device_sessions(app: &App, req: &Request, cfg: &crate::config::Config) -> Response {
    let mac = match mac_param(req.q("mac")) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let days = req.q("days").and_then(|v| v.parse::<i64>().ok()).unwrap_or(7);
    if !(1..=7).contains(&days) {
        return err_json(400, &tr!("err.days"));
    }
    let now = now_ms();
    let from = util::local_day_start(now) - (days - 1) * 86_400_000;
    let recs = store::series_query(&app.paths.sec, from, now);
    let step = cfg.interval_min as i64 * 60_000;
    let s = crate::presence::sessions(&recs, &mac, step, now);
    let total: i64 = s.iter().map(|x| x.end - x.start).sum();
    let list = jarr(s.iter().rev().map(|x| Obj::new().num("start", x.start).num("end", x.end).bool("open", x.open).bool("unknown_end", x.unknown_end).end()));
    Response::json(200, Obj::new().num("from", from).num("to", now).num("total_ms", total).raw("sessions", &list).end())
}

fn api_device_post(app: &App, req: &Request, peer: &str, cfg: &crate::config::Config) -> Response {
    let f = req.form();
    let mac = match mac_param(util::form_get(&f, "mac")) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let get = |k: &str| util::form_get(&f, k).map(|v| v.trim().to_string());
    let mut errors: BTreeMap<String, String> = BTreeMap::new();
    for (k, max) in [("name", 32), ("owner", 32), ("group", 32), ("location", 32), ("vendor", 64)] {
        if let Some(v) = get(k) {
            if v.chars().count() > max {
                errors.insert(k.into(), tr!("err.max_chars", max));
            }
        }
    }
    if let Some(t) = get("type") {
        if !(t.is_empty() || t == "auto" || crate::profile::valid_type(&t)) {
            errors.insert("type".into(), tr!("err.bad_type"));
        }
    }
    if let Some(k) = get("key") {
        if k != "0" && k != "1" {
            errors.insert("key".into(), tr!("err.zero_one"));
        }
    }
    if !errors.is_empty() {
        let mut o = Obj::new();
        for (k, v) in &errors {
            o = o.str(k, v);
        }
        return Response::json(400, Obj::new().str("error", "invalid").raw("errors", &o.end()).end());
    }
    let now = now_ms();
    let src = format!("user:{}", peer);
    let mut changes: Vec<crate::profile::Change> = vec![];
    let mut fields: Vec<&str> = vec![];
    let mut reclass = false;
    {
        let mut d = lock(&app.data);
        if !d.devices.contains_key(&mac) {
            return err_json(404, &tr!("err.no_device"));
        }
        let mut ch = |field: &str, old: String, new: String| -> bool {
            if old == new {
                return false;
            }
            changes.push(crate::profile::Change { t: now, mac: mac.clone(), field: field.into(), old, new, source: src.clone() });
            true
        };
        if let Some(v) = get("name") {
            let v = util::clean_text(&v, 32);
            let old = d.notes.get(&mac).cloned().unwrap_or_default();
            if ch("name", old, v.clone()) {
                fields.push("name");
                if v.is_empty() {
                    d.notes.remove(&mac);
                } else {
                    d.notes.insert(mac.clone(), v);
                }
                let _ = store::save_notes(&app.paths.a("notes.conf"), &d.notes);
            }
        }
        let mut p = d.profiles.get(&mac).cloned().unwrap_or_default();
        let before = p.clone();
        if let Some(v) = get("owner") {
            let v = util::clean_text(&v, 32);
            if ch("owner", p.owner.clone(), v.clone()) {
                p.owner = v;
                fields.push("owner");
            }
        }
        if let Some(v) = get("group") {
            let v = util::clean_text(&v, 32);
            if ch("group", p.group.clone(), v.clone()) {
                p.group = v;
                fields.push("group");
            }
        }
        if let Some(v) = get("location") {
            let v = util::clean_text(&v, 32);
            if ch("location", p.location.clone(), v.clone()) {
                p.location = v;
                fields.push("location");
            }
        }
        if let Some(v) = get("vendor") {
            let v = util::clean_text(&v, 64);
            if ch("vendor", p.vendor_override.clone(), v.clone()) {
                p.vendor_override = v;
                fields.push("vendor");
                reclass = true;
            }
        }
        if let Some(k) = get("key") {
            let nk = k == "1";
            let yn = |b: bool| if b { "是".to_string() } else { "否".to_string() };
            if ch("key", yn(p.key), yn(nk)) {
                p.key = nk;
                fields.push("key");
            }
        }
        if let Some(t) = get("type") {
            if t == "auto" {
                if p.type_src == "manual" {
                    ch("type_src", "手动".into(), "自动".into());
                    p.type_src.clear();
                    p.type_reason.clear();
                    reclass = true;
                    fields.push("type_auto");
                }
            } else if p.type_src != "manual" || p.dtype != t {
                let name = |c: &str| if c.is_empty() { String::new() } else { crate::profile::type_name(c).to_string() };
                ch("type", name(&p.dtype), name(&t));
                p.dtype = t;
                p.type_src = "manual".into();
                p.type_reason = tr!("cls.manual");
                fields.push("type");
            }
        }
        if p != before {
            d.profiles.insert(mac.clone(), p);
            let _ = crate::profile::save_profiles(&app.paths.a("profiles.conf"), &d.profiles);
        }
    }
    crate::profile::change_append(&app.paths.app, &changes);
    if reclass {
        app.reclassify_all();
    }
    if !fields.is_empty() {
        app.audit(peer, "修改设备档案", &format!("{} {}", mac, fields.iter().map(|f| crate::i18n::field_name(f)).collect::<Vec<_>>().join(&tr!("common.list_sep"))));
    }
    let c = dev_ctx(app, cfg);
    let d = lock(&app.data);
    let dev = d.devices.get(&mac).map(|x| device_full(&d, x, &c)).unwrap_or_else(|| "null".into());
    Response::json(200, Obj::new().bool("ok", true).raw("device", &dev).end())
}

fn api_device_archive(app: &App, req: &Request, peer: &str) -> Response {
    let f = req.form();
    let mac = match mac_param(util::form_get(&f, "mac")) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let on = util::form_get(&f, "archived").unwrap_or("1") == "1";
    let now = now_ms();
    {
        let mut d = lock(&app.data);
        if !d.devices.contains_key(&mac) {
            return err_json(404, &tr!("err.no_device"));
        }
        let p = d.profiles.entry(mac.clone()).or_default();
        if p.archived == on {
            return ok_json();
        }
        p.archived = on;
        let _ = crate::profile::save_profiles(&app.paths.a("profiles.conf"), &d.profiles);
    }
    let yn = |b: bool| if b { "是".to_string() } else { "否".to_string() };
    crate::profile::change_append(&app.paths.app, &[crate::profile::Change { t: now, mac: mac.clone(), field: "archived".into(), old: yn(!on), new: yn(on), source: format!("user:{}", peer) }]);
    app.audit(peer, if on { "归档设备" } else { "取消归档" }, &mac);
    ok_json()
}

fn api_device_delete(app: &App, req: &Request, peer: &str) -> Response {
    let f = req.form();
    let mac = match mac_param(util::form_get(&f, "mac")) {
        Ok(m) => m,
        Err(e) => return e,
    };
    let now = now_ms();
    let ip = {
        let mut d = lock(&app.data);
        let Some(dev) = d.devices.remove(&mac) else { return err_json(404, &tr!("err.no_device")) };
        d.profiles.remove(&mac);
        d.notes.remove(&mac);
        d.presence.map.remove(&mac);
        d.evidence.remove(&mac);
        d.rules.prev_online.remove(&mac);
        d.rules.ip_mac.retain(|_, m| *m != mac);
        d.rules.offline_cnt.remove(&mac);
        // a deleted device that comes back is a new device: forget its de-dup window too
        let suffix = format!("|{}", mac);
        d.dedupe.map.retain(|k, _| !k.ends_with(&suffix));
        let _ = store::save_devices(&app.paths.a("devices.conf"), &d.devices);
        let _ = crate::profile::save_profiles(&app.paths.a("profiles.conf"), &d.profiles);
        let _ = store::save_notes(&app.paths.a("notes.conf"), &d.notes);
        dev.ip
    };
    lock(&app.passive_seen).remove(&mac);
    let mut base = store::load_list(&app.paths.s("baseline.list"));
    let n = base.len();
    base.retain(|e| e.mac != mac);
    if base.len() != n {
        let _ = store::atomic_write(&app.paths.s("baseline.list"), store::format_list(&base).as_bytes());
    }
    crate::profile::change_append(&app.paths.app, &[crate::profile::Change { t: now, mac: mac.clone(), field: "deleted".into(), old: ip.clone(), new: String::new(), source: format!("user:{}", peer) }]);
    app.audit(peer, "删除设备", &format!("{} {}", mac, ip));
    ok_json()
}

/// Display text of a value in the change log: yes / no / manual / auto and device type names
/// are translated, empty shows "(empty)", other values (IP, names…) are kept.
fn change_text(field: &str, v: &str) -> String {
    if v.is_empty() {
        return tr!("dr.empty_value");
    }
    if field == "type" {
        if let Some((code, _)) = crate::profile::TYPES.iter().find(|(_, zh)| *zh == v) {
            return crate::i18n::type_name(code);
        }
    }
    crate::i18n::change_value(v)
}

// ================================================================ phase 2: health page (F3.13, M6)

fn api_health(app: &App, cfg: &crate::config::Config) -> String {
    let st = app.status();
    let h = lock(&app.health).clone();
    let svcs = jarr(h.services.iter().map(|s| Obj::new().str("name", &s.name).str("state", s.state).str("detail", &crate::i18n::render(&s.detail)).num("restarts_1h", s.restarts_1h).end()));
    let disks = jarr(h.disks.iter().map(|d| Obj::new().str("path", &d.path).num("total", d.total).num("used", d.used).float("pct", d.pct()).end()));
    let ap = &h.appliance;
    let opt = |v: Option<bool>| match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "",
    };
    let appliance = Obj::new()
        .bool("supported", ap.supported)
        .str("headless_prop", &ap.headless_prop)
        .str("system_server", opt(ap.system_server))
        .str("fw_mode", &ap.fw_mode)
        .str("fw_chain", opt(ap.fw_chain))
        .str("watchdog", &ap.watchdog)
        .str("bootfail", &ap.bootfail)
        .bool("force_android", ap.force_android)
        .bool("safe_mode", ap.safe_mode)
        .end();
    let boots_all = crate::health::parse_boot_log(&std::fs::read_to_string(app.paths.a("boot.log")).unwrap_or_default());
    let mut boots = vec![];
    for (i, b) in boots_all.iter().enumerate().rev().take(10) {
        let prev = if i > 0 { boots_all.get(i - 1) } else { None };
        let code = match crate::health::classify_restart(prev, b.btime) {
            crate::health::RestartKind::FirstStart => "boot_first",
            crate::health::RestartKind::DeviceRebootClean => "boot_reboot",
            crate::health::RestartKind::DeviceRebootUnexpected => "boot_unexpected",
            crate::health::RestartKind::ProgramRestart => "boot_respawn",
            crate::health::RestartKind::ProgramRestartClean => "boot_restart",
        };
        boots.push(Obj::new().num("t", b.t).str("version", &b.version).num("btime", b.btime).bool("clean", b.clean).str("kind", &tr!(&format!("boot.{}", code))).str("kind_code", code).end());
    }
    let selfs = {
        let s = lock(&app.selfstats);
        jarr(s.ring.iter().map(|x| Obj::new().num("t", x.t).num("rss_kb", x.rss_kb).num("threads", x.threads).num("fds", x.fds).num("conns", x.conns).num("scan_ms", x.scan_ms).num("scan_hosts", x.scan_hosts).end()))
    };
    let chrony = match &st.chrony {
        Some(c) => Obj::new().bool("synced", c.synced).end(),
        None => "null".into(),
    };
    let interval_ms = cfg.interval_min as u64 * 60_000;
    let cpu_now = { let n = now_ms(); lock(&app.metrics).query(n - 120_000, n).last().map(|s| s.cpu) };
    Obj::new()
        .str("version", app.version)
        .num("now_ms", now_ms())
        .num("uptime_s", app.started.elapsed().as_secs())
        .num("checked_ms", h.checked_ms)
        .bool("proc_supported", std::path::Path::new("/proc/self/stat").exists())
        .bool("cpu_high_now", h.cpu_high_now)
        .raw("services", &svcs)
        .raw("disks", &disks)
        .num("data_size", h.data_size)
        .raw("appliance", &appliance)
        .raw("boots", &jarr(boots))
        .raw("selfstats", &selfs)
        .str("passive_state", &crate::i18n::render(&st.passive_state))
        .str("passive_code", st.passive_code)
        .str("scan_detect_state", &app.scan_detect_state(cfg))
        .str("scan_detect_code", app.scan_detect_code(cfg))
        .bool("passive_ok", st.passive_ok)
        .raw("appliance_issues", &util::jstr_arr(&crate::health::appliance_alerts(ap).iter().map(|x| crate::i18n::alert_type(x.1)).collect::<Vec<_>>()))
        .raw("cpu_now", &cpu_now.map(|c| format!("{:.1}", c)).unwrap_or_else(|| "null".into()))
        .str("scan_mode", st.scan_mode.name())
        .num("scan_dur_ms", st.scan_dur_ms)
        .bool("scan_slow", st.scan_dur_ms > interval_ms / 2)
        .num("interval_min", cfg.interval_min)
        .str("time_source", &st.time_source)
        .bool("time_trusted", st.time_trusted)
        .raw("chrony", &chrony)
        .num("disk_pct_limit", cfg.health_disk_pct)
        .num("cpu_pct_limit", cfg.health_cpu_pct)
        .end()
}

fn api_health_top() -> Response {
    match crate::health::top(10, std::time::Duration::from_millis(500)) {
        None => Response::json(200, Obj::new().bool("supported", false).raw("top", "[]").end()),
        Some(v) => Response::json(
            200,
            Obj::new().bool("supported", true).raw("top", &jarr(v.iter().map(|t| Obj::new().num("pid", t.pid).str("comm", &t.comm).float("cpu", t.cpu).num("rss_kb", t.rss_kb).end()))).end(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ut40_41_host() {
        let local = vec!["192.168.1.3".to_string(), "172.28.5.10".to_string(), "fe80::1".to_string()];
        let extra = vec!["lanscan.home".to_string()];
        for ok in ["localhost:8088", "LOCALHOST", "127.0.0.1", "[::1]:8088", "192.168.1.3:8088", "172.28.5.10", "lanscan.home.", "LanScan.Home:8088", "[fe80::1]:8088"] {
            assert!(host_allowed(Some(ok), &local, &extra).is_ok(), "{}", ok);
        }
        for bad in ["evil.example.com", "", "192.168.1.3.evil.com", "192.168.1.4:8088"] {
            assert!(host_allowed(Some(bad), &local, &extra).is_err(), "{}", bad);
        }
        assert!(host_allowed(None, &local, &extra).is_err());
    }

    #[test]
    fn ut38_39_origin() {
        let t: Vec<String> = vec!["https://tv-box.ts.net".into()];
        assert!(origin_ok(Some("http://localhost:8088"), None, "localhost:8088", false, &t).is_ok());
        assert!(origin_ok(Some("http://localhost:3000"), None, "localhost:8088", false, &t).is_err(), "other port");
        assert!(origin_ok(Some("https://localhost:8088"), None, "localhost:8088", false, &t).is_err(), "other scheme");
        assert!(origin_ok(Some("null"), None, "localhost:8088", false, &t).is_err());
        assert!(origin_ok(Some("https://tv-box.ts.net"), None, "127.0.0.1:8088", false, &t).is_ok(), "trusted");
        assert!(origin_ok(None, Some("http://192.168.1.3:8088/settings?x"), "192.168.1.3:8088", false, &t).is_ok());
        assert!(origin_ok(None, Some("http://evil.com/x"), "192.168.1.3:8088", false, &t).is_err());
        assert!(origin_ok(None, None, "192.168.1.3:8088", false, &t).is_ok(), "token decides");
        assert!(origin_ok(Some("https://box:8443"), None, "box:8443", true, &t).is_ok());
    }

    fn ent(ip: &str, mac: &str) -> Entry {
        Entry { ip: ip.into(), mac: mac.into(), vendor: "V".into() }
    }

    fn dev(ip: &str, mac: &str, first: i64) -> (String, store::Device) {
        (mac.into(), store::Device { mac: mac.into(), ip: ip.into(), vendor: "V".into(), hostname: String::new(), first_ms: first, last_ms: first })
    }

    #[test]
    fn v031_base_view() {
        const ME: &str = "AA:00:00:00:00:03";
        const B_ON: &str = "AA:00:00:00:00:04";
        const B_OFF: &str = "AA:00:00:00:00:05";
        const B_NOREC: &str = "AA:00:00:00:00:06";
        const B_ARCH: &str = "AA:00:00:00:00:07";
        const O_ON: &str = "AA:00:00:00:00:08";
        const O_OFF: &str = "AA:00:00:00:00:09";
        const O_ARCH: &str = "AA:00:00:00:00:0A";
        const O_NEW: &str = "AA:00:00:00:00:0B"; // online, no device record yet
        let devices: BTreeMap<String, store::Device> =
            [dev("192.168.1.3", ME, 1), dev("192.168.1.4", B_ON, 2), dev("192.168.1.5", B_OFF, 3), dev("192.168.1.7", B_ARCH, 4), dev("192.168.1.8", O_ON, 5), dev("192.168.1.9", O_OFF, 6), dev("192.168.1.10", O_ARCH, 7)].into_iter().collect();
        let archived = |m: &str| m == B_ARCH || m == O_ARCH;
        // O_ON is online at a new IP: the view must use the current one
        let cur = vec![ent("192.168.1.3", ME), ent("192.168.1.4", B_ON), ent("192.168.1.20", O_ON), ent("192.168.1.11", O_NEW)];
        let base = vec![ent("192.168.1.4", B_ON), ent("192.168.1.5", B_OFF), ent("192.168.1.6", B_NOREC), ent("192.168.1.7", B_ARCH), ent("192.168.1.4", B_ON)];
        let local = vec!["192.168.1.3".to_string()];
        let v = base_view(&devices, &archived, &cur, &base, &local);
        let macs = |r: Vec<&Entry>| r.into_iter().map(|e| e.mac.clone()).collect::<HashSet<_>>();
        assert_eq!(macs(v.base.iter().map(|r| &r.0).collect()), [B_ON, B_OFF, B_NOREC, ME].iter().map(|s| s.to_string()).collect(), "baseline: no archived, self included, duplicates once");
        assert_eq!(v.base_online(), 2, "B_ON and the box");
        assert_eq!(v.unrecorded, 1);
        assert!(v.base.iter().any(|r| r.0.mac == ME && r.2), "the box is flagged as self");
        assert_eq!(macs(v.outside.iter().map(|r| &r.0).collect()), [O_ON, O_OFF, O_NEW].iter().map(|s| s.to_string()).collect(), "outside: offline included, archived and self left out");
        assert_eq!(v.outside_online(), 2);
        assert_eq!(v.outside.iter().find(|r| r.0.mac == O_ON).unwrap().0.ip, "192.168.1.20");
        // self already in baseline.list is not counted twice
        let mut base2 = base.clone();
        base2.push(ent("192.168.1.3", ME));
        let v2 = base_view(&devices, &archived, &cur, &base2, &local);
        assert_eq!(v2.base.len(), 4);
        assert_eq!(v2.base.iter().filter(|r| r.2).count(), 1);
        // an offline box (known only from its device record) still counts as baseline, not outside
        let v3 = base_view(&devices, &archived, &cur[1..], &base, &local);
        assert!(v3.base.iter().any(|r| r.0.mac == ME && !r.1));
        assert!(!v3.outside.iter().any(|r| r.0.mac == ME));
    }

    #[test]
    fn colors_stable() {
        assert_eq!(color_for("00:00:5E:00:53:01"), color_for("00:00:5E:00:53:01"));
    }
}
