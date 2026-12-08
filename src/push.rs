//! Alert push: channel templates, masking, and the sender chain
//! (system curl → chroot curl → dry-run outbox in dev → disabled).
//! curl is always invoked with an argument vector (no shell); the body goes through stdin.

use crate::util::{self, json_escape, pct_encode, run_cmd};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub enum PushMode {
    SystemCurl(String),
    ChrootCurl(String),
    DryRun(PathBuf),
    Disabled,
}

impl PushMode {
    pub fn name(&self) -> &'static str {
        match self {
            PushMode::SystemCurl(_) => "curl",
            PushMode::ChrootCurl(_) => "chroot-curl",
            PushMode::DryRun(_) => "dry-run",
            PushMode::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Req {
    pub method: &'static str,
    pub url: String,
    pub content_type: &'static str,
    pub body: String,
}

/// Render a message for a channel. `url` is already validated.
pub fn render(channel: &str, url: &str, template: &str, title: &str, body: &str) -> Req {
    let text = format!("{}\n{}", title, body);
    let json = |b: String| Req { method: "POST", url: url.into(), content_type: "application/json; charset=utf-8", body: b };
    match channel {
        "wecom" => json(format!("{{\"msgtype\":\"text\",\"text\":{{\"content\":\"{}\"}}}}", json_escape(&text))),
        "feishu" => json(format!("{{\"msg_type\":\"text\",\"content\":{{\"text\":\"{}\"}}}}", json_escape(&text))),
        "pushplus" => json(format!("{{\"title\":\"{}\",\"content\":\"{}\"}}", json_escape(title), json_escape(body))),
        "wxpusher" => json(format!("{{\"summary\":\"{}\",\"content\":\"{}\"}}", json_escape(title), json_escape(&text))),
        "serverchan" => Req {
            method: "POST",
            url: url.into(),
            content_type: "application/x-www-form-urlencoded",
            body: format!("title={}&desp={}", pct_encode(title), pct_encode(body)),
        },
        "bark" => Req {
            method: "GET",
            url: format!("{}/{}/{}", url.trim_end_matches('/'), pct_encode(title), pct_encode(body)),
            content_type: "",
            body: String::new(),
        },
        _ => {
            // custom: {title}/{body} placeholders, filled as JSON-escaped strings
            let tpl = if template.trim().is_empty() { "{\"title\":\"{title}\",\"body\":\"{body}\"}" } else { template };
            json(tpl.replace("{title}", &json_escape(title)).replace("{body}", &json_escape(body)))
        }
    }
}

pub fn mask_mac(mac: &str) -> String {
    if mac.len() == 17 {
        format!("**:**:**:**:{}", &mac[12..])
    } else {
        mac.to_string()
    }
}
pub fn mask_ip(ip: &str) -> String {
    match ip.rsplit_once('.') {
        Some((_, last)) => format!("*.*.*.{}", last),
        None => ip.to_string(),
    }
}

/// Level name in the current language (push messages, CSV).
pub fn level_name(level: &str) -> String {
    crate::i18n::t(match level {
        "crit" => "lv.crit",
        "warn" => "lv.warn",
        _ => "lv.info",
    })
}

#[allow(clippy::too_many_arguments)]
pub fn compose(level: &str, typ: &str, t: i64, ip: &str, mac: &str, vendor: &str, note: &str, extra: &str, base_url: &str, mask: bool) -> (String, String) {
    let (ip, mac) = if mask { (mask_ip(ip), mask_mac(mac)) } else { (ip.to_string(), mac.to_string()) };
    // the same texts as the preview on the settings page (app.js renderPreview)
    let title = tr!("push.title_one", level_name(level), crate::i18n::alert_type(typ));
    let mut body = [
        tr!("push.time", util::fmt_dt(t)),
        tr!("push.ipmac", ip, mac),
        tr!("push.vendor_note", if vendor.is_empty() { "—" } else { vendor }, if note.is_empty() { "—" } else { note }),
    ]
    .join("\n");
    if !extra.is_empty() {
        body.push('\n');
        body.push_str(extra);
    }
    if !base_url.is_empty() {
        // link only opens the page; no action is ever carried in a URL
        body.push('\n');
        body.push_str(&tr!("push.link", format!("{}/", base_url.trim_end_matches('/'))));
    }
    (title, body)
}

/// One item of a merged push (F5.11).
pub struct BatchItem<'a> {
    pub level: &'a str,
    pub typ: &'a str,
    pub t: i64,
    pub ip: &'a str,
    pub mac: &'a str,
    pub vendor: &'a str,
    pub note: &'a str,
    pub extra: &'a str,
}

/// Merge several alerts into one message: highest level first, at most 10 lines.
pub fn compose_batch(items: &[BatchItem], base_url: &str, mask: bool) -> (String, String) {
    if items.len() == 1 {
        let i = &items[0];
        return compose(i.level, i.typ, i.t, i.ip, i.mac, i.vendor, i.note, i.extra, base_url, mask);
    }
    let rank = |l: &str| match l {
        "crit" => 0,
        "warn" => 1,
        _ => 2,
    };
    let mut v: Vec<&BatchItem> = items.iter().collect();
    v.sort_by_key(|i| (rank(i.level), i.t));
    let count = |l: &str| items.iter().filter(|i| i.level == l).count();
    let mut parts = vec![];
    for (l, n) in [("crit", count("crit")), ("warn", count("warn")), ("info", items.len() - count("crit") - count("warn"))] {
        if n > 0 {
            parts.push(format!("{} {}", level_name(l), n));
        }
    }
    let title = tr!("push.title_batch", parts.join(" / "), items.len());
    let mut body = String::new();
    for i in v.iter().take(10) {
        let (ip, mac) = if mask { (mask_ip(i.ip), mask_mac(i.mac)) } else { (i.ip.to_string(), i.mac.to_string()) };
        let who = if !i.note.is_empty() { i.note.to_string() } else if !i.vendor.is_empty() { i.vendor.to_string() } else { "—".into() };
        body.push_str(&format!("{} [{}·{}] {} {} {}", util::fmt_dt(i.t), level_name(i.level), crate::i18n::alert_type(i.typ), ip, mac, who));
        if !i.extra.is_empty() {
            body.push_str(&format!(" — {}", i.extra));
        }
        body.push('\n');
    }
    if items.len() > 10 {
        body.push_str(&tr!("push.more", items.len() - 10));
        body.push('\n');
    }
    if !base_url.is_empty() {
        body.push_str(&tr!("push.link", format!("{}/", base_url.trim_end_matches('/'))));
    }
    (title, body.trim_end().to_string())
}

fn curl_has_https(prog: &str, pre: &[&str]) -> bool {
    let mut args: Vec<&str> = pre.to_vec();
    args.push("--version");
    run_cmd(prog, &args, None, Duration::from_secs(5))
        .map(|o| o.stdout.lines().any(|l| l.starts_with("Protocols:") && l.split_whitespace().any(|p| p == "https")))
        .unwrap_or(false)
}

pub fn detect(dry_run_outbox: Option<&Path>, chroot_dir: &str, exclude: &[&str]) -> PushMode {
    if let Some(p) = dry_run_outbox {
        return PushMode::DryRun(p.to_path_buf());
    }
    if !exclude.contains(&"curl") {
        if let Some(c) = util::which("curl") {
            let c = c.to_string_lossy().into_owned();
            if curl_has_https(&c, &[]) {
                return PushMode::SystemCurl(c);
            }
        }
    }
    if !exclude.contains(&"chroot-curl") && Path::new(chroot_dir).join("usr/bin/curl").exists() {
        if curl_has_https("chroot", &[chroot_dir, "/usr/bin/curl"]) {
            return PushMode::ChrootCurl(chroot_dir.to_string());
        }
    }
    PushMode::Disabled
}

pub fn curl_args(r: &Req) -> Vec<String> {
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut a: Vec<String> = ["-sS", "--max-time", "8", "--proto", "=https,http", "-o", null, "-w", "%{http_code}"].iter().map(|s| s.to_string()).collect();
    if r.method != "GET" {
        a.extend(["-X".into(), r.method.into(), "-H".into(), format!("Content-Type: {}", r.content_type), "--data-binary".into(), "@-".into()]);
    }
    a.push("--url".into());
    a.push(r.url.clone());
    a
}

/// Send one request. Returns a short status string for the log (URL is never logged in clear).
pub fn send(mode: &PushMode, r: &Req) -> Result<String, String> {
    match mode {
        PushMode::Disabled => Err(msg!("push.unavailable")),
        PushMode::DryRun(outbox) => {
            let line = format!("{} {} {} {}", util::fmt_dt(util::now_ms()), r.method, util::mask_url(&r.url), r.body.replace('\n', "\\n"));
            crate::store::append_line(outbox, &line).map_err(|e| e.to_string())?;
            Ok("dry-run".into())
        }
        PushMode::SystemCurl(prog) | PushMode::ChrootCurl(prog) => {
            let args = curl_args(r);
            let (prog, mut full): (&str, Vec<String>) = match mode {
                PushMode::ChrootCurl(dir) => ("chroot", vec![dir.clone(), "/usr/bin/curl".into()]),
                _ => (prog.as_str(), vec![]),
            };
            full.extend(args);
            let refs: Vec<&str> = full.iter().map(String::as_str).collect();
            let stdin = if r.method == "GET" { None } else { Some(r.body.as_bytes()) };
            let o = run_cmd(prog, &refs, stdin, Duration::from_secs(10))?;
            let code = o.stdout.trim().to_string();
            if o.code == 0 && code.starts_with('2') {
                Ok(format!("HTTP {}", code))
            } else {
                Err(format!("curl exit {} HTTP {} {}", o.code, code, o.stderr.trim()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ut29_templates() {
        let t = "【警告】新设备";
        let b = "IP：192.168.1.15\n厂商：\"Q\"";
        let w = render("wecom", "https://x/y", "", t, b);
        assert_eq!(w.body, "{\"msgtype\":\"text\",\"text\":{\"content\":\"【警告】新设备\\nIP：192.168.1.15\\n厂商：\\\"Q\\\"\"}}");
        assert!(render("feishu", "https://x", "", t, b).body.starts_with("{\"msg_type\":\"text\",\"content\":{\"text\":"));
        let s = render("serverchan", "https://x", "", t, b);
        assert_eq!(s.content_type, "application/x-www-form-urlencoded");
        assert!(s.body.starts_with("title=%E3%80%90"));
        let bark = render("bark", "https://api.day.app/KEY/", "", "a b", "c/d");
        assert_eq!((bark.method, bark.url.as_str()), ("GET", "https://api.day.app/KEY/a%20b/c%2Fd"));
        assert!(render("pushplus", "https://x", "", t, b).body.contains("\"title\":\"【警告】新设备\""));
        assert!(render("wxpusher", "https://x", "", t, b).body.starts_with("{\"summary\":"));
        let c = render("custom", "https://x", "{\"m\":\"{title}: {body}\"}", t, b);
        assert_eq!(c.body, "{\"m\":\"【警告】新设备: IP：192.168.1.15\\n厂商：\\\"Q\\\"\"}");
    }

    #[test]
    fn ut30_mask() {
        let (_, body) = compose("warn", "新设备", 0, "192.168.1.15", "DE:AD:BE:EF:00:01", "Unknown", "", "", "", true);
        assert!(body.contains("*.*.*.15") && body.contains("**:**:**:**:00:01"), "{}", body);
        assert!(!body.contains("DE:AD"));
        let (title, body) = compose("crit", "MAC变更", 0, "192.168.1.9", "AA:BB:CC:11:22:44", "", "打印机", "原 X", "http://100.64.0.10:8088/", false);
        assert_eq!(title, "【严重】MAC变更");
        assert!(body.ends_with("查看详情：http://100.64.0.10:8088/"));
        assert!(body.contains("备注：打印机"));
    }

    #[test]
    fn curl_args_never_use_shell_and_url_is_explicit() {
        let r = render("wecom", "https://h/x?key=1", "", "t", "b");
        let a = curl_args(&r);
        let i = a.iter().position(|x| x == "--url").unwrap();
        assert_eq!(a[i + 1], "https://h/x?key=1");
        assert!(a.contains(&"@-".to_string()));
        assert!(a.contains(&"=https,http".to_string()));
    }

    #[test]
    fn dry_run_masks_url() {
        let p = std::env::temp_dir().join(format!("lanscan_outbox_{}.log", util::rand_hex(4)));
        let r = render("wecom", "https://qyapi.weixin.qq.com/send?key=SECRET1234", "", "t", "b");
        send(&PushMode::DryRun(p.clone()), &r).unwrap();
        let s = std::fs::read_to_string(&p).unwrap();
        assert!(!s.contains("SECRET"), "{}", s);
        assert!(s.contains("****1234"));
    }
}
