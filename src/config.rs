//! `config.conf` (KV format): parsing, validation of form submissions, masked JSON output.

use crate::util::{self, Obj};
use std::collections::BTreeMap;
use std::net::SocketAddr;

pub const CHANNELS: [&str; 7] = ["wecom", "serverchan", "pushplus", "wxpusher", "feishu", "bark", "custom"];
pub const INTERVALS: [u32; 4] = [10, 30, 60, 120];

/// Parse `key=value` lines. `#` starts a comment line; only the first `=` splits.
pub fn parse_kv(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('=').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

pub fn write_kv(pairs: &[(String, String)]) -> String {
    let mut s = String::new();
    for (k, v) in pairs {
        s.push_str(&util::clean_text(k, 200));
        s.push('=');
        s.push_str(&v.replace(['\n', '\r'], " "));
        s.push('\n');
    }
    s
}

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub interval_min: u32,
    pub cidr: String,
    pub gateway_ip: String,
    pub rule_new: bool,
    pub rule_macchg: bool,
    pub rule_offline: bool,
    pub offline_n: u32,
    pub rule_gateway: bool,
    pub dedupe_min: u32,
    pub ignore: Vec<String>,
    pub push_enabled: bool,
    pub push_channel: String,
    pub push_url: String,
    pub push_template: String,
    pub push_mask: bool,
    pub public_base_url: String,
    pub listen: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub trusted_origins: Vec<String>,
    pub behind_https: bool,
    pub tz_offset_min: i32,
    pub chroot_dir: String,
    pub appliance_dir: String,
    pub nmap_path: String,
    // ---- phase 2
    pub down_grace_min: u32,
    pub type_rules: String,
    pub passive_enabled: bool,
    pub passive_iface: String,
    pub health_disk_pct: u32,
    pub health_cpu_pct: u32,
    pub health_services: Vec<String>,
    pub tailscale_path: String,
    // ---- 0.3.3 (F13.1)
    pub scan_detect: bool,
    pub scan_detect_ips: u32,
    // ---- 0.3.5 (F16.1): display language for the whole box
    pub ui_lang: String,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            interval_min: 30,
            cidr: "192.168.1.0/24".into(),
            gateway_ip: "192.168.1.1".into(),
            rule_new: true,
            rule_macchg: true,
            rule_offline: false,
            offline_n: 2,
            rule_gateway: true,
            dedupe_min: 30,
            ignore: vec![],
            push_enabled: false,
            push_channel: "wecom".into(),
            push_url: String::new(),
            push_template: String::new(),
            push_mask: false,
            public_base_url: String::new(),
            listen: vec!["0.0.0.0:8088".into()],
            allowed_hosts: vec![],
            trusted_origins: vec![],
            behind_https: false,
            tz_offset_min: 480,
            chroot_dir: "/data/local/alpine".into(),
            appliance_dir: "/data/local/appliance".into(),
            nmap_path: String::new(),
            down_grace_min: 10,
            type_rules: String::new(),
            passive_enabled: true,
            passive_iface: "eth0".into(),
            health_disk_pct: 85,
            health_cpu_pct: 80,
            health_services: vec!["AdGuardHome".into(), "tailscaled".into(), "dropbear".into(), "chronyd".into()],
            tailscale_path: String::new(),
            scan_detect: true,
            scan_detect_ips: 20,
            ui_lang: "zh-CN".into(),
        }
    }
}

fn b(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes")
}
fn bs(v: bool) -> String {
    if v { "1" } else { "0" }.into()
}
fn list(v: &str) -> Vec<String> {
    v.split([',', '\n', ' ']).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

impl Config {
    /// Load from KV text; unknown keys are ignored, invalid values fall back to defaults.
    pub fn from_kv(text: &str) -> Config {
        let mut c = Config::default();
        let _ = c.apply(&parse_kv(text), true);
        c
    }

    pub fn to_kv(&self) -> String {
        let p = |k: &str, v: String| (k.to_string(), v);
        write_kv(&[
            p("interval_min", self.interval_min.to_string()),
            p("cidr", self.cidr.clone()),
            p("gateway_ip", self.gateway_ip.clone()),
            p("rule_new", bs(self.rule_new)),
            p("rule_macchg", bs(self.rule_macchg)),
            p("rule_offline", bs(self.rule_offline)),
            p("offline_n", self.offline_n.to_string()),
            p("rule_gateway", bs(self.rule_gateway)),
            p("dedupe_min", self.dedupe_min.to_string()),
            p("ignore", self.ignore.join(",")),
            p("push_enabled", bs(self.push_enabled)),
            p("push_channel", self.push_channel.clone()),
            p("push_url", self.push_url.clone()),
            p("push_template", self.push_template.replace('\n', "\\n")),
            p("push_mask", bs(self.push_mask)),
            p("public_base_url", self.public_base_url.clone()),
            p("listen", self.listen.join(",")),
            p("allowed_hosts", self.allowed_hosts.join(",")),
            p("trusted_origins", self.trusted_origins.join(",")),
            p("behind_https", bs(self.behind_https)),
            p("tz_offset_min", self.tz_offset_min.to_string()),
            p("chroot_dir", self.chroot_dir.clone()),
            p("appliance_dir", self.appliance_dir.clone()),
            p("nmap_path", self.nmap_path.clone()),
            p("down_grace_min", self.down_grace_min.to_string()),
            p("type_rules", self.type_rules.clone()),
            p("passive_enabled", bs(self.passive_enabled)),
            p("passive_iface", self.passive_iface.clone()),
            p("health_disk_pct", self.health_disk_pct.to_string()),
            p("health_cpu_pct", self.health_cpu_pct.to_string()),
            p("health_services", self.health_services.join(",")),
            p("tailscale_path", self.tailscale_path.clone()),
            p("scan_detect", bs(self.scan_detect)),
            p("scan_detect_ips", self.scan_detect_ips.to_string()),
            p("ui_lang", self.ui_lang.clone()),
        ])
    }

    /// Apply key/value pairs. With `lenient`, invalid values are skipped; otherwise every
    /// error is collected and nothing is applied (all-or-nothing).
    pub fn apply(&mut self, pairs: &[(String, String)], lenient: bool) -> Result<Vec<String>, BTreeMap<String, String>> {
        let mut n = self.clone();
        let mut errs: BTreeMap<String, String> = BTreeMap::new();
        let mut changed: Vec<String> = vec![];
        for (k, v) in pairs {
            let v = v.trim();
            let mut err = |m: &str| {
                errs.insert(k.clone(), m.to_string());
            };
            match k.as_str() {
                "interval_min" => match v.parse::<u32>() {
                    Ok(x) if INTERVALS.contains(&x) => n.interval_min = x,
                    _ => err(&tr!("cfg.interval")),
                },
                "cidr" => match util::parse_cidr(v) {
                    Ok((net, p)) => n.cidr = format!("{}/{}", net, p),
                    Err(e) => err(&e),
                },
                "gateway_ip" => {
                    if util::is_ipv4(v) {
                        n.gateway_ip = v.into()
                    } else {
                        err(&tr!("cfg.gateway_ip"))
                    }
                }
                "rule_new" => n.rule_new = b(v),
                "rule_macchg" => n.rule_macchg = b(v),
                "rule_offline" => n.rule_offline = b(v),
                "rule_gateway" => n.rule_gateway = b(v),
                "push_enabled" => n.push_enabled = b(v),
                "push_mask" => n.push_mask = b(v),
                "behind_https" => n.behind_https = b(v),
                "offline_n" => match v.parse::<u32>() {
                    Ok(x) if (1..=10).contains(&x) => n.offline_n = x,
                    _ => err(&tr!("cfg.offline_n")),
                },
                "dedupe_min" => match v.parse::<u32>() {
                    Ok(x) if (5..=1440).contains(&x) => n.dedupe_min = x,
                    _ => err(&tr!("cfg.dedupe")),
                },
                "ignore" => {
                    let mut out = vec![];
                    for it in list(v) {
                        if let Some(m) = util::norm_mac(&it) {
                            out.push(m)
                        } else if util::is_ipv4(&it) {
                            out.push(it)
                        } else {
                            err(&tr!("cfg.ignore", util::clean_text(&it, 40)));
                        }
                    }
                    n.ignore = out;
                }
                "push_channel" => {
                    if CHANNELS.contains(&v) {
                        n.push_channel = v.into()
                    } else {
                        err(&tr!("cfg.channel"))
                    }
                }
                "push_url" => {
                    // empty = keep the stored secret unchanged
                    if !v.is_empty() {
                        match validate_url(v) {
                            Ok(()) => n.push_url = v.into(),
                            Err(e) => err(&e),
                        }
                    }
                }
                "push_url_clear" => {
                    if b(v) {
                        n.push_url.clear()
                    }
                }
                "push_template" => {
                    let t = v.replace("\\n", "\n");
                    if t.chars().count() > 2000 {
                        err(&tr!("cfg.template"))
                    } else {
                        n.push_template = t
                    }
                }
                "public_base_url" => {
                    if v.is_empty() {
                        n.public_base_url.clear()
                    } else {
                        match validate_url(v) {
                            Ok(()) => n.public_base_url = v.trim_end_matches('/').into(),
                            Err(e) => err(&e),
                        }
                    }
                }
                "listen" => {
                    let l = list(v);
                    if l.is_empty() || l.iter().any(|a| a.parse::<SocketAddr>().is_err()) {
                        err(&tr!("cfg.listen"))
                    } else {
                        n.listen = l
                    }
                }
                "allowed_hosts" => {
                    let l = list(v);
                    if l.iter().any(|h| h.len() > 253 || !h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))) {
                        err(&tr!("cfg.allowed_hosts"))
                    } else {
                        n.allowed_hosts = l.into_iter().map(|h| h.to_ascii_lowercase()).collect()
                    }
                }
                "trusted_origins" => {
                    let l = list(v);
                    if l.iter().any(|o| !valid_origin(o)) {
                        err(&tr!("cfg.trusted_origins"))
                    } else {
                        n.trusted_origins = l.into_iter().map(|o| o.to_ascii_lowercase()).collect()
                    }
                }
                "tz_offset_min" => match v.parse::<i32>() {
                    Ok(x) if (-720..=840).contains(&x) => n.tz_offset_min = x,
                    _ => err(&tr!("cfg.tz")),
                },
                "chroot_dir" => n.chroot_dir = v.into(),
                "appliance_dir" => n.appliance_dir = v.into(),
                "nmap_path" => n.nmap_path = v.into(),
                "down_grace_min" => match v.parse::<u32>() {
                    Ok(x) if (1..=1440).contains(&x) => n.down_grace_min = x,
                    _ => err(&tr!("cfg.down_grace")),
                },
                "type_rules" => match crate::classify::parse_user_rules(v) {
                    Ok(r) => n.type_rules = r.iter().map(|x| format!("{}:{}={}", match x.field { crate::classify::Field::Vendor => "vendor", crate::classify::Field::Hostname => "hostname", crate::classify::Field::DhcpVc => "dhcp" }, x.key, x.dtype)).collect::<Vec<_>>().join("; "),
                    Err(e) => err(&e),
                },
                "passive_enabled" => n.passive_enabled = b(v),
                "scan_detect" => n.scan_detect = b(v),
                "scan_detect_ips" => match v.parse::<u32>() {
                    Ok(x) if (5..=1000).contains(&x) => n.scan_detect_ips = x,
                    _ => err(&tr!("cfg.scan_detect_ips")),
                },
                "passive_iface" => {
                    if !v.is_empty() && v.len() <= 15 && v.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                        n.passive_iface = v.into()
                    } else {
                        err(&tr!("cfg.iface"))
                    }
                }
                "health_disk_pct" => match v.parse::<u32>() {
                    Ok(x) if (50..=99).contains(&x) => n.health_disk_pct = x,
                    _ => err(&tr!("cfg.disk_pct")),
                },
                "health_cpu_pct" => match v.parse::<u32>() {
                    Ok(x) if (50..=100).contains(&x) => n.health_cpu_pct = x,
                    _ => err(&tr!("cfg.cpu_pct")),
                },
                "health_services" => {
                    let l = list(v);
                    if l.len() > 10 || l.iter().any(|h| h.len() > 32 || !h.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))) {
                        err(&tr!("cfg.services"))
                    } else {
                        n.health_services = l
                    }
                }
                "tailscale_path" => n.tailscale_path = v.into(),
                "ui_lang" => match crate::i18n::Lang::parse(v) {
                    Some(l) => n.ui_lang = l.code().into(),
                    None => err(&tr!("cfg.ui_lang")),
                },
                _ => continue,
            }
            if !errs.contains_key(k) && !changed.contains(k) {
                changed.push(k.clone());
            }
        }
        if !errs.is_empty() && !lenient {
            return Err(errs);
        }
        let changed: Vec<String> = changed.into_iter().filter(|k| field_differs(self, &n, k)).collect();
        *self = n;
        Ok(changed)
    }

    /// JSON for the settings page. Secrets are never returned in clear text.
    pub fn to_json_masked(&self) -> String {
        Obj::new()
            .num("interval_min", self.interval_min)
            .str("cidr", &self.cidr)
            .str("gateway_ip", &self.gateway_ip)
            .bool("rule_new", self.rule_new)
            .bool("rule_macchg", self.rule_macchg)
            .bool("rule_offline", self.rule_offline)
            .num("offline_n", self.offline_n)
            .bool("rule_gateway", self.rule_gateway)
            .num("dedupe_min", self.dedupe_min)
            .raw("ignore", &util::jstr_arr(&self.ignore))
            .bool("push_enabled", self.push_enabled)
            .str("push_channel", &self.push_channel)
            .bool("push_url_set", !self.push_url.is_empty())
            .str("push_url_masked", &util::mask_url(&self.push_url))
            .str("push_template", &self.push_template)
            .bool("push_mask", self.push_mask)
            .str("public_base_url", &self.public_base_url)
            .raw("listen", &util::jstr_arr(&self.listen))
            .raw("allowed_hosts", &util::jstr_arr(&self.allowed_hosts))
            .raw("trusted_origins", &util::jstr_arr(&self.trusted_origins))
            .bool("behind_https", self.behind_https)
            .num("down_grace_min", self.down_grace_min)
            .str("type_rules", &self.type_rules)
            .bool("passive_enabled", self.passive_enabled)
            .str("passive_iface", &self.passive_iface)
            .num("health_disk_pct", self.health_disk_pct)
            .num("health_cpu_pct", self.health_cpu_pct)
            .raw("health_services", &util::jstr_arr(&self.health_services))
            .bool("scan_detect", self.scan_detect)
            .num("scan_detect_ips", self.scan_detect_ips)
            .str("ui_lang", &self.ui_lang)
            .end()
    }
}

fn field_differs(a: &Config, b: &Config, k: &str) -> bool {
    // Compare via serialised KV line for that key (cheap and generic).
    let line = |c: &Config| c.to_kv().lines().find(|l| l.starts_with(&format!("{}=", k))).map(String::from);
    if k == "push_url_clear" {
        return a.push_url != b.push_url;
    }
    line(a) != line(b)
}

/// Webhook / base URL validation: http(s) only, no whitespace or control chars, ≤ 1024 chars.
pub fn validate_url(u: &str) -> Result<(), String> {
    if u.len() > 1024 {
        return Err(tr!("cfg.url_len"));
    }
    if u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(tr!("cfg.url_chars"));
    }
    let lower = u.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return Err(tr!("cfg.url_scheme"));
    };
    if rest.is_empty() || rest.starts_with('/') {
        return Err(tr!("cfg.url_host"));
    }
    Ok(())
}

fn valid_origin(o: &str) -> bool {
    validate_url(o).is_ok() && {
        let rest = o.split_once("://").map(|x| x.1).unwrap_or("");
        !rest.contains('/') && !rest.contains('?') && !rest.contains('#')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn ut06_kv() {
        let t = "# c\n\n a = b=c \nempty=\n=x\nnoeq\nk2=v2";
        let kv = parse_kv(t);
        assert_eq!(kv, pairs(&[("a", "b=c"), ("empty", ""), ("k2", "v2")]));
        let back = parse_kv(&write_kv(&kv));
        assert_eq!(back, kv);
        assert!(parse_kv("").is_empty());
    }

    #[test]
    fn roundtrip() {
        let mut c = Config::default();
        c.ignore = vec!["AA:BB:CC:11:22:33".into(), "192.168.1.5".into()];
        c.push_template = "{\"t\":\"{title}\"}\nline2".into();
        let c2 = Config::from_kv(&c.to_kv());
        assert_eq!(c, c2);
    }

    #[test]
    fn ut44_reject_all_or_nothing() {
        let mut c = Config::default();
        let r = c.apply(&pairs(&[("interval_min", "60"), ("cidr", "8.8.8.0/24"), ("push_url", "-o /tmp/x http://a")]), false);
        let e = r.unwrap_err();
        assert!(e.contains_key("cidr") && e.contains_key("push_url"));
        assert_eq!(c.interval_min, 30, "nothing applied on error");
        assert!(c.apply(&pairs(&[("interval_min", "45")]), false).is_err());
        assert!(c.apply(&pairs(&[("ignore", "zz,192.168.1.5")]), false).is_err());
        assert!(c.apply(&pairs(&[("listen", "0.0.0.0")]), false).is_err());
        assert!(c.apply(&pairs(&[("trusted_origins", "https://a.b/path")]), false).is_err());
    }

    #[test]
    fn ut45_secret_empty_keeps() {
        let mut c = Config::default();
        c.apply(&pairs(&[("push_url", "https://qyapi.weixin.qq.com/send?key=abcd1234")]), false).unwrap();
        let ch = c.apply(&pairs(&[("push_url", ""), ("interval_min", "60")]), false).unwrap();
        assert_eq!(c.push_url, "https://qyapi.weixin.qq.com/send?key=abcd1234");
        assert_eq!(ch, vec!["interval_min".to_string()]);
        let j = c.to_json_masked();
        assert!(!j.contains("abcd1234"), "{}", j);
        assert!(j.contains("****1234"));
    }

    #[test]
    fn ut31_url() {
        for bad in ["-o /tmp/x http://a", "file:///etc/passwd", "http://a b", "https://a\nb", "ftp://x", "https://", &format!("https://a/{}", "x".repeat(1020))] {
            assert!(validate_url(bad).is_err(), "{}", bad);
        }
        assert!(validate_url("https://api.day.app/key").is_ok());
    }

    #[test]
    fn normalises() {
        let mut c = Config::default();
        c.apply(&pairs(&[("cidr", "192.168.1.77/24"), ("ignore", "aa-bb-cc-11-22-33 192.168.1.5"), ("allowed_hosts", "LanScan.Home")]), false).unwrap();
        assert_eq!(c.cidr, "192.168.1.0/24");
        assert_eq!(c.ignore, vec!["AA:BB:CC:11:22:33", "192.168.1.5"]);
        assert_eq!(c.allowed_hosts, vec!["lanscan.home"]);
    }
}
