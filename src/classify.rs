//! Automatic device-type recognition (F2.16): ordered "field contains keyword → type" rules.
//! Pure string matching — rules never execute anything. User rules take precedence.

#[derive(Default, Debug, Clone)]
pub struct Input<'a> {
    pub vendor: &'a str,
    pub hostname: &'a str,
    pub dhcp_vc: &'a str,
    pub random_mac: bool,
    pub is_gateway: bool,
    pub is_self: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Guess {
    pub dtype: &'static str,
    /// high / mid / low
    pub confidence: &'static str,
    pub reason: String,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Field {
    Vendor,
    Hostname,
    DhcpVc,
}

impl Field {
    fn name(self) -> String {
        match self {
            Field::Vendor => tr!("field.vendor"),
            Field::Hostname => tr!("field.hostname"),
            Field::DhcpVc => tr!("dr.dhcp_vc"),
        }
    }
    fn parse(s: &str) -> Option<Field> {
        match s.trim() {
            "vendor" | "厂商" => Some(Field::Vendor),
            "hostname" | "主机名" => Some(Field::Hostname),
            "dhcp" | "dhcp_vc" => Some(Field::DhcpVc),
            _ => None,
        }
    }
}

struct Rule {
    field: Field,
    keys: &'static [&'static str],
    dtype: &'static str,
    conf: &'static str,
}

/// Built-in rules, first match wins. Vendors that make both phones and routers
/// (Huawei, Xiaomi, TP-Link, …) are deliberately absent from the vendor rules.
const RULES: &[Rule] = &[
    // host names are the most specific signal
    Rule { field: Field::Hostname, keys: &["ipad", "matepad", "galaxy-tab", "xiaomi-pad", "redmi-pad"], dtype: "tablet", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["iphone", "android", "redmi", "huawei-p", "huawei-mate", "honor-", "oppo", "vivo", "oneplus", "galaxy", "pixel", "xiaomi-1", "mi-1"], dtype: "phone", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["macbook", "imac", "desktop-", "laptop", "-pc", "thinkpad", "surface"], dtype: "pc", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["appletv", "apple-tv", "mitv", "-tv", "tv-", "bravia", "tcl", "hisense"], dtype: "tv", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["homepod", "xiaoai", "echo-", "sonos", "tmall-genie"], dtype: "speaker", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["printer", "brw", "epson", "canon"], dtype: "printer", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["synology", "diskstation", "qnap", "nas"], dtype: "nas", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["camera", "ipc", "ezviz", "imou"], dtype: "camera", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["playstation", "ps5", "ps4", "xbox", "switch-console", "nintendo"], dtype: "console", conf: "mid" },
    Rule { field: Field::Hostname, keys: &["esp32", "esp8266", "espressif", "tasmota", "shelly"], dtype: "iot", conf: "mid" },
    // DHCP option 60 vendor class
    Rule { field: Field::DhcpVc, keys: &["android-dhcp"], dtype: "phone", conf: "mid" },
    Rule { field: Field::DhcpVc, keys: &["msft"], dtype: "pc", conf: "mid" },
    // vendors that only make one kind of device
    Rule { field: Field::Vendor, keys: &["hikvision", "dahua", "ezviz", "imou", "uniview", "reolink", "axis communications"], dtype: "camera", conf: "mid" },
    Rule { field: Field::Vendor, keys: &["synology", "qnap", "ugreen", "western digital", "terramaster"], dtype: "nas", conf: "mid" },
    Rule { field: Field::Vendor, keys: &["espressif", "tuya", "shenzhen bilian", "hi-flying"], dtype: "iot", conf: "mid" },
    Rule { field: Field::Vendor, keys: &["yeelight", "aqara", "lumi united", "philips lighting", "signify"], dtype: "smarthome", conf: "mid" },
    Rule { field: Field::Vendor, keys: &["sony interactive", "nintendo"], dtype: "console", conf: "mid" },
    Rule { field: Field::Vendor, keys: &["brother", "seiko epson", "canon", "lexmark", "kyocera"], dtype: "printer", conf: "mid" },
    Rule { field: Field::Vendor, keys: &["sonos", "bose"], dtype: "speaker", conf: "mid" },
    Rule { field: Field::Vendor, keys: &["ubiquiti", "ruckus", "aruba"], dtype: "ap", conf: "low" },
    Rule { field: Field::Vendor, keys: &["intel corporate", "liteon", "azurewave", "hon hai", "foxconn"], dtype: "pc", conf: "low" },
];

#[derive(Debug, Clone, PartialEq)]
pub struct UserRule {
    pub field: Field,
    pub key: String,
    pub dtype: String,
}

/// Parse user rules: one per line or separated by `;`, each `field:keyword=type`,
/// e.g. `vendor:Hikvision=camera; hostname:kid-=tablet`.
pub fn parse_user_rules(s: &str) -> Result<Vec<UserRule>, String> {
    let mut v = vec![];
    for part in s.split([';', '\n']).map(str::trim).filter(|p| !p.is_empty()) {
        let (lhs, t) = part.rsplit_once('=').ok_or_else(|| tr!("cls.no_type", crate::util::clean_text(part, 40)))?;
        let (f, k) = lhs.split_once(':').ok_or_else(|| tr!("cls.no_field", crate::util::clean_text(part, 40)))?;
        let field = Field::parse(f).ok_or_else(|| tr!("cls.bad_field", crate::util::clean_text(f, 20)))?;
        let key = k.trim().to_lowercase();
        if key.is_empty() || key.chars().count() > 40 {
            return Err(tr!("cls.key_len"));
        }
        let t = t.trim();
        if !crate::profile::valid_type(t) {
            return Err(tr!("cls.bad_type", crate::util::clean_text(t, 20)));
        }
        v.push(UserRule { field, key, dtype: t.to_string() });
    }
    if v.len() > 100 {
        return Err(tr!("cls.too_many"));
    }
    Ok(v)
}

fn field_val<'a>(i: &Input<'a>, f: Field) -> &'a str {
    match f {
        Field::Vendor => i.vendor,
        Field::Hostname => i.hostname,
        Field::DhcpVc => i.dhcp_vc,
    }
}

fn static_type(t: &str) -> &'static str {
    crate::profile::TYPES.iter().find(|(c, _)| *c == t).map(|x| x.0).unwrap_or("other")
}

pub fn classify(i: &Input, user: &[UserRule]) -> Option<Guess> {
    if i.is_self {
        return Some(Guess { dtype: "stb", confidence: "high", reason: tr!("cls.self") });
    }
    if i.is_gateway {
        return Some(Guess { dtype: "router", confidence: "high", reason: tr!("cls.gateway") });
    }
    for r in user {
        let v = field_val(i, r.field).to_lowercase();
        if !v.is_empty() && v.contains(&r.key) {
            return Some(Guess { dtype: static_type(&r.dtype), confidence: "high", reason: tr!("cls.user_rule", r.field.name(), r.key) });
        }
    }
    for r in RULES {
        let v = field_val(i, r.field).to_lowercase();
        if v.is_empty() {
            continue;
        }
        if let Some(k) = r.keys.iter().find(|k| v.contains(*k)) {
            return Some(Guess { dtype: r.dtype, confidence: r.conf, reason: tr!("cls.contains", r.field.name(), k) });
        }
    }
    if i.random_mac {
        return Some(Guess { dtype: "phone", confidence: "low", reason: tr!("cls.random") });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(vendor: &str, host: &str) -> Option<&'static str> {
        classify(&Input { vendor, hostname: host, ..Default::default() }, &[]).map(|x| x.dtype)
    }

    #[test]
    fn builtin_rules() {
        assert_eq!(g("Hangzhou Hikvision Digital Technology", ""), Some("camera"));
        assert_eq!(g("Synology Incorporated", ""), Some("nas"));
        assert_eq!(g("Espressif Inc.", ""), Some("iot"));
        assert_eq!(g("Huawei Technologies", ""), None, "ambiguous vendor is not guessed");
        assert_eq!(g("Huawei Technologies", "HUAWEI-P40"), Some("phone"), "host name decides");
        assert_eq!(g("Apple", "Johns-iPad"), Some("tablet"));
        assert_eq!(g("Apple", "Johns-iPhone"), Some("phone"));
        assert_eq!(g("Intel Corporate", ""), Some("pc"));
        assert_eq!(g("TP-Link Technologies", ""), None);
        assert_eq!(g("Unknown", ""), None);
        // scan_sample.txt vendors
        assert_eq!(g("TP-Link Technologies", "").or(Some("-")), Some("-"));
    }

    #[test]
    fn special_inputs() {
        let gw = classify(&Input { vendor: "TP-Link Technologies", is_gateway: true, ..Default::default() }, &[]).unwrap();
        assert_eq!((gw.dtype, gw.confidence), ("router", "high"));
        let me = classify(&Input { is_self: true, ..Default::default() }, &[]).unwrap();
        assert_eq!(me.dtype, "stb");
        let r = classify(&Input { random_mac: true, ..Default::default() }, &[]).unwrap();
        assert_eq!((r.dtype, r.confidence), ("phone", "low"));
        let vc = classify(&Input { dhcp_vc: "android-dhcp-11", ..Default::default() }, &[]).unwrap();
        assert_eq!(vc.dtype, "phone");
    }

    #[test]
    fn user_rules_win() {
        let u = parse_user_rules("vendor:Intel=nas; hostname:kid-=tablet").unwrap();
        assert_eq!(u.len(), 2);
        let x = classify(&Input { vendor: "Intel Corporate", ..Default::default() }, &u).unwrap();
        assert_eq!(x.dtype, "nas");
        assert!(x.reason.contains("自定义"));
        assert!(parse_user_rules("vendor:x=spaceship").is_err());
        assert!(parse_user_rules("color:x=pc").is_err());
        assert!(parse_user_rules("vendor x").is_err());
        assert!(parse_user_rules("").unwrap().is_empty());
    }
}
