//! 0.3.5 (M16): display languages.
//!
//! Texts live in `assets/i18n/<lang>.json` (one flat object `{"key": "text"}`) and are compiled in.
//! `zh-CN` is the reference language: a key missing in another language falls back to `zh-CN`,
//! and a key missing everywhere shows the key itself (a test keeps both files in step).
//!
//! Placeholders are `{0}`, `{1}`… so a translation may reorder them.
//!
//! There is one machine-wide language (`ui_lang`, D25), kept here as a global. Texts that are
//! generated once and kept for a while (passive listener state, read-only reason…) are stored as
//! *deferred* messages — a key plus arguments — and rendered when shown, so they follow a later
//! language switch. Alert details are rendered when the alert is created (D27).
//!
//! Records on disk keep their fixed Chinese names (alert types, audit actions, change values);
//! [`alert_type`], [`audit_action`] and [`change_value`] translate them for display.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Zh,
    En,
}

/// Languages on the 🌐 switch: (code, name in that language).
pub const LANG_NAMES: [(&str, &str); 2] = [("zh-CN", "中文"), ("en", "English")];

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::Zh => "zh-CN",
            Lang::En => "en",
        }
    }
    pub fn parse(s: &str) -> Option<Lang> {
        match s.trim() {
            "zh-CN" | "zh" | "zh-cn" => Some(Lang::Zh),
            "en" | "en-US" | "en-us" => Some(Lang::En),
            _ => None,
        }
    }
    fn idx(self) -> usize {
        match self {
            Lang::Zh => 0,
            Lang::En => 1,
        }
    }
}

static CUR: AtomicU8 = AtomicU8::new(0);

/// Set the machine-wide language (from `ui_lang`).
pub fn set(l: Lang) {
    CUR.store(l.idx() as u8, Ordering::SeqCst);
}

pub fn cur() -> Lang {
    if CUR.load(Ordering::SeqCst) == 1 {
        Lang::En
    } else {
        Lang::Zh
    }
}

const SRC: [&str; 2] = [include_str!("../assets/i18n/zh-CN.json"), include_str!("../assets/i18n/en.json")];

fn table(l: Lang) -> &'static HashMap<String, String> {
    static T: [OnceLock<HashMap<String, String>>; 2] = [OnceLock::new(), OnceLock::new()];
    T[l.idx()].get_or_init(|| parse_flat_json(SRC[l.idx()]).unwrap_or_else(|e| panic!("assets/i18n/{}.json: {}", l.code(), e)))
}

/// Text of `key` in language `l` (falls back to zh-CN, then to the key).
pub fn tl(l: Lang, key: &str) -> String {
    table(l).get(key).or_else(|| table(Lang::Zh).get(key)).cloned().unwrap_or_else(|| key.to_string())
}

/// Text of `key` in the current language.
pub fn t(key: &str) -> String {
    tl(cur(), key)
}

/// Replace `{0}`, `{1}`… with the arguments.
pub fn fill(s: &str, args: &[String]) -> String {
    if args.is_empty() || !s.contains('{') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 16);
    let mut rest = s;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('}') {
            Some(j) if j > 0 && after[..j].bytes().all(|b| b.is_ascii_digit()) => {
                let n: usize = after[..j].parse().unwrap_or(usize::MAX);
                match args.get(n) {
                    Some(a) => out.push_str(a),
                    None => out.push_str(&rest[i..i + j + 2]),
                }
                rest = &after[j + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn tfl(l: Lang, key: &str, args: &[&dyn Display]) -> String {
    let a: Vec<String> = args.iter().map(|x| render_in(l, &x.to_string())).collect();
    fill(&tl(l, key), &a)
}

/// `tr!("key", a, b)` — text of `key` in the current language with `{0}`, `{1}` filled in.
#[macro_export]
macro_rules! tr {
    ($k:expr) => { $crate::i18n::t($k) };
    ($k:expr, $($a:expr),+ $(,)?) => { $crate::i18n::tfl($crate::i18n::cur(), $k, &[$(&$a as &dyn std::fmt::Display),+]) };
}

// ------------------------------------------------------------------ deferred messages

// Private-use characters (not control characters, so `util::clean_text` keeps them).
const M_START: char = '\u{E001}';
const M_SEP: char = '\u{E002}';
const M_END: char = '\u{E003}';

/// A message rendered later, in the language current at that time. Arguments may be deferred
/// messages themselves.
pub fn m(key: &str, args: &[&dyn Display]) -> String {
    let mut s = String::new();
    s.push(M_START);
    s.push_str(key);
    for a in args {
        s.push(M_SEP);
        s.push_str(&a.to_string());
    }
    s.push(M_END);
    s
}

/// `msg!("key", a, b)` — a deferred message (see [`m`]).
#[macro_export]
macro_rules! msg {
    ($k:expr) => { $crate::i18n::m($k, &[]) };
    ($k:expr, $($a:expr),+ $(,)?) => { $crate::i18n::m($k, &[$(&$a as &dyn std::fmt::Display),+]) };
}

/// Render every deferred message inside `s` in the current language; other text is kept.
pub fn render(s: &str) -> String {
    render_in(cur(), s)
}

pub fn render_in(l: Lang, s: &str) -> String {
    if !s.contains(M_START) {
        return s.to_string();
    }
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != M_START {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        // find the matching end, splitting on separators at depth 1
        let mut depth = 0;
        let mut parts: Vec<String> = vec![String::new()];
        let mut j = i;
        while j < chars.len() {
            let c = chars[j];
            if c == M_START {
                depth += 1;
                if depth > 1 {
                    parts.last_mut().unwrap().push(c);
                }
            } else if c == M_END {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                parts.last_mut().unwrap().push(c);
            } else if c == M_SEP && depth == 1 {
                parts.push(String::new());
            } else {
                parts.last_mut().unwrap().push(c);
            }
            j += 1;
        }
        let key = parts.remove(0);
        let args: Vec<String> = parts.iter().map(|a| render_in(l, a)).collect();
        out.push_str(&fill(&tl(l, &key), &args));
        i = j + 1;
    }
    out
}

// ------------------------------------------------------------------ fixed names stored on disk (D27)

/// Alert types as stored in `alerts_*.log` → key suffix.
const ALERT_TYPES: &[(&str, &str)] = &[
    ("新设备", "new"),
    ("内网扫描", "scan"),
    ("MAC变更", "macchg"),
    ("网关MAC变更", "gateway"),
    ("离线", "offline"),
    ("IP变化", "ipchg"),
    ("重点设备掉线", "down"),
    ("已恢复", "recon"),
    ("IP冲突", "conflict"),
    ("MAC来回切换", "flip"),
    ("ARP报文不一致", "mismatch"),
    ("网段外IP", "bogon"),
    ("归档设备重新出现", "unarch"),
    ("疑似暴力破解", "brute"),
    ("关键服务异常", "svc_bad"),
    ("关键服务恢复", "svc_ok"),
    ("服务反复重启", "svc_flap"),
    ("磁盘使用率高", "disk_high"),
    ("磁盘使用率恢复", "disk_ok"),
    ("看门狗未运行", "wd_down"),
    ("救援开关已打开", "force_android"),
    ("安全模式", "safe_mode"),
    ("防火墙链缺失", "fw_chain"),
    ("改造状态恢复", "appl_ok"),
    ("时间未同步", "time_bad"),
    ("时间已同步", "time_ok"),
    ("CPU 持续过高", "cpu_high"),
    ("非预期重启", "boot_unexpected"),
    ("程序被重新拉起", "boot_respawn"),
    ("设备重启", "boot_reboot"),
];

/// Audit actions as stored in `audit_*.log` → key suffix.
const AUDIT_ACTIONS: &[(&str, &str)] = &[
    ("登录成功", "login_ok"),
    ("登录失败", "login_fail"),
    ("登录锁定", "login_lock"),
    ("退出登录", "logout"),
    ("修改密码", "password"),
    ("修改配置", "config"),
    ("设备移出基线", "bl_remove"),
    ("设备加入基线", "bl_add"),
    ("重置基线", "bl_reset"),
    ("并入基线外设备", "bl_merge"),
    ("告警处置", "alert_action"),
    ("导出告警", "alert_export"),
    ("清除告警", "alert_clear"),
    ("修改设备档案", "device_edit"),
    ("归档设备", "archive"),
    ("取消归档", "unarchive"),
    ("删除设备", "device_delete"),
    ("切换语言", "lang"),
];

/// Values written into `changes_*.log` → key suffix.
const CHANGE_VALUES: &[(&str, &str)] = &[("是", "yes"), ("否", "no"), ("手动", "manual"), ("自动", "auto"), ("未知", "unknown")];

fn lookup(l: Lang, tab: &[(&str, &str)], prefix: &str, stored: &str) -> String {
    match tab.iter().find(|(z, _)| *z == stored) {
        Some((_, code)) => tl(l, &format!("{}{}", prefix, code)),
        None => stored.to_string(),
    }
}

/// Display name of a stored alert type.
pub fn alert_type(stored: &str) -> String {
    alert_type_in(cur(), stored)
}

pub fn alert_type_in(l: Lang, stored: &str) -> String {
    lookup(l, ALERT_TYPES, "atype.", stored)
}

/// Language-independent code of a stored alert type (`offline`, `scan`…); "" when unknown.
pub fn alert_type_code(stored: &str) -> &'static str {
    ALERT_TYPES.iter().find(|(z, _)| *z == stored).map(|x| x.1).unwrap_or("")
}

/// Display name of a stored audit action.
pub fn audit_action(stored: &str) -> String {
    lookup(cur(), AUDIT_ACTIONS, "audit.", stored)
}

/// Display text of a stored change value (yes / no / manual / auto); other values are kept.
pub fn change_value(stored: &str) -> String {
    change_value_in(cur(), stored)
}

pub fn change_value_in(l: Lang, stored: &str) -> String {
    lookup(l, CHANGE_VALUES, "chval.", stored)
}

/// Display name of a device type code (phone, pc…); unknown codes show "unknown".
pub fn type_name(code: &str) -> String {
    let k = format!("dtype.{}", code);
    if table(Lang::Zh).contains_key(&k) {
        t(&k)
    } else {
        t("dtype.unknown")
    }
}

/// Display name of a device field code (name, owner, baseline…).
pub fn field_name(code: &str) -> String {
    let k = format!("field.{}", code);
    if table(Lang::Zh).contains_key(&k) {
        t(&k)
    } else {
        code.to_string()
    }
}

// ------------------------------------------------------------------ pages and the browser

/// Replace every `{{t:key}}` in a page template. Values are inserted as they are (the language
/// files are part of the program and may contain simple markup such as `<b>`).
pub fn render_tpl(tpl: &str, l: Lang) -> String {
    let mut out = String::with_capacity(tpl.len() + tpl.len() / 4);
    let mut rest = tpl;
    while let Some(i) = rest.find("{{t:") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 4..];
        match after.find("}}") {
            Some(j) => {
                out.push_str(&tl(l, &after[..j]));
                rest = &after[j + 2..];
            }
            None => {
                out.push_str(&rest[i..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// `/static/i18n.js?lang=…`: the texts for app.js as `window.I18N`, zh-CN filled in for missing keys.
pub fn js(l: Lang) -> &'static str {
    static J: [OnceLock<String>; 2] = [OnceLock::new(), OnceLock::new()];
    J[l.idx()].get_or_init(|| {
        let mut keys: Vec<&String> = table(Lang::Zh).keys().collect();
        keys.sort();
        let mut s = String::from("'use strict';\nwindow.I18N={");
        for (n, k) in keys.iter().enumerate() {
            if n > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{}\":\"{}\"", crate::util::json_escape(k), crate::util::json_escape(&tl(l, k))));
        }
        s.push_str(&format!("}};\nwindow.LANG=\"{}\";\n", l.code()));
        s
    })
}

// ------------------------------------------------------------------ a small parser for the flat language files

/// Parse `{"key": "text", …}` — string values only, standard JSON escapes.
pub fn parse_flat_json(s: &str) -> Result<HashMap<String, String>, String> {
    let c: Vec<char> = s.trim_start_matches('\u{feff}').chars().collect();
    let mut i = 0;
    let ws = |i: &mut usize| {
        while *i < c.len() && c[*i].is_whitespace() {
            *i += 1;
        }
    };
    let string = |i: &mut usize| -> Result<String, String> {
        if c.get(*i) != Some(&'"') {
            return Err(format!("expected a string at char {}", i));
        }
        *i += 1;
        let mut o = String::new();
        loop {
            let ch = *c.get(*i).ok_or("unterminated string")?;
            *i += 1;
            match ch {
                '"' => return Ok(o),
                '\\' => {
                    let e = *c.get(*i).ok_or("bad escape")?;
                    *i += 1;
                    match e {
                        '"' => o.push('"'),
                        '\\' => o.push('\\'),
                        '/' => o.push('/'),
                        'n' => o.push('\n'),
                        't' => o.push('\t'),
                        'r' => o.push('\r'),
                        'b' => o.push('\u{8}'),
                        'f' => o.push('\u{c}'),
                        'u' => {
                            let hex = |i: &mut usize| -> Result<u32, String> {
                                let h: String = c.get(*i..*i + 4).ok_or("bad \\u")?.iter().collect();
                                *i += 4;
                                u32::from_str_radix(&h, 16).map_err(|_| "bad \\u".to_string())
                            };
                            let mut cp = hex(i)?;
                            if (0xD800..0xDC00).contains(&cp) && c.get(*i) == Some(&'\\') && c.get(*i + 1) == Some(&'u') {
                                *i += 2;
                                let lo = hex(i)?;
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo.wrapping_sub(0xDC00) & 0x3FF);
                            }
                            o.push(char::from_u32(cp).ok_or("bad \\u")?);
                        }
                        _ => return Err(format!("bad escape \\{}", e)),
                    }
                }
                _ => o.push(ch),
            }
        }
    };
    let mut m = HashMap::new();
    ws(&mut i);
    if c.get(i) != Some(&'{') {
        return Err("expected {".into());
    }
    i += 1;
    ws(&mut i);
    if c.get(i) == Some(&'}') {
        return Ok(m);
    }
    loop {
        ws(&mut i);
        let k = string(&mut i)?;
        ws(&mut i);
        if c.get(i) != Some(&':') {
            return Err(format!("expected : after \"{}\"", k));
        }
        i += 1;
        ws(&mut i);
        let v = string(&mut i)?;
        if m.insert(k.clone(), v).is_some() {
            return Err(format!("duplicate key \"{}\"", k));
        }
        ws(&mut i);
        match c.get(i) {
            Some(',') => i += 1,
            Some('}') => return Ok(m),
            _ => return Err(format!("expected , or }} after \"{}\"", k)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn placeholders(s: &str) -> BTreeSet<String> {
        let mut v = BTreeSet::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'{' {
                let mut j = i + 1;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 && j < b.len() && b[j] == b'}' {
                    v.insert(s[i..=j].to_string());
                }
            }
            i += 1;
        }
        v
    }

    #[test]
    fn v035_json_parser() {
        let m = parse_flat_json("\u{feff}{ \"a\" : \"x\\\"y\\n\\u00e9\\ud83d\\ude00\", \"b\":\"\" }").unwrap();
        assert_eq!(m["a"], "x\"y\né😀");
        assert_eq!(m["b"], "");
        assert!(parse_flat_json("{\"a\":\"1\",\"a\":\"2\"}").is_err());
        assert!(parse_flat_json("{\"a\":1}").is_err());
        assert!(parse_flat_json("{}").unwrap().is_empty());
    }

    /// V35-11: both language files have the same keys and the same placeholders per key.
    #[test]
    fn v035_lang_files_match() {
        let zh = table(Lang::Zh);
        let en = table(Lang::En);
        let zk: BTreeSet<&String> = zh.keys().collect();
        let ek: BTreeSet<&String> = en.keys().collect();
        assert!(zk == ek, "only zh-CN: {:?}\nonly en: {:?}", zk.difference(&ek).collect::<Vec<_>>(), ek.difference(&zk).collect::<Vec<_>>());
        for k in zk {
            assert_eq!(placeholders(&zh[k]), placeholders(&en[k]), "placeholders differ: {}", k);
            assert!(!en[k].is_empty() || zh[k].is_empty(), "empty English text: {}", k);
            assert!(!en[k].chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)), "Chinese left in en.json: {}", k);
        }
    }

    /// V35-11: every key used by the pages, app.js and the Rust code exists, and the pages and
    /// app.js contain no Chinese text of their own.
    #[test]
    fn v035_keys_used_exist() {
        let zh = table(Lang::Zh);
        let mut missing = vec![];
        let mut check = |src: &str, open: &str, close: char, name: &str| {
            let mut rest = src;
            while let Some(i) = rest.find(open) {
                // `t('` must be the function itself, not the end of `post('` or `split('`
                let word = rest[..i].chars().next_back().map(|c| c.is_alphanumeric() || "_.$:".contains(c)).unwrap_or(false);
                let after = &rest[i + open.len()..];
                let end = after.find(close).unwrap_or(0);
                let k = &after[..end];
                if !word && !k.is_empty() && !k.ends_with('.') && !k.contains(['$', ' ', '+']) && !zh.contains_key(k) {
                    missing.push(format!("{}: {}", name, k));
                }
                rest = &after[end..];
            }
        };
        for (name, src) in [
            ("index.html", include_str!("../assets/index.html")),
            ("settings.html", include_str!("../assets/settings.html")),
            ("health.html", include_str!("../assets/health.html")),
            ("login.html", include_str!("../assets/login.html")),
        ] {
            check(src, "{{t:", '}', name);
            let cn: Vec<char> = src.chars().filter(|c| ('\u{4e00}'..='\u{9fff}').contains(c)).collect();
            assert!(cn.is_empty(), "{} still has Chinese text: {}", name, cn.iter().take(40).collect::<String>());
        }
        let js_src = include_str!("../assets/app.js");
        check(js_src, "t('", '\'', "app.js");
        // comments may stay Chinese; strings may not
        for (n, line) in js_src.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            let code = if code.trim_start().starts_with("/*") || code.trim_start().starts_with('*') { "" } else { code };
            assert!(!code.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)), "app.js line {} has Chinese text: {}", n + 1, line.trim());
        }
        for (name, src) in [
            ("web.rs", include_str!("web.rs")),
            ("app.rs", include_str!("app.rs")),
            ("alertq.rs", include_str!("alertq.rs")),
            ("push.rs", include_str!("push.rs")),
            ("rules.rs", include_str!("rules.rs")),
            ("config.rs", include_str!("config.rs")),
            ("classify.rs", include_str!("classify.rs")),
            ("auth.rs", include_str!("auth.rs")),
            ("health.rs", include_str!("health.rs")),
            ("main.rs", include_str!("main.rs")),
            ("passive.rs", include_str!("passive.rs")),
            ("runtime.rs", include_str!("runtime.rs")),
            ("scan.rs", include_str!("scan.rs")),
            ("util.rs", include_str!("util.rs")),
            ("profile.rs", include_str!("profile.rs")),
        ] {
            check(src, "tr!(\"", '"', name);
            check(src, "msg!(\"", '"', name);
            check(src, "i18n::t(\"", '"', name);
        }
        for (_, code) in ALERT_TYPES {
            assert!(zh.contains_key(&format!("atype.{}", code)), "atype.{}", code);
        }
        for (_, code) in AUDIT_ACTIONS {
            assert!(zh.contains_key(&format!("audit.{}", code)), "audit.{}", code);
        }
        for (_, code) in CHANGE_VALUES {
            assert!(zh.contains_key(&format!("chval.{}", code)), "chval.{}", code);
        }
        assert!(missing.is_empty(), "keys missing from zh-CN.json:\n{}", missing.join("\n"));
    }

    #[test]
    fn v035_fill_and_deferred() {
        assert_eq!(fill("{1} / {0} {2} {x}", &["a".into(), "b".into()]), "b / a {2} {x}");
        let inner = m("t.inner", &[&"eth0"]);
        let outer = m("t.outer", &[&inner, &5]);
        let s = format!("x {} y", outer);
        // unknown keys show the key with the arguments appended nowhere — the structure is still parsed
        assert_eq!(render_in(Lang::Zh, &s), "x t.outer y");
        assert_eq!(render_in(Lang::En, "plain"), "plain");
        assert_eq!(tl(Lang::En, "no.such.key"), "no.such.key");
        // stored names (explicit language: the global one is shared by parallel tests)
        assert_eq!(alert_type_in(Lang::En, "新设备"), "New device");
        assert_eq!(alert_type_in(Lang::En, "whatever"), "whatever");
        assert_eq!(change_value_in(Lang::En, "是"), "yes");
        assert_eq!(alert_type_in(Lang::Zh, "新设备"), "新设备");
        assert_eq!(render_tpl("<a>{{t:atype.new}}</a>{{t:", Lang::Zh), "<a>新设备</a>{{t:");
    }
}
