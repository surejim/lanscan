//! 0.3.2 (M12): alert filtering and CSV export over every alert kept on disk (6 months).

use crate::store::Alert;
use crate::util;

pub const EXPORT_MAX: usize = 10_000;
pub const ACK_MAX: usize = 10_000;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Filter {
    /// crit / warn / info; empty = all
    pub levels: Vec<String>,
    /// "open" | "done" | "" (all)
    pub status: String,
    /// exact alert type; empty = all
    pub typ: String,
    /// lower-case keyword
    pub q: String,
    pub from: Option<i64>,
    pub to: Option<i64>,
}

/// Level name in the current language.
pub fn level_name(l: &str) -> String {
    match l {
        "crit" | "warn" | "info" => tr!(&format!("lv.{}", l)),
        x => x.to_string(),
    }
}

/// Status name in the current language.
pub fn status_name(s: &str) -> String {
    match s {
        "open" => tr!("astatus.open"),
        "ack" => tr!("astatus.done"),
        "recovered" => tr!("astatus.recovered"),
        x => x.to_string(),
    }
}

/// Hex digits only, lower-case: "00:00:5e" / "00-00-5e" / "00005e" → "00005e".
fn hex_only(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_lowercase()
}

impl Filter {
    /// Parse request parameters; unknown values are rejected (400) rather than ignored.
    pub fn parse(get: &dyn Fn(&str) -> Option<String>) -> Result<Filter, String> {
        let mut f = Filter::default();
        if let Some(v) = get("level") {
            for l in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                if !matches!(l, "crit" | "warn" | "info") {
                    return Err(tr!("aq.bad_level", util::clean_text(l, 20)));
                }
                if !f.levels.iter().any(|x| x == l) {
                    f.levels.push(l.to_string());
                }
            }
            if f.levels.len() == 3 {
                f.levels.clear(); // all three = no level filter
            }
        }
        if let Some(v) = get("status") {
            match v.as_str() {
                "" | "all" => {}
                "open" | "done" => f.status = v,
                _ => return Err(tr!("aq.bad_status")),
            }
        }
        f.typ = util::clean_text(&get("type").unwrap_or_default(), 32);
        f.q = util::clean_text(&get("q").unwrap_or_default(), 64).trim().to_lowercase();
        let ms = |k: &str| -> Result<Option<i64>, String> {
            match get(k) {
                None => Ok(None),
                Some(v) if v.is_empty() => Ok(None),
                Some(v) => v.parse::<i64>().map(Some).map_err(|_| tr!("aq.bad_time", k)),
            }
        };
        f.from = ms("from")?;
        f.to = ms("to")?;
        if let (Some(a), Some(b)) = (f.from, f.to) {
            if a > b {
                return Err(tr!("al.start_after_end"));
            }
        }
        Ok(f)
    }

    pub fn matches(&self, a: &Alert, name: &str) -> bool {
        if !self.levels.is_empty() && !self.levels.iter().any(|l| *l == a.level) {
            return false;
        }
        match self.status.as_str() {
            "open" if a.status != "open" => return false,
            "done" if a.status == "open" => return false,
            _ => {}
        }
        if !self.typ.is_empty() && a.typ != self.typ {
            return false;
        }
        if self.from.map(|f| a.t < f).unwrap_or(false) || self.to.map(|t| a.t > t).unwrap_or(false) {
            return false;
        }
        if !self.q.is_empty() {
            let q = &self.q;
            let text_hit = [a.mac.as_str(), a.ip.as_str(), name, a.vendor.as_str(), a.extra.as_str(), a.typ.as_str(), &crate::i18n::alert_type(&a.typ)].iter().any(|x| x.to_lowercase().contains(q.as_str()));
            // a MAC typed with or without separators: compare hex digits only
            let hq = hex_only(q);
            let mac_hit = hq.len() >= 2 && hq.len() * 2 >= q.chars().filter(|c| !c.is_whitespace()).count() && hex_only(&a.mac).contains(&hq);
            if !text_hit && !mac_hit {
                return false;
            }
        }
        true
    }

    /// Human-readable conditions, for the CSV header line and the audit log.
    pub fn describe(&self) -> String {
        let mut v = vec![];
        if !self.levels.is_empty() {
            v.push(tr!("al.cond_level", self.levels.iter().map(|l| level_name(l)).collect::<Vec<_>>().join(&tr!("common.list_sep"))));
        }
        match self.status.as_str() {
            "open" => v.push(tr!("al.cond_status", tr!("astatus.open"))),
            "done" => v.push(tr!("al.cond_status", tr!("astatus.done"))),
            _ => {}
        }
        if !self.typ.is_empty() {
            v.push(tr!("al.cond_type", crate::i18n::alert_type(&self.typ)));
        }
        if !self.q.is_empty() {
            v.push(tr!("al.cond_q", self.q));
        }
        match (self.from, self.to) {
            (None, None) => v.push(tr!("al.cond_time_all")),
            (f, t) => v.push(tr!("al.cond_time", f.map(util::fmt_dt).unwrap_or_else(|| tr!("al.earliest")), t.map(util::fmt_dt).unwrap_or_else(|| tr!("al.now")))),
        }
        v.join(&tr!("common.cond_sep"))
    }
}

/// One CSV cell: quoted, with a leading ' when Excel would treat the text as a formula.
fn cell(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{}", s) } else { s.to_string() };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

/// CSV text (UTF-8 with BOM so Excel opens it correctly). `rows` = (alert, device name).
pub fn csv(rows: &[(Alert, String)], cond: &str, now: i64) -> String {
    let mut out = String::from("\u{feff}");
    out.push_str(&tr!("csv.head", util::fmt_dt(now), cond, rows.len()));
    out.push_str("\r\n");
    out.push_str(&tr!("csv.cols"));
    out.push_str("\r\n");
    for (a, name) in rows {
        let f = [util::fmt_dt(a.t), level_name(&a.level), crate::i18n::alert_type(&a.typ), status_name(&a.status), a.ip.clone(), a.mac.clone(), name.clone(), a.vendor.clone(), a.count.to_string(), a.extra.clone(), a.id.clone()];
        out.push_str(&f.iter().map(|x| cell(x)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn al(id: &str, t: i64, level: &str, typ: &str, mac: &str, status: &str) -> Alert {
        Alert { id: id.into(), t, level: level.into(), typ: typ.into(), mac: mac.into(), ip: "192.168.1.4".into(), vendor: "Shenzhen 10Moons".into(), count: 1, status: status.into(), extra: "原 00:00:5E:00:53:07，可能是".into() }
    }

    fn parse(pairs: &[(&str, &str)]) -> Result<Filter, String> {
        let m: Vec<(String, String)> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Filter::parse(&|k: &str| m.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone()))
    }

    #[test]
    fn v032_filter() {
        let a = al("a1", 1000, "crit", "MAC变更", "00:00:5e:00:53:31", "open");
        let b = al("b2", 5000, "info", "新设备", "5A:00:00:00:00:01", "ack");
        assert!(parse(&[]).unwrap().matches(&a, ""));
        let f = parse(&[("level", "crit")]).unwrap();
        assert!(f.matches(&a, "") && !f.matches(&b, ""));
        assert_eq!(parse(&[("level", "crit,warn,info")]).unwrap().levels, Vec::<String>::new(), "all three = no filter");
        assert!(parse(&[("level", "bad")]).is_err() && parse(&[("status", "x")]).is_err() && parse(&[("from", "abc")]).is_err());
        assert!(parse(&[("from", "9"), ("to", "1")]).is_err());
        let f = parse(&[("status", "open")]).unwrap();
        assert!(f.matches(&a, "") && !f.matches(&b, ""));
        let f = parse(&[("status", "done")]).unwrap();
        assert!(!f.matches(&a, "") && f.matches(&b, ""));
        let f = parse(&[("type", "新设备")]).unwrap();
        assert!(!f.matches(&a, "") && f.matches(&b, ""));
        let f = parse(&[("from", "2000"), ("to", "5000")]).unwrap();
        assert!(!f.matches(&a, "") && f.matches(&b, ""), "range is inclusive");
        for q in ["00:00:5e", "00005e", "00-00-5e", "00:00:5e:00:53:31", "10moons", "客厅", "53:07", "192.168.1.4", "mac变更"] {
            assert!(parse(&[("q", q)]).unwrap().matches(&a, "客厅投影"), "{}", q);
        }
        for q in ["5a:00", "卧室", "00005f"] {
            assert!(!parse(&[("q", q)]).unwrap().matches(&a, "客厅投影"), "{}", q);
        }
        // a short word made mostly of letters is not treated as a MAC fragment
        assert!(!parse(&[("q", "deadline")]).unwrap().matches(&al("x", 1, "info", "新设备", "DE:AD:00:00:00:01", "open"), ""));
    }

    #[test]
    fn v032_describe_and_csv() {
        let f = parse(&[("level", "crit"), ("status", "open"), ("q", "00:00:5e")]).unwrap();
        assert_eq!(f.describe(), "等级=严重；状态=未处理；关键词=00:00:5e；时间=全部");
        let mut a = al("a1", 1000, "crit", "MAC变更", "00:00:5e:00:53:31", "open");
        a.extra = "他说 \"hi\"".into();
        let text = csv(&[(a, "=1+1".into()), (al("b", 2, "warn", "离线", "02:00:00:00:00:01", "ack"), "-x".into())], &f.describe(), 0);
        assert!(text.starts_with("\u{feff}# 导出时间 "));
        let lines: Vec<&str> = text.split("\r\n").collect();
        assert_eq!(lines[1], "首次时间,等级,类型,状态,IP,MAC,设备名称,厂商,次数,详情,告警ID");
        assert!(lines[2].contains(",\"严重\",\"MAC变更\",\"未处理\",") && lines[2].contains("\"'=1+1\"") && lines[2].contains("\"他说 \"\"hi\"\"\""));
        assert!(lines[3].contains("\"'-x\"") && lines[3].contains("\"已处理\""));
        assert!(text.contains("共 2 条"));
    }
}
