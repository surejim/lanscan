//! Authentication: PBKDF2-HMAC-SHA256 password file, sessions (only sha256(sid) on disk),
//! per-session CSRF tokens, pre-login tokens and login rate limiting.

use crate::config::{parse_kv, write_kv};
use crate::store::atomic_write;
use crate::util::{ct_eq, hex, rand_bytes, rand_hex, sha256_hex, unhex};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const DEFAULT_ITER: u32 = 100_000;
pub const SESSION_MS: i64 = 7 * 86_400_000;
pub const PRE_TOKEN_MS: i64 = 10 * 60_000;

pub fn hash_pw(pw: &str, salt: &[u8], iter: u32) -> Vec<u8> {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pw.as_bytes(), salt, iter, &mut out);
    out.to_vec()
}

#[derive(Clone, Debug)]
pub struct AuthStore {
    path: PathBuf,
    pub user: String,
    salt: Vec<u8>,
    hash: Vec<u8>,
    pub iter: u32,
    pub must_change: bool,
}

impl AuthStore {
    /// Load `auth.conf`, creating admin/admin (must change) when missing or unreadable.
    pub fn load_or_init(path: &Path, iter: u32) -> AuthStore {
        if let Ok(t) = std::fs::read_to_string(path) {
            let kv: HashMap<String, String> = parse_kv(&t).into_iter().collect();
            let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
            if let (Some(salt), Some(hash)) = (unhex(&get("salt")), unhex(&get("hash"))) {
                if !salt.is_empty() && hash.len() == 32 {
                    return AuthStore {
                        path: path.to_path_buf(),
                        user: if get("user").is_empty() { "admin".into() } else { get("user") },
                        salt,
                        hash,
                        iter: get("iter").parse().unwrap_or(DEFAULT_ITER).max(1),
                        must_change: get("must_change") != "0",
                    };
                }
            }
            crate::applog!("auth.conf could not be parsed; reset to the default account admin/admin (password change required)");
        }
        let mut a = AuthStore { path: path.to_path_buf(), user: "admin".into(), salt: vec![], hash: vec![], iter, must_change: true };
        a.set_password("admin");
        a.must_change = true;
        let _ = a.save();
        a
    }

    fn set_password(&mut self, pw: &str) {
        self.salt = rand_bytes(16);
        self.hash = hash_pw(pw, &self.salt, self.iter);
    }

    pub fn save(&self) -> std::io::Result<()> {
        let p = |k: &str, v: String| (k.to_string(), v);
        let text = write_kv(&[
            p("user", self.user.clone()),
            p("salt", hex(&self.salt)),
            p("hash", hex(&self.hash)),
            p("iter", self.iter.to_string()),
            p("must_change", if self.must_change { "1" } else { "0" }.into()),
        ]);
        atomic_write(&self.path, text.as_bytes())?;
        restrict_perms(&self.path);
        Ok(())
    }

    pub fn verify(&self, user: &str, pw: &str) -> bool {
        let h = hash_pw(pw, &self.salt, self.iter);
        // always compute the hash, then compare in constant time
        ct_eq(&h, &self.hash) & ct_eq(user.as_bytes(), self.user.as_bytes())
    }

    pub fn change(&mut self, old: &str, new: &str, confirm: &str) -> Result<(), String> {
        if !self.verify(&self.user.clone(), old) {
            return Err(tr!("pw.bad_old"));
        }
        if new.chars().count() < 8 {
            return Err(tr!("pw.too_short"));
        }
        if new.eq_ignore_ascii_case("admin") {
            return Err(tr!("pw.not_admin"));
        }
        if new != confirm {
            return Err(tr!("pw.mismatch2"));
        }
        self.set_password(new);
        self.must_change = false;
        self.save().map_err(|_| tr!("common.save_failed"))
    }
}

#[cfg(unix)]
pub fn restrict_perms(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
pub fn restrict_perms(_p: &Path) {}

// ---------------------------------------------------------------- sessions

#[derive(Clone, Debug)]
pub struct Sess {
    pub csrf: String,
    pub exp: i64,
    persisted: i64,
}

pub struct Sessions {
    path: PathBuf,
    map: HashMap<String, Sess>,
}

impl Sessions {
    pub fn load(path: &Path, now: i64) -> Sessions {
        let mut map = HashMap::new();
        for l in crate::store::read_lines(path) {
            let f: Vec<&str> = l.split('|').collect();
            if f.len() == 3 && f[0].len() == 64 {
                if let Ok(exp) = f[2].parse::<i64>() {
                    if exp > now {
                        map.insert(f[0].to_string(), Sess { csrf: f[1].to_string(), exp, persisted: now });
                    }
                }
            }
        }
        Sessions { path: path.to_path_buf(), map }
    }

    fn persist(&self) {
        let mut s = String::new();
        for (h, x) in &self.map {
            s.push_str(&format!("{}|{}|{}\n", h, x.csrf, x.exp));
        }
        if atomic_write(&self.path, s.as_bytes()).is_ok() {
            restrict_perms(&self.path);
        }
    }

    /// Returns (sid, csrf). Only sha256(sid) is stored.
    pub fn issue(&mut self, now: i64) -> (String, String) {
        let sid = rand_hex(16);
        let csrf = rand_hex(16);
        self.map.insert(sha256_hex(sid.as_bytes()), Sess { csrf: csrf.clone(), exp: now + SESSION_MS, persisted: now });
        self.map.retain(|_, s| s.exp > now);
        self.persist();
        (sid, csrf)
    }

    /// Validate and slide the expiry. Disk writes for renewals are throttled to once per hour.
    pub fn check(&mut self, sid: &str, now: i64) -> Option<String> {
        let key = sha256_hex(sid.as_bytes());
        let s = self.map.get_mut(&key)?;
        if s.exp <= now {
            self.map.remove(&key);
            self.persist();
            return None;
        }
        s.exp = now + SESSION_MS;
        let csrf = s.csrf.clone();
        if now - s.persisted > 3_600_000 {
            s.persisted = now;
            self.persist();
        }
        Some(csrf)
    }

    pub fn remove(&mut self, sid: &str) {
        self.map.remove(&sha256_hex(sid.as_bytes()));
        self.persist();
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.persist();
    }

    #[cfg(test)]
    pub fn force_expire_all(&mut self) {
        for s in self.map.values_mut() {
            s.exp = 0;
        }
    }
}

// ---------------------------------------------------------------- pre-login tokens (double submit)

#[derive(Default)]
pub struct PreTokens {
    map: HashMap<String, i64>,
}

impl PreTokens {
    pub fn issue(&mut self, now: i64) -> String {
        self.map.retain(|_, exp| *exp > now);
        if self.map.len() > 1000 {
            self.map.clear();
        }
        let t = rand_hex(16);
        self.map.insert(t.clone(), now + PRE_TOKEN_MS);
        t
    }
    /// Cookie value and form value must match and be a live server-issued token.
    pub fn check(&self, cookie: Option<&str>, field: Option<&str>, now: i64) -> bool {
        match (cookie, field) {
            (Some(c), Some(f)) if !c.is_empty() && ct_eq(c.as_bytes(), f.as_bytes()) => self.map.get(c).map(|e| *e > now).unwrap_or(false),
            _ => false,
        }
    }
    pub fn consume(&mut self, t: &str) {
        self.map.remove(t);
    }
}

// ---------------------------------------------------------------- rate limiting

pub const LOCK_AFTER: u32 = 5;
pub const LOCK_MS: i64 = 10 * 60_000;
pub const GLOBAL_WINDOW_MS: i64 = 10 * 60_000;
pub const GLOBAL_LIMIT: usize = 30;

#[derive(Default)]
pub struct RateLimit {
    per: HashMap<IpAddr, (u32, i64)>,
    global: VecDeque<i64>,
    alerted_until: i64,
}

pub struct FailOutcome {
    pub left: u32,
    pub locked_for_s: Option<i64>,
    pub global_alert: bool,
}

impl RateLimit {
    pub fn check(&self, ip: IpAddr, now: i64) -> Result<(), i64> {
        match self.per.get(&ip) {
            Some((_, until)) if *until > now => Err((*until - now + 999) / 1000),
            _ => Ok(()),
        }
    }

    pub fn fail(&mut self, ip: IpAddr, now: i64) -> FailOutcome {
        let e = self.per.entry(ip).or_insert((0, 0));
        if e.1 != 0 && e.1 <= now {
            *e = (0, 0); // lock expired: start counting again
        }
        e.0 += 1;
        let mut locked = None;
        if e.0 >= LOCK_AFTER {
            e.1 = now + LOCK_MS;
            locked = Some(LOCK_MS / 1000);
        }
        let left = LOCK_AFTER.saturating_sub(e.0);
        self.global.push_back(now);
        while self.global.front().map(|t| now - t > GLOBAL_WINDOW_MS).unwrap_or(false) {
            self.global.pop_front();
        }
        let mut global_alert = false;
        if self.global.len() >= GLOBAL_LIMIT && now >= self.alerted_until {
            global_alert = true;
            self.alerted_until = now + GLOBAL_WINDOW_MS;
        }
        if self.per.len() > 10_000 {
            self.per.retain(|_, (_, until)| *until > now);
        }
        FailOutcome { left, locked_for_s: locked, global_alert }
    }

    pub fn success(&mut self, ip: IpAddr) {
        self.per.remove(&ip);
    }
}

pub fn session_cookie(sid: &str, secure: bool) -> String {
    format!("lanscan_sid={}; HttpOnly; Path=/; SameSite=Lax; Max-Age={}{}", sid, SESSION_MS / 1000, if secure { "; Secure" } else { "" })
}
pub fn clear_session_cookie(secure: bool) -> String {
    format!("lanscan_sid=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0{}", if secure { "; Secure" } else { "" })
}
pub fn pre_cookie(t: &str, secure: bool) -> String {
    format!("lanscan_pre={}; HttpOnly; Path=/login; SameSite=Strict; Max-Age={}{}", t, PRE_TOKEN_MS / 1000, if secure { "; Secure" } else { "" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util;

    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("lanscan_auth_{}_{}", n, util::rand_hex(4)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ut32_pbkdf2_vectors() {
        // RFC 7914 §11 PBKDF2-HMAC-SHA256 test vector (c=1, dkLen 64: first 32 bytes)
        assert_eq!(hex(&hash_pw("passwd", b"salt", 1)), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
        // Widely published vector: P="password", S="salt", c=4096
        assert_eq!(hex(&hash_pw("password", b"salt", 4096)), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    }

    #[test]
    fn ut33_verify_and_change() {
        let d = tmp("pw");
        let mut a = AuthStore::load_or_init(&d.join("auth.conf"), 1000);
        assert!(a.must_change);
        assert!(a.verify("admin", "admin"));
        assert!(!a.verify("admin", "wrong"));
        assert!(!a.verify("root", "admin"));
        assert_eq!(a.change("admin", "admin", "admin").unwrap_err(), "新密码至少 8 位");
        assert_eq!(a.change("admin", "ADMIN", "ADMIN").unwrap_err(), "新密码至少 8 位");
        assert_eq!(a.change("admin", "Admin123", "Admin124").unwrap_err(), "两次输入的新密码不一致");
        assert_eq!(a.change("bad", "Admin123", "Admin123").unwrap_err(), "当前密码不正确");
        a.change("admin", "Admin123", "Admin123").unwrap();
        let b = AuthStore::load_or_init(&d.join("auth.conf"), 1000);
        assert!(!b.must_change);
        assert!(b.verify("admin", "Admin123"));
        let text = std::fs::read_to_string(d.join("auth.conf")).unwrap();
        assert!(!text.contains("Admin123"));
    }

    #[test]
    fn ut34_35_sessions() {
        let d = tmp("sess");
        let p = d.join("sessions");
        let mut s = Sessions::load(&p, 0);
        let (sid, csrf) = s.issue(1000);
        assert_eq!(s.check(&sid, 2000).unwrap(), csrf);
        let disk = std::fs::read_to_string(&p).unwrap();
        assert!(!disk.contains(&sid), "plain sid must not be persisted");
        assert!(disk.contains(&sha256_hex(sid.as_bytes())));
        let mut s2 = Sessions::load(&p, 3000);
        assert_eq!(s2.check(&sid, 3000).unwrap(), csrf, "survives restart");
        assert!(s2.check(&sid, 3000 + SESSION_MS + 1).is_none(), "expired");
        let (a, _) = s2.issue(5000);
        let (b, _) = s2.issue(5000);
        s2.clear();
        assert!(s2.check(&a, 6000).is_none() && s2.check(&b, 6000).is_none());
        let (c, _) = s2.issue(7000);
        s2.force_expire_all();
        assert!(s2.check(&c, 8000).is_none());
    }

    #[test]
    fn ut37_pre_tokens() {
        let mut p = PreTokens::default();
        let t = p.issue(0);
        assert!(p.check(Some(&t), Some(&t), 1));
        assert!(!p.check(Some(&t), Some("x"), 1));
        assert!(!p.check(None, Some(&t), 1));
        assert!(!p.check(Some(&t), None, 1));
        assert!(!p.check(Some(&t), Some(&t), PRE_TOKEN_MS + 1), "expired");
        assert!(!p.check(Some("forged"), Some("forged"), 1), "not server-issued");
    }

    #[test]
    fn ut42_43_rate_limit() {
        let mut r = RateLimit::default();
        let ip: IpAddr = "192.168.1.15".parse().unwrap();
        for i in 1..LOCK_AFTER {
            let o = r.fail(ip, 0);
            assert_eq!(o.left, LOCK_AFTER - i);
            assert!(o.locked_for_s.is_none());
        }
        let o = r.fail(ip, 0);
        assert_eq!(o.locked_for_s, Some(600));
        assert!(r.check(ip, 1000).is_err());
        assert!(r.check(ip, LOCK_MS + 1).is_ok(), "unlocks after 10 minutes");
        let other: IpAddr = "192.168.1.16".parse().unwrap();
        assert!(r.check(other, 1000).is_ok());
        r.success(ip);
        assert!(r.check(ip, 0).is_ok());
        // global
        let mut g = RateLimit::default();
        let mut alerts = 0;
        for i in 0..40u8 {
            let ip: IpAddr = format!("10.0.0.{}", i).parse().unwrap();
            if g.fail(ip, i as i64).global_alert {
                alerts += 1;
            }
        }
        assert_eq!(alerts, 1, "alert once per window");
    }
}
