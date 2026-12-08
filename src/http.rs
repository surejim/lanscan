//! Minimal HTTP/1.1 server: strict request parsing with size limits.
//! Concurrency: one small-stack thread per connection with hard caps (total and per client IP),
//! a 5 s per-read timeout and a 10 s deadline for the whole request, so slow clients cannot
//! starve normal requests (TC-HTTP-02).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MAX_HEAD: usize = 8 * 1024;
pub const MAX_BODY: usize = 64 * 1024;
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
pub const MAX_CONN: usize = 64;
pub const MAX_CONN_PER_IP: usize = 48;
const CONN_STACK: usize = 512 * 1024;

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub peer: IpAddr,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn cookie(&self, name: &str) -> Option<String> {
        let c = self.header("cookie")?;
        c.split(';').filter_map(|p| p.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
    }
    pub fn q(&self, k: &str) -> Option<&str> {
        crate::util::form_get(&self.query, k)
    }
    pub fn form(&self) -> Vec<(String, String)> {
        crate::util::parse_query(&String::from_utf8_lossy(&self.body))
    }
}

#[derive(Debug, PartialEq)]
pub enum ParseError {
    Bad(&'static str),
    HeadTooLarge,
    BodyTooLarge,
    Closed,
}

impl ParseError {
    pub fn status(&self) -> u16 {
        match self {
            ParseError::Bad(_) | ParseError::Closed => 400,
            ParseError::HeadTooLarge => 431,
            ParseError::BodyTooLarge => 413,
        }
    }
}

/// Parse one request from a reader. Pure function over `Read` so it can be unit tested.
pub fn parse_request<R: Read>(r: &mut R, peer: IpAddr) -> Result<Request, ParseError> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end;
    loop {
        if let Some(p) = find(&buf, b"\r\n\r\n") {
            head_end = p;
            break;
        }
        if buf.len() > MAX_HEAD {
            return Err(ParseError::HeadTooLarge);
        }
        let n = r.read(&mut chunk).map_err(|_| ParseError::Closed)?;
        if n == 0 {
            return Err(if buf.is_empty() { ParseError::Closed } else { ParseError::Bad("incomplete head") });
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    if head_end > MAX_HEAD {
        return Err(ParseError::HeadTooLarge);
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| ParseError::Bad("non-utf8 head"))?;
    let mut lines = head.split("\r\n");
    let rl = lines.next().ok_or(ParseError::Bad("empty"))?;
    let mut parts = rl.split(' ');
    let (Some(method), Some(target), Some(ver), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(ParseError::Bad("request line"));
    };
    if !ver.starts_with("HTTP/1.") || method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) || !target.starts_with('/') {
        return Err(ParseError::Bad("request line"));
    }
    let mut headers = vec![];
    for l in lines {
        let (k, v) = l.split_once(':').ok_or(ParseError::Bad("header"))?;
        if k.is_empty() || k.bytes().any(|b| b == b' ' || b == b'\t') {
            return Err(ParseError::Bad("header name"));
        }
        headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
    }
    if headers.iter().filter(|(k, _)| k == "host").count() > 1 {
        return Err(ParseError::Bad("duplicate host"));
    }
    if headers.iter().any(|(k, _)| k == "transfer-encoding") {
        return Err(ParseError::Bad("transfer-encoding not supported"));
    }
    let cls: Vec<&String> = headers.iter().filter(|(k, _)| k == "content-length").map(|(_, v)| v).collect();
    let len: usize = match cls.as_slice() {
        [] => 0,
        [v] => {
            if !v.bytes().all(|b| b.is_ascii_digit()) || v.is_empty() || v.len() > 9 {
                return Err(ParseError::Bad("content-length"));
            }
            v.parse().map_err(|_| ParseError::Bad("content-length"))?
        }
        _ => return Err(ParseError::Bad("duplicate content-length")),
    };
    if len > MAX_BODY {
        return Err(ParseError::BodyTooLarge);
    }
    let mut body: Vec<u8> = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = r.read(&mut chunk).map_err(|_| ParseError::Bad("body read"))?;
        if n == 0 {
            return Err(ParseError::Bad("short body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    let (path, qs) = target.split_once('?').unwrap_or((target, ""));
    Ok(Request {
        method: method.into(),
        path: crate::util::pct_decode(&path.replace('+', "%2B")),
        query: crate::util::parse_query(qs),
        headers,
        body,
        peer,
    })
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, ctype: &str, body: impl Into<Vec<u8>>) -> Response {
        Response { status, headers: vec![("Content-Type".into(), ctype.into())], body: body.into() }
    }
    pub fn json(status: u16, body: impl Into<String>) -> Response {
        Response::new(status, "application/json; charset=utf-8", body.into().into_bytes())
    }
    pub fn text(status: u16, body: &str) -> Response {
        Response::new(status, "text/plain; charset=utf-8", body.as_bytes().to_vec())
    }
    pub fn html(body: String) -> Response {
        Response::new(200, "text/html; charset=utf-8", body.into_bytes())
    }
    pub fn redirect(loc: &str) -> Response {
        let mut r = Response::new(302, "text/plain; charset=utf-8", Vec::new());
        r.headers.push(("Location".into(), loc.into()));
        r
    }
    pub fn with(mut self, k: &str, v: impl Into<String>) -> Response {
        self.headers.push((k.into(), v.into()));
        self
    }
}

pub fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

pub fn write_response<W: Write>(w: &mut W, r: &Response, head_only: bool) -> io::Result<()> {
    let mut h = format!("HTTP/1.1 {} {}\r\n", r.status, reason(r.status));
    for (k, v) in &r.headers {
        let v = v.replace(['\r', '\n'], "");
        h.push_str(&format!("{}: {}\r\n", k, v));
    }
    h.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", r.body.len()));
    w.write_all(h.as_bytes())?;
    if !head_only {
        w.write_all(&r.body)?;
    }
    w.flush()
}

pub type Handler = Arc<dyn Fn(&Request) -> Response + Send + Sync>;

/// Bind every listen address first; any failure aborts startup (multi-instance guard).
pub fn bind_all(addrs: &[String]) -> Result<Vec<TcpListener>, String> {
    addrs.iter().map(|a| TcpListener::bind(a).map_err(|e| format!("cannot bind {}: {}", a, e))).collect()
}

type Active = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// Open connections right now (self metrics, F6.9).
pub static OPEN_CONNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Decrements the per-IP connection count when the connection thread ends (or fails to spawn).
struct ConnGuard {
    active: Active,
    ip: IpAddr,
}
impl Drop for ConnGuard {
    fn drop(&mut self) {
        OPEN_CONNS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        let mut m = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// Admission control: refuse when the total or per-IP limit is reached.
fn admit(active: &Active, ip: IpAddr) -> Option<ConnGuard> {
    let mut m = active.lock().unwrap_or_else(|e| e.into_inner());
    let total: usize = m.values().sum();
    let n = m.get(&ip).copied().unwrap_or(0);
    if total >= MAX_CONN || n >= MAX_CONN_PER_IP {
        return None;
    }
    *m.entry(ip).or_insert(0) += 1;
    OPEN_CONNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Some(ConnGuard { active: active.clone(), ip })
}

pub fn serve(listeners: Vec<TcpListener>, handler: Handler, error_page: fn(u16) -> Response) {
    let active: Active = Arc::new(Mutex::new(HashMap::new()));
    for l in listeners {
        let handler = handler.clone();
        let active = active.clone();
        std::thread::Builder::new()
            .name("accept".into())
            .spawn(move || {
                for s in l.incoming().flatten() {
                    let ip = s.peer_addr().map(|a| a.ip()).unwrap_or(IpAddr::from([0, 0, 0, 0]));
                    let Some(guard) = admit(&active, ip) else {
                        drop(s); // over the limit: close immediately
                        continue;
                    };
                    let h = handler.clone();
                    let _ = std::thread::Builder::new().name("conn".into()).stack_size(CONN_STACK).spawn(move || {
                        let _g = guard;
                        handle_conn(s, &h, error_page);
                    });
                }
            })
            .expect("spawn accept");
    }
}

/// Reader that enforces an overall deadline on top of the per-read timeout.
struct Deadline<'a> {
    s: &'a TcpStream,
    end: Instant,
}
impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.s.set_read_timeout(Some(left.min(READ_TIMEOUT)))?;
        let mut s = self.s;
        s.read(buf)
    }
}

fn handle_conn(mut s: TcpStream, handler: &Handler, error_page: fn(u16) -> Response) {
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let peer = s.peer_addr().map(|a| a.ip()).unwrap_or(IpAddr::from([0, 0, 0, 0]));
    let parsed = parse_request(&mut Deadline { s: &s, end: Instant::now() + REQUEST_DEADLINE }, peer);
    match parsed {
        Ok(req) => {
            let head = req.method == "HEAD";
            let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(&req))).unwrap_or_else(|_| {
                crate::applog!("request handler panicked: {} {}", req.method, req.path);
                error_page(500)
            });
            let _ = write_response(&mut s, &resp, head);
        }
        Err(ParseError::Closed) => {}
        Err(e) => {
            let _ = write_response(&mut s, &error_page(e.status()), false);
        }
    }
    let _ = s.shutdown(std::net::Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn p(s: &[u8]) -> Result<Request, ParseError> {
        parse_request(&mut Cursor::new(s.to_vec()), "127.0.0.1".parse().unwrap())
    }

    #[test]
    fn ut47_ok() {
        let r = p(b"GET /api/series?from=1&to=2 HTTP/1.1\r\nHost: localhost:8088\r\nCookie: a=1; lanscan_sid=abc\r\n\r\n").unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/api/series");
        assert_eq!(r.q("to"), Some("2"));
        assert_eq!(r.header("host"), Some("localhost:8088"));
        assert_eq!(r.cookie("lanscan_sid").as_deref(), Some("abc"));
        let r = p(b"POST /api/config HTTP/1.1\r\nHost: x\r\nContent-Length: 23\r\n\r\ncidr=192.168.1.0%2F24&a").unwrap();
        assert_eq!(r.form(), vec![("cidr".to_string(), "192.168.1.0/24".to_string()), ("a".to_string(), "".to_string())]);
        let r = p(b"POST /x HTTP/1.1\r\nContent-Length: 7\r\n\r\nn=a+b+c").unwrap();
        assert_eq!(r.form()[0].1, "a b c");
    }

    #[test]
    fn ut48_rejects() {
        let mut big = b"GET / HTTP/1.1\r\nX: ".to_vec();
        big.extend(vec![b'a'; 9000]);
        big.extend(b"\r\n\r\n");
        assert_eq!(p(&big).unwrap_err(), ParseError::HeadTooLarge);
        assert_eq!(p(b"POST / HTTP/1.1\r\nContent-Length: 70000\r\n\r\n").unwrap_err(), ParseError::BodyTooLarge);
        for bad in [
            &b"GET /\r\n\r\n"[..],
            b"GET / HTTP/1.1 extra\r\n\r\n",
            b"get / HTTP/1.1\r\n\r\n",
            b"GET x HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nNoColon\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc",
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a",
        ] {
            let e = p(bad);
            assert!(matches!(e, Err(ParseError::Bad(_)) | Err(ParseError::BodyTooLarge)), "{:?} -> {:?}", String::from_utf8_lossy(bad), e.map(|r| r.path));
        }
        assert_eq!(p(b"").unwrap_err(), ParseError::Closed);
    }

    #[test]
    fn admission_limits() {
        let active: Active = Arc::new(Mutex::new(HashMap::new()));
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let ga: Vec<_> = (0..MAX_CONN_PER_IP).map(|_| admit(&active, a).unwrap()).collect();
        assert!(admit(&active, a).is_none(), "per-IP cap");
        let gb: Vec<_> = (0..MAX_CONN - MAX_CONN_PER_IP).map(|_| admit(&active, b).unwrap()).collect();
        assert!(admit(&active, b).is_none(), "total cap");
        drop(ga);
        assert!(admit(&active, b).is_some(), "released on drop");
        drop(gb);
        assert!(active.lock().unwrap().values().sum::<usize>() == 0);
    }

    #[test]
    fn response_strips_crlf_in_headers() {
        let r = Response::text(200, "x").with("Location", "/a\r\nSet-Cookie: evil=1");
        let mut out = vec![];
        write_response(&mut out, &r, false).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("\r\nSet-Cookie"));
    }
}
