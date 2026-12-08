//! Passive listening (F1.7) with ARP anomaly detection (F7.3 IP conflict, F7.6 flip-flop /
//! ethernet mismatch / bogon) and DHCP host names (F7.7).
//!
//! The socket is AF_PACKET with a classic BPF filter that only lets ARP and DHCP (UDP 67/68)
//! through, so the kernel does not wake us for ordinary traffic. Nothing is bound to a port,
//! so the Route A firewall is not involved. Parsing and analysis are pure and unit-tested on
//! every platform; only the socket is Linux-specific.

use crate::util;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

// ---------------------------------------------------------------- frame parsing

#[derive(Debug, Clone, PartialEq)]
pub struct ArpPkt {
    pub eth_src: String,
    pub op: u16,
    pub sha: String,
    pub spa: Ipv4Addr,
    pub tpa: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DhcpPkt {
    pub chaddr: String,
    pub msg_type: u8,
    pub hostname: String,
    pub vendor_class: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Pkt {
    Arp(ArpPkt),
    Dhcp(DhcpPkt),
}

fn mac_at(b: &[u8], i: usize) -> Option<String> {
    let m = b.get(i..i + 6)?;
    Some(m.iter().map(|x| format!("{:02X}", x)).collect::<Vec<_>>().join(":"))
}

fn ip_at(b: &[u8], i: usize) -> Option<Ipv4Addr> {
    let m = b.get(i..i + 4)?;
    Some(Ipv4Addr::new(m[0], m[1], m[2], m[3]))
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    let m = b.get(i..i + 2)?;
    Some(u16::from_be_bytes([m[0], m[1]]))
}

/// Parse an Ethernet frame (as delivered by an AF_PACKET SOCK_RAW socket).
pub fn parse_frame(b: &[u8]) -> Option<Pkt> {
    let eth_src = mac_at(b, 6)?;
    match u16_at(b, 12)? {
        0x0806 => {
            // htype 1, ptype IPv4, hlen 6, plen 4
            if u16_at(b, 14)? != 1 || u16_at(b, 16)? != 0x0800 || *b.get(18)? != 6 || *b.get(19)? != 4 {
                return None;
            }
            Some(Pkt::Arp(ArpPkt { eth_src, op: u16_at(b, 20)?, sha: mac_at(b, 22)?, spa: ip_at(b, 28)?, tpa: ip_at(b, 38)? }))
        }
        0x0800 => {
            let ihl = (*b.get(14)? & 0x0f) as usize * 4;
            if ihl < 20 || *b.get(23)? != 17 {
                return None;
            }
            let udp = 14 + ihl;
            let dport = u16_at(b, udp + 2)?;
            if dport != 67 && dport != 68 {
                return None;
            }
            let bootp = udp + 8;
            if *b.get(bootp)? != 1 {
                return None; // only client requests carry the client's own name
            }
            let chaddr = mac_at(b, bootp + 28)?;
            if b.get(bootp + 236..bootp + 240)? != [0x63, 0x82, 0x53, 0x63] {
                return None;
            }
            let mut d = DhcpPkt { chaddr, msg_type: 0, hostname: String::new(), vendor_class: String::new() };
            let mut i = bootp + 240;
            while i < b.len() {
                let code = b[i];
                if code == 255 {
                    break;
                }
                if code == 0 {
                    i += 1;
                    continue;
                }
                let len = *b.get(i + 1)? as usize;
                let val = b.get(i + 2..i + 2 + len)?;
                match code {
                    53 if len == 1 => d.msg_type = val[0],
                    12 => d.hostname = util::clean_text(&String::from_utf8_lossy(val), 64),
                    60 => d.vendor_class = util::clean_text(&String::from_utf8_lossy(val), 64),
                    _ => {}
                }
                i += 2 + len;
            }
            Some(Pkt::Dhcp(d))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- analysis

#[derive(Debug, Clone, PartialEq)]
pub enum PEvent {
    /// An IP/MAC pair was observed (rate-limited per pair, never for an IP that changed owner).
    Seen { mac: String, ip: String },
    /// Two MACs claim one IP within 60 s, or an ARP probe targets an IP in use (F7.3).
    Conflict { ip: String, mac_a: String, mac_b: String },
    /// The IP went A → B → A within 10 minutes: typical of ARP spoofing (F7.6).
    FlipFlop { ip: String, from: String, to: String },
    /// Ethernet source MAC differs from the ARP sender MAC (F7.6).
    Mismatch { eth: String, sha: String, ip: String },
    /// Sender IP outside the monitored network (F7.6).
    Bogon { mac: String, ip: String },
    /// DHCP client host name / vendor class (F7.7).
    Hostname { mac: String, name: String, vendor_class: String },
    /// 0.3.3 (F13.1): one MAC sent ARP requests for `count` distinct addresses within one window.
    Scan { mac: String, ip: String, count: usize, lo: String, hi: String, secs: i64 },
}

/// 0.3.3 (F13.1): ARP requests sent by one MAC in the current window.
struct ScanWin {
    start: i64,
    spa: Ipv4Addr,
    targets: HashSet<Ipv4Addr>,
}

pub const SCAN_WINDOW_MS: i64 = 60_000;
pub const SCAN_THRESHOLD: usize = 20;
const SCAN_MAX_MACS: usize = 1024;
const SCAN_MAX_TARGETS: usize = 4096;

const PAIR_RATE_MS: i64 = 60_000;
const CONFLICT_MS: i64 = 60_000;
const FLIP_MS: i64 = 600_000;
const NOISY_RATE_MS: i64 = 600_000;
const MAX_ENTRIES: usize = 4096;

pub struct Analyzer {
    net: Ipv4Addr,
    prefix: u8,
    /// (ip, mac) → last time processed
    pairs: HashMap<(Ipv4Addr, String), i64>,
    /// ip → (current owner, last seen)
    owner: HashMap<Ipv4Addr, (String, i64)>,
    /// ip → (previous owner, time of the change to the current owner)
    prev_owner: HashMap<Ipv4Addr, (String, i64)>,
    /// rate limit for mismatch / bogon / hostname reports
    noisy: HashMap<String, i64>,
    /// mac → (ip, last seen): used as presence evidence (F1.8)
    pub last_seen: HashMap<String, (String, i64)>,
    /// F13.1: per-MAC ARP request windows; length and threshold come from the config
    scans: HashMap<String, ScanWin>,
    pub scan_window_ms: i64,
    pub scan_threshold: usize,
}

fn junk_mac(m: &str) -> bool {
    m == "00:00:00:00:00:00" || m == "FF:FF:FF:FF:FF:FF"
}

impl Analyzer {
    pub fn new(net: Ipv4Addr, prefix: u8) -> Self {
        Analyzer {
            net,
            prefix,
            pairs: HashMap::new(),
            owner: HashMap::new(),
            prev_owner: HashMap::new(),
            noisy: HashMap::new(),
            last_seen: HashMap::new(),
            scans: HashMap::new(),
            scan_window_ms: SCAN_WINDOW_MS,
            scan_threshold: SCAN_THRESHOLD,
        }
    }

    /// F13.1: report a finished window if it reached the threshold.
    fn close_scan(&self, mac: &str, w: &ScanWin, out: &mut Vec<PEvent>) {
        if w.targets.len() < self.scan_threshold.max(1) {
            return;
        }
        let lo = w.targets.iter().min().map(|x| x.to_string()).unwrap_or_default();
        let hi = w.targets.iter().max().map(|x| x.to_string()).unwrap_or_default();
        out.push(PEvent::Scan { mac: mac.to_string(), ip: w.spa.to_string(), count: w.targets.len(), lo, hi, secs: (self.scan_window_ms / 1000).max(1) });
    }

    /// F13.1: count one ARP request. A window starts with a MAC's first request and lasts
    /// `scan_window_ms`; it is reported when it ends, so the count and range are complete.
    fn count_request(&mut self, a: &ArpPkt, now: i64, out: &mut Vec<PEvent>) {
        if a.tpa == a.spa || !util::cidr_contains(self.net, self.prefix, a.tpa) {
            return; // gratuitous ARP / outside the network
        }
        if let Some(w) = self.scans.get(&a.sha) {
            if now - w.start >= self.scan_window_ms {
                let w = self.scans.remove(&a.sha).unwrap();
                self.close_scan(&a.sha, &w, out);
            }
        }
        if !self.scans.contains_key(&a.sha) && self.scans.len() >= SCAN_MAX_MACS {
            // memory cap: drop the oldest window
            if let Some(k) = self.scans.iter().min_by_key(|(_, w)| w.start).map(|(k, _)| k.clone()) {
                self.scans.remove(&k);
            }
        }
        let w = self.scans.entry(a.sha.clone()).or_insert_with(|| ScanWin { start: now, spa: a.spa, targets: HashSet::new() });
        if w.targets.len() < SCAN_MAX_TARGETS {
            w.targets.insert(a.tpa);
        }
        w.spa = a.spa;
    }

    /// F13.1: report and drop windows that have ended (called regularly by the listener loop).
    pub fn flush_scans(&mut self, now: i64) -> Vec<PEvent> {
        let mut out = vec![];
        let done: Vec<String> = self.scans.iter().filter(|(_, w)| now - w.start >= self.scan_window_ms).map(|(k, _)| k.clone()).collect();
        for k in done {
            if let Some(w) = self.scans.remove(&k) {
                self.close_scan(&k, &w, &mut out);
            }
        }
        out
    }

    fn rate_ok(&mut self, key: String, now: i64, every: i64) -> bool {
        match self.noisy.get(&key) {
            Some(t) if now - t < every => false,
            _ => {
                self.noisy.insert(key, now);
                true
            }
        }
    }

    fn gc(&mut self, now: i64) {
        if self.pairs.len() + self.owner.len() + self.noisy.len() + self.last_seen.len() < MAX_ENTRIES {
            return;
        }
        self.pairs.retain(|_, t| now - *t < 3_600_000);
        self.owner.retain(|_, (_, t)| now - *t < 3_600_000);
        self.prev_owner.retain(|_, (_, t)| now - *t < 3_600_000);
        self.noisy.retain(|_, t| now - *t < 3_600_000);
        self.last_seen.retain(|_, (_, t)| now - *t < 86_400_000);
    }

    pub fn feed(&mut self, p: &Pkt, now: i64) -> Vec<PEvent> {
        self.gc(now);
        match p {
            Pkt::Arp(a) => self.on_arp(a, now),
            Pkt::Dhcp(d) => {
                if junk_mac(&d.chaddr) || (d.hostname.is_empty() && d.vendor_class.is_empty()) {
                    return vec![];
                }
                let key = format!("h|{}|{}|{}", d.chaddr, d.hostname, d.vendor_class);
                if !self.rate_ok(key, now, NOISY_RATE_MS) {
                    return vec![];
                }
                vec![PEvent::Hostname { mac: d.chaddr.clone(), name: d.hostname.clone(), vendor_class: d.vendor_class.clone() }]
            }
        }
    }

    fn on_arp(&mut self, a: &ArpPkt, now: i64) -> Vec<PEvent> {
        let mut out = vec![];
        if junk_mac(&a.sha) {
            return out;
        }
        if a.eth_src != a.sha && !junk_mac(&a.eth_src) && self.rate_ok(format!("m|{}|{}", a.eth_src, a.sha), now, NOISY_RATE_MS) {
            out.push(PEvent::Mismatch { eth: a.eth_src.clone(), sha: a.sha.clone(), ip: a.spa.to_string() });
        }
        if a.spa.is_unspecified() {
            // ARP probe (RFC 5227): someone wants to use tpa
            if let Some((m, t)) = self.owner.get(&a.tpa) {
                if *m != a.sha && now - t < CONFLICT_MS && util::cidr_contains(self.net, self.prefix, a.tpa) {
                    let (ma, mb) = (m.clone(), a.sha.clone());
                    if self.rate_ok(format!("c|{}|{}|{}", a.tpa, ma, mb), now, NOISY_RATE_MS) {
                        out.push(PEvent::Conflict { ip: a.tpa.to_string(), mac_a: ma, mac_b: mb });
                    }
                }
            }
            return out;
        }
        if !util::cidr_contains(self.net, self.prefix, a.spa) {
            if self.rate_ok(format!("b|{}|{}", a.spa, a.sha), now, 3_600_000) {
                out.push(PEvent::Bogon { mac: a.sha.clone(), ip: a.spa.to_string() });
            }
            return out;
        }
        if a.op == 1 {
            self.count_request(a, now, &mut out);
        }
        let ip = a.spa;
        let mac = a.sha.clone();
        self.last_seen.insert(mac.clone(), (ip.to_string(), now));
        let mut changed = false;
        match self.owner.get(&ip).cloned() {
            Some((cur, t)) if cur != mac => {
                changed = true;
                let flip = matches!(self.prev_owner.get(&ip), Some((p, tc)) if *p == mac && now - tc < FLIP_MS);
                if flip {
                    out.push(PEvent::FlipFlop { ip: ip.to_string(), from: cur.clone(), to: mac.clone() });
                } else if now - t < CONFLICT_MS {
                    out.push(PEvent::Conflict { ip: ip.to_string(), mac_a: cur.clone(), mac_b: mac.clone() });
                }
                self.prev_owner.insert(ip, (cur, now));
                self.owner.insert(ip, (mac.clone(), now));
            }
            _ => {
                self.owner.insert(ip, (mac.clone(), now));
            }
        }
        let key = (ip, mac.clone());
        let fresh = !matches!(self.pairs.get(&key), Some(t) if now - t < PAIR_RATE_MS);
        if fresh || changed {
            self.pairs.insert(key, now);
            out.push(PEvent::Seen { mac, ip: ip.to_string() });
        }
        out
    }
}

// ---------------------------------------------------------------- socket (Linux / Android only)

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// BPF program: accept ARP, or IPv4 UDP (unfragmented) with destination port 67 or 68.
pub const BPF: [(u16, u8, u8, u32); 13] = [
    (0x28, 0, 0, 12),      // ldh [12]           ethertype
    (0x15, 10, 0, 0x0806), // jeq ARP → accept
    (0x15, 0, 8, 0x0800),  // jeq IPv4 else drop
    (0x30, 0, 0, 23),      // ldb [23]           protocol
    (0x15, 0, 6, 17),      // jeq UDP else drop
    (0x28, 0, 0, 20),      // ldh [20]           flags/fragment offset
    (0x45, 4, 0, 0x1fff),  // jset fragment → drop
    (0xb1, 0, 0, 14),      // ldxb 4*([14]&0xf)  IP header length
    (0x48, 0, 0, 16),      // ldh [x+16]         UDP destination port
    (0x15, 2, 0, 67),      // jeq 67 → accept
    (0x15, 1, 0, 68),      // jeq 68 → accept, else drop
    (0x06, 0, 0, 0),       // drop
    (0x06, 0, 0, 0x40000), // accept
];

#[cfg(target_os = "linux")]
pub struct RawSock {
    fd: i32,
}

#[cfg(target_os = "linux")]
impl Drop for RawSock {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}

#[cfg(target_os = "linux")]
impl RawSock {
    pub fn open(iface: &str) -> Result<RawSock, String> {
        use std::ffi::CString;
        let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(libc::EPERM) || e.raw_os_error() == Some(libc::EACCES) { msg!("passive.err_perm") } else { msg!("passive.err_socket", e) });
        }
        let s = RawSock { fd };
        let mut prog: Vec<libc::sock_filter> = BPF.iter().map(|&(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k }).collect();
        let fprog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
        let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fprog as *const _ as *const libc::c_void, std::mem::size_of::<libc::sock_fprog>() as u32) };
        if r < 0 {
            return Err(msg!("passive.err_bpf", std::io::Error::last_os_error()));
        }
        let name = CString::new(iface).map_err(|_| msg!("passive.err_iface_name"))?;
        let idx = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if idx == 0 {
            return Err(msg!("passive.err_no_iface", iface));
        }
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = proto as u16;
        sll.sll_ifindex = idx as i32;
        let r = unsafe { libc::bind(fd, &sll as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_ll>() as u32) };
        if r < 0 {
            return Err(msg!("passive.err_bind", iface, std::io::Error::last_os_error()));
        }
        let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
        unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32);
        }
        Ok(s)
    }

    /// Ok(None) on the 1-second receive timeout.
    pub fn recv(&self, buf: &mut [u8]) -> Result<Option<usize>, String> {
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(None),
                _ => Err(e.to_string()),
            };
        }
        Ok(Some(n as usize))
    }
}

#[cfg(not(target_os = "linux"))]
pub struct RawSock;

#[cfg(not(target_os = "linux"))]
impl RawSock {
    pub fn open(_iface: &str) -> Result<RawSock, String> {
        Err(msg!("passive.err_platform"))
    }
    pub fn recv(&self, _buf: &mut [u8]) -> Result<Option<usize>, String> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arp(eth: [u8; 6], op: u16, sha: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
        let mut b = vec![0xff; 6];
        b.extend(eth);
        b.extend([0x08, 0x06, 0, 1, 0x08, 0, 6, 4]);
        b.extend(op.to_be_bytes());
        b.extend(sha);
        b.extend(spa);
        b.extend([0; 6]);
        b.extend(tpa);
        b
    }

    const A: [u8; 6] = [0xaa, 0xbb, 0xcc, 0, 0, 1];
    const B: [u8; 6] = [0xaa, 0xbb, 0xcc, 0, 0, 2];

    fn an() -> Analyzer {
        Analyzer::new("192.168.1.0".parse().unwrap(), 24)
    }

    #[test]
    fn parse_arp() {
        let f = arp(A, 1, A, [192, 168, 1, 9], [192, 168, 1, 2]);
        let Some(Pkt::Arp(p)) = parse_frame(&f) else { panic!() };
        assert_eq!(p.sha, "AA:BB:CC:00:00:01");
        assert_eq!(p.spa.to_string(), "192.168.1.9");
        assert_eq!(p.op, 1);
        assert!(parse_frame(&f[..30]).is_none(), "truncated");
        assert!(parse_frame(&[]).is_none());
    }

    fn dhcp(name: &str, vc: &str, op: u8) -> Vec<u8> {
        let mut b = vec![0xff; 6];
        b.extend(A);
        b.extend([0x08, 0x00]);
        b.extend([0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]);
        b.extend([0, 68, 0, 67, 0, 0, 0, 0]);
        let mut bootp = vec![0u8; 236];
        bootp[0] = op;
        bootp[28..34].copy_from_slice(&A);
        b.extend(bootp);
        b.extend([0x63, 0x82, 0x53, 0x63, 53, 1, 1]);
        b.extend([12, name.len() as u8]);
        b.extend(name.as_bytes());
        b.extend([60, vc.len() as u8]);
        b.extend(vc.as_bytes());
        b.push(255);
        b
    }

    #[test]
    fn parse_dhcp() {
        let Some(Pkt::Dhcp(d)) = parse_frame(&dhcp("Johns-iPhone", "android-dhcp-11", 1)) else { panic!() };
        assert_eq!((d.chaddr.as_str(), d.hostname.as_str(), d.vendor_class.as_str(), d.msg_type), ("AA:BB:CC:00:00:01", "Johns-iPhone", "android-dhcp-11", 1));
        assert!(parse_frame(&dhcp("x", "y", 2)).is_none(), "server replies are ignored");
        let mut bad = dhcp("x", "y", 1);
        let n = bad.len();
        bad[n - 2] = 200; // option length runs past the end
        bad.truncate(n - 1);
        let _ = parse_frame(&bad); // must not panic
    }

    #[test]
    fn seen_is_rate_limited() {
        let mut a = an();
        let f = parse_frame(&arp(A, 1, A, [192, 168, 1, 9], [192, 168, 1, 2])).unwrap();
        assert_eq!(a.feed(&f, 0), vec![PEvent::Seen { mac: "AA:BB:CC:00:00:01".into(), ip: "192.168.1.9".into() }]);
        assert!(a.feed(&f, 30_000).is_empty());
        assert_eq!(a.feed(&f, 61_000).len(), 1);
        assert_eq!(a.last_seen["AA:BB:CC:00:00:01"].1, 61_000);
    }

    #[test]
    fn conflict_and_flip_flop() {
        let mut a = an();
        let fa = parse_frame(&arp(A, 2, A, [192, 168, 1, 9], [192, 168, 1, 2])).unwrap();
        let fb = parse_frame(&arp(B, 2, B, [192, 168, 1, 9], [192, 168, 1, 2])).unwrap();
        a.feed(&fa, 0);
        let e = a.feed(&fb, 10_000);
        assert!(e.iter().any(|x| matches!(x, PEvent::Conflict { .. })), "{:?}", e);
        assert!(e.iter().any(|x| matches!(x, PEvent::Seen { .. })), "an owner change is always reported");
        let e = a.feed(&fa, 20_000);
        assert!(e.iter().any(|x| matches!(x, PEvent::FlipFlop { from, to, .. } if from == "AA:BB:CC:00:00:02" && to == "AA:BB:CC:00:00:01")), "{:?}", e);
        // a slow, one-way change (DHCP reassignment) is neither
        let mut a = an();
        a.feed(&fa, 0);
        let e = a.feed(&fb, 3_600_000);
        assert!(!e.iter().any(|x| matches!(x, PEvent::Conflict { .. } | PEvent::FlipFlop { .. })), "{:?}", e);
    }

    #[test]
    fn probe_conflict_mismatch_bogon() {
        let mut a = an();
        a.feed(&parse_frame(&arp(A, 2, A, [192, 168, 1, 9], [192, 168, 1, 2])).unwrap(), 0);
        let probe = parse_frame(&arp(B, 1, B, [0, 0, 0, 0], [192, 168, 1, 9])).unwrap();
        assert!(matches!(a.feed(&probe, 5_000)[..], [PEvent::Conflict { .. }]));
        let mm = parse_frame(&arp(B, 2, A, [192, 168, 1, 9], [192, 168, 1, 2])).unwrap();
        assert!(a.feed(&mm, 6_000).iter().any(|x| matches!(x, PEvent::Mismatch { .. })));
        assert!(!a.feed(&mm, 7_000).iter().any(|x| matches!(x, PEvent::Mismatch { .. })), "rate limited");
        let bogon = parse_frame(&arp(B, 1, B, [192, 168, 9, 9], [192, 168, 1, 2])).unwrap();
        assert!(matches!(a.feed(&bogon, 8_000)[..], [PEvent::Bogon { .. }]));
        let zero = parse_frame(&arp(B, 1, [0; 6], [192, 168, 1, 5], [192, 168, 1, 2])).unwrap();
        assert!(a.feed(&zero, 9_000).is_empty());
    }

    #[test]
    fn v033_scan_window() {
        let mut z = an();
        let req = |i: u8| parse_frame(&arp(B, 1, B, [192, 168, 1, 77], [192, 168, 1, i])).unwrap();
        let mut evs = vec![];
        for i in 1..=30 {
            evs.extend(z.feed(&req(i), 1_000 + i as i64));
        }
        evs.extend(z.feed(&req(5), 2_000)); // a repeat is one address
        assert!(!evs.iter().any(|e| matches!(e, PEvent::Scan { .. })), "reported only when the window ends");
        assert!(z.flush_scans(30_000).is_empty(), "window still open");
        let ev = z.flush_scans(61_001);
        assert_eq!(ev.len(), 1);
        let PEvent::Scan { mac, ip, count, lo, hi, secs } = &ev[0] else { panic!() };
        assert_eq!((mac.as_str(), ip.as_str(), *count, lo.as_str(), hi.as_str(), *secs), ("AA:BB:CC:00:00:02", "192.168.1.77", 30, "192.168.1.1", "192.168.1.30", 60));
        assert!(z.flush_scans(200_000).is_empty(), "reported once");
        // the next window reports again (continuous scanning = continuous alerts)
        for i in 1..=25 {
            z.feed(&req(i), 300_000 + i as i64);
        }
        let mut e2 = vec![];
        e2.extend(z.feed(&req(1), 361_000)); // the next request closes the old window itself
        assert_eq!(e2.iter().filter(|e| matches!(e, PEvent::Scan { count: 25, .. })).count(), 1);
        // below the threshold: nothing
        let mut z = an();
        for i in 1..=10 {
            z.feed(&req(i), i as i64);
        }
        assert!(z.flush_scans(100_000).is_empty());
        // replies, gratuitous ARP and targets outside the network do not count
        let mut z = an();
        z.scan_threshold = 2;
        z.feed(&parse_frame(&arp(B, 2, B, [192, 168, 1, 77], [192, 168, 1, 1])).unwrap(), 1);
        z.feed(&parse_frame(&arp(B, 1, B, [192, 168, 1, 77], [192, 168, 1, 77])).unwrap(), 2);
        z.feed(&parse_frame(&arp(B, 1, B, [192, 168, 1, 77], [192, 168, 0, 1])).unwrap(), 3);
        z.feed(&parse_frame(&arp(B, 1, B, [192, 168, 1, 77], [192, 168, 1, 2])).unwrap(), 4);
        assert!(z.flush_scans(100_000).is_empty(), "only one real target");
    }

    #[test]
    fn bpf_jumps_stay_in_range() {
        for (i, (code, jt, jf, _)) in BPF.iter().enumerate() {
            if code & 0x07 == 0x05 {
                assert!(i + 1 + (*jt as usize) < BPF.len() && i + 1 + (*jf as usize) < BPF.len(), "insn {}", i);
            }
        }
        assert_eq!(BPF[1 + 1 + 10].0, 0x06, "ARP jumps to a return");
        assert_eq!(BPF[12].3, 0x40000);
    }
}
