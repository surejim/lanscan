//! Kernel neighbour (ARP) table with NUD states, read over rtnetlink (BUG-01).
//!
//! `/proc/net/arp` cannot tell a REACHABLE entry from a STALE one: both carry flag 0x2, and the
//! kernel keeps STALE entries indefinitely on small networks (below `gc_thresh1`). Only REACHABLE
//! entries prove that a device answered recently, so presence evidence must come from here.

// The full NUD set and state_name() document the kernel states; some are only used by tests.
#![allow(dead_code)]

use std::net::Ipv4Addr;

pub const NUD_INCOMPLETE: u16 = 0x01;
pub const NUD_REACHABLE: u16 = 0x02;
pub const NUD_STALE: u16 = 0x04;
pub const NUD_DELAY: u16 = 0x08;
pub const NUD_PROBE: u16 = 0x10;
pub const NUD_FAILED: u16 = 0x20;
pub const NUD_NOARP: u16 = 0x40;
pub const NUD_PERMANENT: u16 = 0x80;

const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const AF_INET: u8 = 2;

#[derive(Debug, Clone, PartialEq)]
pub struct Neigh {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub state: u16,
    pub ifindex: i32,
}

impl Neigh {
    pub fn reachable(&self) -> bool {
        self.state & NUD_REACHABLE != 0
    }
}

pub fn state_name(s: u16) -> &'static str {
    match s {
        NUD_INCOMPLETE => "INCOMPLETE",
        NUD_REACHABLE => "REACHABLE",
        NUD_STALE => "STALE",
        NUD_DELAY => "DELAY",
        NUD_PROBE => "PROBE",
        NUD_FAILED => "FAILED",
        NUD_NOARP => "NOARP",
        NUD_PERMANENT => "PERMANENT",
        _ => "OTHER",
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// Build an RTM_GETNEIGH dump request for IPv4 (nlmsghdr + ndmsg, native endian).
pub fn dump_request(seq: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(28);
    v.extend_from_slice(&28u32.to_ne_bytes());
    v.extend_from_slice(&RTM_GETNEIGH.to_ne_bytes());
    v.extend_from_slice(&(0x01u16 | 0x300).to_ne_bytes()); // NLM_F_REQUEST | NLM_F_DUMP
    v.extend_from_slice(&seq.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes());
    v.extend_from_slice(&[AF_INET, 0, 0, 0]); // ndm_family, pad1, pad2
    v.extend_from_slice(&0i32.to_ne_bytes()); // ifindex
    v.extend_from_slice(&0u16.to_ne_bytes()); // state
    v.extend_from_slice(&[0, 0]); // flags, type
    v
}

/// Parse one datagram of a neighbour dump. Returns Ok(true) when the dump is complete.
pub fn parse_dump(buf: &[u8], out: &mut Vec<Neigh>) -> Result<bool, String> {
    let mut off = 0;
    while off + 16 <= buf.len() {
        let len = u32_at(buf, off) as usize;
        if len < 16 || off + len > buf.len() {
            return Err("bad netlink message length".into());
        }
        let typ = u16_at(buf, off + 4);
        match typ {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = if len >= 20 { u32_at(buf, off + 16) as i32 } else { 0 };
                if code != 0 {
                    return Err(format!("netlink error {}", -code));
                }
            }
            RTM_NEWNEIGH if len >= 28 => {
                let m = &buf[off + 16..off + len];
                let family = m[0];
                let ifindex = i32::from_ne_bytes([m[4], m[5], m[6], m[7]]);
                let state = u16_at(m, 8);
                let mut ip = None;
                let mut mac = None;
                let mut a = 12;
                while a + 4 <= m.len() {
                    let alen = u16_at(m, a) as usize;
                    let atyp = u16_at(m, a + 2) & 0x3fff;
                    if alen < 4 || a + alen > m.len() {
                        break;
                    }
                    let data = &m[a + 4..a + alen];
                    if atyp == NDA_DST && data.len() == 4 {
                        ip = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
                    } else if atyp == NDA_LLADDR && data.len() == 6 {
                        mac = Some(data.iter().map(|x| format!("{:02X}", x)).collect::<Vec<_>>().join(":"));
                    }
                    a += align4(alen);
                }
                if let (AF_INET, Some(ip), Some(mac)) = (family, ip, mac) {
                    if mac != "00:00:00:00:00:00" {
                        out.push(Neigh { ip, mac, state, ifindex });
                    }
                }
            }
            _ => {}
        }
        off += align4(len);
    }
    Ok(false)
}

/// Read the IPv4 neighbour table with states.
#[cfg(target_os = "linux")]
pub fn dump() -> Result<Vec<Neigh>, String> {
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
        if fd < 0 {
            return Err(format!("cannot create the netlink socket: {}", std::io::Error::last_os_error()));
        }
        struct Fd(i32);
        impl Drop for Fd {
            fn drop(&mut self) {
                unsafe { libc::close(self.0) };
            }
        }
        let _g = Fd(fd);
        let tv = libc::timeval { tv_sec: 2, tv_usec: 0 };
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &tv as *const _ as *const libc::c_void, std::mem::size_of::<libc::timeval>() as u32);
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as u16;
        let req = dump_request(1);
        let n = libc::sendto(fd, req.as_ptr() as *const libc::c_void, req.len(), 0, &sa as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32);
        if n < 0 {
            return Err(format!("cannot send the netlink request: {}", std::io::Error::last_os_error()));
        }
        let mut out = vec![];
        let mut buf = vec![0u8; 32768];
        for _ in 0..1000 {
            let r = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if r < 0 {
                return Err(format!("cannot read the netlink reply: {}", std::io::Error::last_os_error()));
            }
            if parse_dump(&buf[..r as usize], &mut out)? {
                return Ok(out);
            }
        }
        Err("netlink reply too long".into())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn dump() -> Result<Vec<Neigh>, String> {
    Err("netlink is not supported on this system".into())
}

static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Dump for presence evidence: on failure, log the reason once and return None, so callers
/// fall back to scan + passive evidence only (never to `/proc/net/arp`).
pub fn dump_for_evidence() -> Option<Vec<Neigh>> {
    match dump() {
        Ok(v) => Some(v),
        Err(e) => {
            if !WARNED.swap(true, std::sync::atomic::Ordering::SeqCst) {
                crate::applog!("cannot read neighbour states ({}); the ARP table is no longer used as online evidence", e);
            }
            None
        }
    }
}

/// REACHABLE entries inside the target network.
pub fn reachable_in(v: &[Neigh], net: Ipv4Addr, prefix: u8) -> Vec<(String, String)> {
    v.iter().filter(|n| n.reachable() && crate::util::cidr_contains(net, prefix, n.ip)).map(|n| (n.ip.to_string(), n.mac.clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rta(typ: u16, data: &[u8]) -> Vec<u8> {
        let mut v = vec![];
        v.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        v.extend_from_slice(&typ.to_ne_bytes());
        v.extend_from_slice(data);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn msg(ip: [u8; 4], mac: [u8; 6], state: u16) -> Vec<u8> {
        let mut body = vec![AF_INET, 0, 0, 0];
        body.extend_from_slice(&2i32.to_ne_bytes());
        body.extend_from_slice(&state.to_ne_bytes());
        body.extend_from_slice(&[0, 1]);
        body.extend(rta(NDA_DST, &ip));
        body.extend(rta(NDA_LLADDR, &mac));
        let mut v = vec![];
        v.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        v.extend_from_slice(&RTM_NEWNEIGH.to_ne_bytes());
        v.extend_from_slice(&2u16.to_ne_bytes());
        v.extend_from_slice(&[0; 8]);
        v.extend(body);
        v
    }

    fn done() -> Vec<u8> {
        let mut v = vec![];
        v.extend_from_slice(&20u32.to_ne_bytes());
        v.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        v.extend_from_slice(&[0; 14]);
        v
    }

    #[test]
    fn bug01_parse_states() {
        let mut b = vec![];
        let states = [NUD_REACHABLE, NUD_STALE, NUD_DELAY, NUD_PROBE, NUD_FAILED, NUD_INCOMPLETE];
        for (i, s) in states.iter().enumerate() {
            b.extend(msg([192, 168, 1, 10 + i as u8], [0xAA, 0xBB, 0xCC, 0, 0, i as u8], *s));
        }
        let mut out = vec![];
        assert_eq!(parse_dump(&b, &mut out), Ok(false));
        assert_eq!(out.len(), 6);
        assert_eq!(out[0].ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(out[0].mac, "AA:BB:CC:00:00:00");
        let reach: Vec<bool> = out.iter().map(|n| n.reachable()).collect();
        assert_eq!(reach, vec![true, false, false, false, false, false]);
        assert_eq!(state_name(out[1].state), "STALE");
        let mut out2 = vec![];
        assert_eq!(parse_dump(&done(), &mut out2), Ok(true));
    }

    #[test]
    fn bug01_parse_rejects_garbage() {
        let mut out = vec![];
        let mut b = msg([10, 0, 0, 1], [1, 2, 3, 4, 5, 6], NUD_REACHABLE);
        b[0] = 200; // length beyond buffer
        assert!(parse_dump(&b, &mut out).is_err());
        // zero MAC is dropped
        let z = msg([10, 0, 0, 2], [0; 6], NUD_REACHABLE);
        parse_dump(&z, &mut out).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn bug01_request_shape() {
        let r = dump_request(7);
        assert_eq!(r.len(), 28);
        assert_eq!(u32_at(&r, 0), 28);
        assert_eq!(u16_at(&r, 4), RTM_GETNEIGH);
        assert_eq!(r[16], AF_INET);
    }

    /// Live check on Linux. With LANSCAN_TEST_STALE_IP set (root, after
    /// `ip neigh replace <ip> lladdr <mac> dev eth0 nud stale`) the entry must read as STALE.
    #[cfg(target_os = "linux")]
    #[test]
    fn bug01_live_dump() {
        let v = dump().expect("netlink dump");
        if let Ok(ip) = std::env::var("LANSCAN_TEST_STALE_IP") {
            let ip: Ipv4Addr = ip.parse().unwrap();
            let n = v.iter().find(|n| n.ip == ip).expect("stale entry present");
            assert_eq!(n.state, NUD_STALE);
            assert!(!n.reachable());
        }
    }
}
