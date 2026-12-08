//! Scan engine: capability detection and fallback chain
//! (system nmap → TCP sweep + /proc/net/arp; mock replay in dev profile).
//! The AF_PACKET built-in ARP scanner is not part of this build (see README).

use crate::util::{self, run_cmd};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct Host {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Mode {
    Nmap { path: String, datadir: Option<String> },
    TcpSweep,
    Mock { dir: PathBuf },
    Unavailable,
}

impl Mode {
    pub fn name(&self) -> &'static str {
        match self {
            Mode::Nmap { .. } => "nmap",
            Mode::TcpSweep => "tcpsweep",
            Mode::Mock { .. } => "mock",
            Mode::Unavailable => "none",
        }
    }
}

pub struct ScanResult {
    pub hosts: Vec<Host>,
    pub raw: String,
    pub skipped_no_mac: usize,
}

/// Parse nmap "normal" output (`-oN`). Hosts without a MAC line (e.g. the scanning host itself
/// on some builds) are counted in `skipped_no_mac`, because the registry is keyed by MAC.
pub fn parse_nmap_output(text: &str) -> (Vec<Host>, usize) {
    let mut hosts = vec![];
    let mut cur_ip: Option<String> = None;
    let mut cur_has_mac = false;
    let mut skipped = 0;
    let finish = |ip: &mut Option<String>, has: &mut bool, skipped: &mut usize| {
        if ip.is_some() && !*has {
            *skipped += 1;
        }
        *ip = None;
        *has = false;
    };
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(rest) = line.strip_prefix("Nmap scan report for ") {
            finish(&mut cur_ip, &mut cur_has_mac, &mut skipped);
            // "host.name (10.0.0.1)" or "10.0.0.1"
            let ip = if let (Some(a), Some(b)) = (rest.rfind('('), rest.rfind(')')) {
                rest.get(a + 1..b).unwrap_or("").to_string()
            } else {
                rest.trim().to_string()
            };
            if util::is_ipv4(&ip) {
                cur_ip = Some(ip);
            }
        } else if let Some(rest) = line.strip_prefix("MAC Address: ") {
            let Some(ip) = cur_ip.clone() else { continue };
            let (mac_s, vendor) = match rest.split_once(' ') {
                Some((m, v)) => {
                    let v = v.trim();
                    let v = v.strip_prefix('(').and_then(|x| x.strip_suffix(')')).unwrap_or(v);
                    (m, v.to_string())
                }
                None => (rest, String::new()),
            };
            if let Some(mac) = util::norm_mac(mac_s) {
                hosts.push(Host { ip, mac, vendor: if vendor.is_empty() { "Unknown".into() } else { vendor } });
                cur_has_mac = true;
            }
        }
    }
    finish(&mut cur_ip, &mut cur_has_mac, &mut skipped);
    // de-duplicate by MAC (keep first)
    let mut seen = std::collections::HashSet::new();
    hosts.retain(|h| seen.insert(h.mac.clone()));
    (hosts, skipped)
}

/// TCP-sweep result from the neighbour table: REACHABLE entries, or any entry with a MAC whose
/// address answered the probe (connected or refused) during this sweep.
pub fn sweep_hosts(nb: &[crate::neigh::Neigh], answered: &[Ipv4Addr], net: Ipv4Addr, prefix: u8) -> Vec<Host> {
    let mut v: Vec<Host> = vec![];
    for n in nb {
        if !util::cidr_contains(net, prefix, n.ip) || v.iter().any(|h| h.ip == n.ip.to_string()) {
            continue;
        }
        let failed = n.state & (crate::neigh::NUD_FAILED | crate::neigh::NUD_INCOMPLETE) != 0;
        if n.reachable() || (!failed && answered.contains(&n.ip)) {
            v.push(Host { ip: n.ip.to_string(), mac: n.mac.clone(), vendor: "Unknown".into() });
        }
    }
    v
}

/// Parse /proc/net/arp; only complete entries (flags 0x2) inside the target network.
pub fn parse_proc_arp(text: &str, net: Ipv4Addr, prefix: u8) -> Vec<Host> {
    let mut v = vec![];
    for l in text.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let Ok(ip) = f[0].parse::<Ipv4Addr>() else { continue };
        let flags = u32::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap_or(0);
        if flags & 0x2 == 0 || !util::cidr_contains(net, prefix, ip) {
            continue;
        }
        if let Some(mac) = util::norm_mac(f[3]) {
            if mac != "00:00:00:00:00:00" {
                v.push(Host { ip: ip.to_string(), mac, vendor: "Unknown".into() });
            }
        }
    }
    v
}

fn nmap_ok(path: &str) -> bool {
    run_cmd(path, &["--version"], None, Duration::from_secs(10)).map(|o| o.stdout.contains("Nmap")).unwrap_or(false)
}

/// Capability detection. `exclude` lists mode names that just failed at runtime.
pub fn detect(nmap_cfg: &str, mock_dir: Option<&Path>, exclude: &[&str]) -> Mode {
    if let Some(d) = mock_dir {
        return Mode::Mock { dir: d.to_path_buf() };
    }
    if !exclude.contains(&"nmap") {
        let mut cands: Vec<(String, Option<String>)> = vec![];
        if !nmap_cfg.is_empty() {
            cands.push((nmap_cfg.to_string(), None));
        }
        cands.push(("/data/local/nmap/usr/bin/nmap".into(), Some("/data/local/nmap/usr/share/nmap".into())));
        if let Some(p) = util::which("nmap") {
            cands.push((p.to_string_lossy().into_owned(), None));
        }
        for (p, dd) in cands {
            if Path::new(&p).exists() && nmap_ok(&p) {
                let datadir = dd.filter(|d| Path::new(d).is_dir());
                return Mode::Nmap { path: p, datadir };
            }
        }
    }
    if !exclude.contains(&"tcpsweep") && Path::new("/proc/net/arp").exists() {
        return Mode::TcpSweep;
    }
    Mode::Unavailable
}

pub fn run(mode: &Mode, cidr: &str, tmp_dir: &Path, mock_index: usize) -> Result<ScanResult, String> {
    let (net, prefix) = util::parse_cidr(cidr)?;
    match mode {
        Mode::Nmap { path, datadir } => {
            let out = tmp_dir.join(".nmap_out.tmp");
            let _ = std::fs::remove_file(&out);
            let out_s = out.to_string_lossy().into_owned();
            let target = format!("{}/{}", net, prefix);
            let mut args: Vec<&str> = vec![];
            if let Some(d) = datadir {
                args.push("--datadir");
                args.push(d);
            }
            args.extend(["-sn", "-PR", "-oN", out_s.as_str(), target.as_str()]);
            let r = run_cmd(path, &args, None, Duration::from_secs(180))?;
            let raw = std::fs::read_to_string(&out).map_err(|e| msg!("scan.err_read_nmap", e, r.code, r.stderr.trim()))?;
            let _ = std::fs::remove_file(&out);
            if r.code != 0 {
                return Err(msg!("scan.err_nmap_exit", r.code, r.stderr.trim()));
            }
            let (hosts, skipped) = parse_nmap_output(&raw);
            Ok(ScanResult { hosts, raw, skipped_no_mac: skipped })
        }
        Mode::TcpSweep => {
            let ips = util::cidr_hosts(net, prefix);
            let chunks: Vec<Vec<Ipv4Addr>> = ips.chunks(ips.len().div_ceil(64).max(1)).map(|c| c.to_vec()).collect();
            let hs: Vec<_> = chunks
                .into_iter()
                .map(|c| {
                    std::thread::spawn(move || {
                        let mut answered = vec![];
                        for ip in c {
                            // any outcome triggers ARP resolution for the address
                            match TcpStream::connect_timeout(&SocketAddr::from((ip, 80)), Duration::from_millis(300)) {
                                Ok(_) => answered.push(ip),
                                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => answered.push(ip),
                                Err(_) => {}
                            }
                        }
                        answered
                    })
                })
                .collect();
            let mut answered: Vec<Ipv4Addr> = vec![];
            for h in hs {
                answered.extend(h.join().unwrap_or_default());
            }
            // BUG-01: STALE neighbour entries survive power-off; trust REACHABLE ones, plus any
            // entry for an address that answered the TCP probe just now.
            let hosts = match crate::neigh::dump_for_evidence() {
                Some(nb) => sweep_hosts(&nb, &answered, net, prefix),
                None => {
                    let text = std::fs::read_to_string("/proc/net/arp").map_err(|e| msg!("scan.err_arp", e))?;
                    parse_proc_arp(&text, net, prefix)
                }
            };
            let mut raw = format!("# lanscan-web TcpSweep {}/{} at {}\n", net, prefix, util::fmt_dt(util::now_ms()));
            for h in &hosts {
                raw.push_str(&format!("{} {}\n", h.ip, h.mac));
            }
            Ok(ScanResult { hosts, raw, skipped_no_mac: 0 })
        }
        Mode::Mock { dir } => {
            let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
                .map_err(|e| msg!("scan.err_mock_dir", e))?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().map(|x| x == "txt").unwrap_or(false))
                .collect();
            files.sort();
            if files.is_empty() {
                return Err(msg!("scan.err_mock_empty"));
            }
            let f = &files[mock_index % files.len()];
            let raw = std::fs::read_to_string(f).map_err(|e| e.to_string())?;
            if raw.contains("#FAIL") {
                return Err(msg!("scan.err_mock_fail", f.display()));
            }
            let (hosts, skipped) = parse_nmap_output(&raw);
            Ok(ScanResult { hosts, raw, skipped_no_mac: skipped })
        }
        Mode::Unavailable => Err(msg!("scan.err_none")),
    }
}

pub fn mock_sample_names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".txt")).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// Create the PRE-3 sample set (test plan §0.3) from the embedded nmap sample.
pub fn write_mock_samples(dir: &Path, base: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let s1 = base.replace("\r\n", "\n");
    let s2 = {
        let mut out = vec![];
        let mut skip = 0;
        for l in s1.lines() {
            if l == "Nmap scan report for 192.168.1.7" {
                skip = 3;
            }
            if skip > 0 {
                skip -= 1;
                continue;
            }
            out.push(l);
        }
        out.join("\n") + "\n"
    };
    let s3 = s1.replace("AA:BB:CC:11:22:33", "AA:BB:CC:11:22:44");
    let s4 = s1.replace("Nmap scan report for 192.168.1.4\n", "Nmap scan report for 192.168.1.20\n");
    let s5 = s1.replace("00:00:5E:00:53:01", "00:11:22:33:44:55");
    let s6 = s1.replace(
        "# Nmap done",
        "Nmap scan report for 192.168.1.30\nHost is up (0.0040s latency).\nMAC Address: 5A:00:00:00:00:01 (Unknown)\n# Nmap done",
    );
    for (n, t) in [("s1.txt", &s1), ("s2.txt", &s2), ("s3.txt", &s3), ("s4.txt", &s4), ("s5.txt", &s5), ("s6.txt", &s6)] {
        std::fs::write(dir.join(n), t)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = include_str!("../assets/scan_sample.txt");

    #[test]
    fn ut02_sample() {
        let (h, skipped) = parse_nmap_output(SAMPLE);
        assert_eq!(h.len(), 6);
        assert_eq!(skipped, 0);
        assert_eq!(h[0], Host { ip: "192.168.1.1".into(), mac: "00:00:5E:00:53:01".into(), vendor: "TP-Link Technologies".into() });
        assert_eq!(h[1].vendor, "Unknown");
        assert_eq!(h[5].ip, "192.168.1.15");
    }

    #[test]
    fn ut03_variants() {
        let t = "Nmap scan report for router.lan (10.0.0.1)\nHost is up.\nMAC Address: 00:11:22:33:44:55 (Hon Hai Precision Ind. Co. (Foxconn))\nNmap scan report for 10.0.0.9\nHost is up.\nNmap scan report for 10.0.0.10\nMAC Address: 00:11:22:33:44:66\n# Nmap done at x -- 256 IP addresses (0 hosts up)";
        let (h, skipped) = parse_nmap_output(t);
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].ip, "10.0.0.1");
        assert_eq!(h[0].vendor, "Hon Hai Precision Ind. Co. (Foxconn)");
        assert_eq!(h[1].vendor, "Unknown");
        assert_eq!(skipped, 1);
        assert_eq!(parse_nmap_output("# Nmap done -- 256 IP addresses (0 hosts up)").0.len(), 0);
    }

    #[test]
    fn ut04_garbage_no_panic() {
        let junk = "Nmap scan report for (\nMAC Address: \nMAC Address: zz\nNmap scan report for 999.1.1.1\nMAC Address: 00:11:22:33:44:55 (x\n\u{0}\u{1}";
        let (h, _) = parse_nmap_output(junk);
        assert!(h.is_empty());
        let long = "x".repeat(100_000);
        let _ = parse_nmap_output(&long);
        let truncated = &SAMPLE[..SAMPLE.len() / 2];
        let _ = parse_nmap_output(truncated);
    }

    #[test]
    fn proc_arp() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.2        0x1         0x2         00:00:5e:00:53:01     *        eth0\n192.168.1.50       0x1         0x0         00:00:00:00:00:00     *        eth0\n192.168.9.1      0x1         0x2         aa:aa:aa:aa:aa:aa     *        eth1\n";
        let h = parse_proc_arp(t, "192.168.1.0".parse().unwrap(), 24);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].mac, "00:00:5E:00:53:01");
    }

    #[test]
    fn mock_samples_match_pre3() {
        let d = std::env::temp_dir().join(format!("lanscan_mock_{}", util::rand_hex(4)));
        write_mock_samples(&d, SAMPLE).unwrap();
        let get = |i: usize| run(&Mode::Mock { dir: d.clone() }, "192.168.1.0/24", &d, i).unwrap().hosts;
        assert_eq!(get(0).len(), 6);
        assert_eq!(get(1).len(), 5);
        assert!(get(2).iter().any(|h| h.mac == "AA:BB:CC:11:22:44"));
        assert!(get(3).iter().any(|h| h.ip == "192.168.1.20" && h.mac == "02:00:5E:00:53:04"));
        assert!(get(4).iter().any(|h| h.ip == "192.168.1.1" && h.mac == "00:11:22:33:44:55"));
        assert_eq!(get(5).len(), 7);
        assert_eq!(get(6).len(), 6, "wraps around");
    }

    #[test]
    fn bug01_sweep_ignores_stale() {
        use crate::neigh::*;
        let n = |ip: &str, mac: &str, state: u16| Neigh { ip: ip.parse().unwrap(), mac: mac.into(), state, ifindex: 2 };
        let nb = vec![
            n("192.168.1.2", "AA:00:00:00:00:02", NUD_REACHABLE),
            n("192.168.1.3", "AA:00:00:00:00:03", NUD_STALE),
            n("192.168.1.4", "AA:00:00:00:00:04", NUD_DELAY),
            n("192.168.1.5", "AA:00:00:00:00:05", NUD_FAILED),
            n("192.168.9.1", "AA:00:00:00:00:09", NUD_REACHABLE),
        ];
        let answered: Vec<Ipv4Addr> = vec!["192.168.1.4".parse().unwrap(), "192.168.1.5".parse().unwrap()];
        let h = sweep_hosts(&nb, &answered, "192.168.1.0".parse().unwrap(), 24);
        let ips: Vec<&str> = h.iter().map(|x| x.ip.as_str()).collect();
        assert_eq!(ips, vec!["192.168.1.2", "192.168.1.4"], "STALE without an answer is offline; FAILED never counts");
    }
}
