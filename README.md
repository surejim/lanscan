# lanscan-web

[中文说明](README.zh-CN.md)

A small LAN monitor in a single static binary. It scans your home network on a schedule, keeps a registry of every device it has seen (by MAC address), and alerts you when something changes: a new device, an IP that suddenly belongs to another MAC, a gateway MAC change, a must-stay-online device going down, or a device sweeping the LAN with ARP requests. Everything is shown on a built-in web page in Chinese or English, and alerts can be pushed to your phone.

It was written to run on a jailbroken Skyworth **E900V20D** Android set-top box (armv7, rooted, running headless), but it runs on any Linux machine. Windows works for development (mock data, no capture).

## Features

- **Scanning**: `nmap -sn -PR` when nmap is available, otherwise a TCP sweep; online evidence is merged from the scan, the passive listener and the kernel neighbour table (only `REACHABLE` entries count, via rtnetlink).
- **Passive listener** (Linux, needs root or `CAP_NET_RAW`): watches ARP and DHCP broadcasts through `AF_PACKET` + BPF, without binding a port. New devices are found within seconds; IP conflicts, MAC flip-flops (possible ARP spoofing), Ethernet/ARP sender mismatches and LAN ARP scans are detected; DHCP host names and vendor classes are collected.
- **Baseline**: the list of known devices. Devices outside the baseline raise "new device" alerts; devices can be added, removed or merged from the page.
- **Device registry**: names, owner, group, location, automatic type detection (built-in and custom rules) with 17 icons, "key devices" that must stay online (alert after a grace period, notice when back), archive and delete, per-device change log and online sessions.
- **Alerts**: de-duplication window, filters (level, status, type, keyword, time range), CSV export, bulk "mark as handled".
- **Charts**: one lane per device showing when it was online, with change markers; CPU / memory / network load of the box; hover for values.
- **Health page**: key services (monitor only), top processes, disks, the program's own metrics, restart history, a one-line summary.
- **Push**: WeCom bot, ServerChan, PushPlus, WxPusher, Feishu bot, Bark or a custom webhook; batches alerts of one scan into one message; optional masking of MACs and IPs. Sent with `curl`.
- **Languages**: Chinese (default) and English, switched from any page (`ui_lang`). Stored alert details keep the language they were created in.
- **Small**: about 1.5 MB static binary (musl), no runtime dependencies, files only (no database).

## Security design

- One account (`admin`). The default password `admin` must be changed at first login before anything else works.
- Passwords are stored as PBKDF2-HMAC-SHA256; sessions are random tokens, only their SHA-256 is written to disk; cookies are `HttpOnly`, `SameSite=Lax` (and `Secure` behind HTTPS).
- Login rate limit with lock-out; a global alert after many failures.
- Every request: `Host` allowlist (DNS rebinding); every state-changing request: `Origin`/`Referer` check plus a CSRF token.
- Strict Content-Security-Policy (no inline scripts or styles), `X-Frame-Options: DENY`, no actions in URLs.
- The HTTP server limits request size, total time per request (10 s) and connections (64 in total, 48 per IP).

Please report security problems privately, see [SECURITY.md](SECURITY.md).

## Quick start (development mode)

Development mode replays six built-in nmap samples instead of scanning (new device, MAC change, offline…), writes pushes to `push_outbox.log` instead of sending them, and shows a banner on every page.

```bash
cargo build --release
./target/release/lanscan-web --profile dev --data ./devdata --listen 127.0.0.1:8088
```

Open <http://127.0.0.1:8088>, log in with `admin` / `admin`, change the password, then press **Scan now** and use **Next sample** in the banner to step through the samples.

## Build

Rust 1.89 or newer. All dependencies are pure Rust (`sha2`, `hmac`, `pbkdf2`, `getrandom`, `libc`), so no C compiler is needed.

```bash
# the machine you are on
cargo build --release

# static Linux binaries, linked with the rust-lld that comes with Rust
rustup target add x86_64-unknown-linux-musl armv7-unknown-linux-musleabi
export RUSTFLAGS='-C link-self-contained=yes -C linker-flavor=ld.lld'
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABI_LINKER=rust-lld
cargo build --release --target x86_64-unknown-linux-musl
cargo build --release --target armv7-unknown-linux-musleabi
```

On Windows without a C compiler, use the GNU toolchain: `cargo +stable-x86_64-pc-windows-gnu build --release`.

## Running for real

```bash
lanscan-web [--data DIR] [--security-dir DIR] [--listen ADDR] [--first-scan-delay SECS]
```

| Option | Default | Meaning |
|---|---|---|
| `--data` | `/data/local/lanscan-web` | settings, account, device registry, logs |
| `--security-dir` | `/data/local/security` | scan results, baseline, alerts, history |
| `--listen` | from `config.conf` (`0.0.0.0:8088`) | listen address(es) |
| `--profile dev` | off | development mode (see above) |

Notes:

- **Read-only until handed over**: the program replaced an earlier shell-script scanner, so in production mode it starts read-only (no scans, no writes) until the file `<security-dir>/LANSCAN_ACTIVE` exists and no `scan-daemon.sh` is running. Create the marker to let it take over: `touch /data/local/security/LANSCAN_ACTIVE`.
- It runs in the foreground and logs to `<data>/app.log` (rotated at 512 KB). It does not daemonise or restart itself: use your init system, a boot script or a watchdog, and stop it with SIGTERM (it flushes its data first). A heartbeat self-check exits the process if a background thread stalls, so the watchdog can restart it.
- Needed on the system: `nmap` for the best scan results (otherwise a TCP sweep is used), `curl` for push messages, root or `CAP_NET_RAW` for the passive listener and LAN scan detection.
- The web page has no TLS. Put it behind a reverse proxy for HTTPS (and turn on "Behind an HTTPS proxy" in the settings), or reach it over a VPN; do not expose it to the internet.
- The network to scan, the gateway and everything else are set on the settings page (or in `config.conf`). The default network is `192.168.1.0/24` with the gateway at `192.168.1.1`.

Development-only environment variables (ignored in production): `LANSCAN_PBKDF2_ITER`, `LANSCAN_HEARTBEAT_SECS`, `LANSCAN_DEBUG_STALL=scheduler`, `LANSCAN_REAL_PUSH=1`, `LANSCAN_GRACE_SECS`, `LANSCAN_PRESENCE_TICK_SECS`, `LANSCAN_HEALTH_SECS`, `LANSCAN_TEST_LOCAL_IPS`, `LANSCAN_DEDUPE_SECS`, `LANSCAN_MACCHG_QUIET_SECS`, `LANSCAN_SCAN_WINDOW_SECS` (shorter timers and test helpers for the integration tests).

## Tests

```bash
cargo test
# integration tests: Python 3, standard library only; each starts the binary in development mode
python3 -I tests/it_web.py target/release/lanscan-web
python3 -I tests/it_phase2.py target/release/lanscan-web    # passive-listener checks need root
python3 -I tests/it_phase3.py target/release/lanscan-web
python3 -I tests/it_phase31.py target/release/lanscan-web
python3 -I tests/it_phase32.py target/release/lanscan-web
python3 -I tests/it_phase33.py target/release/lanscan-web   # LAN scan detection needs root
python3 -I tests/it_phase34.py target/release/lanscan-web
python3 -I tests/it_phase35.py target/release/lanscan-web
python3 -I tests/it_phase36.py target/release/lanscan-web
sudo sh tests/bug01_neigh.sh target/release/lanscan-web     # Linux root: a powered-off device with a STALE neighbour entry
```

The tests use ports 18088–18091 on 127.0.0.1. Without root, the passive-listener tests check that the program falls back cleanly.

## Project layout

```
src/
  main.rs      start-up, arguments, capability detection, restart detection, shutdown
  app.rs       state, scan pipeline, background threads (scheduler, sampling, clock, presence, passive, health, push, heartbeat)
  web.rs       routes, security middleware, JSON API
  http.rs      minimal HTTP/1.1 server with limits
  auth.rs      passwords, sessions, pre-login tokens, rate limit
  config.rs    config.conf parsing and validation
  store.rs     atomic files, device registry, alerts, history, series, metrics, audit, retention
  scan.rs      nmap / TCP sweep / mock replay, nmap output parser
  neigh.rs     neighbour states over rtnetlink
  rules.rs     alert rules and de-duplication
  alertq.rs    alert filters and CSV export
  push.rs      push channels, masking, batching, curl
  passive.rs   frame parser, ARP analysis, ARP scan windows, AF_PACKET socket
  presence.rs  online sessions, key-device state machine
  profile.rs   device profiles and change log
  classify.rs  device type detection
  health.rs    processes, disks, services, restarts, own metrics
  clock.rs     time trust (chrony), time jumps
  runtime.rs   heartbeat, takeover, single-instance lock, signals, local addresses
  i18n.rs      languages: language files, page templates, deferred messages
assets/        pages, app.js, style.css, the nmap sample for development mode
assets/i18n/   zh-CN.json, en.json
tests/         integration tests (Python 3 standard library)
```

## License

[MIT](LICENSE)
