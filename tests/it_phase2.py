"""
lanscan-web phase 2 integration tests (2a device profiles / presence, 2b health, 2c passive).
No set-top box needed. Reuses the helpers of it_web.py.

    python -I tests/it_phase2.py path/to/lanscan-web[.exe]

On Linux as root the passive listener is tested end to end: crafted ARP frames are sent on
eth0 (addresses in 192.168.1.0/24 and 192.168.77.0/24, which are not the WSL subnet, so nothing
on the host network is affected) and the resulting alerts are checked.
"""
import importlib.util
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("it_web", os.path.join(HERE, "it_web.py"))
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)
check, scan, req = W.check, W.scan, W.req

PW = "Lanscan#2026"  # same test password as it_web.py
ENV = {"LANSCAN_GRACE_SECS": "2", "LANSCAN_PRESENCE_TICK_SECS": "1", "LANSCAN_HEALTH_SECS": "2", "LANSCAN_PBKDF2_ITER": "1000"}
GW, NAS, PC, R33, R15, ME = "00:00:5E:00:53:01", "00:00:5E:00:53:07", "02:00:5E:00:53:04", "AA:BB:CC:11:22:33", "DE:AD:BE:EF:00:01", "00:00:5E:00:53:03"


def wait_for(fn, secs=12, step=0.3):
    end = time.time() + secs
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return fn()


def devices(s):
    return {d["mac"]: d for d in s.get("/api/devices").json()["devices"]}


def alerts(s, typ, mac=None):
    return [a for a in s.get("/api").json()["alerts"] if a["type"] == typ and (mac is None or a["mac"] == mac)]


def logged_in(data):
    r, s, _ = W.login("admin", PW)
    if r.status != 200:
        r, s, _ = W.login("admin", "admin")
        s.refresh_csrf()
        s.post("/api/password", {"old": "admin", "new": PW, "confirm": PW})
        r, s, _ = W.login("admin", PW)
    s.refresh_csrf("/")
    return s


def arp_frame(eth, sha, spa, tpa, op=2):
    mac = lambda m: bytes.fromhex(m.replace(":", ""))
    return b"\xff" * 6 + mac(eth) + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + mac(sha) + socket.inet_aton(spa) + b"\x00" * 6 + socket.inet_aton(tpa)


def main():
    root = tempfile.mkdtemp(prefix="lanscan_p2_")
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    with open(os.path.join(sec, "baseline.list"), "w", encoding="utf-8") as f:
        f.write(f"192.168.1.1 {GW} TP-Link\n192.168.1.3 {ME} SKYWORTH\n192.168.1.4 {PC} Unknown\n192.168.1.7 {NAS} Intel\n")
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    p = W.start(data, env=ENV)
    try:
        if not check("P2-START starts in dev mode", W.wait_port(W.PORT, p)):
            return
        s = logged_in(data)
        W.wait_scan(s, 0, 25)
        s.post("/api/config", {"push_enabled": "1"})
        outbox = os.path.join(data, "push_outbox.log")
        ob = lambda: open(outbox, encoding="utf-8").read() if os.path.exists(outbox) else ""

        # ------------------------------------------------------------ 2a: device list, profiles, types
        j = s.get("/api/devices").json()
        d = {x["mac"]: x for x in j["devices"]}
        keys = ["type", "type_src", "owner", "group", "location", "key", "archived", "online", "presence", "evidence", "today_ms", "first_seen_ms"]
        check("P2-DEV-01 device list has profile and status fields", len(d) == 6 and all(k in d[GW] for k in keys) and len(j["types"]) == 17, f"{len(d)} devices")
        check("P2-TYPE-01 auto detection (gateway → router, Intel → PC, random MAC → phone)",
              (d[GW]["type"], d[GW]["type_src"], d[NAS]["type"], d[R33]["type"]) == ("router", "auto", "pc", "phone"), f"{d[GW]['type']}/{d[NAS]['type']}/{d[R33]['type']}")
        check("P2-EVID-01 online evidence source", d[GW]["evidence"] == "scan" and d[GW]["online"])
        check("P2-SESS-01 online time today", d[GW]["today_ms"] > 0, f"{d[GW]['today_ms']} ms")

        r = s.post("/api/device", {"mac": NAS, "type": "nas", "name": "书房NAS", "owner": "爸爸", "group": "家人", "location": "书房", "key": "1"})
        det = s.get(f"/api/device?mac={NAS}").json()
        dv = det["device"]
        fields = {c["field"] for c in det["changes"]}
        check("P2-DEV-02 edit the profile and lock the type", r.status == 200 and (dv["type"], dv["type_src"], dv["note"], dv["owner"], dv["key"]) == ("nas", "manual", "书房NAS", "爸爸", True))
        user_fields = {c["field"] for c in det["changes"] if c["source"].startswith("user:")}
        sys_fields = {c["field"] for c in det["changes"] if c["source"] == "system"}
        check("P2-CHG-01 change records (field, source)", {"name", "type", "owner", "group", "location", "key"} <= user_fields and "type" in sys_fields, f"user {sorted(user_fields)} / system {sorted(sys_fields)}")
        notes = open(os.path.join(data, "notes.conf"), encoding="utf-8").read()
        check("P2-DEV-03 name synced to notes.conf (readable by phase 1)", "书房NAS" in notes)
        cols = [len(l.split("|")) for l in open(os.path.join(data, "devices.conf"), encoding="utf-8").read().splitlines()]
        check("P2-COMPAT-01 devices.conf keeps the 7 phase-1 columns, profiles go to profiles.conf", set(cols) == {7} and os.path.exists(os.path.join(data, "profiles.conf")))

        r = s.post("/api/config", {"type_rules": "vendor:Intel=server; vendor:SKYWORTH=tv"})
        d = devices(s)
        check("P2-TYPE-02 custom rules apply and do not override manual types", r.status == 200 and d[ME]["type"] == "tv" and d[NAS]["type"] == "nas" and d[GW]["type"] == "router",
              f"{d[ME]['type']}/{d[NAS]['type']}")
        r = s.post("/api/device", {"mac": NAS, "type": "auto"})
        check("P2-TYPE-03 auto-detected again after unlocking", devices(s)[NAS]["type"] == "server" and devices(s)[NAS]["type_src"] == "auto")
        bad = s.post("/api/config", {"type_rules": "vendor:x=spaceship"})
        check("P2-TYPE-04 invalid rules rejected as a whole", bad.status == 400 and "type_rules" in bad.json().get("errors", {}))
        s.post("/api/config", {"type_rules": ""})
        r = s.post("/api/device", {"mac": PC, "vendor": "Hikvision"})
        check("P2-TYPE-05 vendor override used for detection", devices(s)[PC]["type"] == "camera" and devices(s)[PC]["vendor"] == "Hikvision")
        s.post("/api/device", {"mac": PC, "vendor": ""})

        v1 = s.post("/api/device", {"mac": NAS, "name": "x" * 40})
        v2 = s.post("/api/device", {"mac": NAS, "type": "spaceship"})
        v3 = s.post("/api/device", {"mac": "zz", "name": "a"})
        v4 = s.post("/api/device", {"mac": "00:00:00:00:00:99", "name": "a"})
        check("P2-VAL-01 input validation", (v1.status, v2.status, v3.status, v4.status) == (400, 400, 400, 404) and "name" in v1.json()["errors"])
        c1 = s.post("/api/device", {"mac": NAS, "name": "y"}, token=False)
        c2 = s.post("/api/device/archive", {"mac": NAS}, headers={"Origin": "http://evil.example.com"})
        c3 = s.post("/api/device/delete", {"mac": NAS}, token=False)
        c4 = req("GET", f"/api/device?mac={NAS}")
        check("P2-CSRF-01 CSRF / login protection on the new endpoints", (c1.status, c2.status, c3.status, c4.status) == (403, 403, 403, 401))
        s.post("/api/device", {"mac": NAS, "key": "1"})

        # ------------------------------------------------------------ 2a: must-online down / reconnect
        s.post("/api/dev/mock-next")  # s2: .7 (NAS) missing
        scan(s)
        down = wait_for(lambda: alerts(s, "重点设备掉线", NAS), 12)
        dj = s.get("/api/devices").json()
        check("P2-DOWN-01 must-online device down (still absent after the grace re-check)", len(down) == 1 and down[0]["level"] == "warn" and dj["key_down"] == 1
              and {x["mac"]: x for x in dj["devices"]}[NAS]["presence"] == "down")
        check("P2-PUSH-01 device down pushed immediately", wait_for(lambda: "重点设备掉线" in ob(), 6))
        s.post("/api/dev/mock-next")  # s3: NAS back
        scan(s)
        rec = alerts(s, "已恢复", NAS)
        orig = [a for a in s.get("/api").json()["alerts"] if a["id"] == down[0]["id"]]
        check("P2-DOWN-02 recovery event linked to the original alert", len(rec) == 1 and orig and orig[0]["status"] == "recovered")

        s.post("/api/device", {"mac": PC, "key": "1"})
        s.post("/api/dev/mock-next")  # s4: PC moves .4 → .20
        scan(s)
        ipc = alerts(s, "IP变化", PC)
        chg = [c for c in s.get(f"/api/device?mac={PC}").json()["changes"] if c["field"] == "ip"]
        check("P2-IPCHG-01 must-online device IP change alert + change record", len(ipc) == 1 and chg and chg[0]["old"] == "192.168.1.4" and chg[0]["new"] == "192.168.1.20" and chg[0]["source"] == "scan")

        # ------------------------------------------------------------ 2a: archive / delete / merged push
        r = s.post("/api/device/archive", {"mac": ME, "archived": "1"})
        check("P2-ARCH-01 archive", r.status == 200 and devices(s)[ME]["archived"])
        r1 = s.post("/api/device/delete", {"mac": R33})
        r2 = s.post("/api/device/delete", {"mac": R15})
        check("P2-DEL-01 delete devices", r1.status == 200 and r2.status == 200 and R33 not in devices(s) and R15 not in devices(s))
        before = ob()
        s.post("/api/dev/mock-next")  # s5: everyone back (+ gateway MAC change)
        scan(s)
        d = devices(s)
        check("P2-ARCH-02 archived device that reappears is unarchived", not d[ME]["archived"] and alerts(s, "归档设备重新出现", ME))
        news = [a for a in s.get("/api").json()["alerts"] if a["type"] == "新设备" and a["mac"] in (R33, R15) and a["status"] == "open"]
        check("P2-DEL-02 deleted device that reappears raises a new-device alert", R33 in d and len({a["mac"] for a in news}) == 2)
        merged = wait_for(lambda: re.search(r"局域网告警 (\d+) 条", ob()[len(before):]), 6)
        check("P2-PUSH-02 alerts of one scan pushed as one message", merged and int(merged.group(1)) >= 2, merged.group(0) if merged else "no merged message")
        check("P2-PUSH-03 gateway MAC change still pushed alone and immediately", "网关MAC变更" in ob()[len(before):])

        # ------------------------------------------------------------ 2a: sessions
        r = s.get(f"/api/device/sessions?mac={GW}&days=1")
        bad = s.get(f"/api/device/sessions?mac={GW}&days=9")
        check("P2-SESS-02 sessions endpoint", r.status == 200 and r.json()["sessions"] and r.json()["total_ms"] > 0 and bad.status == 400, f"{len(r.json()['sessions'])} sessions")

        # ------------------------------------------------------------ 2b: health
        page = s.get("/health")
        h = wait_for(lambda: (lambda x: x if x["selfstats"] else None)(s.get("/api/health").json()), 10)
        check("P2-HEALTH-01 health page and endpoint", page.status == 200 and "本机健康" in page.text and h and len(h["services"]) == 4 and h["boots"] and h["selfstats"],
              f"services {[x['state'] for x in h['services']] if h else '-'}")
        top = s.get("/api/health/top").json()
        linux = sys.platform.startswith("linux")
        check("P2-HEALTH-02 process top", (top["supported"] and len(top["top"]) > 0) if linux else not top["supported"], f"supported={top['supported']}")
        check("P2-HEALTH-03 disks", (len(h["disks"]) >= 1 and h["data_size"] > 0) if linux else h["disks"] == [], f"{len(h['disks'])} file systems")
        check("P2-HEALTH-04 appliance status (unsupported off Android)", h["appliance"]["supported"] is False)
        check("P2-HEALTH-05 own process metrics", h["selfstats"][-1]["rss_kb"] > 0 if linux else True, f"rss={h['selfstats'][-1]['rss_kb']} KB")
        bad = s.post("/api/config", {"health_disk_pct": "100", "passive_iface": "eth0;rm"})
        check("P2-VAL-02 health / passive listener config validation", bad.status == 400 and {"health_disk_pct", "passive_iface"} <= set(bad.json()["errors"]))

        # ------------------------------------------------------------ 2c: passive listener (Linux root only)
        st = s.get("/api").json()["passive_state"]
        if linux and os.geteuid() == 0:
            ok = wait_for(lambda: s.get("/api").json()["passive_ok"], 10)
            check("P2-PASSIVE-01 passive listener started", ok, s.get("/api").json()["passive_state"])
            sk = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            sk.bind(("eth0", 0))
            A, B = "02:AA:00:00:00:01", "02:AA:00:00:00:02"
            sk.send(arp_frame(A, A, "192.168.1.50", "192.168.1.1"))
            time.sleep(0.3)
            sk.send(arp_frame(B, B, "192.168.1.50", "192.168.1.1"))
            time.sleep(0.3)
            sk.send(arp_frame(A, A, "192.168.1.50", "192.168.1.1"))
            sk.send(arp_frame(B, A, "192.168.1.51", "192.168.1.1"))  # ethernet source ≠ ARP sender
            sk.send(arp_frame(B, B, "192.168.77.9", "192.168.1.1"))  # outside the monitored network
            sk.close()
            conf = wait_for(lambda: alerts(s, "IP冲突"), 6)
            flip = wait_for(lambda: alerts(s, "MAC来回切换"), 6)
            mism = wait_for(lambda: alerts(s, "ARP报文不一致"), 6)
            bog = wait_for(lambda: alerts(s, "网段外IP"), 6)
            check("P2-PASSIVE-02 IP conflict", conf and conf[0]["ip"] == "192.168.1.50")
            check("P2-PASSIVE-03 MAC flip-flop (critical)", flip and flip[0]["level"] == "crit")
            check("P2-PASSIVE-04 inconsistent ARP frame", mism and mism[0]["mac"] == B)
            check("P2-PASSIVE-05 IP outside the network (recorded, not pushed)", bog and "192.168.77.9" not in ob())
            check("P2-PASSIVE-06 MAC flip-flop pushed immediately", wait_for(lambda: "MAC来回切换" in ob(), 6))
        else:
            check("P2-PASSIVE-00 degrades with a reason without root / off Linux", st and st != "运行中" and ("未运行" in st or "未启用" in st), st)

        # ------------------------------------------------------------ 2b: restart detection
        p.kill()
        p.wait()
        p = W.start(data, env=ENV)
        W.wait_port(W.PORT, p)
        s = logged_in(data)
        restarted = alerts(s, "程序被重新拉起")
        kinds = [b["kind"] for b in s.get("/api/health").json()["boots"]]
        check("P2-BOOT-01 restart after an abnormal exit is detected", restarted and kinds and kinds[0] == "程序被重新拉起", ",".join(kinds[:3]))
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in W.RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(W.RESULTS)} passed")
    with open(os.path.join(HERE, "it_phase2_results.json"), "w", encoding="utf-8") as f:
        json.dump(W.RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(W.RESULTS) else 1)


if __name__ == "__main__":
    main()
