"""
lanscan-web 0.3.3 integration tests: LAN scan (ARP sweep) detection (F13.1, D21, D22).
No set-top box needed. The detection itself needs the passive listener, so those checks run only
as root on Linux (e.g. WSL); elsewhere the "unavailable" state is checked instead.

    python -I tests/it_phase33.py path/to/lanscan-web[.exe]
"""
import importlib.util
import json
import os
import shutil
import socket
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("it_phase3", os.path.join(HERE, "it_phase3.py"))
P3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P3)
P2, W = P3.P2, P3.W
check, logged_in, wait_for = W.check, P3.logged_in, P2.wait_for
GW, NAS, PC, ME = P3.GW, P3.NAS, P3.PC, P3.ME
WINDOW = 3  # seconds; the real window is 60
ENV = dict(P3.ENV, LANSCAN_SCAN_WINDOW_SECS=str(WINDOW))


def scans(s, mac=None):
    from urllib.parse import quote
    j = s.get("/api/alerts?type=" + quote("内网扫描") + "&status=all&limit=500").json()
    return [a for a in j["items"] if mac is None or a["mac"] == mac]


def sweep(sk, mac, spa, first, n):
    """ARP requests from `mac` for 192.168.1.first … first+n-1."""
    for i in range(first, first + n):
        sk.send(P2.arp_frame(mac, mac, spa, f"192.168.1.{i}", op=1))


def main():
    root = tempfile.mkdtemp(prefix="lanscan_p33_")
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    blf = os.path.join(sec, "baseline.list")
    base_text = f"192.168.1.1 {GW} TP-Link\n192.168.1.4 {PC} Unknown\n192.168.1.7 {NAS} Intel\n"
    with open(blf, "w", encoding="utf-8") as f:  # ME (192.168.1.3, the box) deliberately not listed
        f.write(base_text)
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    p = W.start(data, env=ENV)
    linux_root = sys.platform.startswith("linux") and os.geteuid() == 0
    try:
        if not check("P33-START starts in dev mode", W.wait_port(W.PORT, p)):
            return
        s = logged_in(data)
        W.wait_scan(s, 0, 25)

        # ------------------------------------------------------------ config
        c = s.get("/api/config").json()
        check("V13-C1 on by default, threshold 20", c["config"]["scan_detect"] is True and c["config"]["scan_detect_ips"] == 20, json.dumps({k: c["config"].get(k) for k in ("scan_detect", "scan_detect_ips")}))
        bad = s.post("/api/config", {"scan_detect_ips": "3"})
        bad2 = s.post("/api/config", {"scan_detect_ips": "abc"})
        check("V13-C2 threshold validation 5~1000", bad.status == 400 and "scan_detect_ips" in bad.json()["errors"] and bad2.status == 400)
        sp = s.get("/settings").text
        check("V13-C3 settings page switch, threshold, state", 'data-k="scan_detect"' in sp and 'data-k="scan_detect_ips"' in sp and 'id="scandet-state"' in sp)
        check("V13-C4 health page has an 'unavailable' notice slot", 'id="bn-scandet"' in s.get("/health").text)
        s.post("/api/config", {"push_enabled": "1", "push_channel": "wecom", "push_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=TEST0001"})
        outbox = os.path.join(data, "push_outbox.log")
        ob = lambda: open(outbox, encoding="utf-8").read() if os.path.exists(outbox) else ""

        if linux_root:
            ok = wait_for(lambda: s.get("/api").json()["passive_ok"], 10)
            st = s.get("/api/config").json()["scan_detect_state"]
            check("V13-00 passive listener running, detection state OK", ok and st.startswith("运行中"), st)
            sk = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            sk.bind(("eth0", 0))
            S1, S2, S3, S4, S5, S6 = (f"02:5C:00:00:00:0{i}" for i in range(1, 7))

            # V13-01 / V13-02
            sweep(sk, S1, "192.168.1.60", 100, 30)
            sweep(sk, S2, "192.168.1.61", 100, 10)
            a1 = wait_for(lambda: scans(s, S1), WINDOW + 6)
            check("V13-01 30 addresses: 1 LAN scan alert (warning)", len(a1) == 1 and a1[0]["level"] == "warn" and a1[0]["ip"] == "192.168.1.60" and "探测了 30 个地址（192.168.1.100 – 192.168.1.129）" in a1[0]["extra"],
                  json.dumps(a1, ensure_ascii=False)[:200])
            check("V13-01b pushed immediately", wait_for(lambda: "内网扫描" in ob(), 6))
            time.sleep(1)
            check("V13-02 10 addresses: no alert", not scans(s, S2))

            # V13-03 the box itself (its own IP) / V13-04 baseline, ignored, added to / removed from the baseline
            sweep(sk, S3, "192.168.1.3", 100, 30)
            sweep(sk, PC, "192.168.1.4", 100, 30)
            s.post("/api/config", {"ignore": S4})
            sweep(sk, S4, "192.168.1.64", 100, 30)
            with open(blf, "a", encoding="utf-8") as f:
                f.write(f"192.168.1.65 {S5} Test\n")
            sweep(sk, S5, "192.168.1.65", 100, 30)
            time.sleep(WINDOW + 3)
            check("V13-03 the box itself (own IP): no alert", not scans(s, S3))
            check("V13-04 baseline devices and ignore list: no alert", not scans(s, PC) and not scans(s, S4))
            check("V13-04b no alert after adding to the baseline", not scans(s, S5))
            with open(blf, "w", encoding="utf-8") as f:
                f.write(base_text)
            sweep(sk, S5, "192.168.1.65", 100, 30)
            check("V13-04c alerts again after removal from the baseline", wait_for(lambda: scans(s, S5), WINDOW + 6))

            # V13-05 continuous scanning = one alert per window (D21)
            pushes0 = ob().count("疑似内网扫描")
            for k in range(3):
                sweep(sk, S6, "192.168.1.66", 100 + k, 25)
                time.sleep(WINDOW + 0.4)
            a6 = wait_for(lambda: len(scans(s, S6)) >= 3 and scans(s, S6), WINDOW + 6) or scans(s, S6)
            time.sleep(1)
            check("V13-05 continuous scanning: one alert per window, each pushed", len(scans(s, S6)) == 3 and all(x["count"] == 1 for x in a6) and ob().count("疑似内网扫描") - pushes0 == 3,
                  f"{len(scans(s, S6))} alerts, pushed {ob().count('疑似内网扫描') - pushes0} times")

            # switch off
            s.post("/api/config", {"scan_detect": "0"})
            sweep(sk, "02:5C:00:00:00:07", "192.168.1.67", 100, 30)
            time.sleep(WINDOW + 3)
            st = s.get("/api/config").json()["scan_detect_state"]
            check("V13-06 no alert when switched off, state 'not enabled'", not scans(s, "02:5C:00:00:00:07") and st == "未启用", st)
            sk.close()
        else:
            st = s.get("/api/config").json()["scan_detect_state"]
            hs = s.get("/api/health").json()["scan_detect_state"]
            check("V13-10 no capture permission: shows 'LAN scan detection unavailable' with the reason", st.startswith("不可用：被动监听") and st == hs, st)
            s.post("/api/config", {"scan_detect": "0"})
            st = s.get("/api/config").json()["scan_detect_state"]
            check("V13-06 state 'not enabled' when switched off", st == "未启用", st)
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in W.RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(W.RESULTS)} passed")
    with open(os.path.join(HERE, "it_phase33_results.json"), "w", encoding="utf-8") as f:
        json.dump(W.RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(W.RESULTS) else 1)


if __name__ == "__main__":
    main()
