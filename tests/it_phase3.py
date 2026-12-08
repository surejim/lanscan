"""
lanscan-web 0.3.0 integration tests: baseline management (M10), folded sections, /raw removal,
chart change markers (F10.12). No set-top box needed. Reuses the helpers of it_web.py / it_phase2.py.

    python -I tests/it_phase3.py path/to/lanscan-web[.exe]

BUG-01 (STALE neighbour entries) is covered by unit tests and by the WSL root check in
tests/bug01_neigh.sh, because dev mode replays samples instead of reading the ARP table.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("it_phase2", os.path.join(HERE, "it_phase2.py"))
P2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P2)
W = P2.W
check, scan, req, wait_for, logged_in = W.check, W.scan, W.req, P2.wait_for, P2.logged_in
GW, NAS, PC, R33, R15, ME = P2.GW, P2.NAS, P2.PC, P2.R33, P2.R15, P2.ME
NEW6 = "5A:00:00:00:00:01"  # appears in sample s6
GHOST = "02:00:00:00:00:99"
ENV = dict(P2.ENV, LANSCAN_TEST_LOCAL_IPS="192.168.1.3")  # ME (192.168.1.3) plays the box itself


def api(s):
    return s.get("/api").json()


def bl(s):
    return s.get("/api/baseline").json()


def news(s, mac, status=None):
    return [a for a in api(s)["alerts"] if a["type"] == "新设备" and a["mac"] == mac and (status is None or a["status"] == status)]


def nxt(s):
    s.post("/api/dev/mock-next")
    scan(s)


def main():
    root = tempfile.mkdtemp(prefix="lanscan_p3_")
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    blf = os.path.join(sec, "baseline.list")
    with open(blf, "w", encoding="utf-8") as f:  # ME (the box) deliberately not listed
        f.write(f"192.168.1.1 {GW} TP-Link\n192.168.1.4 {PC} Unknown\n192.168.1.7 {NAS} Intel\n")
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    p = W.start(data, env=ENV)
    try:
        if not check("P3-START starts in dev mode", W.wait_port(W.PORT, p)):
            return
        s = logged_in(data)
        W.wait_scan(s, 0, 25)

        # ------------------------------------------------------------ F10.6 the box counts as baseline
        c = api(s)["counts"]
        devs = P2.devices(s)
        check("V3-17 the box counts as baseline (counts)", (c["baseline"], c["outside"]) == (4, 2) and devs[ME]["baseline"] and devs[ME]["self"], f"baseline {c['baseline']} / outside {c['outside']}")
        check("V3-17b the box raises no new-device alert", not news(s, ME) and news(s, R33) and news(s, R15))
        check("V3-17c the box is not written to baseline.list", ME not in open(blf, encoding="utf-8").read())

        # ------------------------------------------------------------ F10.1 / F10.3 lists
        j = bl(s)
        rows = j["baseline"]
        me_row = [r for r in rows if r["mac"] == ME]
        check("V3-01 baseline list count matches the card, includes the box", len(rows) == c["baseline"] == j["counts"]["baseline"] and me_row and me_row[0]["self"] and me_row[0]["online"],
              f"{len(rows)} rows")
        keys = {"mac", "ip", "vendor", "name", "type", "online", "self", "gateway", "known", "last_seen_ms", "first_seen_ms"}
        check("V3-01b rows have all fields, online first", keys <= set(rows[0]) and all(rows[i]["online"] >= rows[i + 1]["online"] for i in range(len(rows) - 1)))
        out = j["outside"]
        check("V3-02 outside list count matches, excludes the box", {r["mac"] for r in out} == {R33, R15} and len(out) == c["outside"] and not any(r["self"] for r in out))
        check("V3-02b outside list sorted by first seen, newest first", all(out[i]["first_seen_ms"] >= out[i + 1]["first_seen_ms"] for i in range(len(out) - 1)))

        # ------------------------------------------------------------ F10.7 entry without a device record
        with open(blf, "a", encoding="utf-8") as f:
            f.write(f"192.168.1.99 {GHOST} Ghost\n")
        g = [r for r in bl(s)["baseline"] if r["mac"] == GHOST]
        check("V3-11 baseline entry without a device record", g and (g[0]["name"], g[0]["known"], g[0]["online"], g[0]["ip"], g[0]["last_seen_ms"]) == ("未知", False, False, "192.168.1.99", 0), str(g[:1]))
        r = s.post("/api/baseline", {"action": "remove", "macs": GHOST})
        check("V3-11b can be removed", r.status == 200 and r.json()["changed"] == 1 and GHOST not in open(blf, encoding="utf-8").read())

        # ------------------------------------------------------------ F10.8 validation / protection
        r1 = s.post("/api/baseline", {"action": "remove", "macs": PC}, token=False)
        r2 = s.post("/api/baseline", {"action": "remove", "macs": ",".join(f"02:00:00:00:{i // 256:02X}:{i % 256:02X}" for i in range(257))})
        r3 = s.post("/api/baseline", {"action": "remove", "macs": f"{PC},nonsense"})
        r4 = s.post("/api/baseline", {"action": "drop", "macs": PC})
        r5 = req("GET", "/api/baseline")
        check("V3-13 CSRF / count / format / login checks", (r1.status, r2.status, r3.status, r4.status, r5.status) == (403, 400, 400, 400, 401) and PC in open(blf, encoding="utf-8").read(),
              f"{r1.status}/{r2.status}/{r3.status}/{r4.status}/{r5.status}")
        r = s.post("/api/baseline", {"action": "remove", "macs": ME})
        check("V3-07 the box cannot be removed", r.status == 200 and r.json()["changed"] == 0 and r.json()["skipped"][0]["mac"] == ME and "本机" in r.json()["skipped"][0]["reason"])

        # ------------------------------------------------------------ F10.4 add (batch) + auto-ack
        before = {a["id"]: a["status"] for a in api(s)["alerts"]}
        r = s.post("/api/baseline", {"action": "add", "macs": f"{R33},{R15}"})
        rj = r.json()
        after = {a["id"]: a for a in api(s)["alerts"]}
        others_same = all(after[i]["status"] == st for i, st in before.items() if i in after and not (after[i]["type"] == "新设备" and after[i]["mac"] in (R33, R15)))
        check("V3-09 batch add", r.status == 200 and rj["changed"] == 2 and api(s)["counts"]["outside"] == 0, json.dumps(rj, ensure_ascii=False))
        check("V3-08 adding to the baseline acks its new-device alerts, other alerts untouched", rj["acked_alerts"] >= 2 and not news(s, R33, "open") and not news(s, R15, "open") and others_same)
        chg = [x for x in s.get(f"/api/device?mac={R33}").json()["changes"] if x["field"] == "baseline"]
        check("V3-09b change record", chg and (chg[0]["old"], chg[0]["new"]) == ("否", "是") and chg[0]["source"].startswith("user:"))
        r = s.post("/api/baseline", {"action": "add", "macs": R33})
        check("V3-14b adding again is skipped as already in the baseline", r.status == 200 and r.json()["changed"] == 0 and r.json()["skipped"][0]["reason"] == "已在基线中")

        # ------------------------------------------------------------ F10.2 remove an online device
        b0 = api(s)["counts"]
        r = s.post("/api/baseline", {"action": "remove", "macs": PC})
        b1 = api(s)["counts"]
        check("V3-03 removing an online device: baseline -1, outside +1", r.status == 200 and (b1["baseline"], b1["outside"]) == (b0["baseline"] - 1, b0["outside"] + 1))
        r = s.post("/api/baseline", {"action": "remove", "macs": PC})
        check("V3-14 skipped without error when not in the baseline", r.status == 200 and r.json()["skipped"][0]["reason"] == "已不在基线中")
        scan(s)  # same sample: PC still online
        chg = [x for x in s.get(f"/api/device?mac={PC}").json()["changes"] if x["field"] == "baseline"]
        audit = s.get("/api/audit").json()
        check("V3-03b no alert while still online, change and audit recorded", not news(s, PC) and chg and chg[0]["new"] == "否" and any(a["action"] == "设备移出基线" for a in audit))

        # ------------------------------------------------------------ F10.2 batch + D3: alert on the next comeback
        s.post("/api/device", {"mac": NAS, "key": "1"})
        r = s.post("/api/baseline", {"action": "remove", "macs": f"{NAS},{GW}"})
        check("V3-05 batch remove", r.status == 200 and r.json()["changed"] == 2, r.text[:120])
        nxt(s)  # s2: NAS offline
        wait_for(lambda: P2.alerts(s, "重点设备掉线", NAS), 12)
        nxt(s)  # s3: NAS back
        check("V3-04 removed device that goes offline and comes back raises a new-device alert", news(s, NAS, "open") and not news(s, GW), f"NAS {len(news(s, NAS))} alerts")

        # ------------------------------------------------------------ F10.5 other entry points auto-ack
        aid = news(s, NAS, "open")[0]["id"]
        r = s.post("/api/alerts/action", {"id": aid, "action": "baseline"})
        check("V3-10a add to baseline from an alert: all new-device alerts of that device acked", r.status == 200 and not news(s, NAS, "open") and NAS in open(blf, encoding="utf-8").read())
        nxt(s)  # s4: PC .4 → .20
        nxt(s)  # s5: gateway MAC change
        nxt(s)  # s6: new device 5A:…
        check("V3-10b precondition: a new device appears", news(s, NEW6, "open"))
        r = s.post("/api/baseline", {"action": "merge"})
        check("V3-10c merge from the settings page acks alerts automatically", r.status == 200 and r.json()["acked_alerts"] >= 1 and not news(s, NEW6, "open"), r.text[:120])
        check("V3-10d merge does not write the box", ME not in open(blf, encoding="utf-8").read())

        # ------------------------------------------------------------ F10.12 chart markers
        sj = s.get("/api/series?marks=1").json()
        ev = sj["events"]
        ipc = [e for e in ev if e["mac"] == PC and e["kind"] == "change" and "192.168.1.4 → 192.168.1.20" in e["text"]]
        ala = [e for e in ev if e["kind"] == "alert" and e["alert_id"]]
        pres = [e for e in ev if e["mac"] == NAS and e["kind"] == "presence"]
        check("V3-25 IP change marker", ipc and ipc[0]["text"].startswith("IP 变化"), str(ipc[:1]))
        check("V3-26 alert markers carry alert_id", ala and {"t", "mac", "kind", "level", "text", "src", "alert_id"} <= set(ala[0]))
        check("V3-27 must-online device down / recovery markers", {e["level"] for e in pres} >= {"ok"} and any(e["text"].startswith("重点设备掉线") for e in pres), str([e["text"][:12] for e in pres]))
        check("V3-26b offline alerts draw no marker", not any(e["text"].startswith("离线") for e in ev))
        s.post("/api/device", {"mac": GW, "name": "<script>x</script>"})
        u1 = [e for e in s.get("/api/series?marks=1").json()["events"] if e["kind"] == "user"]
        u2 = [e for e in s.get("/api/series?marks=2").json()["events"] if e["kind"] == "user"]
        z = s.get("/api/series?marks=0").json()
        check("V3-28 manual edits hidden by default, returned with marks=2", not u1 and u2 and "<script>" in u2[-1]["text"])
        check("V3-31 marks=0 returns no events, invalid value gives 400", z["events"] == [] and s.get("/api/series?marks=9").status == 400)
        for i in range(205):
            s.post("/api/device", {"mac": R15, "location": f"L{i}"})
        tj = s.get("/api/series?marks=2").json()
        r15 = [e for e in tj["events"] if e["mac"] == R15]
        check("V3-30 at most 200 per device, truncation flagged", tj["events_truncated"] and len(r15) == 200 and r15[-1]["text"].endswith("L204"), f"{len(r15)} events")

        # ------------------------------------------------------------ F10.9 – F10.11 page
        page = s.get("/").text
        # 0.3.5 (F15.1): the folds became tabs; both start hidden behind the default Devices tab
        check("V3-19 alerts / scan history hidden by default (tabs since 0.3.5)", 'class="mpane hidden" role="tabpanel" id="mp-alerts"' in page and 'class="mpane hidden" role="tabpanel" id="mp-history"' in page)
        c = api(s)["counts"]
        check("V3-19b alert summary counts", {"open_crit", "open_warn", "open_info"} <= set(c) and c["open_crit"] + c["open_warn"] + c["open_info"] == c["open_alerts"])
        check("V3-24 no raw scan records on the main page", "原始扫描记录" not in page and "scans" not in api(s) and s.get("/raw?f=x").status == 404)

        # ------------------------------------------------------------ F10.8 read-only
        os.remove(os.path.join(sec, "LANSCAN_ACTIVE"))
        p.kill()
        p.wait()
        p = W.start(data, env=ENV)  # takeover is re-checked every 5 min; a restart applies it now
        W.wait_port(W.PORT, p)
        s = logged_in(data)
        ro = api(s)["read_only"]
        r = s.post("/api/baseline", {"action": "add", "macs": PC})
        g = s.get("/api/baseline")
        check("V3-12 read-only mode: can view, cannot change", ro and r.status == 409 and g.status == 200 and g.json()["read_only"], f"ro={ro} {r.status}")
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in W.RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(W.RESULTS)} passed")
    with open(os.path.join(HERE, "it_phase3_results.json"), "w", encoding="utf-8") as f:
        json.dump(W.RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(W.RESULTS) else 1)


if __name__ == "__main__":
    main()
