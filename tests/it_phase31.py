"""
lanscan-web 0.3.1 integration tests: one way of counting baseline / outside-baseline devices
(F11.1 – F11.3, D7 – D9) and the folded audit list on the settings page (F11.4).
No set-top box needed. Reuses the helpers of it_web.py / it_phase2.py / it_phase3.py.

    python -I tests/it_phase31.py path/to/lanscan-web[.exe]
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("it_phase3", os.path.join(HERE, "it_phase3.py"))
P3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P3)
P2, W = P3.P2, P3.W
check, scan, logged_in, api, bl, news, nxt = W.check, W.scan, P3.logged_in, P3.api, P3.bl, P3.news, P3.nxt
GW, NAS, PC, R33, R15, ME, GHOST = P3.GW, P3.NAS, P3.PC, P3.R33, P3.R15, P3.ME, P3.GHOST
R44 = "AA:BB:CC:11:22:44"  # sample s3: R33's address answers with this MAC, so R33 goes offline


def listed(s, status):
    """What the device list shows for a status filter (mirrors renderDevices in app.js)."""
    out = []
    for d in s.get("/api/devices").json()["devices"]:
        if d["archived"]:
            continue
        if status == "base" and not d["baseline"]:
            continue
        if status == "new" and d["baseline"]:
            continue
        out.append(d["mac"])
    return set(out)


def macs(rows):
    return {r["mac"] for r in rows}


def main():
    root = tempfile.mkdtemp(prefix="lanscan_p31_")
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    blf = os.path.join(sec, "baseline.list")
    with open(blf, "w", encoding="utf-8") as f:  # ME (the box) deliberately not listed
        f.write(f"192.168.1.1 {GW} TP-Link\n192.168.1.4 {PC} Unknown\n192.168.1.7 {NAS} Intel\n")
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    p = W.start(data, env=P3.ENV)
    try:
        if not check("P31-START starts in dev mode", W.wait_port(W.PORT, p)):
            return
        s = logged_in(data)
        W.wait_scan(s, 0, 25)

        # ------------------------------------------------------------ F11.2 list filter "baseline"
        c = api(s)["counts"]
        check("V31-04 list filter 'baseline' count = baseline card, includes the box", listed(s, "base") == {GW, PC, NAS, ME} and c["baseline"] == 4 and c["baseline_online"] == 4,
              f"card {c['baseline']}, filter {sorted(listed(s, 'base'))}")
        check("V31-04b list filter 'outside' = card (all online)", listed(s, "new") == {R33, R15} and (c["outside"], c["outside_online"]) == (2, 2))

        # ------------------------------------------------------------ F11.1 offline devices outside the baseline
        nxt(s)  # s2: NAS offline
        nxt(s)  # s3: NAS back, R33 offline, R44 new
        c = api(s)["counts"]
        j = bl(s)
        out = j["outside"]
        check("V31-01 offline outside devices counted on the card, matching the list filter", listed(s, "new") == {R33, R44, R15} and (c["outside"], c["outside_online"]) == (3, 2) and macs(out) == {R33, R44, R15},
              f"card {c['outside']} (online {c['outside_online']}), dialog {sorted(macs(out))}")
        check("V31-02 dialog: online first, counts match", [r["online"] for r in out] == [True, True, False] and (j["counts"]["outside"], j["counts"]["outside_online"]) == (3, 2))
        r33 = [r for r in out if r["mac"] == R33][0]
        check("V31-02b offline rows have a last-seen time", r33["last_seen_ms"] > 0 and not r33["online"] and r33["ip"] == "192.168.1.9")
        on_rows = [r for r in out if r["online"]]
        check("V31-02c online rows sorted by first seen, newest first", on_rows[0]["first_seen_ms"] >= on_rows[1]["first_seen_ms"] and on_rows[0]["mac"] == R44)
        n33 = len(news(s, R33))
        scan(s)  # R33 still offline
        check("V31-07 offline outside device raises no new-device alert", len(news(s, R33)) == n33)

        # ------------------------------------------------------------ D9 baseline entry without a device record
        with open(blf, "a", encoding="utf-8") as f:
            f.write(f"192.168.1.99 {GHOST} Ghost\n")
        c = api(s)["counts"]
        dj = s.get("/api/devices").json()
        bj = bl(s)
        check("V31-05 baseline entry without a device record: counted on card and dialog, the list shows the count", c["baseline"] == 5 and bj["counts"]["baseline"] == 5 and bj["counts"]["baseline_unrecorded"] == 1
              and dj["baseline_unrecorded"] == 1 and GHOST not in listed(s, "base") and len(listed(s, "base")) == 4, f"card {c['baseline']}")
        s.post("/api/baseline", {"action": "remove", "macs": GHOST})
        check("V31-05b count back to zero after removal", s.get("/api/devices").json()["baseline_unrecorded"] == 0 and api(s)["counts"]["baseline"] == 4)

        # ------------------------------------------------------------ D7 archived devices are counted nowhere
        c0 = api(s)["counts"]
        s.post("/api/device/archive", {"mac": R15, "archived": "1"})
        s.post("/api/device/archive", {"mac": GW, "archived": "1"})
        c1 = api(s)["counts"]
        j = bl(s)
        cfg = s.get("/api/config").json()
        check("V31-06 archiving lowers both cards by 1, not listed in dialog or filter",
              (c1["baseline"], c1["outside"]) == (c0["baseline"] - 1, c0["outside"] - 1) and R15 not in macs(j["outside"]) and GW not in macs(j["baseline"])
              and R15 not in listed(s, "new") and GW not in listed(s, "base") and (cfg["baseline_count"], cfg["outside_count"]) == (c1["baseline"], c1["outside"]),
              f"{c0['baseline']}/{c0['outside']} → {c1['baseline']}/{c1['outside']}")
        check("V31-06b archiving leaves baseline.list unchanged", GW in open(blf, encoding="utf-8").read())
        s.post("/api/device/archive", {"mac": R15, "archived": "0"})
        s.post("/api/device/archive", {"mac": GW, "archived": "0"})
        c2 = api(s)["counts"]
        check("V31-06c restored after unarchiving", (c2["baseline"], c2["outside"]) == (c0["baseline"], c0["outside"]))

        # ------------------------------------------------------------ F11.1 add an offline device from the dialog
        c0 = api(s)["counts"]
        r = s.post("/api/baseline", {"action": "add", "macs": R33})
        c1 = api(s)["counts"]
        line = [l for l in open(blf, encoding="utf-8").read().splitlines() if R33 in l]
        check("V31-03 offline device can be added to the baseline, with the IP from its record", r.status == 200 and r.json()["changed"] == 1 and (c1["baseline"], c1["outside"]) == (c0["baseline"] + 1, c0["outside"] - 1)
              and line and line[0].startswith("192.168.1.9 "), str(line))

        # ------------------------------------------------------------ D8 merge includes offline devices
        s.post("/api/baseline", {"action": "remove", "macs": R33})  # back outside, still offline
        cfg = s.get("/api/config").json()
        c = api(s)["counts"]
        check("V31-08a settings page counts match the cards", (cfg["outside_count"], cfg["outside_online"]) == (c["outside"], c["outside_online"]) and c["outside"] - c["outside_online"] == 1,
              f"settings {cfg['outside_count']}/{cfg['outside_online']}, cards {c['outside']}/{c['outside_online']}")
        r = s.post("/api/baseline", {"action": "merge"})
        c = api(s)["counts"]
        text = open(blf, encoding="utf-8").read()
        check("V31-08 merge includes offline devices, outside is 0 afterwards", r.status == 200 and c["outside"] == 0 and R33 in text and R44 in text and ME not in text, json.dumps(c))

        # ------------------------------------------------------------ pages
        page = s.get("/").text
        check("V31-04c main page filter has a 'baseline' option, cards have an online-count slot", '<option value="base">基线</option><option value="new">基线外</option>' in page and 'id="c-out-on"' in page)
        sp = s.get("/settings").text
        check("V31-11 audit records on the settings page folded by default", 'id="audit" class="fold"' in sp and 'aria-controls="audit-wrap"' in sp and 'id="audit-wrap"' in sp and 'id="audit-sum"' in sp)
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in W.RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(W.RESULTS)} passed")
    with open(os.path.join(HERE, "it_phase31_results.json"), "w", encoding="utf-8") as f:
        json.dump(W.RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(W.RESULTS) else 1)


if __name__ == "__main__":
    main()
