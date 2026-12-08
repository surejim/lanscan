"""
lanscan-web 0.3.2 integration tests: alert filter / CSV export / clear (F12.1 – F12.5), the folded
boot records on the health page (F12.6) and one MAC change alert per IP + MAC pair (F12.7, BUG-03).
No set-top box needed. Reuses the helpers of it_web.py / it_phase2.py / it_phase3.py.

    python -I tests/it_phase32.py path/to/lanscan-web[.exe]
"""
import csv
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("it_phase3", os.path.join(HERE, "it_phase3.py"))
P3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P3)
P2, W = P3.P2, P3.W
check, scan, req, logged_in, api, nxt = W.check, W.scan, W.req, P3.logged_in, P3.api, P3.nxt
GW, NAS, PC, R33, R15, ME = P3.GW, P3.NAS, P3.PC, P3.R33, P3.R15, P3.ME
R44 = "AA:BB:CC:11:22:44"  # sample s3: answers on R33's address 192.168.1.9
QUIET = 6  # seconds; the real quiet period is 24 hours
ENV = dict(P3.ENV, LANSCAN_DEDUPE_SECS="1", LANSCAN_MACCHG_QUIET_SECS=str(QUIET))


def alerts(s, **q):
    from urllib.parse import urlencode
    r = s.get("/api/alerts?" + urlencode(q))
    return r.json() if r.status == 200 else {"status": r.status, "error": r.text}


def macchg(s):
    return alerts(s, type="MAC变更", status="all")["items"]


def month_key(t, back):
    lt = time.localtime(t)
    total = lt.tm_year * 12 + lt.tm_mon - 1 - back
    return f"{total // 12:04d}{total % 12 + 1:02d}", time.mktime((total // 12, total % 12 + 1, 10, 12, 0, 0, 0, 0, -1))


def main():
    root = tempfile.mkdtemp(prefix="lanscan_p32_")
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    blf = os.path.join(sec, "baseline.list")
    with open(blf, "w", encoding="utf-8") as f:  # R33 is the legitimate owner of 192.168.1.9
        f.write(f"192.168.1.1 {GW} TP-Link\n192.168.1.4 {PC} Unknown\n192.168.1.7 {NAS} Intel\n192.168.1.9 {R33} Unknown\n")
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    # an alert from last month, only on disk (V32-03)
    key, old_t = month_key(time.time(), 1)
    with open(os.path.join(sec, f"alerts_{key}.log"), "w", encoding="utf-8") as f:
        f.write(f"old00001|{int(old_t * 1000)}|warn|新设备|02:00:00:00:00:77|192.168.1.77|OldVendor|1|ack|旧告警\n")
    p = W.start(data, env=ENV)
    try:
        if not check("P32-START starts in dev mode", W.wait_port(W.PORT, p)):
            return
        s = logged_in(data)
        W.wait_scan(s, 0, 25)
        s.post("/api/config", {"push_enabled": "1", "push_channel": "wecom", "push_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=TEST0001"})
        s.post("/api/device", {"mac": R15, "name": "=1+1 客厅"})

        # ------------------------------------------------------------ F12.1 / F12.2 filter
        a = alerts(s, status="all")
        keys = {"id", "t", "level", "type", "mac", "ip", "vendor", "count", "status", "extra", "name"}
        check("V32-00 alert list endpoint has all fields", {"total", "open", "open_crit", "open_warn", "open_info", "items", "types"} <= set(a) and keys <= set(a["items"][0]) and "新设备" in a["types"],
              json.dumps({k: a[k] for k in ("total", "open", "types")}, ensure_ascii=False))
        items = a["items"]
        check("V32-00b sorted by first seen, newest first", all(items[i]["t"] >= items[i + 1]["t"] for i in range(len(items) - 1)))
        info = alerts(s, level="info", status="all")
        check("V32-01 level filter", info["total"] >= 1 and all(x["level"] == "info" for x in info["items"]) and info["total"] < a["total"])
        for q in [R15, R15.replace(":", ""), R15.lower()[:8], "客厅"]:
            r = alerts(s, q=q, status="all")
            check(f"V32-02 keyword {q}", r["total"] >= 1 and all(x["mac"] == R15 for x in r["items"]), str(r.get("total")))
        r15 = alerts(s, q=R15, status="all")["items"][0]
        check("V32-02b device name returned", r15["name"] == "=1+1 客厅")
        now = int(time.time() * 1000)
        old = alerts(s, status="all", to=str(now - 20 * 86400_000))
        day = alerts(s, status="all", **{"from": str(now - 86400_000)})
        check("V32-03 time range: last month's alert comes from the alert file", old["total"] == 1 and old["items"][0]["id"] == "old00001" and day["total"] == a["total"] - 1, f"old {old['total']}, 24 h {day['total']}")
        check("V32-03b parameter validation", alerts(s, level="x").get("status") == 400 and alerts(s, status="x").get("status") == 400 and alerts(s, **{"from": "9", "to": "1"}).get("status") == 400)
        pg = alerts(s, status="all", offset="1", limit="1")
        check("V32-02c paging", len(pg["items"]) == 1 and pg["items"][0]["id"] == items[1]["id"] and pg["total"] == a["total"])

        # ------------------------------------------------------------ F12.7 / BUG-03 one alert per IP + MAC pair
        nxt(s)  # s2
        nxt(s)  # s3: R44 answers on 192.168.1.9, R33 gone
        for _ in range(4):
            time.sleep(1.2)  # the (shortened) de-dup window has passed: 0.3.1 would add a new alert each time
            scan(s)
        m = macchg(s)
        ob = open(os.path.join(data, "push_outbox.log"), encoding="utf-8").read()
        check("V32-16 5 scans in a row: 1 MAC change alert, count 5, pushed once", len(m) == 1 and m[0]["count"] == 5 and ob.count("MAC变更") == 1, f"{len(m)} alerts, count {m[0]['count'] if m else '-'}, pushed {ob.count('MAC变更')} times")
        check("V32-16b detail text", m and m[0]["extra"].startswith(f"原 {R33}，可能是路由器把这个 IP 分给了另一台设备") and "加入基线" in m[0]["extra"])
        r = s.post("/api/alerts/ack-all", {"type": "MAC变更", "status": "open"})
        check("V32-14 clearing by type only touches that type", r.status == 200 and r.json()["acked"] == 1 and alerts(s, status="open", q=R15)["total"] >= 1, r.text[:100])
        time.sleep(1.2)
        scan(s)
        check("V32-17 no new alert within the quiet period after ack", len(macchg(s)) == 1)
        time.sleep(QUIET + 0.5)
        scan(s)
        m = macchg(s)
        check("V32-17b one new alert after the quiet period", len(m) == 2 and m[0]["status"] == "open" and m[0]["count"] == 1, f"{len(m)} alerts")
        s.post("/api/alerts/ack-all", {"type": "MAC变更", "status": "open"})
        with open(blf, encoding="utf-8") as f:
            text = f.read()
        with open(blf, "w", encoding="utf-8") as f:
            f.write(text.replace(f"192.168.1.9 {R33}", "192.168.1.9 02:00:00:00:00:66"))
        time.sleep(1.2)
        scan(s)
        m = macchg(s)
        check("V32-18 different original MAC (new pair) alerts at once", len(m) == 3 and m[0]["extra"].startswith("原 02:00:00:00:00:66"), f"{len(m)} alerts")
        nxt(s)  # s4
        nxt(s)  # s5: gateway MAC changes
        time.sleep(1.2)
        scan(s)
        g = alerts(s, type="网关MAC变更", status="all")
        check("V32-19 gateway MAC changes are not merged", g["total"] == 2, f"{g['total']} alerts")

        # ------------------------------------------------------------ F12.3 export
        r = s.get("/api/alerts/export?" + "status=all&q=" + R15)
        body = r.raw.decode("utf-8") if hasattr(r, "raw") else r.text
        lines = body.lstrip("﻿").split("\r\n")
        rows = list(csv.reader(io.StringIO("\r\n".join(lines[1:]))))
        cd = r.headers.get("content-disposition", "") if hasattr(r, "headers") else ""
        n15 = alerts(s, status="all", q=R15)["total"]
        check("V32-05 CSV export: BOM, filter line, header, row count", r.status == 200 and body.startswith("﻿# 导出时间 ") and "关键词=" in lines[0] and rows[0][0] == "首次时间" and len([x for x in rows[1:] if x]) == n15,
              f"{r.status} {len(rows) - 1} rows / {n15}")
        check("V32-06 formula injection guarded", any(x and x[6] == "'=1+1 客厅" for x in rows[1:]))
        check("V32-05b attachment file name", not cd or ("attachment" in cd and "lanscan-alerts-" in cd), cd)
        aud = s.get("/api/audit").json()
        check("V32-05c export is audited", any(x["action"] == "导出告警" for x in aud))

        # ------------------------------------------------------------ F12.5 clear everything
        r = s.post("/api/alerts/ack-all", {"status": "open"})
        c = api(s)["counts"]
        done = alerts(s, status="done")
        check("V32-13 clear without a filter: open count to zero, records kept", r.status == 200 and r.json()["acked"] >= 1 and c["open_alerts"] == 0 and done["total"] == alerts(s, status="all")["total"], r.text[:80])
        check("V32-13b clearing is audited", any(x["action"] == "清除告警" for x in s.get("/api/audit").json()))
        r1 = req("GET", "/api/alerts")
        r2 = req("GET", "/api/alerts/export")
        r3 = s.post("/api/alerts/ack-all", {"status": "open"}, token=False)
        check("V32-10 401 without login, 403 without CSRF", (r1.status, r2.status, r3.status) == (401, 401, 403), f"{r1.status}/{r2.status}/{r3.status}")

        # ------------------------------------------------------------ pages
        page = s.get("/").text
        check("V32-11 main page filter bar, export and clear buttons", all(x in page for x in ['id="al-filters"', 'id="al-q"', 'id="al-export"', 'id="al-clear"', 'data-lv="crit"', 'data-r="720"']))
        hp = s.get("/health").text
        check("V32-15 boot records on the health page folded by default", 'id="fold-boots"' in hp and 'aria-controls="boots-wrap"' in hp and 'id="boots-sum"' in hp)

        # ------------------------------------------------------------ read-only
        before = [(x["id"], x["status"], x["count"]) for x in macchg(s)]
        os.remove(os.path.join(sec, "LANSCAN_ACTIVE"))
        p.kill()
        p.wait()
        p = W.start(data, env=ENV)
        W.wait_port(W.PORT, p)
        s = logged_in(data)
        r = s.post("/api/alerts/ack-all", {"status": "all"})
        e = s.get("/api/alerts/export?status=all")
        check("V32-09 read-only mode: can filter and export, cannot clear", api(s)["read_only"] and r.status == 409 and e.status == 200 and alerts(s, status="all")["total"] > 0, f"{r.status}/{e.status}")
        after = [(x["id"], x["status"], x["count"]) for x in macchg(s)]
        check("V32-17c alert status and count unchanged after restart (acked)", after == before and len(after) >= 3 and all(x[1] != "open" for x in after), json.dumps(after))
        acks = "".join(open(os.path.join(sec, f), encoding="utf-8").read() for f in os.listdir(sec) if f.startswith("alert_acks_"))
        check("V32-17d ack time saved to disk (the quiet period is restored from it after restart)", all(f"{x[0]}|" in acks for x in after), acks[:80])
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in W.RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(W.RESULTS)} passed")
    with open(os.path.join(HERE, "it_phase32_results.json"), "w", encoding="utf-8") as f:
        json.dump(W.RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(W.RESULTS) else 1)


if __name__ == "__main__":
    main()
