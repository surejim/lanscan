"""
lanscan-web integration tests (environments W/S of the test-case document 04-测试用例.md, no set-top box needed).

Starts the release binary in dev profile (mock scan samples, dry-run push) on 127.0.0.1 and
exercises the HTTP surface. Usage:

    python -I tests/it_web.py path/to/lanscan-web[.exe]

Only the Python standard library is used.
"""
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

EXE = os.path.abspath(sys.argv[1])
PORT = 18088
RESULTS = []


def record(tid, ok, note=""):
    RESULTS.append((tid, "PASS" if ok else "FAIL", note))
    print(("PASS " if ok else "FAIL ") + tid + ("  " + note if note else ""), flush=True)


def check(tid, cond, note=""):
    record(tid, bool(cond), note)
    return bool(cond)


class Resp:
    def __init__(self, r, body):
        self.status = r.status
        self.headers = {k.lower(): v for k, v in r.getheaders()}
        self.cookies = [v for k, v in r.getheaders() if k.lower() == "set-cookie"]
        self.body = body
        self.text = body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)


def req(method, path, body=None, headers=None, host=None, port=PORT, timeout=15):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    h = {"Host": host or f"127.0.0.1:{port}"}
    h.update(headers or {})
    if isinstance(body, dict):
        from urllib.parse import urlencode
        body = urlencode(body)
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    out = Resp(r, r.read())
    c.close()
    return out


def cookie_val(resp, name):
    for c in resp.cookies:
        m = re.match(name + r"=([^;]*)", c)
        if m:
            return m.group(1), c
    return None, None


class Session:
    def __init__(self, sid=None, csrf=None, host=None):
        self.sid, self.csrf, self.host = sid, csrf, host

    def h(self, extra=None, token=True):
        h = {"Cookie": f"lanscan_sid={self.sid}"}
        if token and self.csrf:
            h["X-CSRF-Token"] = self.csrf
        h.update(extra or {})
        return h

    def get(self, path, **kw):
        return req("GET", path, headers=self.h(kw.pop("headers", None), token=False), host=self.host, **kw)

    def post(self, path, data=None, token=True, headers=None, **kw):
        return req("POST", path, body=data or {}, headers=self.h(headers, token), host=self.host, **kw)

    def refresh_csrf(self, page="/settings"):
        r = self.get(page)
        m = re.search(r'<meta name="csrf" content="([0-9a-f]+)">', r.text)
        self.csrf = m.group(1) if m else None
        return r


def login(user, pw, host=None):
    g = req("GET", "/login", host=host)
    pre, _ = cookie_val(g, "lanscan_pre")
    tok = re.search(r'name="csrf" id="pre" value="([0-9a-f]+)"', g.text).group(1)
    r = req("POST", "/login", body={"csrf": tok, "user": user, "pass": pw}, headers={"Cookie": f"lanscan_pre={pre}"}, host=host)
    sid, raw = cookie_val(r, "lanscan_sid")
    return r, Session(sid, None, host), raw


def wait_port(port, proc, secs=20):
    end = time.time() + secs
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def start(data, port=PORT, env=None, extra=None):
    e = dict(os.environ)
    e.update(env or {})
    args = [EXE, "--profile", "dev", "--data", data, "--listen", f"127.0.0.1:{port}", "--first-scan-delay", "2"] + (extra or [])
    p = subprocess.Popen(args, env=e, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return p


def wait_scan(s, prev_last, secs=20):
    end = time.time() + secs
    while time.time() < end:
        j = s.get("/api").json()
        if j["last_scan_ms"] > prev_last and not j["scanning"]:
            return j
        time.sleep(0.3)
    return s.get("/api").json()


def scan(s):
    last = s.get("/api").json()["last_scan_ms"]
    r = s.post("/scan")
    assert r.status == 200, r.text
    return wait_scan(s, last)


def alerts_of(j, typ):
    return [a for a in j["alerts"] if a["type"] == typ]


def main():
    root = tempfile.mkdtemp(prefix="lanscan_it_")
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    # PRE-4 baseline + takeover marker (security dir pre-exists, so dev mode won't create it)
    with open(os.path.join(sec, "baseline.list"), "w", encoding="utf-8") as f:
        f.write("192.168.1.1 00:00:5E:00:53:01 TP-Link\n192.168.1.3 00:00:5E:00:53:03 SKYWORTH\n192.168.1.4 02:00:5E:00:53:04 Unknown\n192.168.1.7 00:00:5E:00:53:07 Intel\n")
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    # v1.0-style notes (IP=note) to exercise migration; current.list from the previous shell run
    with open(os.path.join(sec, "current.list"), "w", encoding="utf-8") as f:
        f.write("192.168.1.1 00:00:5E:00:53:01 TP-Link\n192.168.1.4 02:00:5E:00:53:04 Unknown\n")
    with open(os.path.join(data, "notes.conf"), "w", encoding="utf-8") as f:
        f.write("192.168.1.1=主路由器\n192.168.1.4=我的电脑\n192.168.1.5=打印机\n")

    p = start(data)
    try:
        if not check("TC-INST-12 starts in dev mode", wait_port(PORT, p), "dev profile listening"):
            return
        # ---------------------------------------------------------------- public surface
        r = req("GET", "/healthz")
        check("TC-INST-13 /healthz", r.status == 200 and r.text == "ok")
        r = req("GET", "/")
        check("TC-AUTH-09 page access without login", r.status == 302 and r.headers.get("location") == "/login")
        check("TC-AUTH-10 API access without login", req("GET", "/api").status == 401 and req("POST", "/scan").status == 401 and req("GET", "/api/baseline").status == 401)
        r = req("GET", "/api", host="evil.example.com")
        check("TC-CSRF-09 forged Host", r.status == 403 and "不在允许列表" in r.json().get("reason", ""), r.text[:80])
        r = req("GET", "/login")
        h = r.headers
        check("TC-HTTP-03 security response headers", "default-src 'self'" in h.get("content-security-policy", "") and h.get("x-frame-options") == "DENY"
              and h.get("x-content-type-options") == "nosniff" and h.get("referrer-policy") == "same-origin")
        check("TC-HTTP-04 no inline scripts in pages", "<script>" not in r.text and "onclick" not in r.text and 'style="' not in r.text)
        js = req("GET", "/static/app.js")
        check("static assets", js.status == 200 and "javascript" in js.headers.get("content-type", ""))

        # ---------------------------------------------------------------- login + CSRF on login
        g = req("GET", "/login")
        pre, raw_pre = cookie_val(g, "lanscan_pre")
        tok = re.search(r'id="pre" value="([0-9a-f]+)"', g.text).group(1)
        r1 = req("POST", "/login", body={"user": "admin", "pass": "admin"}, headers={"Cookie": f"lanscan_pre={pre}"})
        r2 = req("POST", "/login", body={"csrf": "deadbeef", "user": "admin", "pass": "admin"}, headers={"Cookie": f"lanscan_pre={pre}"})
        r3 = req("POST", "/login", body={"csrf": tok, "user": "admin", "pass": "admin"})
        check("TC-CSRF-13 pre-login token", r1.status == 403 and r2.status == 403 and r3.status == 403 and "SameSite=Strict" in (raw_pre or ""))
        t0 = time.time()
        r, s, raw = login("admin", "admin")
        dt = (time.time() - t0) * 1000
        check("login succeeds (default password)", r.status == 200 and r.json()["redirect"] == "/settings#password", f"{dt:.0f} ms (two requests, PBKDF2 100k iterations)")
        check("cookie attributes", raw and "HttpOnly" in raw and "SameSite=Lax" in raw and "Secure" not in raw and "lanscan_sid=" in raw, raw)

        # ---------------------------------------------------------------- forced password change
        r = s.get("/")
        a = s.get("/api")
        c = s.get("/api/config")
        check("TC-AUTH-01 forced password change", r.status == 302 and r.headers.get("location") == "/settings#password" and a.status == 403
              and a.json()["error"] == "must_change_password" and c.status == 200 and c.json()["must_change_password"] is True)
        s.refresh_csrf()
        bad = [s.post("/api/password", {"old": "admin", "new": x, "confirm": x}) for x in ("admin", "1234567", "ADMIN")]
        check("TC-AUTH-02 weak new password", all(b.status == 400 for b in bad), " / ".join(b.json()["error"] for b in bad))
        _, s2, _ = login("admin", "admin")  # a second browser
        r = s.post("/api/password", {"old": "admin", "new": "Lanscan#2026", "confirm": "Lanscan#2026"})
        ok = r.status == 200 and s.get("/api/config").status == 401 and s2.get("/api/config").status == 401
        check("TC-AUTH-03 all sessions invalidated after password change", ok)
        r, s, _ = login("admin", "Lanscan#2026")
        check("login with the new password", r.status == 200 and r.json()["redirect"] == "/")
        s.refresh_csrf("/")

        # ---------------------------------------------------------------- migration + first mock scan
        j = wait_scan(s, 0, 25)
        devs = {d["mac"]: d for d in j["devices"]}
        check("first mock scan (s1)", j["counts"]["online"] == 6 and j["counts"]["baseline"] == 4 and j["counts"]["outside"] == 2, json.dumps(j["counts"]))
        check("TC-INST-03 / TC-DATA-06 note migration", devs["00:00:5E:00:53:01"]["note"] == "主路由器" and devs["02:00:5E:00:53:04"]["note"] == "我的电脑"
              and "192.168.1.5=打印机" in json.dumps(s.get("/api/config").json()["unmapped_notes"], ensure_ascii=False))
        news = alerts_of(j, "新设备")
        check("TC-RULE-01 / TC-DATA-04 new device (random MAC at info level)", len(news) == 2 and all(a["level"] == "info" for a in news))
        check("TC-WEB-04 random MAC flag", devs["AA:BB:CC:11:22:33"]["random"] and not devs["00:00:5E:00:53:01"]["random"] and devs["00:00:5E:00:53:01"]["gateway"])

        # ---------------------------------------------------------------- push (dry-run) config
        r = s.post("/api/config", {"push_enabled": "1", "push_channel": "wecom", "push_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=SECRET9999"})
        cfg = s.get("/api/config").json()
        check("TC-AUTH-07 webhook URL masked", r.status == 200 and "SECRET" not in json.dumps(cfg) and cfg["config"]["push_url_masked"].endswith("****9999"))
        r = s.post("/api/config", {"push_url": "", "interval_min": "60"})
        check("TC-PUSH-13 empty field leaves the value unchanged", r.status == 200 and s.get("/api/config").json()["config"]["push_url_set"] and r.json()["changed"] == ["interval_min"])
        r = s.post("/api/push/test")
        outbox = os.path.join(data, "push_outbox.log")
        ob = open(outbox, encoding="utf-8").read() if os.path.exists(outbox) else ""
        check("TC-PUSH-06 push dry run", r.status == 200 and r.json()["mode"] == "dry-run" and "测试消息" in ob and "SECRET" not in ob)

        # ---------------------------------------------------------------- rule scenarios via mock samples
        s.post("/api/config", {"note.02:00:5E:00:53:04": "我的电脑"})
        s.post("/api/dev/mock-next")  # s2: .7 offline (offline rule off)
        j = scan(s)
        check("TC-RULE-03 (offline alert off by default)", j["counts"]["online"] == 5 and not alerts_of(j, "离线"))
        s.post("/api/dev/mock-next")  # s3: .9 MAC changes
        j = scan(s)
        mc = alerts_of(j, "MAC变更")
        check("TC-DATA-02 MAC change raises a critical alert", len(mc) == 1 and mc[0]["level"] == "crit" and mc[0]["ip"] == "192.168.1.9")
        s.post("/api/dev/mock-next")  # s4: .4 moves to .20, .9 changes back
        j = scan(s)
        mc = alerts_of(j, "MAC变更")
        moved = [d for d in j["devices"] if d["mac"] == "02:00:5E:00:53:04"]
        check("TC-DATA-01 same MAC on a new IP: no alert, note kept", moved and moved[0]["ip"] == "192.168.1.20" and moved[0]["note"] == "我的电脑"
              and not [a for a in j["alerts"] if a["mac"] == "02:00:5E:00:53:04"])
        check("TC-DATA-05 de-dup merges and counts", len(mc) == 1 and mc[0]["count"] == 2, f"count={mc[0]['count'] if mc else None}")
        s.post("/api/dev/mock-next")  # s5: gateway MAC changes
        j = scan(s)
        gw = alerts_of(j, "网关MAC变更")
        check("TC-DATA-03 gateway MAC change", len(gw) == 1 and gw[0]["level"] == "crit" and not [a for a in alerts_of(j, "新设备") if a["mac"] == "00:11:22:33:44:55"])
        s.post("/api/dev/mock-next")  # s6: random-MAC newcomer
        j = scan(s)
        n30 = [a for a in alerts_of(j, "新设备") if a["ip"] == "192.168.1.30"]
        check("TC-DATA-04 random-MAC new device", len(n30) == 1 and n30[0]["level"] == "info" and "随机MAC" in n30[0]["extra"])
        ob = open(outbox, encoding="utf-8").read()
        check("TC-PUSH-07 alert push content", "MAC变更" in ob and "网关MAC变更" in ob and "SECRET" not in ob)

        # ---------------------------------------------------------------- offline rule
        s.post("/api/config", {"rule_offline": "1", "offline_n": "2"})
        s.post("/api/dev/mock-next")  # s1 (wrap) - all back
        scan(s)
        nx = s.post("/api/dev/mock-next").json()  # s2: .7 missing
        scan(s)
        j = scan(s)  # same sample again: second consecutive absence
        off = alerts_of(j, "离线")
        check("TC-RULE-03 offline N=2", len(off) == 1 and off[0]["mac"] == "00:00:5E:00:53:07", f"{len(off)} alerts")

        # ---------------------------------------------------------------- alert actions
        j = s.get("/api").json()
        open_before = j["counts"]["open_alerts"]
        a30 = [a for a in j["alerts"] if a["ip"] == "192.168.1.30"][0]
        r = s.post("/api/alerts/action", {"id": a30["id"], "action": "ignore"})
        j2 = s.get("/api").json()
        cfg = s.get("/api/config").json()["config"]
        check("TC-RULE-10 ignore from an alert", r.status == 200 and "5A:00:00:00:00:01" in cfg["ignore"] and j2["counts"]["open_alerts"] == open_before - 1)
        a9 = [a for a in j2["alerts"] if a["mac"] == "AA:BB:CC:11:22:33" and a["status"] == "open"]
        r = s.post("/api/alerts/action", {"id": a9[0]["id"], "action": "baseline"}) if a9 else None
        check("TC-RULE-09 add to baseline from an alert", r is not None and r.status == 200 and "AA:BB:CC:11:22:33" in open(os.path.join(sec, "baseline.list")).read())
        r = s.post("/api/alerts/action", {"id": "nope", "action": "ack"})
        check("alert action: unknown id", r.status == 404)

        # ---------------------------------------------------------------- config validation
        before = s.get("/api/config").json()["config"]["interval_min"]
        r = s.post("/api/config", {"interval_min": "10", "cidr": "8.8.8.0/24"})
        r2 = s.post("/api/config", {"cidr": "10.0.0.0/8"})
        r3 = s.post("/api/config", {"push_url": "-o /tmp/x http://a"})
        after = s.get("/api/config").json()["config"]["interval_min"]
        check("TC-DATA-07 / TC-SCAN-08 invalid network range", r.status == 400 and "cidr" in r.json()["errors"] and r2.status == 400 and before == after == 60)
        check("TC-DATA-08 URL injection", r3.status == 400 and "push_url" in r3.json()["errors"])
        r = s.post("/api/config", {"note.DE:AD:BE:EF:00:01": "<script>alert(1)</script>"})
        j = s.get("/api")
        check("TC-HTTP-07 XSS in a note returned as text", r.status == 200 and "\\u003cscript\\u003e" in j.text and "<script>" not in j.text)

        # ---------------------------------------------------------------- CSRF matrix
        s.refresh_csrf("/")
        r = s.post("/scan", token=False)
        check("TC-CSRF-07 missing token", r.status == 403 and "缺失" in r.json()["reason"])
        r = s.post("/scan", headers={"X-CSRF-Token": "0" * 32})
        check("TC-CSRF-08 wrong token", r.status == 403)
        r = s.post("/scan", headers={"Origin": f"http://localhost:3000"})
        check("TC-CSRF-06 cross-origin POST", r.status == 403 and "不同源" in r.json()["reason"])
        r = s.post("/scan", headers={"Origin": "null"})
        check("TC-CSRF-10 Origin is null", r.status == 403 and "null" in r.json()["reason"])
        r = s.post("/scan", headers={"Referer": "http://evil.example.com/x"})
        check("cross-origin Referer", r.status == 403)
        r = s.post("/api/config", {"dedupe_min": "30"})
        check("TC-CSRF-11 no Origin/Referer + valid token", r.status == 200)
        r = s.post("/api/config", {"dedupe_min": "30"}, headers={"Origin": f"http://127.0.0.1:{PORT}"})
        check("same-origin Origin", r.status == 200)
        check("TC-CSRF-12 GET /scan", s.get("/scan").status == 405)
        check("TC-HTTP-06 disallowed methods", req("PUT", "/api/config", headers=s.h()).status == 405 and req("DELETE", "/scan", headers=s.h()).status == 405)
        lan = [x for x in s.get("/api/config").json()["auto_hosts"] if re.match(r"^\d+\.\d+\.\d+\.\d+$", x) and x != "127.0.0.1"]
        hosts_ok = []
        for hname in ["localhost", "127.0.0.1"] + lan[:1]:
            ss = Session(s.sid, s.csrf, f"{hname}:{PORT}")
            hosts_ok.append(ss.get("/api").status == 200 and ss.post("/api/config", {"dedupe_min": "30"}, headers={"Origin": f"http://{hname}:{PORT}"}).status == 200)
        check("TC-CSRF-01~03 localhost / 127.0.0.1 / the host's interface address", all(hosts_ok) and len(hosts_ok) == 3, "interface address: " + (lan[0] if lan else "none"))
        ss = Session(s.sid, s.csrf, f"lanscan.home:{PORT}")
        before_add = ss.get("/api").status
        s.post("/api/config", {"allowed_hosts": "lanscan.home"})
        check("TC-CSRF-14 allowed_hosts", before_add == 403 and ss.get("/api").status == 200)
        r = req("GET", "/api", headers={"Cookie": f"sid=evil; lanscan_sid={s.sid}; other=1"})
        check("TC-CSRF-16 look-alike cookie names do not interfere", r.status == 200)

        # ---------------------------------------------------------------- raw files (0.3.0 F10.11: page section and /raw removed)
        aj = s.get("/api").json()
        r = s.get("/raw?f=../config.conf")
        on_disk = [f for f in os.listdir(sec) if f.startswith("scan_") and f.endswith(".txt")]
        check("V3-24 raw scan records no longer served on the web", "scans" not in aj and r.status == 404 and s.get("/raw?f=scan_20000101_000000.txt").status == 404
              and len(on_disk) >= 1 and "原始扫描记录" not in s.get("/").text)

        # ---------------------------------------------------------------- series / metrics / history
        sj = s.get("/api/series").json()
        check("TC-CHART-04 chart has one lane per MAC", len(sj["devices"]) >= 6 and len(sj["points"]) >= 5 and all(d["color"].startswith("#") for d in sj["devices"]))
        check("chart range validation", s.get("/api/series?from=10&to=5").status == 400 and s.get("/api/series?from=0&to=999999999999").status == 400)
        mj = s.get("/api/metrics")
        check("/api/metrics (empty on Windows, no /proc)", mj.status == 200 and isinstance(mj.json()["points"], list), f"{len(mj.json()['points'])} points")
        check("scan history", len(s.get("/api").json()["history"]) >= 5)

        # ---------------------------------------------------------------- baseline ops
        r = s.post("/api/baseline", {"action": "merge"})
        r2 = s.post("/api/baseline", {"action": "reset"})
        r3 = s.post("/api/baseline", {"action": "drop"})
        check("TC-DATA-19/20 baseline merge and reset", r.status == 200 and r2.status == 200 and r3.status == 400)

        # ---------------------------------------------------------------- HTTP robustness
        sk = socket.create_connection(("127.0.0.1", PORT))
        sk.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX: " + b"a" * 9000 + b"\r\n\r\n")
        resp = sk.recv(200)
        sk.close()
        sk = socket.create_connection(("127.0.0.1", PORT))
        sk.sendall(b"POST /api/config HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 70000\r\n\r\n")
        resp2 = sk.recv(200)
        sk.close()
        check("TC-HTTP-01 oversized request header / body", resp.startswith(b"HTTP/1.1 431") and resp2.startswith(b"HTTP/1.1 413"))
        slow = []
        for _ in range(40):
            try:
                x = socket.create_connection(("127.0.0.1", PORT), timeout=2)
                x.sendall(b"G")
                slow.append(x)
            except OSError:
                pass
        t0 = time.time()
        okreq = False
        while time.time() - t0 < 20 and not okreq:
            try:
                okreq = req("GET", "/healthz", timeout=8).status == 200
            except Exception:
                time.sleep(0.5)
        waited = time.time() - t0
        time.sleep(6)
        closed = 0
        for x in slow:
            try:
                x.settimeout(0.5)
                if x.recv(10) == b"":
                    closed += 1
            except socket.timeout:
                pass  # still open
            except OSError:
                closed += 1  # reset by server
            x.close()
        check("TC-HTTP-02 slow connections do not stall the server", okreq and waited < 3 and closed == len(slow), f"normal request waited {waited:.1f}s with 40 slow connections; {closed}/{len(slow)} slow connections closed")
        # drip feed: one byte every 3 s never trips the 5 s per-read timeout, the 10 s request deadline must cut it
        d = socket.create_connection(("127.0.0.1", PORT))
        t0 = time.time()
        cut = None
        for ch in b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n":
            try:
                d.sendall(bytes([ch]))
                d.settimeout(3)
                if d.recv(1) == b"":
                    cut = time.time() - t0
                    break
            except socket.timeout:
                continue
            except OSError:
                cut = time.time() - t0
                break
        d.close()
        check("drip-fed request cut by the 10 s total deadline", cut is not None and cut < 14, f"{cut:.1f}s" if cut else "not cut")

        # ---------------------------------------------------------------- secrets on disk / logs / audit
        sess_txt = open(os.path.join(data, "sessions"), encoding="utf-8").read()
        log_txt = open(os.path.join(data, "app.log"), encoding="utf-8").read()
        check("TC-AUTH-06 sessions file holds no plain sid", s.sid not in sess_txt and len(sess_txt) > 0)
        check("TC-AUTH-07 no secrets in the log", s.sid not in log_txt and (s.csrf or "x") not in log_txt and "SECRET" not in log_txt)
        acts = {a["action"] for a in s.get("/api/audit").json()}
        check("TC-AUTH-08 audit records", {"登录成功", "修改密码", "修改配置", "重置基线", "告警处置"} <= acts, ",".join(sorted(acts)))
        check("403 rejection reasons logged for the audit page (app.log)", "request rejected [Origin]" in log_txt and "request rejected [Token]" in log_txt and "request rejected [Host]" in log_txt)

        # ---------------------------------------------------------------- multi-instance
        p2 = start(data)
        rc2 = p2.wait(15)
        p3 = start(data, port=PORT + 1)
        rc3 = p3.wait(15)
        check("TC-INST-06 multiple instances (port in use / data dir lock)", rc2 == 3 and rc3 == 4, f"exit {rc2} / {rc3}")

        # ---------------------------------------------------------------- session persistence across restart
        p.kill()
        p.wait()
        p = start(data)
        wait_port(PORT, p)
        check("TC-AUTH-11 session survives a restart", s.get("/api").status == 200)
        r = s.post("/logout")
        check("TC-AUTH-14 log out", r.status == 200 and s.get("/api").status == 401)

        # ---------------------------------------------------------------- behind_https → Secure cookie
        r, s, _ = login("admin", "Lanscan#2026")
        s.refresh_csrf("/")
        s.post("/api/config", {"behind_https": "1", "trusted_origins": "https://tv-box.example.ts.net"})
        r2, s3, raw = login("admin", "Lanscan#2026")
        s3.refresh_csrf("/")
        ok_trusted = s3.post("/api/config", {"dedupe_min": "30"}, headers={"Origin": "https://tv-box.example.ts.net"}).status == 200
        check("TC-CSRF-15 HTTPS reverse proxy: Secure cookie + trusted_origins", raw and "Secure" in raw and ok_trusted)
        s3.post("/api/config", {"behind_https": "0"})

        # ---------------------------------------------------------------- rate limit (last: locks 127.0.0.1)
        codes = []
        for i in range(6):
            r, _, _ = login("admin", "wrong")
            codes.append(r.status)
        r, _, _ = login("admin", "Lanscan#2026")
        check("TC-AUTH-04 login lockout", codes[:4] == [401] * 4 and codes[4] == 429 and codes[5] == 429 and r.status == 429 and r.json()["retry_after_s"] > 500, str(codes))
    finally:
        p.kill()
        p.wait()

    # ---------------------------------------------------------------- read-only mode (no takeover marker)
    data2 = os.path.join(root, "ro")
    os.makedirs(os.path.join(data2, "security"))
    p = start(data2, port=PORT + 2)
    try:
        wait_port(PORT + 2, p)
        g = req("GET", "/login", port=PORT + 2)
        pre, _ = cookie_val(g, "lanscan_pre")
        tok = re.search(r'id="pre" value="([0-9a-f]+)"', g.text).group(1)
        r = req("POST", "/login", body={"csrf": tok, "user": "admin", "pass": "admin"}, headers={"Cookie": f"lanscan_pre={pre}"}, port=PORT + 2)
        sid, _ = cookie_val(r, "lanscan_sid")
        h = {"Cookie": f"lanscan_sid={sid}"}
        page = req("GET", "/settings", headers=h, port=PORT + 2)
        csrf = re.search(r'<meta name="csrf" content="([0-9a-f]+)">', page.text).group(1)
        req("POST", "/api/password", body={"old": "admin", "new": "Lanscan#2026", "confirm": "Lanscan#2026"}, headers={**h, "X-CSRF-Token": csrf}, port=PORT + 2)
        g = req("GET", "/login", port=PORT + 2)
        pre, _ = cookie_val(g, "lanscan_pre")
        tok = re.search(r'id="pre" value="([0-9a-f]+)"', g.text).group(1)
        r = req("POST", "/login", body={"csrf": tok, "user": "admin", "pass": "Lanscan#2026"}, headers={"Cookie": f"lanscan_pre={pre}"}, port=PORT + 2)
        sid, _ = cookie_val(r, "lanscan_sid")
        h = {"Cookie": f"lanscan_sid={sid}"}
        csrf = re.search(r'<meta name="csrf" content="([0-9a-f]+)">', req("GET", "/", headers=h, port=PORT + 2).text).group(1)
        time.sleep(4)
        j = req("GET", "/api", headers=h, port=PORT + 2).json()
        sc = req("POST", "/scan", body={}, headers={**h, "X-CSRF-Token": csrf}, port=PORT + 2)
        wrote = os.path.exists(os.path.join(data2, "security", "current.list"))
        check("TC-INST-07 missing takeover marker → read-only", j["read_only"] and "LANSCAN_ACTIVE" in j["read_only_reason"] and sc.status == 409 and not wrote)
    finally:
        p.kill()
        p.wait()

    # ---------------------------------------------------------------- heartbeat stall → exit(1)
    data3 = os.path.join(root, "hb")
    t0 = time.time()
    p = start(data3, port=PORT + 3, env={"LANSCAN_DEBUG_STALL": "scheduler", "LANSCAN_HEARTBEAT_SECS": "6"})
    try:
        rc = p.wait(40)
    except subprocess.TimeoutExpired:
        p.kill()
        rc = None
    lt = open(os.path.join(data3, "app.log"), encoding="utf-8").read() if os.path.exists(os.path.join(data3, "app.log")) else ""
    check("TC-INST-17 stall self-check exits", rc == 1 and "heartbeat timeout" in lt and "scheduler" in lt, f"exit {rc}, took {time.time() - t0:.0f}s")

    shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(RESULTS)} passed")
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "it_results.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(RESULTS) else 1)


if __name__ == "__main__":
    main()
