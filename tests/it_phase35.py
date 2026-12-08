"""
lanscan-web 0.3.5 integration tests: main page tabs (F15.1), health summary data (F15.2),
display language (M16). The hover lines (F15.3 / F15.4) and tab behaviour in the browser are
checked by hand; this suite checks page structure, the language switch and translated texts.

    python -I tests/it_phase35.py path/to/lanscan-web[.exe]
"""
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("it_phase3", os.path.join(HERE, "it_phase3.py"))
P3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P3)
P2, W = P3.P2, P3.W
check, req, logged_in, scan = W.check, W.req, P3.logged_in, W.scan
R33 = P2.R33
CJK = re.compile(r"[一-鿿]")
# 0.3.6 (F18.1): the online chart tab comes first and is the default
TABS = [("series", "📈 在线曲线"), ("devices", "📱 设备"), ("alerts", "🚨 告警"), ("metrics", "📊 本机负载"), ("history", "🕒 扫描历史")]


def cjk(text, allow=("中文",)):
    for a in allow:
        text = text.replace(a, "")
    return CJK.findall(text)


def conf(data):
    return open(os.path.join(data, "config.conf"), encoding="utf-8").read()


def macchg(s):
    return [a for a in s.get("/api/alerts?status=all").json()["items"] if a["type"] == "MAC变更"]


def login_port(port, pw):
    g = req("GET", "/login", port=port)
    pre, _ = W.cookie_val(g, "lanscan_pre")
    tok = re.search(r'id="pre" value="([0-9a-f]+)"', g.text).group(1)
    r = req("POST", "/login", body={"csrf": tok, "user": "admin", "pass": pw}, headers={"Cookie": f"lanscan_pre={pre}"}, port=port)
    sid, _ = W.cookie_val(r, "lanscan_sid")
    return sid


def main_instance(root):
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    p = W.start(data, env=P3.ENV)
    try:
        if not check("P35-START starts in dev mode", W.wait_port(W.PORT, p)):
            return
        s = logged_in(data)
        W.wait_scan(s, 0, 25)

        # ------------------------------------------------------------ F15.1 main page tabs
        page = s.get("/").text
        tabs = re.findall(r'role="tab" id="mt-(\w+)" data-tab="\w+" aria-controls="mp-\w+" aria-selected="(\w+)"[^>]*>([^<]+)', page)
        check("V35-01 main page: 5 tabs in order, the first is selected (online chart since 0.3.6)", [(t[0], t[2].strip()) for t in tabs] == TABS and [t[1] for t in tabs] == ["true"] + ["false"] * 4, str([(t[0], t[1]) for t in tabs]))
        panes = re.findall(r'<section class="mpane( hidden)?" role="tabpanel" id="mp-(\w+)"', page)
        check("V35-01b one pane per tab, only the first shown by default", [(x[1], bool(x[0])) for x in panes] == [("series", False), ("devices", True), ("alerts", True), ("metrics", True), ("history", True)], str(panes))
        check("V35-01c banners and cards above the tabs", page.index('id="bn-ro"') < page.index('id="card-alert"') < page.index('id="m-tabs"'))
        check("V35-04b alerts and scan history are no longer folds", 'id="fold-alerts"' not in page and 'id="fold-history"' not in page and 'id="al-filters"' in page)
        check("V35-05 alerts tab has a count slot", 'id="mt-alert-n"' in page and 'id="mt-alerts"' in page)
        check("V35-16a online chart has a cursor-line layer", 'id="cursor"' in page and 'id="cursor-t"' in page)
        check("V35-02c page has a language switch, Chinese by default", 'id="lang-sel"' in page and '<option value="zh-CN" selected>' in page and '<html lang="zh-CN">' in page)

        # ------------------------------------------------------------ F15.2 health summary data
        hp = s.get("/health").text
        check("V35-08a health page has a summary line and linkable sections", 'id="h-summary"' in hp and all(f'id="{x}"' in hp for x in ["sec-svc", "sec-top", "sec-disk", "sec-ap", "fold-boots"]))
        h = s.get("/api/health").json()
        check("V35-08b health endpoint provides the fields for the summary", {"passive_code", "scan_detect_code", "appliance_issues", "cpu_now", "cpu_high_now"} <= set(h) and isinstance(h["appliance_issues"], list)
              and all("kind_code" in b for b in h["boots"]), str(sorted(set(h)))[:200])

        # ------------------------------------------------------------ M16 texts for the browser
        r = req("GET", "/static/i18n.js?lang=en")
        check("V35-11a front-end language file is public, English has no Chinese", r.status == 200 and 'window.LANG="en"' in r.text and not cjk(r.text), str(cjk(r.text)[:10]))
        r = req("GET", "/static/i18n.js?lang=zh-CN")
        check("V35-11b Chinese language file", r.status == 200 and '"app.title":"局域网扫描监控"' in r.text)
        check("V35-09a invalid language rejected", s.post("/api/lang", {"lang": "fr"}).status == 400 and "ui_lang=zh-CN" in conf(data))

        # ------------------------------------------------------------ switch to English
        P3.nxt(s)  # s2: nothing to alert yet; the next sample (s3) brings a MAC change
        r = s.post("/api/lang", {"lang": "en"})
        check("V35-09b switching to English is saved as ui_lang", r.status == 200 and r.json().get("lang") == "en" and "ui_lang=en" in conf(data), r.text[:100])
        a = s.get("/api/audit").json()
        check("V35-09c language change is audited, action name follows the language", a and a[0]["action"] == "切换语言" and a[0]["action_name"] == "Language changed" and "zh-CN → en" in a[0]["detail"], json.dumps(a[:1], ensure_ascii=False))
        page = s.get("/").text
        check("V35-09d main page in English", '<html lang="en">' in page and "LAN Scan Monitor" in page and "📱 Devices" in page and not cjk(page), str(cjk(page)[:20]))
        sp = s.get("/settings").text
        check("V35-09e settings page in English", "Alert rules" in sp and "Device detection & passive listener" in sp)
        check("V35-09e2 no Chinese on the settings page", not cjk(sp), str(cjk(sp)[:20]))
        hp = s.get("/health").text
        check("V35-09f health and login pages in English", "Box health" in hp and not cjk(hp) and "Log in" in req("GET", "/login").text, str(cjk(hp)[:10]))
        bad = s.post("/api/config", {"offline_n": "0"})
        check("V35-09g API validation messages in English", bad.status == 400 and bad.json()["errors"].get("offline_n") == "The offline threshold must be 1–10", bad.text[:120])
        j = s.get("/api").json()
        check("V35-09h status texts in English", not cjk(j.get("passive_state", "")) and not cjk(j.get("read_only_reason", "")), j.get("passive_state", ""))
        P3.nxt(s)  # s3: R33's IP now has another MAC → a MAC change alert created in English
        m = P2.wait_for(lambda: macchg(s))
        check("V35-09i new alert detail generated in English, type name in English", m and m[0]["extra"].startswith("was " + R33) and m[0]["type_name"] == "MAC change" and m[0]["type_code"] == "macchg", json.dumps(m[:1], ensure_ascii=False)[:200])
        al = s.get("/api/alerts?status=all").json()
        check("V35-09j alert type drop-down names in English", al["type_names"].get("MAC变更") == "MAC change" and "MAC变更" in al["types"], json.dumps(al.get("type_names"), ensure_ascii=False)[:200])
        csv = s.get("/api/alerts/export?status=all")
        text = csv.body.decode("utf-8-sig")
        check("V35-09k CSV export in English", text.startswith("# Exported ") and "First seen,Level,Type,Status" in text and ',"MAC change",' in text, text[:120])
        outbox = os.path.join(data, "push_outbox.log")
        before = os.path.getsize(outbox) if os.path.exists(outbox) else 0
        t = s.post("/api/push/test")
        tail = open(outbox, encoding="utf-8").read()[before:] if os.path.exists(outbox) else ""
        check("V35-09l push test message in English", t.status == 200 and "Test message" in tail and "Time:" in tail and not cjk(tail), tail[:160])
        sv = s.get("/api/series?marks=1").json()
        ev = [e for e in sv["events"] if e["kind"] == "alert"]
        # D27: details of alerts created earlier stay Chinese; the type name in front follows the language
        check("V35-09m alert type names on chart markers in English", ev and not any(CJK.match(e["text"][:1]) for e in ev) and any(e["text"].startswith("MAC change") for e in ev), json.dumps(ev[-1:], ensure_ascii=False)[:160])
        dv = s.get("/api/devices").json()
        check("V35-09n device type names in English", any(x["name"] == "Phone" for x in dv["types"]) and not any(cjk(x["name"]) for x in dv["types"]))

        # ------------------------------------------------------------ back to Chinese
        r = s.post("/api/lang", {"lang": "zh-CN"})
        page = s.get("/").text
        m = macchg(s)
        check("V35-10a page in Chinese after switching back", r.status == 200 and "局域网扫描监控" in page and '<html lang="zh-CN">' in page and "ui_lang=zh-CN" in conf(data))
        check("V35-10b existing English details unchanged, type name follows the language", m and m[0]["extra"].startswith("was ") and m[0]["type_name"] == "MAC变更", json.dumps(m[:1], ensure_ascii=False)[:200])
        check("V35-10c audit action name back in Chinese", s.get("/api/audit").json()[0]["action_name"] == "切换语言")

        # ------------------------------------------------------------ the login page follows the browser
        lp = req("GET", "/login", headers={"Cookie": "lanscan_lang=en"}).text
        check("V35-12 login page follows the browser's choice, ui_lang unchanged", "Log in" in lp and '<html lang="en">' in lp and "局域网扫描监控" in req("GET", "/login").text and "ui_lang=zh-CN" in conf(data))
        mp = s.get("/", headers={"Cookie": f"lanscan_sid={s.sid}; lanscan_lang=en"}).text
        check("V35-12b when not read-only, pages follow ui_lang (browser choice ignored)", '<html lang="zh-CN">' in mp)
    finally:
        p.kill()
        p.wait()


def ro_instance(root):
    """A read-only instance (no LANSCAN_ACTIVE marker) with an old config: no / invalid ui_lang."""
    port = W.PORT + 3
    data = os.path.join(root, "ro")
    os.makedirs(os.path.join(data, "security"))
    with open(os.path.join(data, "config.conf"), "w", encoding="utf-8") as f:
        f.write("interval_min=30\nui_lang=fr\n")
    p = W.start(data, port=port, env=P3.ENV)
    try:
        if not check("P35-RO-START read-only instance starts", W.wait_port(port, p)):
            return
        sid = login_port(port, "admin")
        hdr = {"Cookie": f"lanscan_sid={sid}"}
        sp = req("GET", "/settings", headers=hdr, port=port)
        tok = re.search(r'<meta name="csrf" content="([0-9a-f]+)">', sp.text).group(1)
        c = json.loads(req("GET", "/api/config", headers=hdr, port=port).text)
        check("V35-14 old config (invalid ui_lang) shown in Chinese", c["config"]["ui_lang"] == "zh-CN" and "局域网扫描监控" in sp.text, c["config"].get("ui_lang"))
        r = req("POST", "/api/lang", body={"lang": "en"}, headers=dict(hdr, **{"X-CSRF-Token": tok}), port=port)
        check("V35-13a language cannot be saved in read-only mode (callable before the password change)", r.status == 409 and json.loads(r.text)["error"] == "read_only", r.text[:120])
        sp2 = req("GET", "/settings", headers={"Cookie": f"lanscan_sid={sid}; lanscan_lang=en"}, port=port)
        check("V35-13b read-only mode follows the browser's choice", '<html lang="en">' in sp2.text and "Settings" in sp2.text)
        check("V35-13c config.conf unchanged in read-only mode", "ui_lang=en" not in conf(data))
    finally:
        p.kill()
        p.wait()


def main():
    root = tempfile.mkdtemp(prefix="lanscan_p35_")
    try:
        main_instance(root)
        ro_instance(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in W.RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(W.RESULTS)} passed")
    with open(os.path.join(HERE, "it_phase35_results.json"), "w", encoding="utf-8") as f:
        json.dump(W.RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(W.RESULTS) else 1)


if __name__ == "__main__":
    main()
