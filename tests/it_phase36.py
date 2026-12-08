"""
lanscan-web 0.3.6 integration tests: the online chart is the first and default main-page tab (F18.1).
Opening a tab from the address (#devices…), keyboard order and phone width are checked by hand.

    python -I tests/it_phase36.py path/to/lanscan-web[.exe]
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
W = P3.W
check, logged_in = W.check, P3.logged_in
ORDER = ["series", "devices", "alerts", "metrics", "history"]


def tabs(page):
    return re.findall(r'role="tab" id="mt-(\w+)" data-tab="\w+" aria-controls="mp-\w+" aria-selected="(\w+)"[^>]*>([^<]+)', page)


def main():
    root = tempfile.mkdtemp(prefix="lanscan_p36_")
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    p = W.start(data, env=P3.ENV)
    try:
        if not check("P36-START starts in dev mode", W.wait_port(W.PORT, p)):
            return
        s = logged_in(data)
        page = s.get("/").text
        t = tabs(page)
        check("V36-01a tab order: online chart, devices, alerts, box load, scan history", [x[0] for x in t] == ORDER and t[0][2].strip() == "📈 在线曲线" and t[1][2].strip() == "📱 设备", str([x[0] for x in t]))
        check("V36-01b 'online chart' selected by default", [x[1] for x in t] == ["true", "false", "false", "false", "false"], str([x[1] for x in t]))
        panes = re.findall(r'<section class="mpane( hidden)?" role="tabpanel" id="mp-(\w+)"', page)
        check("V36-01c pane order matches, only 'online chart' shown by default", [x[1] for x in panes] == ORDER and [bool(x[0]) for x in panes] == [False, True, True, True, True], str(panes))
        check("V36-01d cards still above the tabs, device list still on the page", page.index('id="card-alert"') < page.index('id="m-tabs"') and 'id="devtable"' in page and 'id="chart"' in page)
        js = s.get("/static/app.js").text
        check("V36-02 default tab in the script is the online chart", "const M_TABS = ['series', 'devices', 'alerts', 'metrics', 'history'];" in js and "let mTab = 'series';" in js)
        r = s.post("/api/lang", {"lang": "en"})
        t = tabs(s.get("/").text)
        check("V36-06 same order in English", r.status == 200 and [x[2].strip() for x in t] == ["📈 Online chart", "📱 Devices", "🚨 Alerts", "📊 Box load", "🕒 Scan history"] and t[0][1] == "true", str([x[2].encode("ascii", "ignore").decode().strip() for x in t]))
        s.post("/api/lang", {"lang": "zh-CN"})
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in W.RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(W.RESULTS)} passed")
    with open(os.path.join(HERE, "it_phase36_results.json"), "w", encoding="utf-8") as f:
        json.dump(W.RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(W.RESULTS) else 1)


if __name__ == "__main__":
    main()
