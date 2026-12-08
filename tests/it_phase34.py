"""
lanscan-web 0.3.4 integration tests: settings page regrouping (F14.1) and tabs (F14.2).
Tab behaviour in the browser (switching, unsaved-change notice, jumping to an error, keyboard,
phone width) is checked by hand; this suite checks the page structure and the moved settings.

    python -I tests/it_phase34.py path/to/lanscan-web[.exe]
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
check, req, logged_in = W.check, W.req, P3.logged_in

TABS = [("alerts", "🚨 告警"), ("push", "📨 推送"), ("devices", "📚 设备与基线"), ("health", "🩺 健康"), ("security", "🛡 安全")]
PANES = {"alerts": ["rules", "scan"], "push": ["push"], "devices": ["baseline", "devices2", "notes"], "health": ["health2"], "security": ["password", "access", "audit"]}
ALL_KEYS = {"interval_min", "cidr", "gateway_ip", "rule_new", "rule_macchg", "rule_gateway", "rule_offline", "offline_n", "dedupe_min", "push_enabled", "push_channel", "push_url",
            "push_template", "push_mask", "public_base_url", "down_grace_min", "passive_enabled", "passive_iface", "scan_detect", "scan_detect_ips", "type_rules", "health_services",
            "health_disk_pct", "health_cpu_pct", "listen", "allowed_hosts", "trusted_origins", "behind_https"}
RULES = ["rule_new", "rule_macchg", "rule_gateway", "rule_offline", "offline_n", "down_grace_min", "scan_detect", "scan_detect_ips", "dedupe_min"]


def panes(page):
    """{tab: html of its pane}"""
    out = {}
    parts = re.split(r'<div class="st-pane[^"]*" role="tabpanel" id="pane-(\w+)"', page)
    for i in range(1, len(parts), 2):
        out[parts[i]] = parts[i + 1]
    return out


def section(page, sid):
    m = re.search(r'<section id="%s"[^>]*>(.*?)</section>' % sid, page, re.S)
    return m.group(1) if m else ""


def main():
    root = tempfile.mkdtemp(prefix="lanscan_p34_")
    data = os.path.join(root, "app")
    sec = os.path.join(data, "security")
    os.makedirs(sec)
    open(os.path.join(sec, "LANSCAN_ACTIVE"), "w").close()
    p = W.start(data, env=P3.ENV)
    try:
        if not check("P34-START starts in dev mode", W.wait_port(W.PORT, p)):
            return
        s = logged_in(data)
        page = s.get("/settings").text

        # ------------------------------------------------------------ F14.2 tabs
        tabs = re.findall(r'role="tab" id="tab-(\w+)" data-tab="\w+" aria-controls="pane-\w+" aria-selected="(\w+)"[^>]*>([^<]+)</button>', page)
        check("V34-06 5 tabs in order, 'Alerts' selected by default", [(t[0], t[2]) for t in tabs] == TABS and [t[1] for t in tabs] == ["true", "false", "false", "false", "false"], str([(t[0], t[1]) for t in tabs]))
        pn = panes(page)
        got = {k: re.findall(r'<section id="(\w+)"', v) for k, v in pn.items()}
        check("V34-07 sections in each tab", got == PANES, json.dumps(got))
        hidden = {k: ('class="st-pane hidden"' in page.split(f'id="pane-{k}"')[0][-60:]) for k in pn}
        check("V34-07b only the 'Alerts' tab shown by default", hidden == {"alerts": False, "push": True, "devices": True, "health": True, "security": True}, json.dumps(hidden))
        check("V34-07c no whole-page anchor navigation any more", '<nav class="nav">' not in page)
        check("V34-08a a single save button, outside the tabs", page.count('id="save"') == 1 and page.index('id="save"') > page.rindex('id="pane-security"'))

        # ------------------------------------------------------------ F14.1 regrouping
        rules = section(page, "rules")
        order = [k for k in re.findall(r'data-k="(\w+)"', rules)]
        check("V34-01 order of the alert rules", order == RULES and 'id="ign"' in rules and 'id="scandet-state"' in rules, str(order))
        dev = section(page, "devices2")
        check("V34-02 device detection & passive listener keeps only its own settings", "设备识别与被动监听" in dev and set(re.findall(r'data-k="(\w+)"', dev)) == {"passive_enabled", "passive_iface", "type_rules"} and 'id="passive-state"' in dev)
        keys = set(re.findall(r'data-k="(\w+)"', page))
        check("V34-02b all 28 settings of 0.3.3 still present, none added", keys == ALL_KEYS, str(sorted(keys ^ ALL_KEYS)))

        # ------------------------------------------------------------ moved settings still save under the same keys
        r = s.post("/api/config", {"down_grace_min": "15", "scan_detect_ips": "35"})
        c = s.get("/api/config").json()["config"]
        conf = open(os.path.join(data, "config.conf"), encoding="utf-8").read()
        check("V34-03 moved settings save under the same keys", r.status == 200 and c["down_grace_min"] == 15 and c["scan_detect_ips"] == 35 and "down_grace_min=15" in conf and "scan_detect_ips=35" in conf, r.text[:80])
        bad = s.post("/api/config", {"down_grace_min": "0", "scan_detect_ips": "3"})
        check("V34-04 invalid values reported per item", bad.status == 400 and {"down_grace_min", "scan_detect_ips"} <= set(bad.json()["errors"]))
        check("V34-04b error shown next to its item", 'data-err="down_grace_min"' in rules and 'data-err="scan_detect_ips"' in rules)

        # ------------------------------------------------------------ other pages still point into the settings page
        r = req("GET", "/settings")
        check("V34-12 settings page redirects to login without a session", r.status == 302)
        check("V34-11 audit section in the 'Security' tab and still folded", 'id="audit" class="fold"' in pn.get("security", "") and 'aria-expanded="false"' in section(page, "audit"))
    finally:
        p.kill()
        p.wait()
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(1 for r in W.RESULTS if r[1] == "PASS")
    print(f"\n== {passed}/{len(W.RESULTS)} passed")
    with open(os.path.join(HERE, "it_phase34_results.json"), "w", encoding="utf-8") as f:
        json.dump(W.RESULTS, f, ensure_ascii=False, indent=1)
    sys.exit(0 if passed == len(W.RESULTS) else 1)


if __name__ == "__main__":
    main()
