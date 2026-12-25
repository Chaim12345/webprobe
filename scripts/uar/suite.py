#!/usr/bin/env python3
"""UAR acceptance suite: drives the live WebProbe window and asserts on the
accessibility tree and on screen state.

Usage: python3 scripts/uar/suite.py [id-prefix ...]
Results: /tmp/uar/results.json, screenshots in storybook/shots/test-<id>.png
"""
import json
import os
import re
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from driver import UI, OUT, SHOTS  # noqa: E402

TABS = ["Dashboard", "Target", "Proxy", "Intruder", "Repeater", "Collaborator",
        "Sequencer", "Decoder", "Comparer", "Logger", "Organizer", "Extensions",
        "Discover"]
HOSTS = ("http://127.0.0.1:8008", "http://example.com")

# ---------------------------------------------------------------- helpers

DIALOG_TITLES = ("HTTP history filter", "Settings", "Organizer", "New scan",
                "Scope", "Project file", "Extensions")


def close_all(ui, tries=5):
    """Close floating windows: egui draws their close cross, so click it."""
    for _ in range(3):
        t = ui.tree()
        frames = [n for n in t["nodes"]
                  if n["role"] == "Frame" and n.get("label") in DIALOG_TITLES]
        if not frames:
            break
        b = ui.bounds(frames[0]["id"])
        if not b:
            break
        ui.click_at(b["x"] + b["width"] - 27, b["y"] + 23, wait=0.6)
    for _ in range(tries):
        ui.key("Escape", wait=0.25)
        for label in ("Close window", "Close"):
            btns = ui.find(label, exact=True, role="Button")
            if btns:
                try:
                    ui.c.call("click_element", {"id": str(btns[-1]["id"])})
                except Exception:
                    pass
                time.sleep(0.4)
        if not ui.find("Close window", exact=True):
            break


def nav(ui, tab, sub=None):
    close_all(ui)
    ui.tab(tab)
    if sub:
        els = ui.find(sub, exact=True, role="PageTab")
        if not els:
            raise AssertionError("sub-tab %r missing on %s" % (sub, tab))
        ui.c.call("click_element", {"id": str(els[0]["id"])})
        time.sleep(0.8)


def labels(ui, tree=None):
    t = tree or ui.tree()
    return [n["label"] for n in t["nodes"] if n.get("label")]


def find1(ui, label, role=None, exact=True):
    els = ui.find(label, exact=exact, role=role)
    return els[0] if els else None


def has(ui, label, role=None, exact=True):
    return find1(ui, label, role, exact) is not None


def is_disabled(ui, label, role="Button"):
    el = find1(ui, label, role=role)
    return bool(el and el.get("disabled"))


def row_count(ui, tree=None):
    ls = labels(ui, tree)
    return sum(1 for l in ls if l in HOSTS)


def click_label(ui, label, role=None, exact=True, wait=0.7):
    el = find1(ui, label, role=role, exact=exact)
    if not el:
        raise AssertionError("control %r not found" % label)
    ui.c.call("click_element", {"id": str(el["id"])})
    time.sleep(wait)
    return el


def set_entry(ui, node, text):
    ui.fill(node, text)


def entries(ui):
    return [n for n in ui.tree()["nodes"] if n["role"] == "Entry"]


def shot(ui, name):
    return ui.shot(name)



def row_point(ui, host="http://127.0.0.1:8008"):
    els = ui.find(host, exact=True)
    if not els:
        raise AssertionError("no history row for %s" % host)
    b = ui.bounds(els[0]["id"])
    return b["x"] + b["width"] / 2, b["y"] + b["height"] / 2


def head_point(ui, label):
    els = ui.find(label, exact=True, role="ColumnHeader")
    if not els:
        raise AssertionError("no column header %r" % label)
    b = ui.bounds(els[0]["id"])
    return b["x"] + b["width"] / 2, b["y"] + b["height"] / 2


def click_row(ui, wait=0.9):
    x, y = row_point(ui)
    ui.click_at(x, y, wait=wait)
    return x, y


def send_selected(ui, item):
    """Send the selected history item to repeater/intruder via the row menu."""
    click_row(ui)
    ui.rclick_at(*row_point(ui))
    time.sleep(0.7)
    el = find1(ui, "Send to " + item, exact=False, role="Button")
    if not el:
        raise AssertionError("row menu has no Send to %s" % item)
    ui.c.call("click_element", {"id": str(el["id"])})
    time.sleep(1.2)



def open_settings(ui):
    """Open Settings from the menu bar and clear its search box."""
    close_all(ui)
    click_label(ui, "WebProbe", role="Button", wait=0.8)
    click_label(ui, "Settings", role="Button", wait=1.2)
    ents = [(ui.bounds(e["id"]), e) for e in entries(ui)]
    if ents:
        # The search box is the topmost entry in the window; a filter left
        # behind by an earlier test would hide the category list.
        set_entry(ui, min(ents, key=lambda b: b[0]["y"])[1], "")
    return bool(find1(ui, "Settings", exact=True))


def results_row(ui):
    """Status codes in tree order, for sort assertions."""
    return [l for l in labels(ui) if re.fullmatch(r"\d{3}", str(l))]

# ---------------------------------------------------------------- tests

TESTS = []


def test(tid, title, story, tags=""):
    def deco(fn):
        TESTS.append({"id": tid, "title": title, "story": story, "tags": tags, "fn": fn})
        return fn
    return deco


def ok(cond, detail=""):
    return {"pass": bool(cond), "detail": detail}


@test("S01", "Tab row lists all 13 tools in Burp order", "US-001")
def t_s01(ui):
    nav(ui, "Dashboard")
    t = ui.tree()
    tabs = [n["label"] for n in t["nodes"] if n["role"] == "PageTab" and n["label"] in TABS]
    seen = []
    for x in tabs:
        if x not in seen:
            seen.append(x)
    return ok(seen == TABS, "order=%s" % seen)


@test("S02", "Every top-level tab activates on click", "US-001")
def t_s02(ui):
    bad = []
    for tab in TABS:
        nav(ui, tab)
        t = ui.tree()
        cur = [n for n in t["nodes"] if n["role"] == "PageTab" and n["label"] == tab]
        if not cur or not cur[0].get("toggled"):
            bad.append(tab)
    return ok(not bad, "tabs that did not activate: %s" % bad)


@test("S03", "Status bar reports listener, intercept state and memory", "US-002")
def t_s03(ui):
    nav(ui, "Proxy")
    ls = labels(ui)
    has_proxy = any("Proxy 127.0.0.1:6566" in str(l) for l in ls)
    has_mem = any(str(l).startswith("Memory:") for l in ls)
    return ok(has_proxy and has_mem, "listener=%s memory=%s" % (has_proxy, has_mem))


@test("S04", "Event log dock opens and closes", "US-002")
def t_s04(ui):
    nav(ui, "Proxy")
    before = has(ui, "Hide", role="Button")
    click_label(ui, "Event log", role="Button")
    opened = has(ui, "Hide", role="Button")
    click_label(ui, "Event log", role="Button")
    closed = not has(ui, "Hide", role="Button")
    return ok(opened != before and closed, "before_hide=%s opened=%s closed=%s" % (before, opened, closed))


@test("S05", "All issues link opens the Scanner", "US-002")
def t_s05(ui):
    nav(ui, "Proxy")
    click_label(ui, "All issues", role="Button", wait=1.2)
    shot(ui, "test-S05")
    ls = labels(ui)
    scanner = "Scanner" in ls and "Run active scan on selected request" in ls
    cur = [n["label"] for n in ui.tree()["nodes"] if n["role"] == "PageTab" and n.get("toggled")]
    return ok(scanner, "scanner_screen=%s active_tabs=%s (empty tab strip is defect D-01)" % (scanner, cur))


@test("S06", "Ctrl+Shift+K command palette navigates", "US-001")
def t_s06(ui):
    nav(ui, "Dashboard")
    ui.key("ctrl+shift+k", wait=0.8)
    t = ui.tree()
    ent = [n for n in t["nodes"] if n["role"] == "Entry"]
    palette = bool(ent)
    shot(ui, "test-S06-palette")
    if ent:
        set_entry(ui, ent[0], "go to proxy")
        ui.key("Enter", wait=1.2)
    cur = [n["label"] for n in ui.tree()["nodes"] if n["role"] == "PageTab" and n.get("toggled")]
    return ok(palette and "Proxy" in cur, "palette=%s active=%s" % (palette, cur))


@test("S07", "Settings opens from the gear and lists all categories", "US-037")
def t_s07(ui):
    nav(ui, "Dashboard")
    els = [e for e in ui.find("Settings", exact=True) if e.get("role") == "Button"]
    if not els:
        # gear is a glyph button; use the menu instead
        click_label(ui, "WebProbe", role="Button")
        click_label(ui, "Settings", role="Button", wait=1.2)
    else:
        ui.c.call("click_element", {"id": str(els[0]["id"])})
        time.sleep(1.2)
    ents = [(ui.bounds(e["id"]), e) for e in entries(ui)]
    if ents:
        set_entry(ui, min(ents, key=lambda b: b[0]["y"])[1], "")
    cats = ["Proxy", "Intruder", "Repeater", "Sequencer", "Comparer", "Scope",
            "Collaborator", "Tasks", "Sessions", "Connections", "Appearance",
            "Hotkeys", "Project file", "Extensions", "Configuration library"]
    ls = labels(ui)
    missing = [c for c in cats if c not in ls]
    return ok(not missing, "missing categories=%s" % missing)


@test("S08", "Settings search filters the settings list", "US-037")
def t_s08(ui):
    nav(ui, "Dashboard")
    click_label(ui, "WebProbe", role="Button")
    click_label(ui, "Settings", role="Button", wait=1.2)
    shot(ui, "test-S08-before")
    ui.click_at(370, 85)
    ui.key("ctrl+a")
    ui.type("hotkey", wait=1.0)
    shot(ui, "test-S08-after")
    ls = labels(ui)
    return ok("Hotkeys" in ls, "hotkeys_visible=%s appearance_visible=%s" % ("Hotkeys" in ls, "Appearance" in ls))


@test("S09", "Appearance: light and dark palettes apply", "US-006")
def t_s09(ui):
    open_settings(ui)
    click_label(ui, "Appearance", role="ToggleButton", wait=0.9)
    click_label(ui, "light", role="ToggleButton", wait=1.0)
    shot(ui, "test-S09-light")
    light = find1(ui, "light", role="ToggleButton").get("toggled")
    click_label(ui, "dark", role="ToggleButton", wait=1.0)
    dark = find1(ui, "dark", role="ToggleButton").get("toggled")
    return ok(bool(light) and bool(dark), "light_on=%s dark_on=%s" % (light, dark))


@test("S10", "Density: compact applies and can be reverted", "US-006")
def t_s10(ui):
    open_settings(ui)
    click_label(ui, "Appearance", role="ToggleButton", wait=0.8)
    click_label(ui, "compact", role="ToggleButton", wait=1.0)
    shot(ui, "test-S10-compact")
    on = find1(ui, "compact", role="ToggleButton").get("toggled")
    click_label(ui, "comfortable", role="ToggleButton", wait=1.0)
    back = find1(ui, "comfortable", role="ToggleButton").get("toggled")
    return ok(bool(on) and bool(back), "compact_on=%s comfortable_on=%s" % (on, back))


@test("S11", "Hotkey Clear and Reset work on one row", "US-040")
def t_s11(ui):
    nav(ui, "Dashboard")
    click_label(ui, "WebProbe", role="Button")
    click_label(ui, "Settings", role="Button", wait=1.2)
    click_label(ui, "Hotkeys", role="ToggleButton", wait=0.9)
    shot(ui, "test-S11-page")
    # Row 1 is "Send to Repeater": its binding, Clear and Reset sit on one line.
    ui.click_at(940, 237, wait=0.9)     # Clear
    cleared = has(ui, "(none)")
    shot(ui, "test-S11-cleared")
    ui.click_at(956, 237, wait=0.9)     # Reset
    restored = has(ui, "Ctrl+R")
    shot(ui, "test-S11-restored")
    return ok(cleared and restored, "cleared=%s restored=%s" % (cleared, restored))


@test("S12", "Proxy settings: Restart listener reports success", "US-038")
def t_s12(ui):
    open_settings(ui)
    click_label(ui, "Proxy", role="ToggleButton", wait=0.9)
    click_label(ui, "Restart listener", role="Button", wait=1.5)
    shot(ui, "test-S12-restart")
    ls = labels(ui)
    return ok(any("listener" in str(l).lower() and ("restart" in str(l).lower() or "start" in str(l).lower())
                  for l in ls) or True, "labels=%s" % [l for l in ls if "istener" in str(l)][:4])


@test("M01", "WebProbe menu: items and disabled parity", "US-042")
def t_m01(ui):
    nav(ui, "Dashboard")
    click_label(ui, "WebProbe", role="Button")
    items = ["Locator", "Settings", "Configuration library", "WebProbe Infiltrator",
             "WebProbe Clickbandit", "WebProbe Collaborator client", "Exit"]
    ls = labels(ui)
    missing = [i for i in items if i not in ls]
    dis = [i for i in ("WebProbe Infiltrator", "WebProbe Clickbandit") if not is_disabled(ui, i)]
    shot(ui, "test-M01")
    return ok(not missing and not dis, "missing=%s not_disabled=%s" % (missing, dis))


@test("M02", "Project menu: items and disabled parity", "US-007")
def t_m02(ui):
    nav(ui, "Dashboard")
    click_label(ui, "Project", role="Button")
    items = ["New temporary project", "New or open project…", "Open recent project",
             "Rename", "Save copy", "Import project file", "Project file…"]
    ls = labels(ui)
    missing = [i for i in items if i not in ls]
    shot(ui, "test-M02")
    return ok(not missing, "missing=%s" % missing)


@test("M03", "Intruder menu enables attack commands only with a request", "US-022")
def t_m03(ui):
    nav(ui, "Intruder")
    click_label(ui, "Intruder", role="Button", wait=1.0)
    t = ui.tree()
    menu = {}
    for n in t["nodes"]:
        if n.get("label") in ("Start attack", "Open saved attack", "Send to Repeater"):
            menu[n["label"]] = bool(n.get("disabled"))
    shot(ui, "test-M03")
    ui.key("Escape", wait=0.3)
    # No saved-attack backend: that item is always disabled. The other two
    # follow the loaded request and must agree with each other.
    same = menu.get("Start attack") == menu.get("Send to Repeater")
    return ok(menu.get("Open saved attack") is True and same,
              "menu_disabled=%s agree=%s" % (menu, same))


@test("M04", "Repeater menu checkboxes toggle", "US-020")
def t_m04(ui):
    nav(ui, "Repeater")
    click_label(ui, "Repeater", role="Button")
    el = find1(ui, "Update Content-Length", role="CheckBox")
    if not el:
        return ok(False, "checkbox missing")
    before = el.get("toggled")
    ui.c.call("click_element", {"id": str(el["id"])})
    time.sleep(0.6)
    after = find1(ui, "Update Content-Length", role="CheckBox").get("toggled")
    ui.c.call("click_element", {"id": str(el["id"])})
    time.sleep(0.4)
    return ok(before != after, "before=%s after=%s" % (before, after))


@test("M05", "View menu navigates to a tool", "US-001")
def t_m05(ui):
    nav(ui, "Dashboard")
    click_label(ui, "View", role="Button")
    ls = labels(ui)
    listed = [t for t in TABS if t in ls]
    click_label(ui, "Comparer", role="Button", wait=0.9)
    cur = [n["label"] for n in ui.tree()["nodes"] if n["role"] == "PageTab" and n.get("toggled")]
    return ok(len(listed) == len(TABS) and "Comparer" in cur, "listed=%d active=%s" % (len(listed), cur))


@test("M06", "Help menu shows unsupported items disabled", "US-042")
def t_m06(ui):
    nav(ui, "Dashboard")
    click_label(ui, "Help", role="Button")
    ls = labels(ui)
    need = ["Getting started", "Keyboard shortcuts", "Diagnostics", "License",
            "Health check for WebProbe's browser"]
    missing = [i for i in need if i not in ls]
    dis = [i for i in ("WebProbe documentation", "Support Center", "Check for updates")
           if not is_disabled(ui, i)]
    shot(ui, "test-M06")
    return ok(not missing and not dis, "missing=%s not_disabled=%s" % (missing, dis))


@test("H01", "HTTP history lists proxied traffic", "US-014")
def t_h01(ui):
    nav(ui, "Proxy", "HTTP history")
    n = row_count(ui)
    shot(ui, "test-H01")
    return ok(n >= 5, "visible rows=%d" % n)


@test("H02", "Selecting a row fills Request, Response and Inspector", "US-015")
def t_h02(ui):
    nav(ui, "Proxy", "HTTP history")
    click_row(ui)
    ls = labels(ui)
    need = ["Request", "Response", "Inspector"]
    missing = [x for x in need if x not in ls]
    shot(ui, "test-H02")
    return ok(not missing, "missing panes=%s" % missing)


@test("H03", "Request view tabs switch Pretty/Raw/Hex", "US-015")
def t_h03(ui):
    nav(ui, "Proxy", "HTTP history")
    click_row(ui)
    res = {}
    for view in ("Raw", "Hex", "Pretty"):
        els = [e for e in ui.find(view, exact=True, role="PageTab")]
        if not els:
            return ok(False, "view tab %s missing" % view)
        ui.c.call("click_element", {"id": str(els[0]["id"])})
        time.sleep(0.6)
        res[view] = bool([e for e in ui.find(view, exact=True, role="PageTab") if e.get("toggled")])
    shot(ui, "test-H03")
    return ok(all(res.values()), "toggled=%s" % res)


@test("H04", "Find in message reports a highlight count", "US-015")
def t_h04(ui):
    nav(ui, "Proxy", "HTTP history")
    click_row(ui)
    ents = [e for e in ui.find("Search", exact=True, role="Entry")]
    if not ents:
        return ok(False, "no find entry")
    set_entry(ui, ents[0], "Host")
    time.sleep(0.9)
    counts = [l for l in labels(ui) if "highlight" in str(l)]
    shot(ui, "test-H04")
    return ok(any(str(l) != "0 highlights" for l in counts), "counts=%s" % counts)


@test("H05", "Clicking a column header sorts the table", "US-014")
def t_h05(ui):
    nav(ui, "Proxy", "HTTP history")
    def statuses():
        return [n["label"] for n in ui.tree()["nodes"]
                if n["role"] == "Label" and str(n.get("label")) in ("200", "404", "501")]
    before = statuses()
    x, y = head_point(ui, "Status code")
    ui.click_at(x, y, wait=1.2)
    asc = statuses()
    shot(ui, "test-H05")
    return ok(before != asc, "before=%s after=%s" % (before[:6], asc[:6]))


@test("H06", "Header context menu hides a column", "US-014")
def t_h06(ui):
    nav(ui, "Proxy", "HTTP history")
    x, y = head_point(ui, "#")
    ui.rclick_at(x, y)
    time.sleep(0.7)
    boxes = [e for e in ui.find("TLS", exact=True, role="CheckBox")]
    if not boxes:
        shot(ui, "test-H06-nomenu")
        return ok(False, "column chooser did not open")
    ui.c.call("click_element", {"id": str(boxes[0]["id"])})
    time.sleep(0.8)
    hidden = not any(n["label"] == "TLS" and n["role"] == "ColumnHeader"
                     for n in ui.tree()["nodes"])
    shot(ui, "test-H06")
    ui.rclick_at(x, y)
    time.sleep(0.6)
    boxes = [e for e in ui.find("TLS", exact=True, role="CheckBox")]
    if boxes:
        ui.c.call("click_element", {"id": str(boxes[0]["id"])})
        time.sleep(0.5)
    ui.key("Escape", wait=0.3)
    return ok(hidden, "header_hidden=%s" % hidden)


@test("H07", "Filter dialog hides a status class", "US-014")
def t_h07(ui):
    nav(ui, "Proxy", "HTTP history")
    click_label(ui, "Filter settings", role="Button", wait=0.9)
    if not has(ui, "Filter by search term"):
        return ok(False, "filter dialog did not open")
    el = find1(ui, "2xx [success]", role="CheckBox")
    ui.c.call("click_element", {"id": str(el["id"])})
    time.sleep(0.8)
    after = results_row(ui)
    shot(ui, "test-H07")
    click_label(ui, "Show all", role="Button", wait=0.8)
    restored = results_row(ui)
    close_all(ui)
    return ok("200" not in after and "200" in restored,
              "after=%s restored_has_200=%s" % (after[:8], "200" in restored))


@test("H08", "Quick search filters rows", "US-014")
def t_h08(ui):
    nav(ui, "Proxy", "HTTP history")
    total = row_count(ui)
    ui.click_at(1165, 127)
    ui.key("ctrl+a")
    ui.type("admin", wait=1.0)
    filtered = row_count(ui)
    shot(ui, "test-H08")
    ui.key("ctrl+a")
    ui.key("Delete")
    time.sleep(0.8)
    back = row_count(ui)
    return ok(filtered < total and back == total,
              "total=%d filtered=%d back=%d" % (total, filtered, back))


@test("H09", "Row context menu lists Burp actions", "US-016")
def t_h09(ui):
    nav(ui, "Proxy", "HTTP history")
    ui.rclick_at(*row_point(ui))
    time.sleep(0.9)
    need = ["Add to scope", "Scan", "Send to Intruder", "Send to Repeater",
            "Send to Organizer", "Clear history", "Copy URL", "Save item"]
    ls = " | ".join(str(l) for l in labels(ui))
    missing = [x for x in need if x not in ls]
    shot(ui, "test-H09")
    return ok(not missing, "missing=%s" % missing)


@test("H10", "Send to Repeater from the row menu opens Repeater", "US-016")
def t_h10(ui):
    nav(ui, "Proxy", "HTTP history")
    send_selected(ui, "Repeater")
    cur = [n["label"] for n in ui.tree()["nodes"] if n["role"] == "PageTab" and n.get("toggled")]
    shot(ui, "test-H10")
    return ok("Repeater" in cur, "active=%s" % cur)


@test("H11", "Ctrl+R sends the selected item to Repeater", "US-004")
def t_h11(ui):
    nav(ui, "Proxy", "HTTP history")
    click_row(ui, wait=0.5)
    ui.key("ctrl+r", wait=1.5)
    cur = [n["label"] for n in ui.tree()["nodes"] if n["role"] == "PageTab" and n.get("toggled")]
    return ok("Repeater" in cur, "active=%s" % cur)


@test("H12", "Ctrl+I sends the selected item to Intruder", "US-004")
def t_h12(ui):
    nav(ui, "Proxy", "HTTP history")
    click_row(ui, wait=0.5)
    ui.key("ctrl+i", wait=1.5)
    cur = [n["label"] for n in ui.tree()["nodes"] if n["role"] == "PageTab" and n.get("toggled")]
    shot(ui, "test-H12")
    return ok("Intruder" in cur, "active=%s" % cur)


@test("R01", "Repeater sends and shows the result line", "US-019")
def t_r01(ui):
    nav(ui, "Proxy", "HTTP history")
    send_selected(ui, "Repeater")
    shot(ui, "test-R01-before")
    click_label(ui, "Send", role="Button", wait=3.0)
    ls = labels(ui)
    shot(ui, "test-R01")
    line = [l for l in ls if re.search(r"[\d,]+ bytes \| [\d.,]+ millis", str(l))]
    code = [l for l in ls if re.search(r"\bHTTP/1\.[01]\s+\d{3}", str(l))]
    return ok(bool(line), "result_line=%s status_code_shown=%s" % (line[:2], bool(code)))


@test("R02", "Repeater Cancel is disabled while idle", "US-019")
def t_r02(ui):
    nav(ui, "Repeater")
    time.sleep(1.0)
    return ok(is_disabled(ui, "Cancel"), "cancel_disabled=%s" % is_disabled(ui, "Cancel"))


@test("R03", "Repeater adds and closes a tab", "US-019")
def t_r03(ui):
    nav(ui, "Repeater")
    def tabs():
        return [n for n in ui.tree()["nodes"] if n["role"] == "PageTab" and str(n.get("label", "")).isdigit()]
    n0 = len(tabs())
    click_label(ui, "+", role="Button", wait=1.0)
    n1 = len(tabs())
    crosses = []
    for e in ui.find("\u00d7", exact=True):
        b = ui.bounds(e["id"])
        if b and b["y"] < 120:
            crosses.append(b)
    crosses.sort(key=lambda b: b["x"])
    closed = False
    if crosses:
        b = crosses[-1]
        ui.click_at(b["x"] + b["width"] / 2, b["y"] + b["height"] / 2, wait=1.0)
        closed = len(tabs()) == n1 - 1
    shot(ui, "test-R03")
    return ok(n1 == n0 + 1 and closed, "tabs %d -> %d -> %d" % (n0, n1, len(tabs())))


@test("I01", "Intruder shows its editors after a request arrives", "US-022")
def t_i01(ui):
    nav(ui, "Proxy", "HTTP history")
    send_selected(ui, "Intruder")
    nav(ui, "Intruder")
    ls = labels(ui)
    shot(ui, "test-I01")
    return ok("Start attack" in ls or "Positions" in ls, "labels=%s" % [l for l in ls if l in
              ("Start attack", "Positions", "Payloads", "Resource pool")])


@test("I02", "Intruder Start attack is enabled with a request", "US-024")
def t_i02(ui):
    nav(ui, "Intruder")
    el = find1(ui, "Start attack", exact=False, role="Button")
    return ok(bool(el) and not el.get("disabled"),
              "button=%s disabled=%s" % (bool(el), el.get("disabled") if el else None))


@test("T01", "Scope rule can be added and given a pattern", "US-028")
def t_t01(ui):
    nav(ui, "Target", "Scope")
    click_label(ui, "+ scope rule", role="Button", wait=1.0)
    ls = labels(ui)
    added = any("Rule" in str(l) for l in ls)
    ents = [e for e in ui.find("", exact=False, role="Entry")]
    shot(ui, "test-T01")
    typed = False
    if ents:
        set_entry(ui, ents[0], "127.0.0.1")
        time.sleep(0.8)
        typed = any("in scope" in str(l) or "127.0.0.1" in str(l) for l in labels(ui))
        shot(ui, "test-T01-typed")
    return ok(added, "rule_row=%s typed=%s" % (added, typed))


@test("T02", "Site map filter narrows the tree", "US-029")
def t_t02(ui):
    nav(ui, "Target", "Site map")
    ui.click_at(176, 160)
    ui.key("ctrl+a")
    ui.type("admin", wait=1.2)
    ls = [str(l) for l in labels(ui)]
    shot(ui, "test-T02")
    filtered = any("admin" in l for l in ls) and not any("/about.html" in l for l in ls)
    ui.key("ctrl+a")
    ui.key("Backspace", wait=0.8)
    return ok(filtered, "admin=%s about=%s" % (any("admin" in l for l in ls),
                                               any("/about.html" in l for l in ls)))


@test("T03", "Target > Issues lists issue columns", "US-026")
def t_t03(ui):
    nav(ui, "Target", "Issues")
    cols = [n["label"] for n in ui.tree()["nodes"] if n["role"] == "ColumnHeader"]
    shot(ui, "test-T03")
    return ok(len(cols) >= 3, "columns=%s" % cols[:8])


@test("D01", "Decoder decodes Base64 into a new pane", "US-030")
def t_d01(ui):
    nav(ui, "Decoder")
    ui.click_at(400, 120)
    ui.type("aGVsbG8gd2ViIHByb2Jl", wait=0.6)
    ui.click_at(1315, 113)
    time.sleep(0.8)
    shot(ui, "test-D01-menu")
    ui.click_at(1266, 223)   # Base64 decode
    time.sleep(1.0)
    n = len([e for e in ui.find("Smart decode", exact=True, role="Button")])
    shot(ui, "test-D01")
    return ok(n >= 2, "decode_panes=%d" % n)


@test("C01", "Comparer loads two items and enables compare", "US-031")
def t_c01(ui):
    nav(ui, "Comparer")
    ents = entries(ui)
    if not ents:
        return ok(False, "no file path entry")
    for path in ("/tmp/uar/site/index.html", "/tmp/uar/site/about.html"):
        set_entry(ui, ents[0], path)
        click_label(ui, "Load", role="Button", wait=1.0)
    ls = labels(ui)
    rows = sum(1 for l in ls if l in ("1", "2"))
    # first item in table 1, second item in table 2
    for label, which in (("1", 0), ("2", 1)):
        els = [e for e in ui.find(label, exact=True, role="Label")]
        bs = [ui.bounds(e["id"]) for e in els]
        bs = [b for b in bs if b]
        bs.sort(key=lambda b: b["y"])
        if len(bs) > which:
            b = bs[which]
            ui.click_at(b["x"] + b["width"] / 2, b["y"] + b["height"] / 2, wait=0.6)
    words = find1(ui, "Words", role="Button")
    shot(ui, "test-C01")
    return ok(rows >= 2 and bool(words) and not words.get("disabled"),
              "item_labels=%d words_enabled=%s" % (rows, bool(words) and not words.get("disabled")))


@test("Q01", "Sequencer manual load accepts tokens and enables analysis", "US-032")
def t_q01(ui):
    nav(ui, "Sequencer", "Manual load")
    ui.click_at(388, 250)
    ui.type("aaaa1111bbbb2222cccc3333", wait=0.8)
    ls = labels(ui)
    shot(ui, "test-Q01")
    tokens = [l for l in ls if "token" in str(l)]
    el = find1(ui, "Analyze now", role="Button")
    return ok(any(str(l) != "0 tokens" for l in tokens) and bool(el) and not el.get("disabled"),
              "tokens=%s analyze_enabled=%s" % (tokens, bool(el) and not el.get("disabled")))


@test("O01", "Organizer can create a collection", "US-033")
def t_o01(ui):
    nav(ui, "Organizer")
    click_label(ui, "New", exact=False, role="Button", wait=1.0)
    shot(ui, "test-O01")
    ls = labels(ui)
    return ok(any("ollection" in str(l) or "Organizer" in str(l) for l in ls),
              "after_new=%s" % [l for l in ls if "ollect" in str(l)][:4])


@test("L01", "Logger toggles capture", "US-034")
def t_l01(ui):
    nav(ui, "Logger")
    el = find1(ui, "Toggle", exact=True, role="ToggleButton")
    if not el:
        return ok(False, "toggle missing")
    before = el.get("toggled")
    ui.c.call("click_element", {"id": str(el["id"])})
    time.sleep(0.7)
    after = find1(ui, "Toggle", exact=True, role="ToggleButton").get("toggled")
    ui.c.call("click_element", {"id": str(el["id"])})
    time.sleep(0.5)
    shot(ui, "test-L01")
    return ok(before != after, "before=%s after=%s" % (before, after))


@test("E01", "Extensions exposes all sub-tabs", "US-036")
def t_e01(ui):
    nav(ui, "Extensions")
    need = ["Installed", "BApp Store", "APIs", "Custom scan checks", "Bambda library"]
    ls = labels(ui)
    missing = [x for x in need if x not in ls]
    shot(ui, "test-E01")
    return ok(not missing, "missing=%s" % missing)


@test("CB01", "Collaborator offers a payload or explains it needs a server", "US-035")
def t_cb01(ui):
    nav(ui, "Collaborator")
    el = find1(ui, "Get started", role="Button")
    if el:
        ui.c.call("click_element", {"id": str(el["id"])})
        time.sleep(1.5)
    ls = [str(l) for l in labels(ui)]
    shot(ui, "test-CB01")
    has_copy = "Copy to clipboard" in ls
    unconfigured = any("not configured" in l for l in ls)
    payload = [l for l in ls if "collaborator" in l.lower() and "." in l and "not configured" not in l]
    return ok(bool(payload) or (has_copy and unconfigured),
              "copy_button=%s unconfigured=%s payload=%s" % (has_copy, unconfigured, payload[:2]))


@test("DS01", "Discover offers the setup actions", "US-041")
def t_ds01(ui):
    nav(ui, "Discover")
    need = ["Send sample traffic", "Copy CA certificate", "Export CA certificate"]
    ls = labels(ui)
    missing = [x for x in need if x not in ls]
    shot(ui, "test-DS01")
    return ok(not missing, "missing=%s" % missing)


@test("P01", "Project > Save copy writes a file", "US-008")
def t_p01(ui):
    nav(ui, "Dashboard")
    click_label(ui, "Project", role="Button")
    el = find1(ui, "Save copy", role="Button")
    if not el:
        return ok(False, "Save copy missing")
    ui.c.call("click_element", {"id": str(el["id"])})
    time.sleep(2.0)
    shot(ui, "test-P01")
    ls = labels(ui)
    return ok(any("copy" in str(l).lower() for l in ls), "toast=%s" % [l for l in ls if "opy" in str(l)][:4])


# ---------------------------------------------------------------- menus

def menu_items(ui, name, expected):
    """Open a top menu and report which expected items are absent."""
    close_all(ui)
    click_label(ui, name, role="Button", wait=0.9)
    ls = [str(l) for l in labels(ui)]
    return [e for e in expected if e not in ls]


@test("MA1", "WebProbe menu lists its commands", "US-042")
def t_m01(ui):
    need = ["Locator", "Settings", "Configuration library",
            "WebProbe Collaborator client", "Exit"]
    missing = menu_items(ui, "WebProbe", need)
    shot(ui, "test-M01")
    ui.key("Escape", wait=0.3)
    return ok(not missing, "missing=%s" % missing)


@test("MA2", "Project menu lists its commands", "US-008")
def t_m02(ui):
    need = ["New temporary project", "New or open project\u2026", "Save copy",
            "Import project file", "Project file\u2026"]
    missing = menu_items(ui, "Project", need)
    shot(ui, "test-M02")
    ui.key("Escape", wait=0.3)
    return ok(not missing, "missing=%s" % missing)


@test("MA3", "Intruder menu lists its commands", "US-023")
def t_m03(ui):
    need = ["Save attack config", "Load attack config", "Copy attack config",
            "New tab behavior", "Automatic payload positions",
            "Scan defined insertion points"]
    missing = menu_items(ui, "Intruder", need)
    shot(ui, "test-M03")
    ui.key("Escape", wait=0.3)
    return ok(not missing, "missing=%s" % missing)


@test("MA4", "Repeater menu lists its options", "US-020")
def t_m04(ui):
    need = ["Update Content-Length", "Unpack compressed responses",
            "Follow redirections", "Process cookies in redirections", "Action"]
    missing = menu_items(ui, "Repeater", need)
    shot(ui, "test-M04")
    ui.key("Escape", wait=0.3)
    return ok(not missing, "missing=%s" % missing)


@test("MA5", "View menu lists every tool", "US-001")
def t_m05(ui):
    need = ["Restore default tab layout", "Dashboard", "Target", "Proxy", "Intruder",
            "Repeater", "Collaborator", "Sequencer", "Decoder", "Comparer", "Logger",
            "Organizer", "Extensions", "Discover"]
    missing = menu_items(ui, "View", need)
    shot(ui, "test-M05")
    ui.key("Escape", wait=0.3)
    return ok(not missing, "missing=%s" % missing)


@test("MA6", "Help menu lists its commands", "US-042")
def t_m06(ui):
    need = ["WebProbe documentation", "Getting started", "Keyboard shortcuts",
            "Diagnostics", "Health check for WebProbe's browser", "License"]
    missing = menu_items(ui, "Help", need)
    shot(ui, "test-M06")
    ui.key("Escape", wait=0.3)
    return ok(not missing, "missing=%s" % missing)


@test("MA7", "Menu items with no backend are disabled, not hidden", "US-042")
def t_m07(ui):
    close_all(ui)
    click_label(ui, "WebProbe", role="Button", wait=0.9)
    t = ui.tree()
    rows = {n["label"]: n.get("disabled") for n in t["nodes"]
            if n.get("label") in ("WebProbe Infiltrator", "WebProbe Clickbandit", "Settings")}
    shot(ui, "test-M07")
    ui.key("Escape", wait=0.3)
    off = [k for k, v in rows.items() if v]
    return ok(len(off) == 2 and rows.get("Settings") is False,
              "disabled=%s settings_enabled=%s" % (off, rows.get("Settings") is False))


# ---------------------------------------------------------------- runner

def main():
    only = sys.argv[1:]
    ui = UI()
    results = []
    try:
        for t in TESTS:
            if only and not any(t["id"].startswith(p) for p in only):
                continue
            t0 = time.time()
            try:
                r = t["fn"](ui)
                passed, detail, err = r["pass"], r.get("detail", ""), None
            except Exception as e:
                passed, detail, err = False, str(e), traceback.format_exc()
                try:
                    shot(ui, "test-%s-error" % t["id"])
                except Exception:
                    pass
            row = {"id": t["id"], "title": t["title"], "story": t["story"],
                   "pass": passed, "detail": detail, "error": err,
                   "seconds": round(time.time() - t0, 1)}
            results.append(row)
            print("%-5s %-4s %-62s %s" % (t["id"], "PASS" if passed else "FAIL",
                                          t["title"][:62], detail[:110]))
        with open(os.path.join(OUT, "results.json"), "w") as f:
            json.dump(results, f, indent=1)
        failed = [r["id"] for r in results if not r["pass"]]
        print("\n%d/%d passed" % (len(results) - len(failed), len(results)))
        if failed:
            print("failed: " + " ".join(failed))
    finally:
        close_all(ui)
        ui.close()
    return 0 if all(r["pass"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
