#!/usr/bin/env python3
"""Text inventory of WebProbe's UI, in the same line format as the Burp
inventory (qa/ui-gap-2026-12-22/DeepInventory.java): the menu bar, every main
tab and nested sub-tab, context menus of rows, editors and tab headers, every
Settings page and the New scan / New live task dialogs.

    scripts/uar/up.sh && source /tmp/uar/env
    python3 scripts/uar/inventory.py > qa/ui-gap-2026-12-22/webprobe-inventory.txt

Reads the accessibility tree (AT-SPI) through the egui MCP server; clicks only
tabs, menu headers, Settings pages and the three dialog buttons named below.
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from driver import UI  # noqa: E402

MENUS = ["WebProbe", "Project", "Intruder", "Repeater", "View", "Help"]
DIALOGS = ["New scan", "New live task", "New agent task"]
SEED_HOSTS = ("127.0.0.1:8008", "http://127.0.0.1:8008", "127.0.0.1")
KIND = {"Button": "button", "ToggleButton": "toggle", "CheckBox": "check",
        "RadioButton": "radio", "Label": "label", "Entry": "field", "Link": "link",
        "ComboBox": "combo", "ListItem": "item", "Slider": "slider",
        "SpinButton": "spinner", "MenuItem": "menu", "Menu": "menu",
        "TreeItem": "tree item", "TableCell": "cell", "Text": "text"}
out = []
# A menu or a strip of view tabs met before is named, not walked again: the
# message editor's Pretty/Raw/Hex strip and its menu are on a dozen screens.
MENUS_SEEN = {}
STRIPS_SEEN = {}


def emit(s=""):
    out.append(s)
    print(s, flush=True)


def clean(s):
    return re.sub(r"\s+", " ", s or "").strip()


def nodes(ui):
    for _ in range(3):
        try:
            return ui.tree()["nodes"]
        except Exception:
            time.sleep(0.8)
    return []


def line(n):
    role, label = n["role"], clean(n.get("label"))
    kind = KIND.get(role)
    if not kind or role == "PageTab":
        return None
    value = clean(str(n["value"])) if n.get("value") not in (None, "") else ""
    if not label and not value and role in ("Label", "Button", "Link", "ListItem", "Menu", "MenuItem"):
        return None
    s = "%s: %s" % (kind, label)
    if value and value != label and len(value) < 120:
        s += " = " + value
    if role == "CheckBox" or role == "ToggleButton" or role == "RadioButton":
        t = n.get("toggled")
        if t is not None:
            s += " [x]" if t else " [ ]"
    if n.get("disabled"):
        s += " (disabled)"
    return s[:500]


def section(path, ns, skip=()):
    """Print one screen: its tab strip(s) and every labelled control."""
    emit("## " + path)
    tabs = [clean(n["label"]) for n in ns if n["role"] == "PageTab" and n["id"] not in skip]
    if tabs:
        emit("  tabs: " + " | ".join(tabs) + " |")
    seen = set()
    for n in ns:
        if n["id"] in skip:
            continue
        s = line(n)
        if s and s not in seen:
            seen.add(s)
            emit("  " + s)


def click_id(ui, node_id, wait=0.9):
    try:
        ui.c.call("click_element", {"id": str(node_id)})
    except Exception as e:
        emit("  !click %s" % e)
    time.sleep(wait)


def centre(ui, node_id):
    b = ui.bounds(node_id)
    if not b or b.get("width", 0) <= 0:
        return None
    return b["x"] + min(b["width"] / 2, 60), b["y"] + b["height"] / 2


def menu_lines(ui, before_ids, prefix="", depth=0):
    """Items of the menu that is open now. Each enabled item is hovered: when
    that opens a submenu, its items follow (two levels deep)."""
    ns = [n for n in nodes(ui) if n["id"] not in before_ids]
    items = []
    for n in ns:
        label = clean(n.get("label"))
        if not label or n["role"] not in ("Button", "MenuItem", "CheckBox", "RadioButton", "ToggleButton", "Label"):
            continue
        items.append((n, label.rstrip("⏵▸›>▶ ").strip()))
    lines = []
    known = set(before_ids) | {n["id"] for n in ns}
    for n, text in items:
        mark = ""
        if n["role"] in ("CheckBox", "RadioButton", "ToggleButton") and n.get("toggled") is not None:
            mark = " [x]" if n["toggled"] else " [ ]"
        sub = []
        if depth < 2 and n["role"] == "Button" and not n.get("disabled"):
            at = centre(ui, n["id"])
            if at:
                ui.hover(at[0], at[1], wait=0.55)
                sub = menu_lines(ui, known, prefix + text + " > ", depth + 1)
                known |= {m["id"] for m in nodes(ui)} if sub else set()
        lines.append("  menu: %s%s%s%s%s" % (prefix, text, " >" if sub else "", mark,
                                               " (disabled)" if n.get("disabled") else ""))
        lines.extend(sub)
    return lines


def context_menu(ui, node, what):
    at = centre(ui, node["id"])
    if not at:
        return
    before = {n["id"] for n in nodes(ui)}
    ui.rclick_at(at[0], at[1], wait=0.9)
    first = tuple(clean(n.get("label")) for n in nodes(ui)
                  if n["id"] not in before and clean(n.get("label")))
    if first and first in MENUS_SEEN:
        emit("  context menu on %s: same as on %s" % (what, MENUS_SEEN[first][0]))
        for s in MENUS_SEEN[first][1]:
            emit("  " + s)
        ui.key("Escape", wait=0.3)
        ui.key("Escape", wait=0.3)
        return
    lines = menu_lines(ui, before)
    if first:
        MENUS_SEEN[first] = (what, lines)
    if lines:
        emit("  context menu on %s:" % what)
        for s in lines:
            emit("  " + s)
    ui.key("Escape", wait=0.3)
    ui.key("Escape", wait=0.3)


def context_menus(ui, ns, skip):
    rows = [n for n in ns if n["id"] not in skip and n["role"] in ("Label", "ListItem", "TableCell", "Button")
            and clean(n.get("label")).startswith(SEED_HOSTS)]
    if rows:
        context_menu(ui, rows[0], "row '%s'" % clean(rows[0]["label"])[:40])
    editors = [n for n in ns if n["id"] not in skip and n["role"] == "Entry"]
    for n in editors[:6]:
        b = ui.bounds(n["id"])
        if b and b.get("height", 0) > 90:
            context_menu(ui, n, "editor")
            break


def explore(ui, path, known_tabs, chrome_ids, depth):
    """One screen and, in turn, each sub-tab it shows that its parents did not."""
    ns = nodes(ui)
    section(path, ns, skip=chrome_ids)
    context_menus(ui, ns, chrome_ids)
    if depth >= 3:
        return
    mine = [n for n in ns if n["role"] == "PageTab" and n["id"] not in chrome_ids
            and clean(n["label"]) not in known_tabs]
    labels = [clean(n["label"]) for n in mine]
    strip = tuple(labels)
    if len(labels) > 1 and strip in STRIPS_SEEN:
        emit("  (these sub-tabs are walked under %s)" % STRIPS_SEEN[strip])
        return
    if len(labels) > 1:
        STRIPS_SEEN[strip] = path
    numeric = 0
    header_done = False
    for i, label in enumerate(labels):
        if re.fullmatch(r"\d+( ×)?", label) or label.endswith(" ×"):
            if not header_done:
                header_done = True
                fresh = [n for n in nodes(ui) if n["role"] == "PageTab" and clean(n["label"]) == label]
                if fresh:
                    context_menu(ui, fresh[0], "tab header '%s' (%s)" % (label, path))
            numeric += 1
            if numeric > 1:
                continue
        if label in ("+", "…", "..."):
            continue
        fresh = [n for n in nodes(ui) if n["role"] == "PageTab" and n["id"] not in chrome_ids
                 and clean(n["label"]) == label]
        if not fresh:
            continue
        click_id(ui, fresh[0]["id"])
        explore(ui, path + " > " + label, known_tabs | set(labels), chrome_ids, depth + 1)
    # Back to the first sub-tab, so a sibling screen starts from its default.
    if labels:
        fresh = [n for n in nodes(ui) if n["role"] == "PageTab" and n["id"] not in chrome_ids
                 and clean(n["label"]) == labels[0]]
        if fresh:
            click_id(ui, fresh[0]["id"], wait=0.5)


def close_windows(ui):
    for _ in range(3):
        ui.key("Escape", wait=0.3)
    for name in ("Cancel", "Close"):
        els = ui.find(name, exact=True, role="Button")
        if els:
            click_id(ui, els[-1]["id"], wait=0.5)


def dialog(ui, button, path):
    els = ui.find(button, exact=True, role="Button")
    if not els:
        emit("## %s (button not found)" % path)
        return
    before = {n["id"] for n in nodes(ui)}
    click_id(ui, els[0]["id"], wait=1.5)
    ns = [n for n in nodes(ui) if n["id"] not in before]
    if not ns:
        emit("## %s (no window opened)" % path)
        return
    section(path, ns)
    # Pages of the dialog: its own tab strip or step list.
    steps = [n for n in ns if n["role"] in ("PageTab", "ToggleButton", "ListItem")]
    seen_ids = before | {n["id"] for n in ns}
    for st in steps[:12]:
        label = clean(st.get("label"))
        if not label:
            continue
        click_id(ui, st["id"], wait=0.9)
        more = [n for n in nodes(ui) if n["id"] not in seen_ids]
        if more:
            section("%s > %s" % (path, label), more)
            seen_ids |= {n["id"] for n in more}
    close_windows(ui)


def settings(ui):
    emit("# SETTINGS")
    before = {n["id"] for n in nodes(ui)}
    els = ui.find("WebProbe", exact=True, role="Button")
    click_id(ui, els[0]["id"], wait=0.6)
    st = ui.find("Settings", exact=True)
    click_id(ui, st[0]["id"], wait=1.6)
    ns = [n for n in nodes(ui) if n["id"] not in before]
    # The navigation: the toggle buttons between "Manage settings" and "Close".
    nav, on = [], False
    group = ""
    for n in ns:
        label = clean(n.get("label"))
        if n["role"] == "Button" and label == "Manage settings":
            on = True
            continue
        if n["role"] == "Button" and label == "Close":
            break
        if on and n["role"] == "Label":
            group = label
        if on and n["role"] == "ToggleButton":
            nav.append((group, label))
    emit("## Settings (navigation)")
    for g, l in nav:
        emit("  page: %s > %s" % (g, l))
    for g, l in nav:
        cur = nodes(ui)
        hit = [n for n in cur if n["id"] not in before and n["role"] == "ToggleButton" and clean(n.get("label")) == l]
        if not hit:
            emit("## Settings > %s > %s (page not found)" % (g, l))
            continue
        # A page name can repeat as a group label's own toggle: take the one after its group label.
        click_id(ui, hit[-1]["id"] if len(hit) > 1 and g == l else hit[0]["id"], wait=1.0)
        page = [n for n in nodes(ui) if n["id"] not in before]
        # Drop the navigation column itself.
        started, body = False, []
        for n in page:
            if n["role"] == "Button" and clean(n.get("label")) == "Close":
                started = True
                continue
            if started:
                body.append(n)
        section("Settings > %s > %s" % (g, l), body)
    close_windows(ui)


def main():
    start = sys.argv[sys.argv.index("--from") + 1] if "--from" in sys.argv else None
    only = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else None
    if only:
        start = only[0]
    ui = UI()
    try:
        close_windows(ui)
        base = nodes(ui)
        main_tabs = []
        for n in base:
            if n["role"] == "PageTab":
                main_tabs.append(n)
                if clean(n["label"]) == "Discover":
                    break
        names = [clean(n["label"]) for n in main_tabs]
        if not start:
            emit("version = WebProbe (parity/2026-11-17)")
            emit("# MENU BAR")
        for m in ([] if start else MENUS):
            ui.key("Escape", wait=0.2)
            els = ui.find(m, exact=True, role="Button")
            if not els:
                emit("  menu: %s (missing)" % m)
                continue
            before = {n["id"] for n in nodes(ui)}
            click_id(ui, els[0]["id"], wait=0.7)
            emit("  menu: %s >" % m)
            for s in menu_lines(ui, before, m + " > "):
                emit(s)
            ui.key("Escape", wait=0.3)
            ui.key("Escape", wait=0.3)

        # The window chrome: what is there on every main tab.
        chrome_ids = None
        for name in names[:3]:
            ui.tab(name)
            ids = {n["id"] for n in nodes(ui)}
            chrome_ids = ids if chrome_ids is None else chrome_ids & ids
        ui.tab(names[0])
        if not start:
            emit("# TOP BAR")
            section("Window chrome", [n for n in nodes(ui) if n["id"] in chrome_ids and n["role"] != "PageTab"])
            emit("  tabs: " + " | ".join(names) + " |")

        for name in (only if only else names[names.index(start):] if start in names else names):
            ui.tab(name)
            time.sleep(0.6)
            emit("# TAB " + name)
            explore(ui, name, set(), chrome_ids, 0)
            if name == "Dashboard":
                for d in DIALOGS:
                    dialog(ui, d, "Dashboard > " + d)
        ui.tab(names[0])
        if not only:
            settings(ui)
        emit("inv.done = ok")
    finally:
        ui.close()


if __name__ == "__main__":
    main()
