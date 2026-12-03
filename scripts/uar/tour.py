#!/usr/bin/env python3
"""Walk every top-level tab, its sub-tabs, and the Settings window, capturing a
screenshot and the full UI tree for each screen.

Output: docs/qa/uar-2026-11-30/storybook/shots/<screen>.png
        /tmp/uar/tour/<screen>.tree.json, /tmp/uar/tour/index.json
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from driver import UI, OUT  # noqa: E402

# Sub-tabs worth a page in the storybook. Message-editor view tabs (Pretty /
# Raw / Hex / Render) are exercised separately; they are not screens.
SUBTABS = {
    "Dashboard": ["Summary", "Audit items", "Issues", "Event log", "Logger", "Audit log"],
    "Target": ["Site map", "Scope", "Issues"],
    "Proxy": ["Intercept", "HTTP history", "WebSockets history", "Match and replace"],
    "Sequencer": ["Live capture", "Manual load"],
    "Extensions": ["Installed", "BApp Store", "APIs", "Custom scan checks", "Bambda library"],
}

TABS = ["Dashboard", "Target", "Proxy", "Intruder", "Repeater", "Collaborator",
        "Sequencer", "Decoder", "Comparer", "Logger", "Organizer", "Extensions",
        "Discover"]

SETTINGS_PAGES = ["Proxy", "Intruder", "Repeater", "Sequencer", "Comparer", "Scope",
                  "Collaborator", "Tasks", "Sessions", "Connections", "Appearance",
                  "Hotkeys", "Project file", "Extensions", "Configuration library"]


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "x"


def close_modals(ui, tries=4):
    """Close Settings / Project-file / chooser windows and popups."""
    for _ in range(tries):
        ui.key("Escape", wait=0.3)
        btns = ui.find("Close", exact=True, role="Button")
        if not btns:
            break
        try:
            ui.c.call("click_element", {"id": str(btns[-1]["id"])})
        except Exception:
            break
        time.sleep(0.5)


def click_id(ui, el_id, wait=0.8):
    ui.c.call("click_element", {"id": str(el_id)})
    time.sleep(wait)


def capture(ui, name, index, label=None):
    path = ui.shot(name)
    tree = ui.tree()
    ui.dump("tour/" + name, tree)
    index.append({"screen": label or name, "shot": path})
    return path


def main():
    os.makedirs(os.path.join(OUT, "tour"), exist_ok=True)
    ui = UI()
    index = []
    try:
        for tab in TABS:
            close_modals(ui)
            ui.tab(tab)
            capture(ui, "tab-" + slug(tab), index, tab)
            for st in SUBTABS.get(tab, []):
                close_modals(ui)
                ui.tab(tab)
                els = ui.find(st, exact=True, role="PageTab")
                if not els:
                    index.append({"screen": "%s > %s" % (tab, st), "shot": None,
                                  "note": "sub-tab not found"})
                    continue
                click_id(ui, els[0]["id"])
                capture(ui, "tab-%s--%s" % (slug(tab), slug(st)), index,
                        "%s > %s" % (tab, st))
            close_modals(ui)
        # Settings window and every category page.
        close_modals(ui)
        ui.tab("Dashboard")
        gear = ui.find("Settings", exact=True, role="Button")
        if gear:
            click_id(ui, gear[0]["id"], wait=1.2)
            capture(ui, "settings-window", index, "Settings")
            for page in SETTINGS_PAGES:
                els = ui.find(page, exact=True)
                els = [e for e in els if e.get("role") in ("Button", "PageTab", "TreeItem", "Link")]
                if not els:
                    continue
                click_id(ui, els[0]["id"], wait=0.9)
                capture(ui, "settings--" + slug(page), index, "Settings > " + page)
        close_modals(ui)
        with open(os.path.join(OUT, "tour", "index.json"), "w") as f:
            json.dump(index, f, indent=1)
        print("screens captured:", len([r for r in index if r["shot"]]))
        for row in index:
            print(" -", row["screen"], "->", os.path.basename(row["shot"]) if row["shot"] else "MISSING",
                  row.get("note", ""))
    finally:
        ui.close()


if __name__ == "__main__":
    main()
