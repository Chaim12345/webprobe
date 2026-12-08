#!/usr/bin/env python3
"""Capture the six menu-bar menus (including disabled items) and every page of
the Settings window. Screenshots -> storybook/shots/menu-*.png, settings-*.png.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from driver import UI, OUT  # noqa: E402

MENUS = ["WebProbe", "Project", "Intruder", "Repeater", "View", "Help"]
SETTINGS_PAGES = ["Proxy", "Intruder", "Repeater", "Sequencer", "Comparer", "Scope",
                  "Collaborator", "Tasks", "Sessions", "Connections", "Appearance",
                  "Hotkeys", "Project file", "Extensions", "Configuration library"]


def click_id(ui, el_id, wait=0.8):
    ui.c.call("click_element", {"id": str(el_id)})
    time.sleep(wait)


def menu_items(ui):
    """Visible menu items under the open menu, with disabled flags."""
    rows = []
    for path, n in ui.flat():
        if n["role"] in ("Button", "MenuItem", "Label", "CheckBox", "RadioButton",
                         "Menu") and len(path) > 3:
            rows.append((n["role"], n["label"], n.get("disabled")))
    return rows


def main():
    ui = UI()
    index = []
    try:
        ui.tab("Dashboard")
        for m in MENUS:
            ui.key("Escape", wait=0.3)
            els = ui.find(m, exact=True, role="Button")
            if not els:
                print("menu missing:", m)
                continue
            click_id(ui, els[0]["id"], wait=0.6)
            path = ui.shot("menu-" + m.lower())
            ui.dump("tour/menu-" + m.lower(), ui.tree())
            index.append({"screen": "Menu: " + m, "shot": path,
                          "items": menu_items(ui)})
            ui.key("Escape", wait=0.4)

        # Settings: WebProbe menu > Settings.
        ui.key("Escape", wait=0.3)
        els = ui.find("WebProbe", exact=True, role="Button")
        click_id(ui, els[0]["id"], wait=0.6)
        st = ui.find("Settings", exact=True)
        if not st:
            print("Settings item not found")
            return
        click_id(ui, st[0]["id"], wait=1.3)
        path = ui.shot("settings-window")
        ui.dump("tour/settings-window", ui.tree())
        index.append({"screen": "Settings", "shot": path})
        for page in SETTINGS_PAGES:
            cand = [e for e in ui.find(page, exact=True)
                    if e.get("role") in ("Button", "PageTab", "TreeItem", "Link", "Label")]
            if not cand:
                index.append({"screen": "Settings > " + page, "shot": None,
                              "note": "page not found"})
                continue
            # Prefer a button/tree item over a plain label.
            cand.sort(key=lambda e: 0 if e.get("role") in ("Button", "TreeItem", "PageTab") else 1)
            click_id(ui, cand[0]["id"], wait=0.9)
            path = ui.shot("settings--" + page.lower().replace(" ", "-"))
            ui.dump("tour/settings--" + page.lower().replace(" ", "-"), ui.tree())
            index.append({"screen": "Settings > " + page, "shot": path})
        with open(os.path.join(OUT, "tour", "menus-settings.json"), "w") as f:
            json.dump(index, f, indent=1)
        for row in index:
            print("-", row["screen"], "->", os.path.basename(row["shot"]) if row["shot"] else "MISSING",
                  row.get("note", ""))
            for it in row.get("items", []):
                print("     ", it)
    finally:
        ui.close()


if __name__ == "__main__":
    main()
