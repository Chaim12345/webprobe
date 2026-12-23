#!/usr/bin/env python3
"""Give Repeater, Intruder, Comparer, Organizer and Decoder something to show:
send the first Proxy history row to each, as a person would (hotkeys and the
row's right-click menu). Run after seed traffic has gone through the proxy."""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from driver import UI  # noqa: E402


def row(ui):
    for n in ui.tree()["nodes"]:
        label = (n.get("label") or "").strip()
        if n["role"] in ("Label", "ListItem", "Button") and label.startswith(("http://127.0.0.1:8008", "127.0.0.1:8008")):
            b = ui.bounds(n["id"])
            if b and b.get("width", 0) > 0:
                return b["x"] + min(b["width"] / 2, 60), b["y"] + b["height"] / 2
    return None


def main():
    ui = UI()
    try:
        ui.tab("Proxy")
        ui.subtab("HTTP history")
        at = row(ui)
        if not at:
            print("no history row: send traffic through the proxy first")
            return 1
        ui.click_at(*at)
        ui.key("ctrl+r", wait=0.8)
        ui.tab("Proxy")
        ui.click_at(*at)
        ui.key("ctrl+i", wait=0.8)
        for item in ("Send to Comparer (request)", "Send to Comparer (response)", "Send to Organizer", "Send to Decoder"):
            ui.tab("Proxy")
            at = row(ui) or at
            ui.rclick_at(*at)
            els = [e for e in ui.find(item) if e.get("role") in ("Button", "MenuItem")]
            if els:
                ui.c.call("click_element", {"id": str(els[0]["id"])})
                time.sleep(0.8)
                print("sent:", item)
            else:
                ui.key("Escape")
                print("not in the menu:", item)
        return 0
    finally:
        ui.close()


if __name__ == "__main__":
    sys.exit(main())
