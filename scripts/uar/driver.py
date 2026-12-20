#!/usr/bin/env python3
"""UAR driver: thin, readable wrapper over the egui MCP tools.

Every call is a real interaction with the running WebProbe window (AT-SPI for
the tree and element clicks, IPC for coordinates/screenshots/keyboard).
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcp import Client, content_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHOTS = os.path.join(ROOT, "docs/qa/uar-2026-11-30/storybook/shots")
OUT = "/tmp/uar"


def _text(res):
    return content_text(res)


class UI:
    def __init__(self):
        self.c = Client()
        self.log = []
        self._origin = None

    def close(self):
        self.c.close()

    # ---- reading -------------------------------------------------------
    def tree(self):
        res = self.c.call("get_ui_tree", {})
        return json.loads(_text(res))

    def flat(self, tree=None):
        tree = tree or self.tree()
        by_id = {n["id"]: n for n in tree["nodes"]}
        out = []

        def walk(i, path):
            n = by_id.get(i)
            if not n:
                return
            out.append((path + [n["label"] or n["role"]], n))
            for ch in n["children"]:
                walk(ch, path + [n["label"] or n["role"]])

        for r in tree["roots"]:
            walk(r, [])
        return out

    def find(self, pattern, exact=False, role=None):
        tool = "find_by_label_exact" if exact else "find_by_label"
        key = "pattern"
        res = self.c.call(tool, {key: pattern})
        try:
            els = json.loads(_text(res)).get("elements", [])
        except Exception:
            els = []
        if role:
            els = [e for e in els if e.get("role") == role]
        return els

    def bounds(self, el_id):
        res = self.c.call("get_bounds", {"id": str(el_id)})
        txt = _text(res)
        try:
            return json.loads(txt)
        except Exception:
            return None

    def exists(self, label, exact=False, role=None):
        return bool(self.find(label, exact=exact, role=role))

    def text_of(self, el_id):
        return _text(self.c.call("get_text", {"id": str(el_id)}))

    # ---- acting --------------------------------------------------------
    def click(self, label, exact=False, role=None, index=0, wait=0.7):
        els = self.find(label, exact=exact, role=role)
        if len(els) <= index:
            raise AssertionError("no element %r (role=%s) index=%d; found %d"
                                 % (label, role, index, len(els)))
        el = els[index]
        res = _text(self.c.call("click_element", {"id": str(el["id"])}))
        time.sleep(wait)
        self.log.append(("click", label, role, el.get("role"), res))
        return el

    def click_at(self, x, y, wait=0.6):
        _text(self.c.call("click_at", {"x": float(x), "y": float(y)}))
        time.sleep(wait)

    def origin(self):
        """Window origin on screen: xdotool works in screen coordinates while
        every other helper here uses window coordinates."""
        if self._origin is None:
            import subprocess
            out = subprocess.run(
                ["xdotool", "search", "--onlyvisible", "--name", "^WebProbe$"],
                capture_output=True, text=True, check=False,
            ).stdout.split()
            wid = out[0] if out else "0"
            geo = subprocess.run(
                ["xdotool", "getwindowgeometry", "--shell", wid],
                capture_output=True, text=True, check=False,
            ).stdout
            vals = dict(l.split("=", 1) for l in geo.split() if "=" in l)
            self._origin = (int(vals.get("X", 0)), int(vals.get("Y", 0)))
        return self._origin

    def real_click(self, x, y, wait=0.8):
        """A real X11 click: press and release arrive in separate frames, like a
        human mouse. Needed for widgets that ignore same-frame injections."""
        import subprocess
        ox, oy = self.origin()
        subprocess.run(["xdotool", "mousemove", str(int(ox + x)), str(int(oy + y))],
                       check=False)
        time.sleep(0.25)
        subprocess.run(["xdotool", "click", "1"], check=False)
        time.sleep(wait)

    def rclick_at(self, x, y, wait=0.7):
        _text(self.c.call("click_at", {"x": float(x), "y": float(y), "button": "right"}))
        time.sleep(wait)

    def dclick_at(self, x, y, wait=0.7):
        _text(self.c.call("double_click", {"x": float(x), "y": float(y)}))
        time.sleep(wait)

    def drag(self, x1, y1, x2, y2, wait=0.7):
        _text(self.c.call("drag", {"start_x": float(x1), "start_y": float(y1),
                                   "end_x": float(x2), "end_y": float(y2)}))
        time.sleep(wait)

    def hover(self, x, y, wait=0.4):
        _text(self.c.call("hover", {"x": float(x), "y": float(y)}))
        time.sleep(wait)

    def key(self, combo, wait=0.5):
        _text(self.c.call("keyboard_input", {"key": combo}))
        time.sleep(wait)

    def fill(self, node, text, wait=0.6):
        """Focus a text field and type into it (set_text is not wired to egui)."""
        b = self.bounds(node["id"])
        if b:
            self.click_at(b["x"] + b["width"] / 2, b["y"] + b["height"] / 2, wait=0.35)
        else:
            self.c.call("click_element", {"id": str(node["id"])})
            time.sleep(0.35)
        self.key("ctrl+a", wait=0.15)
        self.key("Backspace", wait=0.15)
        if text:
            self.c.call("keyboard_input", {"key": "text:" + text})
        time.sleep(wait)

    def type(self, text, wait=0.5):
        _text(self.c.call("keyboard_input", {"key": "text:" + text}))
        time.sleep(wait)

    def scroll(self, x, y, dy, wait=0.5):
        _text(self.c.call("scroll", {"x": float(x), "y": float(y), "delta_y": float(dy)}))
        time.sleep(wait)

    # ---- evidence ------------------------------------------------------
    def shot(self, name):
        import base64
        res = self.c.call("take_screenshot", {})
        os.makedirs(SHOTS, exist_ok=True)
        path = os.path.join(SHOTS, name + ".png")
        for item in res.get("content", []):
            if item.get("type") == "image":
                with open(path, "wb") as f:
                    f.write(base64.b64decode(item["data"]))
                return path
        raise AssertionError("no image in screenshot result")

    def dump(self, name, tree=None):
        os.makedirs(OUT, exist_ok=True)
        tree = tree or self.tree()
        path = os.path.join(OUT, name + ".tree.json")
        with open(path, "w") as f:
            json.dump(tree, f, indent=1)
        return path

    # ---- high level ----------------------------------------------------
    def tab(self, name):
        """Switch top-level tool tab by its PageTab label."""
        self.click(name, exact=True, role="PageTab")
        return name

    def subtab(self, name, exact=True):
        """Switch sub-tab; labels repeat per screen, so prefer PageTab role."""
        return self.click(name, exact=exact, role="PageTab")

    def screenshot_controls(self):
        """Every interactive control on the current screen, in tree order."""
        roles = {"Button", "ToggleButton", "CheckBox", "RadioButton", "ComboBox",
                 "Entry", "Slider", "SpinBox", "PageTab", "ColumnHeader", "MenuItem",
                 "TextInput", "Link"}
        return [(n["role"], n["label"], n.get("disabled"), n.get("toggled"))
                for _, n in self.flat() if n["role"] in roles]
