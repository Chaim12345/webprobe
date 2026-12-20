#!/usr/bin/env python3
"""Minimal MCP stdio client for egui-mcp-server.

Usage:
  mcp.py list                       # list tool names
  mcp.py call TOOL '{"json": ...}'  # call one tool, print text result
  mcp.py shot NAME                  # screenshot -> docs/qa/uar-.../storybook/shots/NAME.png
  mcp.py click X Y                  # click_at
  mcp.py key "ctrl+k"               # keyboard_input
  mcp.py type "text"                # keyboard_input as literal text
  mcp.py tree                       # get_ui_tree -> JSON file
  mcp.py find "label"               # find_elements_by_label

Environment: DISPLAY, DBUS_SESSION_BUS_ADDRESS, EGUI_MCP_APP_NAME=WebProbe.
The server binary is $EGUI_MCP_SERVER or target/release/egui-mcp-server.
"""
import base64
import json
import os
import select
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SERVER = os.environ.get("EGUI_MCP_SERVER", os.path.join(ROOT, "vendor/egui-mcp-server/target/release/egui-mcp-server"))
SHOTS = os.environ.get("UAR_SHOTS", os.path.join(ROOT, "docs/qa/uar-2026-11-30/storybook/shots"))


class Client:
    def __init__(self):
        env = dict(os.environ)
        env.setdefault("EGUI_MCP_APP_NAME", "WebProbe")
        env.setdefault("RUST_LOG", "warn")
        self.p = subprocess.Popen([SERVER, "serve"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, bufsize=1, env=env)
        self.id = 0
        self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "webprobe-uar", "version": "1"},
        })
        self._notify("notifications/initialized")

    def _send(self, obj):
        self.p.stdin.write(json.dumps(obj) + "\n")
        self.p.stdin.flush()

    def _notify(self, method):
        self._send({"jsonrpc": "2.0", "method": method})

    def _readline(self, timeout=60.0):
        """One line from the server, or a timeout instead of a hung suite.

        A live server that stops replying never closes stdout, so a plain
        readline() would block for ever and the run would never report.
        """
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise RuntimeError("mcp server did not answer within %.0fs" % timeout)
            ready, _, _ = select.select([self.p.stdout], [], [], left)
            if ready:
                return self.p.stdout.readline()
            if self.p.poll() is not None:
                return ""

    def _request(self, method, params):
        self.id += 1
        rid = self.id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            line = self._readline()
            if not line:
                raise RuntimeError("server closed stdout")
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("id") == rid:
                if "error" in msg:
                    raise RuntimeError(msg["error"])
                return msg.get("result", {})

    def tools(self):
        return self._request("tools/list", {}).get("tools", [])

    def call(self, name, args):
        res = self._request("tools/call", {"name": name, "arguments": args})
        return res

    def close(self):
        try:
            self.p.stdin.close()
            self.p.terminate()
            self.p.wait(timeout=3)
        except Exception:
            self.p.kill()


def content_text(res):
    out = []
    for c in res.get("content", []):
        if c.get("type") == "text":
            out.append(c.get("text", ""))
        elif c.get("type") == "image":
            out.append("<image %d bytes>" % len(c.get("data", "")))
    return "\n".join(out)


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    cmd = argv[0]
    c = Client()
    try:
        if cmd == "list":
            for t in c.tools():
                print(t["name"], "-", (t.get("description") or "").split("\n")[0][:110])
            return 0
        if cmd == "call":
            res = c.call(argv[1], json.loads(argv[2]) if len(argv) > 2 else {})
            print(content_text(res))
            return 0
        if cmd == "tree":
            res = c.call("get_ui_tree", {})
            txt = content_text(res)
            path = os.environ.get("UAR_TREE", "/tmp/uar/tree.json")
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(txt)
            print(path, len(txt), "bytes")
            return 0
        if cmd == "shot":
            name = argv[1]
            res = c.call("take_screenshot", {})
            os.makedirs(SHOTS, exist_ok=True)
            path = os.path.join(SHOTS, name + ".png")
            saved = False
            for item in res.get("content", []):
                if item.get("type") == "image":
                    with open(path, "wb") as f:
                        f.write(base64.b64decode(item["data"]))
                    saved = True
            if not saved:
                print("no image in result:", content_text(res)[:500])
                return 1
            print(path)
            return 0
        if cmd == "click":
            res = c.call("click_at", {"x": float(argv[1]), "y": float(argv[2])})
            print(content_text(res) or "ok")
            return 0
        if cmd == "dclick":
            res = c.call("double_click_at", {"x": float(argv[1]), "y": float(argv[2])})
            print(content_text(res) or "ok")
            return 0
        if cmd == "rclick":
            res = c.call("right_click_at", {"x": float(argv[1]), "y": float(argv[2])})
            print(content_text(res) or "ok")
            return 0
        if cmd == "move":
            res = c.call("move_mouse", {"x": float(argv[1]), "y": float(argv[2])})
            print(content_text(res) or "ok")
            return 0
        if cmd == "drag":
            res = c.call("drag", {"from_x": float(argv[1]), "from_y": float(argv[2]),
                                  "to_x": float(argv[3]), "to_y": float(argv[4])})
            print(content_text(res) or "ok")
            return 0
        if cmd == "key":
            # The server reads `key`; `text` is not a field (#570).
            res = c.call("keyboard_input", {"key": argv[1]})
            print(content_text(res) or "ok")
            return 0
        if cmd == "type":
            # Literal text goes in `key` with a `text:` prefix, as driver.py sends it.
            res = c.call("keyboard_input", {"key": "text:" + argv[1]})
            print(content_text(res) or "ok")
            return 0
        if cmd == "scroll":
            res = c.call("scroll_at", {"x": float(argv[1]), "y": float(argv[2]),
                                       "delta_y": float(argv[3]),
                                       **({"delta_x": float(argv[4])} if len(argv) > 4 else {})})
            print(content_text(res) or "ok")
            return 0
        if cmd == "find":
            res = c.call("find_elements_by_label", {"label": argv[1],
                                                    **({"exact": True} if "--exact" in argv else {})})
            print(content_text(res))
            return 0
        print("unknown command", cmd)
        return 2
    finally:
        c.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
