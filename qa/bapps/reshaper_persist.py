#!/usr/bin/env python3
"""#881: do Reshaper's saved rules survive an app restart?

Loads the pinned reshaper.jar, opens Reshaper's window (Extensions > the
row > Open, by label), names a rule, enables it and saves it, quits the app
(the project is written on exit), starts it again on the same HOME and
project, and reopens the window. Evidence: root captures before and after
the restart, plus whether the rule name appears in any file the app or the
bridge persisted, and (#880) whether proxied traffic made Reshaper's proxy
handlers fail. Run it under run-sandboxed.sh's environment
(BAPP_RESULTS, BAPP_DIR, QA_DISPLAY ...), one run at a time.

Coordinates are root-absolute on the 1920x1080 sandbox display, where the
window manager places Reshaper's window at the top left (measured from the
2026-12-09 capture). The rule-name field, the Enabled box and Save sit
there."""
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify as v  # noqa: E402

RULE = "wpq881rule"
FIELD = (616, 127)
ENABLED = (939, 731)
SAVE = (1049, 731)


def click(at):
    v.sh("xdotool", "mousemove", str(at[0]), str(at[1]), timeout=10)
    v.sh("xdotool", "click", "1", timeout=10)
    time.sleep(0.6)


def open_window(tag):
    if v.open_extension_ui("reshaper.jar") is not None:
        v.dump_tree(f"reshaper-{tag}")
        raise v.Harness(f"{tag}: no Extension UI Open for reshaper.jar")
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        wins = v.app_windows("[Rr]eshaper")
        if wins:
            v.sh("xdotool", "windowactivate", wins[0], timeout=10)
            time.sleep(1)
            return wins[0]
        time.sleep(1)
    raise v.Harness(f"{tag}: no Reshaper window after Open")


def ext_stderr():
    """The extension JVMs' stderr, when the java wrapper tees it."""
    try:
        return open("/tmp/bapp-run/ext-stderr.log", errors="replace").read()
    except FileNotFoundError:
        return ""


def persisted_hits():
    home = os.environ.get("HOME", "")
    r = subprocess.run(["grep", "-rlas", RULE, home], capture_output=True,
                       text=True)
    return [p for p in r.stdout.split() if p]


def main():
    os.makedirs(v.RESULTS, exist_ok=True)
    v.require_private_display()
    v.start_dbus()
    jar = v.verify_jar("reshaper")
    out = {}
    v.up("reshaper", jar)
    try:
        time.sleep(6)
        # #880: proxied traffic reaches Reshaper's proxy handlers, which
        # call InterceptedHttpMessage.listenerInterface().
        v.seed_traffic()
        time.sleep(3)
        out["listener_errors"] = [
            line for line in (v.app_log_text() + ext_stderr()).splitlines()
            if "listenerInterface" in line or "handler failed" in line]
        open_window("first")
        click(FIELD)
        v.sh("xdotool", "type", "--delay", "60", RULE, timeout=30)
        click(ENABLED)
        click(SAVE)
        time.sleep(2)
        v.xroot_shot("reshaper", "saved", settle=2)
    finally:
        v.down()
    out["after_save"] = persisted_hits()
    v.up("reshaper", jar)
    try:
        time.sleep(6)
        open_window("second")
        v.xroot_shot("reshaper", "after-restart", settle=2)
    finally:
        v.down()
    out["after_restart"] = persisted_hits()
    print(out, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
