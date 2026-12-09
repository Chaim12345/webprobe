#!/usr/bin/env python3
"""M6: repeatable BApp exercise harness (tracking issue #628).

Turns the D1 sweep (issues #622-#627, #608) into a script. For each BApp:
launch WebProbe on the QA display with the jar loaded, drive its fixed D1
workflow, apply the fixed pass criterion agreed in its D1 issue, print
PASS/FAIL with evidence.

Layout (all overridable by env):
  display   Xvfb :97 (QA_DISPLAY)          proxy  127.0.0.1:16566 (QA_PORT)
  HTTP plant 127.0.0.1:<free port> (PLANT_HTTP)  WS echo <free port> (PLANT_WS)
  jars      /home/sandbox/qa-bapps (BAPP_DIR), names and sha256 pinned below
  shots     qa/bapps/results-<date>/ (BAPP_RESULTS)

Server-side signals come from the planted servers' JSONL log (planted_server
.py), so a criterion never depends on reading a pixel. UI steps go through
the egui-mcp driver (scripts/uar/mcp.py) where widgets exist and qa.sh
coordinates where they do not; every step is screenshot-evidenced.

Run from the repo root:  python3 qa/bapps/verify.py [bapp ...]
Exit 0 when every selected BApp passes, else 1. A FAIL means the D1 bug is
still present (or a new one); it is not a harness failure unless the reason
says HARNESS.
"""

import atexit
import fcntl
import hashlib
import json
from urllib.parse import parse_qs
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
QA_SH = os.path.join(ROOT, "qa", "qa.sh")
MCP = os.path.join(ROOT, "scripts", "uar", "mcp.py")
PLANT = os.path.join(ROOT, "qa", "bapps", "planted_server.py")

def _free_port():
    """A loopback port nothing listens on right now. Per-run plant ports
    keep other local traffic (another run, a stale plant) off this run's
    plant log (#706 item 5); the token preflight covers the bind race."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


DISPLAY = os.environ.get("QA_DISPLAY", ":97")
PROXY = os.environ.get("QA_PORT", "16566")
PLANT_HTTP = int(os.environ.get("PLANT_HTTP") or _free_port())
PLANT_WS = int(os.environ.get("PLANT_WS") or _free_port())
# Served by this run's plant on /__plant and in its WS handshake; the
# preflight requires it, so only this run's plant passes (#706 item 12).
PLANT_TOKEN = secrets.token_hex(16)
BAPP_DIR = os.environ.get("BAPP_DIR", "/home/sandbox/qa-bapps")
RESULTS = os.environ.get(
    "BAPP_RESULTS",
    os.path.join(ROOT, "qa", "bapps",
                 "results-" + time.strftime("%Y%m%d-%H%M%S")))
JAVA = os.environ.get("WEBPROBE_JAVA", "/home/sandbox/jdk-21/bin/java")
PLANT_LOG = os.path.join(RESULTS, "plant.jsonl")
TARGET = f"http://127.0.0.1:{PLANT_HTTP}"

# Driver isolation is by plant-log offset: each driver records the log
# position after its own seeding and only records past that line count.
# (An earlier version tagged seeds with an X-WebProbe-QA-Seed header and
# excluded it - but extensions that REPLAY the seeded request, like Turbo
# Intruder and Param Miner, inherit the header, so their probes were
# excluded too.)
WS_SEED_MARKER = "WEBPROBE-QA-SEED"
LOCK_PATH = "/tmp/webprobe-bapps.lock"


def plant_offset():
    """Current line count of the plant log: the isolation cursor."""
    try:
        with open(PLANT_LOG) as fh:
            return sum(1 for _ in fh)
    except FileNotFoundError:
        return 0


def probe_query(rec):
    """The plant logs the raw and the percent-decoded query; match payload
    shapes on the decoded one so %-encoded probes are not missed."""
    return rec.get("query_decoded") or rec.get("query", "")

# name -> (jar, pinned sha256 from the D1 issues / BApp store version)
BAPPS = {
    "backslash": ("backslash.jar",
                  "f75300645d1db9c629cc11fe6749e82cdf88c26d8db802e87da0d1d88c376c92"),
    "smuggler": ("smuggler.jar",
                 "01a3f7b99eae649df84e0823573cc15a93791b025545266c5a4f5f1b98464beb"),
    "paramminer": ("paramminer.jar",
                   "5986e85411e39d3361d2adde3f251202482f978965f627b431eb5b607d72597a"),
    "turbointruder": ("turbointruder.jar",
                      "71cda5904d7f857e1cbc8ccde6bf4df18190f48f16629fdc9e6f1433a807fd4a"),
    "wsturbointruder": ("wsturbointruder.jar",
                        "4e8f16a48c9ea8966ab5fb6af1d0f3a634145a08d39e31e8b92be2163a709215"),
    "stepper": ("stepper.jar",
                "6ed797417d9b73b63825adaa61e44a982f21c52f4d5315dbd519e9147857aa72"),
    "reshaper": ("reshaper.jar",
                 "e68ca6ebf9f7c681ca282743e45683b18fcbb1c271ad3249e21b6e793ce04a66"),
    "sharpener": ("sharpener.jar",
                  "8ee5dbf94c6325bbcb86e0d5dada32abda068eb70369f3637db5b881ff26bd34"),
}

UNSUPPORTED = "is not supported by WebProbe"


def sh(*args, env=None, timeout=120, check=False, drop_env=()):
    e = dict(os.environ, DISPLAY=DISPLAY)
    for name in drop_env:
        e.pop(name, None)
    if env:
        e.update(env)
    r = subprocess.run(args, capture_output=True, text=True, env=e, timeout=timeout)
    if check and r.returncode != 0:
        raise Harness(f"{' '.join(map(str, args))}: {r.returncode}: "
                      f"{(r.stdout + r.stderr)[-300:]}")
    return r


class Harness(Exception):
    pass


def mcp(*args, timeout=90):
    """One mcp.py call. A subprocess or tool failure raises Harness: an
    ignored failure would read as 'element not found' downstream and turn
    a broken AT-SPI session into a misleading BApp verdict."""
    r = sh("python3", MCP, *args, timeout=timeout)
    out = r.stdout.strip()
    if r.returncode != 0:
        raise Harness(f"mcp {' '.join(map(str, args))}: exit {r.returncode}: "
                      f"{(r.stdout + r.stderr)[-300:]}")
    if out.startswith("{"):
        try:
            j = json.loads(out)
        except json.JSONDecodeError:
            j = None
        if j and (j.get("is_error") or j.get("error")):
            raise Harness(f"mcp {' '.join(map(str, args))}: "
                          f"{j.get('message') or j.get('error')}")
    return out


def mcp_call(tool, payload, timeout=90):
    return mcp("call", tool, json.dumps(payload), timeout=timeout)


def wait_plant(pred, timeout_s, desc, after=0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with open(PLANT_LOG) as fh:
                recs = [json.loads(line) for line in fh if line.strip()]
        except FileNotFoundError:
            recs = []
        hits = [r for r in recs[after:] if pred(r)]
        if hits:
            return hits
        time.sleep(0.5)
    raise Harness(f"planted servers saw no {desc} within {timeout_s}s")


def wait_plant_best_effort(pred, timeout_s, after=0, quiet_s=8):
    """Collect ALL matching records until no new hit arrives for quiet_s
    (or the deadline), [] on none. A first-hit return undercounts: each
    poll then snapshots the burst at a different depth and the COMPARISON
    between two passes becomes poll-timing noise (#706 item 19 - observed
    2026-12-08: identical runs compared as 26 extra 'shapes'). Returns
    data, not a harness failure; plant liveness is guarded by the
    startup preflight."""
    deadline = time.monotonic() + timeout_s
    seen = []
    last_hit = time.monotonic()
    while time.monotonic() < deadline:
        try:
            with open(PLANT_LOG) as fh:
                recs = [json.loads(line) for line in fh if line.strip()]
        except FileNotFoundError:
            recs = []
        hits = [r for r in recs[after:] if pred(r)]
        if len(hits) > len(seen):
            seen = hits
            last_hit = time.monotonic()
        elif seen and time.monotonic() - last_hit >= quiet_s:
            break
        time.sleep(0.5)
    return seen


def seed_traffic(paths=("/reflect?input=hello", "/pm", "/")):
    """Deterministic history through the proxy; no UI involved. The
    proxied leg must not honor NO_PROXY: loopback is commonly listed there,
    and a bypassed seed fills no history row."""
    sent = 0
    for p in paths:
        try:
            urllib.request.urlopen(
                urllib.request.Request(TARGET + p),
                timeout=5)
            sent += 1
        except Exception:
            pass
    # through the proxy so the app's history fills
    for p in paths:
        r = sh("curl", "-s", "--fail", "-o", "/dev/null", "--max-time", "5",
               "--noproxy", "",
               "-x", f"http://127.0.0.1:{PROXY}", TARGET + p,
               env={"NO_PROXY": "", "no_proxy": ""})
        # A dead proxy seeds no history row; a later step would fail
        # opaquely or be satisfied by a stale row (#706 item 3).
        if r.returncode != 0:
            raise Harness(f"seed through the proxy on :{PROXY} failed for "
                          f"{p}: curl exit {r.returncode}")
    return sent


def best_effort_shot(name, tag):
    """Failure-path evidence. shot() raises Harness on any MCP failure; on
    the failure path that must not escape the handler and end the sweep
    (#706 item 2)."""
    try:
        shot(name, tag)
    except Exception as e:
        print(f"[{name}] no {tag} screenshot: {type(e).__name__}: {e}",
              file=sys.stderr)


def env_flag(name):
    """An on/off environment variable: unset, empty, 0, false, no and off
    are off ("0" is a non-empty string, so a truthiness test is wrong:
    #706 item 8)."""
    return os.environ.get(name, "").strip().lower() not in (
        "", "0", "false", "no", "off")


def open_lock(path):
    """The harness lock file, opened safely (#706 item 1): a symlink is not
    followed, a FIFO does not block the open, and the file must be a regular
    file owned by this user that no one else can write. Anything else stops
    the run, since another user could hold or swap the lock."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
                     | os.O_NONBLOCK, 0o600)
    except OSError as e:
        sys.exit(f"cannot open the harness lock {path}: {e}")
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
            or st.st_mode & 0o022):
        os.close(fd)
        sys.exit(f"the harness lock {path} is not a regular file owned by "
                 "this user that only they can write: refusing to use it")
    return os.fdopen(fd, "w")


def verify_jar(name):
    jar, want = BAPPS[name]
    path = os.path.join(BAPP_DIR, jar)
    if not os.path.isfile(path):
        raise Harness(f"missing jar {path} (see BAPP_DIR)")
    got = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if got != want:
        raise Harness(f"{jar} sha256 {got} != pinned {want}")
    return path


def up(name, jar_path, tab="proxy", data_dir=None):
    args = ["bash", QA_SH, "up", f"WEBPROBE_TAB={tab}", "WEBPROBE_PROXY_SUB=1",
            f"WEBPROBE_JAVA={JAVA}"]
    if jar_path is not None:  # None = no-jar control run (scan-type gate)
        args.append(f"WEBPROBE_EXT_JAR={jar_path}")
    if data_dir is not None:
        # The app keeps its project (and the sidecar it unpacks) in this
        # directory, so a pass with its own directory starts from nothing and
        # never touches the QA project (#1071 items 1, 3, 4).
        args.append(f"WEBPROBE_DATA_DIR={data_dir}")
        # A gate pass compares the jar against nothing else: extensions the
        # user installed on this machine would run in both passes and could be
        # credited to the BApp. WEBPROBE_EXT_JAR is not affected by this.
        args.append("WEBPROBE_NO_EXTENSIONS=1")
    # An extension jar the harness's own environment names is not part of
    # the run: the jar pass passes its jar above, and the control pass must
    # load none (#1071 item 2).
    sh(*args,
       env={"QA_PORT": PROXY, "QA_WM": WM, "QA_DISPLAY": DISPLAY},
       timeout=120, check=True, drop_env=("WEBPROBE_EXT_JAR",))


def down():
    sh("bash", QA_SH, "down")


WM = os.environ.get("QA_WM", "xfwm4")


def start_dbus():
    """One D-Bus session for the app and every MCP/AT-SPI call. The daemon
    is killed at exit; earlier harness versions leaked one per run, and
    enough stale session/AT-SPI buses wedged a later launch's input
    entirely (observed 2026-12-07). Stale a11y buses from such leaks are
    reaped at startup: the QA box is single-lane and no app is running yet."""
    subprocess.run(["pkill", "-f", "at-spi2/accessibility.conf"], check=False)
    if os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return
    r = subprocess.run(
        ["dbus-daemon", "--session", "--fork", "--print-address=1",
         "--print-pid=1"], capture_output=True, text=True)
    lines = r.stdout.splitlines()
    addr = lines[0].strip()
    os.environ["DBUS_SESSION_BUS_ADDRESS"] = addr
    if len(lines) > 1 and lines[1].strip().isdigit():
        atexit.register(subprocess.run, ["kill", lines[1].strip()],
                        check=False)
    # warm the accessibility bus so the first AT-SPI query does not time out
    subprocess.Popen(["dbus-send", "--session", "--dest=org.a11y.Bus",
                      "--type=method_call", "--print-reply", "/org/a11y/bus",
                      "org.a11y.Bus.GetAddress"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     env=dict(os.environ))


def shot(name, tag):
    os.makedirs(RESULTS, exist_ok=True)
    out = os.path.join(RESULTS, f"{name}-{tag}")
    mcp("shot", out, timeout=60)


XROOT = os.path.join(ROOT, "qa", "bapps", "xroot.py")


def xroot_shot(name, tag, settle=1):
    """X-root capture into RESULTS. MCP shots capture only the egui
    window; Swing windows shown by the Montoya bridge are separate X
    windows and need a root capture (see xroot.py)."""
    os.makedirs(RESULTS, exist_ok=True)
    out = os.path.join(RESULTS, f"{name}-{tag}.png")
    args = [out] if settle <= 1 else [out, "--settle", str(settle)]
    r = sh("python3", XROOT, *args, timeout=60 + 2 * settle)
    if r.returncode != 0:
        raise Harness(f"xroot capture failed: {(r.stdout + r.stderr)[-150:]}")


def toggle_event_log():
    """Open or close the Event log with its status-bar button, found by its
    accessible label: the button toggles the window, so no fixed
    coordinates for the button or the window's close box (#706 item 13)."""
    if not mcp_click("Event log", exact=True, role="Button"):
        raise Harness("no Event log button in the status bar")


def load_check(name):
    """Positive load proof from the Event log: 'Sidecar JVM loaded Montoya
    extension: <name>' present, 'Sidecar JVM failed' absent."""
    toggle_event_log()  # open
    time.sleep(1)
    shot(name, "eventlog-check")  # per-BApp name: one sweep keeps them all
    ok = mcp("call", "find_by_label",
             json.dumps({"pattern": "Sidecar JVM loaded Montoya extension"}),
             timeout=30)
    bad = mcp("call", "find_by_label",
              json.dumps({"pattern": "Sidecar JVM failed"}), timeout=30)
    toggle_event_log()  # close
    time.sleep(0.5)
    if "Sidecar JVM failed" in bad:
        raise Harness("sidecar failed to load the jar (Event log)")
    if "Sidecar JVM loaded Montoya extension" not in ok:
        raise Harness("no sidecar-load line in the Event log")


def app_log_text():
    try:
        return open("/tmp/webprobe-qa.log", errors="replace").read()
    except FileNotFoundError:
        return ""


def extensions_pane_errors():
    """Best-effort read of the app's own log for extension errors."""
    return [line for line in app_log_text().splitlines()
            if "NPE" in line or "NullPointerException" in line
            or UNSUPPORTED in line or "IS NOT COMPATIBLE" in line]


# ---- per-BApp drivers: (steps, criterion) -------------------------------

def shape_template(q):
    """Random-canary-insensitive probe shape. The scanner embeds random
    nonces in otherwise identical payloads (SQLi digits, XSS canaries,
    .local subdomains, SSI var names, even the XML tag), so exact strings
    never match across two runs of the SAME baseline (observed 2026-12-08:
    35 vs 35 shapes, 26 'different' each way, all token-only). Structure
    survives, alnum tokens collapse; backslash probes keep their '\\'.
    """
    return re.sub(r"[a-z0-9]{3,}", "#", q.lower())


def nonce_shapes(jar_raw, ctl_raw):
    """Probe shapes with only the nonces normalised (#1071 item 5).

    A token (a run of letters and digits) is a nonce when it does not occur
    in both passes: the scanner's random canaries, digits, .local hosts and
    tag names differ between any two runs, while the payload's fixed words
    (hello, and, echo, windows, script, ...) occur in both. Nonces become
    '#'; every other character, punctuation included, is kept exactly.
    shape_template() collapsed every token of 3+ characters, which could
    make two different payloads look the same. Returns (jar, control) sets.
    """
    tok = re.compile(r"[A-Za-z0-9]+")
    vocab = ({t for q in jar_raw for t in tok.findall(q)}
             & {t for q in ctl_raw for t in tok.findall(q)})

    def shape(q):
        return tok.sub(lambda m: m.group(0) if m.group(0) in vocab else "#", q)
    return {shape(q) for q in jar_raw}, {shape(q) for q in ctl_raw}


def issue_rows(tree_file):
    """The All issues table as a set of 'issue @ path' strings, read from an
    egui-mcp tree dump: the cells follow the Severity, Confidence, Issue,
    Host and Path column headers, five labels per row (#1071 item 5:
    findings compared by identity, not by count)."""
    try:
        tree = json.load(open(tree_file, errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None
    seq = []

    def walk(n):
        if isinstance(n, dict):
            if n.get("label") is not None:
                seq.append((n.get("role"), n.get("label")))
            for v in n.values():
                walk(v)
        elif isinstance(n, list):
            for v in n:
                walk(v)
    walk(tree)
    heads = [i for i, (role, lab) in enumerate(seq)
             if role == "ColumnHeader" and lab == "Path"]
    if not heads:
        return None
    rows, cells = set(), [lab for role, lab in seq[heads[0] + 1:]
                          if role == "Label"]
    for i in range(0, len(cells) - 4, 5):
        sev, conf, issue, host, path = cells[i:i + 5]
        if sev not in ("High", "Medium", "Low", "Information"):
            break
        rows.add(f"{issue} @ {path}")
    return rows


def backslash_evidence(name, control=False):
    """D1 #625 evidence as data: the probe shapes on /reflect and the
    scanner's issue count. Extension scanner checks only run inside a
    scan, so the driver starts an active scan on the seeded /reflect row
    (seeding alone measures nothing). The control pass (control=True, no
    jar loaded) measures the baseline the jar pass is compared against:
    attribution is the DIFFERENCE (#666, #706 item 7)."""
    seed_traffic(("/reflect?input=hello",))
    off = plant_offset()
    start_active_scan()
    hits = wait_plant_best_effort(
        lambda r: r.get("kind") == "http"
        and r.get("path") == "/reflect"
        and re.search(r"input=[^&]*[<\"'\\\\]", probe_query(r)),
        120, after=off)
    shapes = {shape_template(probe_query(r)) for r in hits}
    raw = sorted({probe_query(r) for r in hits})
    captured = False
    if not control:
        errs = [e for e in extensions_pane_errors() if UNSUPPORTED in e]
        if errs:
            raise Harness(f"unsupported calls logged: {errs[0][:120]}")
    # Criterion 2 evidence: the Event log's scan.issues.reported lines and
    # the All issues table, in both passes: the gate compares the issues by
    # identity (#1071 item 5); the counts are kept as information.
    toggle_event_log()  # open
    time.sleep(1.5)
    rep = mcp("call", "find_by_label",
              json.dumps({"pattern": "scan.issues.reported"}), timeout=30)
    n_reported = 0
    try:
        for e in json.loads(rep).get("elements", []):
            m = re.search(r"issues=(\d+)", e.get("label", ""))
            if m:
                n_reported += int(m.group(1))
    except json.JSONDecodeError:
        pass
    toggle_event_log()  # close
    time.sleep(1)
    tag = "control-all-issues" if control else "all-issues"
    issue_ids = None
    if not mcp_click("All issues", exact=True, role="Button"):
        raise Harness("no All issues button in the status bar")
    time.sleep(2)
    shot(name, tag)
    # mcp() raises on a failed call or a tool error. The tree file must
    # also be the one this call wrote: an older file left by an earlier
    # step would be saved as this view's evidence.
    tree_path = os.environ.get("UAR_TREE", "/tmp/uar/tree.json")
    before = os.path.getmtime(tree_path) if os.path.exists(tree_path) else 0
    mcp("tree", timeout=60)
    captured = (os.path.exists(tree_path)
                and os.path.getmtime(tree_path) > before)
    if captured:
        with open(os.path.join(RESULTS, f"{name}-{tag}-tree.json"),
                  "w") as fh:
            fh.write(open(tree_path, errors="replace").read())
        issue_ids = issue_rows(tree_path)
    return {"shapes": shapes, "shapes_raw": raw, "issues": n_reported,
            "tree_captured": captured,
            "issue_ids": sorted(issue_ids) if issue_ids is not None else None}


def smuggler_clte_pred(r):
    # Header NAMES, not a substring of the serialised headers: a value that
    # merely mentions "transfer-encoding" must not count (#1090 review).
    # planted_server.py logs headers as a dict keyed by lower-cased name.
    names = {str(k).lower() for k in (r.get("headers") or {})}
    return (r.get("kind") == "http"
            and "transfer-encoding" in names
            and "content-length" in names)


def smuggler_sample(r):
    """What a gate JSON keeps of one CL+TE-shaped request: the request line
    and the two header values the predicate matched on (#1071 item 6). The
    predicate reads headers only, so nothing is claimed about the body."""
    headers = {str(k).lower(): v for k, v in (r.get("headers") or {}).items()}
    return {"method": r.get("method"), "path": r.get("path"),
            "content-length": headers.get("content-length"),
            "transfer-encoding": headers.get("transfer-encoding")}


def smuggler_evidence(name, control=False):
    """D1 #622 evidence as data: probe sends probes to the planted target
    and reaches a verdict. Pre-fix signatures: menu items render as
    'uninitialised >...' and LiveScan NPEs on every response. The control
    pass (no jar) only measures whether the baseline itself ever sends
    CL+TE-shaped requests - 20s is ample: the jar pass's probes, when it
    sends any, land within seconds of the menu click, and this flow starts
    no scan that could emit late baseline traffic."""
    seed_traffic(("/",))
    off = plant_offset()
    if control:
        hits = wait_plant_best_effort(smuggler_clte_pred, 20, after=off)
        return {"flyout": None, "clte": len(hits), "window_s": 20,
                "clte_samples": [smuggler_sample(r) for r in hits[:3]]}
    if not open_history_extensions(jar="smuggler.jar"):
        raise Harness("no Extensions flyout on the history row "
                      "(#622: smuggler contributes no usable items)")
    if find_label("uninitialised") > 0:
        shot(name, "uninitialised-items")
        sh("xdotool", "key", "Escape", timeout=10)
        raise Harness("menu items render as 'uninitialised >...' "
                      "(#622: legacy globalSettings null)")
    # The first item is "Parser discrepancy scan", which sends no CL+TE
    # request; "Smuggle probe" is the CL.TE/TE.CL probe the gate measures.
    if not mcp_click("HTTP Request Smuggler > Smuggle probe", exact=True):
        shot(name, "no-smuggle-probe-item")
        sh("xdotool", "key", "Escape", timeout=10)
        raise Harness("no 'Smuggle probe' item in the Extensions flyout")
    accept_swing_dialog(name)
    hits = wait_plant_best_effort(smuggler_clte_pred, 90, after=off)
    return {"flyout": True, "clte": len(hits), "window_s": 90,
            "clte_samples": [smuggler_sample(r) for r in hits[:3]]}


def gate_backslash(jar_ev, ctl_ev):
    """PASS only when the jar pass differs from the no-jar control in an
    extension-attributable way (#666, #706 items 6-7): a probe shape the
    control never sent (nonces normalised, nothing else; #1071 item 5) or an
    issue (name and path) the control never reported. Issue counts alone
    attribute nothing."""
    jar_shapes, ctl_shapes = nonce_shapes(jar_ev["shapes_raw"],
                                          ctl_ev["shapes_raw"])
    extra = jar_shapes - ctl_shapes
    ids_known = (jar_ev.get("issue_ids") is not None
                 and ctl_ev.get("issue_ids") is not None)
    new_ids = (sorted(set(jar_ev["issue_ids"]) - set(ctl_ev["issue_ids"]))
               if ids_known else [])
    if not jar_ev["shapes_raw"]:
        return False, ("no probe payloads on /reflect with the jar loaded "
                       "(the scan produced nothing; the no-jar control "
                       f"baseline is {len(ctl_ev['shapes'])} shape(s), "
                       f"issues={ctl_ev['issues']})")
    ids_note = ("" if ids_known
                else "; issue identities not captured in both passes")
    if extra or new_ids:
        bits = []
        if extra:
            bits.append(f"{len(extra)} probe shape(s) the control never sent")
        if new_ids:
            bits.append(f"{len(new_ids)} issue(s) the control never reported: "
                        + "; ".join(new_ids[:3]))
        return True, ("attributable vs the no-jar control: "
                      + ", ".join(bits))
    return None, (f"nothing attributes to the extension (#625): jar "
                  f"{len(jar_shapes)} probe shape(s)/issues={jar_ev['issues']}, "
                  f"control {len(ctl_shapes)} shape(s)/"
                  f"issues={ctl_ev['issues']}, no shape or issue the control "
                  f"lacks{ids_note}")


def gate_smuggler(jar_ev, ctl_ev):
    """CL+TE shapes are extension-attributable only if the no-jar baseline
    never sends them (#666)."""
    # "CL+TE-shaped" means a request whose headers carry both
    # Content-Length and Transfer-Encoding (smuggler_clte_pred); the gate
    # makes no claim about the body (#1071 item 6). The samples in the gate
    # JSON show the header values that matched.
    if ctl_ev["clte"]:
        return None, (f"the no-jar baseline itself sent {ctl_ev['clte']} "
                      "request(s) with both Content-Length and "
                      "Transfer-Encoding headers; plant-side attribution void")
    if jar_ev["clte"]:
        return True, (f"{jar_ev['clte']} request(s) with both Content-Length "
                      "and Transfer-Encoding headers reached the plant with "
                      "the jar loaded; the no-jar control sent none in "
                      f"{ctl_ev.get('window_s', 20)}s - attributable to the "
                      "extension (#622)")
    return False, ("planted servers saw no request with both Content-Length "
                   "and Transfer-Encoding headers within "
                   f"{jar_ev.get('window_s', 90)}s with the jar loaded "
                   "(#622); the no-jar control sent none either")


def paramminer_narrowed_to_debug(r):
    """Param Miner sends wordlist batches (dozens of params with random
    values); only when a batch changes the response does it bisect, ending
    with requests that carry `debug` and at most its cachebuster. Such a
    request is the evidence that the guess identified the planted param,
    not merely that the wordlist contained it."""
    if r.get("kind") != "http" or r.get("path") != "/pm":
        return False
    keys = parse_qs(r.get("query", ""), keep_blank_values=True)
    return "debug" in keys and len(keys) <= 2


def drive_paramminer(name):
    """D1 #623 criterion: guess workflow identifies the planted hidden
    param. Pre-fix signature: the flyout has only 'Route requests via',
    no Guess items (M2's under-shaped ContextMenuEvent)."""
    seed_traffic(("/pm",))
    off = plant_offset()
    if not open_history_extensions(jar="paramminer.jar"):
        raise Harness("no Extensions flyout on the history row (#623)")
    if find_label("Guess") == 0:
        shot(name, "no-guess-items")
        sh("xdotool", "key", "Escape", timeout=10)
        raise Harness("no 'Guess ...' items in the flyout "
                      "(#623: editor context missing)")
    # The query-param guess is the one the planted debug param answers to.
    if not mcp_click("Param Miner > Guess query params", exact=True):
        shot(name, "no-guess-query-item")
        sh("xdotool", "key", "Escape", timeout=10)
        raise Harness("no 'Guess query params' item in the flyout")
    accept_swing_dialog(name)
    hits = wait_plant(paramminer_narrowed_to_debug, 240,
                      "Param Miner narrowing its guess down to debug",
                      after=off)
    return (f"hidden param found: {len(hits)} request(s) isolate 'debug' "
            "after the response changed")


def find_label_count_guess_offset():
    return 4  # query, body, headers, cookies -> everything is the 5th


def drive_turbointruder(name):
    """D1 #624 criterion: script sends >=5 requests, results table shows
    responses. Pre-fix signature: no Extensions flyout (legacy factory
    contributes nothing until M1's shim lands). The seeded request carries
    a %s injection marker in its path: TI's default script queues payloads
    and refuses to run without one. The script does NOT start by itself;
    the driver clicks the window's Run button (bottom-center) with a real
    window-scoped mouse path - never blind coordinates on the MAIN window
    (the pre-#666 bug)."""
    seed_traffic(("/ti/%s",))
    off = plant_offset()
    if not open_history_extensions():
        raise Harness("no Extensions flyout on the history row "
                      "(#624: legacy context-menu factory not bridged)")
    before = visible_app_window_ids()
    click_flyout_item("Send to turbo intruder")
    # Turbo Intruder starts Jython on first use: allow for a slow start.
    wait_new_window(before, 90, "Turbo Intruder")
    wid = activate_window(r"Turbo Intruder", timeout_s=30)
    shot(name, "ti-window")
    click_in_window(wid, None, None)  # Run button: bottom-center
    # The default script queues ten payloads: all ten must reach the plant,
    # not the first five (#706 item 17). The table itself is Swing pixels,
    # which the accessibility tree cannot read; the settled X-root capture
    # below is its evidence.
    sent = wait_count_at_least(lambda r: r.get("kind") == "http"
                               and "/ti/" in (r.get("path") or ""), 10, 30,
                               "Turbo Intruder requests", after=off)
    # CTO follow-up: pixel proof the results table fills with responses.
    sh("xdotool", "windowactivate", wid, timeout=10)
    time.sleep(0.5)
    # The JTable repaint lags on Xvfb: capture once the screen stops
    # changing, not at the first frame after "done" (#706 item 15).
    xroot_shot(name, "results-table", settle=10)
    return f"{sent} requests sent by the script"


def drive_wsturbointruder(name):
    """D1 #626 criterion: the extension opens a socket through the bridge
    and its messages reach the planted echo. The seed socket goes THROUGH
    the WebProbe proxy (CONNECT), so a real WebSockets history row exists
    to send from, and its frames carry WS_SEED_MARKER, which the pass
    predicate excludes: the driver's own traffic can never satisfy the
    check (the pre-#666 driver connected straight to the plant and counted
    its own frame)."""
    r = sh("python3", "-c", WS_CLIENT, timeout=20)
    if r.returncode != 0:
        raise Harness("WS seed through the proxy failed: "
                      f"{(r.stdout + r.stderr)[-200:]}")
    off = plant_offset()
    time.sleep(1)
    # the seed row lives under Proxy > WebSockets history
    if not mcp_click("WebSockets history", exact=True):
        raise Harness("no WebSockets history sub-tab")
    time.sleep(1)
    shot(name, "ws-history")
    # This run's socket: rows from earlier runs (the project persists)
    # point at dead ports.
    if not open_row_extensions_mcp(f"127.0.0.1:{PLANT_WS}/chat",
                                   "wsturbointruder.jar"):
        dump_tree(name)
        raise Harness("no Extensions flyout on the WS history row (#626)")
    items = [e for e in mcp_elements("Turbo", role="Button")
             if "(wsturbointruder.jar)" not in (e.get("label") or "")]
    if not items:
        dump_tree(name)
        raise Harness("the WS Turbo Intruder submenu has no item (#626)")
    at = mcp_center(items[0])
    if at is None:
        raise Harness("no bounds for the WS Turbo Intruder menu item")
    sh("bash", QA_SH, "click", str(at[0]), str(at[1]))
    time.sleep(4)
    wid = activate_window(r"Turbo Intruder")
    xroot_shot(name, "wsti-window", settle=2)
    # The script waits for its Attack button (bottom-center), as Turbo
    # Intruder's Run does.
    # The Attack bar is the last ~22 px; h-25 (Turbo Intruder's Run) lands
    # on the script editor's scrollbar here.
    g = sh("xdotool", "getwindowgeometry", "--shell", wid, timeout=10)
    w = int(re.search(r"WIDTH=(\d+)", g.stdout).group(1))
    h = int(re.search(r"HEIGHT=(\d+)", g.stdout).group(1))
    click_in_window(wid, w // 2, h - 10)
    time.sleep(2)
    xroot_shot(name, "wsti-attack", settle=2)
    try:
        # The driver sends nothing after `off`: a socket opened past it is
        # the extension's. WSTI's default script replays the selected
        # message verbatim, so its frames carry the seed marker too; the
        # marker cannot tell them apart, the new socket does.
        wait_plant(lambda r: r.get("kind") == "ws_open", 60,
                   "a WS connection opened by the extension", after=off)
        hits = wait_count_at_least(lambda r: r.get("kind") == "ws_msg", 5, 30,
                                   "WS messages on the extension's socket",
                                   after=off)
    except Harness:
        xroot_shot(name, "wsti-after-wait", settle=2)
        titles = [sh("xdotool", "getwindowname", w, timeout=10).stdout.strip()
                  for w in app_windows(".")]
        raise Harness("extension sent no WS message in 60s "
                      f"(#626); app windows: {titles}")
    return (f"extension opened its own socket and sent {hits} message(s) "
            "to the planted echo")


def drive_stepper(name):
    """#653: run a Stepper sequence end to end. Send-to plants the seed
    request as a one-step sequence; Stepper's modal Swing dialog asks for
    a sequence name (type + Return; the dialog is focused, no click
    needed, and its OK button swallows the first click). The
    sequence-builder window opens via Extensions > Installed > Open (the
    bridge's show_window path, same as #607 Reshaper) and starts on the
    Settings tab; the Stepper tab holds the sequence tree and the Run
    controls. PASS criterion: after Run all, the planted server sees a
    NEW GET /pm past the offset (nothing else sends then). Window coords
    are root-absolute; xroot.py scales its shots by 0.744."""
    seed_traffic(("/", "/pm"))
    if not open_history_extensions():
        raise Harness("no Extensions flyout on the history row (Stepper)")
    shot(name, "stepper-menu")
    before = visible_app_window_ids()
    click_flyout_item("Add 1 item to Stepper > New Sequence")
    # Type only once the name dialog exists and has the keyboard.
    dialog = wait_new_window(before, 60, "Stepper's sequence-name dialog")
    sh("xdotool", "windowactivate", "--sync", dialog, timeout=10)
    time.sleep(0.5)
    sh("xdotool", "type", "--delay", "60", "m6seq", timeout=15)
    time.sleep(0.5)
    key("Return")
    time.sleep(2)
    missing = open_extension_ui("stepper.jar")
    if missing:
        dump_tree(name)
        raise Harness(f"Extensions > Installed > Open: no {missing} found by label")
    wid = activate_window(r"^Stepper")
    shot(name, "builder")  # MCP shot of the egui window behind it
    xroot_shot(name, "builder")
    off = plant_offset()
    sh("xdotool", "mousemove", "45", "43", "click", "1",
       timeout=10)  # Stepper tab (window opens on Settings)
    time.sleep(1.5)
    xroot_shot(name, "stepper-tab")
    sh("xdotool", "mousemove", "325", "74", "click", "1",
       timeout=10)  # Run all
    try:
        hits = wait_plant(
            lambda r: r.get("kind") == "http" and r.get("path") == "/pm",
            30, "Stepper sequence request", after=off)
    except Harness:
        xroot_shot(name, "after-run")
        raise Harness("Stepper sequence ran no request in 30s "
                      "(Run all clicked; plant saw no new /pm)")
    xroot_shot(name, "after-run")
    return (f"sequence 'm6seq' ran: {len(hits)} new /pm request(s) at the "
            f"plant after Run all (window id {wid})")


def drive_reshaper(name):
    """#607 follow-up: the tab registers at load, but the Swing window
    renders only after Extensions > Installed > select the extension row
    > Extension UI > Open (extensions_ui.rs ~L725: show_window()). The
    driver classifies the failure it sees: no row/Open button means the
    tab never registered; an Open click with no window means the bridge
    dropped it. A bare window search at load is a false FAIL - the window
    does not exist until Open is clicked (verified by hand 2026-12-07)."""
    time.sleep(6)
    shot(name, "loaded")
    errs = extensions_pane_errors()
    if errs:
        raise Harness(f"errors at load: {errs[0][:120]}")
    missing = open_extension_ui("reshaper.jar")
    if missing in ("tab", "row"):
        dump_tree(name)
        raise Harness(f"Extensions > Installed: no {missing} found by label")
    if missing == "open":
        dump_tree(name)
        raise Harness("REGISTRATION: no Extension UI section/Open button "
                      "after selecting the extension row (#607: the tab "
                      "never registered a show_window hook)")
    shot(name, "extension-ui")
    wid = None
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        wins = app_windows("[Rr]eshaper")
        if wins:
            wid = wins[0]
            break
        time.sleep(1)
    if wid is None:
        raise Harness("BRIDGE: Extension UI tab registered and Open was "
                      "clicked, but no Reshaper window appeared in 15s "
                      "(#607: show_window reached no live window)")
    sh("xdotool", "windowactivate", wid, timeout=10)
    time.sleep(0.5)
    xroot_shot(name, "swing-window")
    ran = reshaper_rule_check(name)
    return (f"sidecar-load line in the Event log, Extension UI tab "
            f"registered, Reshaper Swing window rendered after Open "
            f"(id {wid}), no errors at load; the saved rule set "
            f"X-Reshaped on {ran} proxied request(s)")


# One saved Reshaper rule, in the form Reshaper 2.5.3 stores under its
# "Reshaper.rules" preference (generated with Reshaper's own Serializer, in a
# network-less sandbox, from a Rule with one WhenEventDirection(Request) and
# one ThenSetValue): on every request, set the header X-Reshaped: rule-ran.
RESHAPER_RULES = "[{\"whens\":[{\"@class\":\".WhenEventDirection\",\"negate\":false,\"useOrCondition\":false,\"dataDirection\":\"Request\"}],\"thens\":[{\"@class\":\".ThenSetValue\",\"useMessageValue\":false,\"sourceIdentifierPlacement\":\"Last\",\"sourceMessageValueType\":\"Text\",\"useReplace\":false,\"text\":\"rule-ran\",\"destinationMessageValueType\":\"Text\",\"destinationMessageValue\":\"HttpRequestHeader\",\"destinationIdentifier\":\"X-Reshaped\",\"destinationIdentifierPlacement\":\"Only\"}],\"enabled\":true,\"autoRun\":true,\"name\":\"wp-harness-rule\"}]"


def seed_reshaper_rule():
    """Write the rule into Reshaper's preferences file before the app starts.
    The file is the one WebProbe hands the sidecar: extension-preferences in
    WEBPROBE_CONFIG_DIR (qa.sh sets it to QA_DATA_DIR/config). Both names the
    bridge can pick are written: the extension's own name, and the jar's file
    name for a preferences() call made before setName."""
    cfg = os.path.join(os.environ.get("QA_DATA_DIR", "/tmp/webprobe-qa-data"),
                       "config", "extension-preferences")
    os.makedirs(cfg, exist_ok=True)
    data = json.dumps({"String": {"Reshaper.rules": RESHAPER_RULES}})
    for fname in ("Reshaper.json", "reshaper.jar.json"):
        with open(os.path.join(cfg, fname), "w", encoding="utf-8") as fh:
            fh.write(data)


def reshaper_rule_check(name):
    """#880/#881 functional check: the saved rule runs on proxied traffic. A
    request sent through the proxy must reach the plant with the header the
    rule sets; nothing else on the path adds it."""
    off = plant_offset()
    seed_traffic(("/reshaped",))
    try:
        hits = wait_plant(
            lambda r: r.get("kind") == "http" and r.get("path") == "/reshaped"
            and (r.get("headers") or {}).get("x-reshaped") == "rule-ran",
            20, "a proxied request rewritten by the Reshaper rule", after=off)
    except Harness:
        raise Harness("FUNCTIONAL: the saved Reshaper rule did not run: the "
                      "proxied /reshaped request reached the plant without "
                      "X-Reshaped: rule-ran (#880, #881)")
    return len(hits)


def drive_sharpener(name):
    """D1 #627: Sharpener's own version gate rejects the bridge identity;
    it loads, runs the check, and unloads itself during init. PASS means it
    loads and stays loaded."""
    toggle_event_log()  # open
    time.sleep(1)
    shot(name, "eventlog")
    unloaded = mcp("call", "find_by_label",
                   json.dumps({"pattern": "extension unloaded itself"}),
                   timeout=30)
    failed = mcp("call", "find_by_label",
                 json.dumps({"pattern": "Sidecar JVM failed"}), timeout=30)
    loaded = mcp("call", "find_by_label",
                 json.dumps({"pattern": "Sidecar JVM loaded Montoya extension"}),
                 timeout=30)
    toggle_event_log()  # close
    if "Sidecar JVM loaded Montoya extension" not in loaded:
        raise Harness("no positive sidecar-load line in the Event log")
    if "extension unloaded itself" in unloaded:
        raise Harness("Sharpener's version/edition gate rejected the bridge "
                      "identity and it unloaded itself (#627 still open)")
    if "Sidecar JVM failed" in failed:
        raise Harness("sidecar failed to load sharpener.jar for another "
                      "reason (Event log)")
    errs = extensions_pane_errors()
    if errs:
        raise Harness(f"errors at load: {errs[0][:120]}")
    return "loaded and stayed loaded"


def count_plant(pred, after=0):
    try:
        with open(PLANT_LOG) as fh:
            recs = [json.loads(line) for line in fh if line.strip()]
    except FileNotFoundError:
        return 0
    return sum(1 for r in recs[after:] if pred(r))


# Seeds one WebSockets history row THROUGH the WebProbe proxy: CONNECT to
# the plant's WS port, then an RFC 6455 handshake and one marked text frame
# inside the tunnel. Exits non-zero when the proxy refuses the CONNECT.
WS_CLIENT = """
import socket, base64, os, sys
s = socket.create_connection(("127.0.0.1", %(proxy)d), timeout=5)
s.sendall(b"CONNECT 127.0.0.1:%(ws)d HTTP/1.1\\r\\nHost: 127.0.0.1:%(ws)d\\r\\n\\r\\n")
resp = b""
while b"\\r\\n\\r\\n" not in resp:
    chunk = s.recv(4096)
    if not chunk:
        sys.exit("proxy closed the tunnel during CONNECT")
    resp += chunk
line = resp.split(b"\\r\\n", 1)[0]
if b" 200" not in line:
    sys.exit("proxy refused CONNECT: " + line.decode("latin-1"))
key = base64.b64encode(os.urandom(16)).decode()
s.sendall(("GET /chat HTTP/1.1\\r\\nHost: 127.0.0.1:%(ws)d\\r\\nUpgrade: websocket\\r\\n"
           "Connection: Upgrade\\r\\nSec-WebSocket-Key: %%s\\r\\n"
           "Sec-WebSocket-Version: 13\\r\\n\\r\\n" %% key).encode())
print(s.recv(4096)[:60])
payload = b"%(marker)s: ws seed row"
mask = os.urandom(4)
s.sendall(bytes([0x81, 0x80 | len(payload)]) + mask
          + bytes(b ^ mask[i %% 4] for i, b in enumerate(payload)))
print(s.recv(64)[:40])
""" % {"proxy": int(PROXY), "ws": PLANT_WS, "marker": WS_SEED_MARKER}


# History context menu order (app/src/ui/history.rs): 24 fixed interactive
# items, then "Extensions" (ext_menu::submenu) when an extension contributes
# items for this context. Keyboard: rclick the row, then Down x N selects
# the Nth item; Right opens a submenu; Enter activates.
HISTORY_MENU_EXTENSIONS_AT = 25


def key(combo, n=1, pause=0.25):
    # NOTE: xdotool's keysym for the main Enter key is "Return"; "Enter"
    # maps to the keypad key, which egui ignores - menu items never
    # activated until this was fixed (#666).
    for _ in range(n):
        sh("xdotool", "key", combo, timeout=10)
        time.sleep(pause)


def find_label(pattern, role=None, exact=False):
    out = mcp("call", "find_by_label", json.dumps({"pattern": pattern}),
              timeout=30)
    try:
        els = json.loads(out).get("elements", [])
    except (json.JSONDecodeError, AttributeError):
        return 0
    if role is not None:
        els = [e for e in els if e.get("role") == role]
    if exact:
        els = [e for e in els if e.get("label") == pattern]
    return len(els)


def app_session():
    """The app's session id: qa.sh starts it with setsid, so its PID (in
    qa.sh's pid file) is the session every child, the sidecar JVM
    included, belongs to."""
    try:
        with open(os.environ.get("QA_PIDFILE", "/tmp/webprobe-qa.pid")) as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def owned_by_app(wid):
    """True when X window WID belongs to a process in the app's session.
    A title match alone accepts any window with that name on the display
    (#706 item 18); Swing frames set _NET_WM_PID, which xdotool reads."""
    sid = app_session()
    if sid is None:
        return False
    r = sh("xdotool", "getwindowpid", wid, timeout=10)
    try:
        return os.getsid(int(r.stdout.strip())) == sid
    except (ValueError, ProcessLookupError, PermissionError):
        return False


def visible_app_window_ids():
    """Every visible window the app's session owns (Java dialogs can have
    an empty title, so match on the class)."""
    r = sh("xdotool", "search", "--onlyvisible", "--class", ".", timeout=10)
    return {w for w in r.stdout.split() if w.strip() and owned_by_app(w)}


def wait_new_window(before, timeout_s, desc):
    """The first window that appears after BEFORE was taken. Swing start-up
    under load can take far longer than a fixed sleep (2026-12-09 late
    sweep: Stepper's name dialog appeared after the name had been typed,
    and Turbo Intruder's window after the 15 s search ended)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        new = visible_app_window_ids() - before
        if new:
            return sorted(new, key=int)[-1]
        time.sleep(0.5)
    raise Harness(f"no new window for {desc} within {timeout_s}s")


def click_flyout_item(label):
    """Activate an extension's menu item by its accessible label; Return
    only if the label cannot be found (it activates the highlighted item)."""
    if not mcp_click(label, exact=True, role="Button"):
        key("Return")


def app_windows(name_re):
    """Visible windows matching NAME_RE that the app's session owns."""
    r = sh("xdotool", "search", "--onlyvisible", "--name", name_re, timeout=10)
    return [w for w in r.stdout.split() if w.strip() and owned_by_app(w)]


def accept_swing_dialog(name, wait_s=10):
    """A BApp menu action may open a Swing dialog (an attack's settings)
    before it sends anything. Find a window of the app's session that is
    not WebProbe's own, keep a root capture of it, and accept its defaults
    with a real Return key (XTEST, after raising it). Returns the dialog's
    title, or None when no dialog came up."""
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        for w in app_windows("."):
            title = sh("xdotool", "getwindowname", w, timeout=10).stdout.strip()
            if title and not title.startswith("WebProbe"):
                sh("xdotool", "windowactivate", w, timeout=10)
                time.sleep(0.8)
                xroot_shot(name, "dialog")
                key("Return")
                time.sleep(1)
                return title
        time.sleep(1)
    xroot_shot(name, "no-dialog")
    return None


def activate_window(name_re, timeout_s=15):
    """Raise a Swing window for its screenshot; never fakes input into it.
    Swing startup can take seconds after the send-to click, so the search
    retries. Returns the window id."""
    deadline = time.monotonic() + timeout_s
    ids = []
    while time.monotonic() < deadline:
        ids = app_windows(name_re)
        if ids:
            break
        time.sleep(1)
    if not ids:
        raise Harness(f"no window of the app's session matching /{name_re}/")
    sh("xdotool", "windowactivate", ids[0], timeout=10)
    time.sleep(0.5)
    return ids[0]


def click_in_window(wid, x, y):
    """A real mouse click inside window WID. (x, y) are window-relative;
    (None, None) means bottom-center, where the Turbo Intruder family puts
    its Run/Attack button."""
    if x is None or y is None:
        g = sh("xdotool", "getwindowgeometry", "--shell", wid, timeout=10)
        w = int(re.search(r"WIDTH=(\d+)", g.stdout).group(1))
        h = int(re.search(r"HEIGHT=(\d+)", g.stdout).group(1))
        x, y = w // 2, h - 25
    sh("xdotool", "mousemove", "--window", wid, str(x), str(y), timeout=10)
    sh("xdotool", "click", "1", timeout=10)


def start_active_scan():
    """Right-click this run's history row and pick 'Active scan selected
    message', both by accessible label (#706 item 13: no row position or
    menu-item count)."""
    sh("xdotool", "key", "Escape", timeout=10)
    time.sleep(0.3)
    if not (mcp_click(TARGET) and mcp_click(TARGET, button="rclick")):
        raise Harness(f"no history row for {TARGET}")
    if not mcp_click("Active scan selected message", exact=True):
        sh("xdotool", "key", "Escape", timeout=10)
        raise Harness("no 'Active scan selected message' in the history menu")
    time.sleep(2)


def wait_count_at_least(pred, n, timeout_s, desc, after=0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        c = count_plant(pred, after=after)
        if c >= n:
            return c
        time.sleep(0.5)
    raise Harness(f"planted servers saw fewer than {n} {desc} "
                  f"within {timeout_s}s")


def dump_tree(name):
    """Save the accessibility tree next to the shots, for a failed lookup."""
    try:
        out = mcp("call", "get_ui_tree", "{}", timeout=60)
        with open(os.path.join(RESULTS, f"{name}-tree.json"), "w") as fh:
            fh.write(out)
    except Harness:
        pass


def mcp_elements(pattern, exact=False, role=None):
    """Elements whose accessible label matches `pattern` (AT-SPI through
    egui-mcp), optionally of one role."""
    tool = "find_by_label_exact" if exact else "find_by_label"
    out = mcp("call", tool, json.dumps({"pattern": pattern}), timeout=30)
    try:
        els = json.loads(out).get("elements", [])
    except (json.JSONDecodeError, AttributeError):
        return []
    if role is not None:
        els = [e for e in els if e.get("role") == role]
    return els


def mcp_center(el):
    """Window-relative centre of an element (get_bounds reads AT-SPI extents
    in window coordinates, the same space qa.sh click uses)."""
    out = mcp("call", "get_bounds", json.dumps({"id": str(el.get("id"))}), timeout=30)
    try:
        b = json.loads(out)
        return int(b["x"] + b["width"] / 2), int(b["y"] + b["height"] / 2)
    except (json.JSONDecodeError, KeyError, TypeError):
        return None


def mcp_click(pattern, exact=False, role=None, button="click", index=0):
    """Click the element labelled `pattern` at its real bounds: no fixed
    coordinates, no keyboard counts. False when it is not on screen."""
    els = mcp_elements(pattern, exact=exact, role=role)
    if len(els) <= index:
        return False
    at = mcp_center(els[index])
    if at is None:
        return False
    sh("bash", QA_SH, button, str(at[0]), str(at[1]))
    time.sleep(0.6)
    return True


def open_row_extensions_mcp(row_pattern, jar):
    """Right-click the history row whose cell reads `row_pattern`, then
    open Extensions > the submenu of `jar`, all by accessible label. The
    caller picks the item. False when a step finds nothing; the evidence
    shot says which."""
    sh("xdotool", "key", "Escape", timeout=10)
    time.sleep(0.3)
    # A freshly seeded row can take a few frames to reach the table.
    deadline = time.monotonic() + 10
    while not mcp_elements(row_pattern) and time.monotonic() < deadline:
        time.sleep(1)
    if not mcp_click(row_pattern):
        shot("menu", "no-row")
        return False
    if not mcp_click(row_pattern, button="rclick"):
        return False
    if not mcp_click("Extensions", exact=True, role="Button"):
        shot("menu", "no-extensions")
        sh("xdotool", "key", "Escape", timeout=10)
        return False
    shot("menu", "extensions-open")
    if not mcp_click(f"({jar})"):
        shot("menu", "no-jar-submenu")
        sh("xdotool", "key", "Escape", timeout=10)
        return False
    shot("menu", "items-open")
    return True


def open_extension_ui(jar):
    """Extensions > Installed > the row of `jar` > Extension UI > Open, by
    accessible label (the fixed coordinates clicked the table header once
    the list moved; 2026-12-09 sweep). Returns "tab", "row" or "open" for
    the step that found nothing, None when Open was clicked."""
    if not (mcp_click("Extensions", exact=True, role="PageTab")
            or mcp_click("Extensions", exact=True)):
        return "tab"
    time.sleep(1.5)
    if not mcp_click(f"({jar})"):
        return "row"
    time.sleep(1.5)
    # "Open" alone would match any button of that name anywhere in the tree
    # (#706 item 14): the Extension UI section must be showing too.
    if find_label("Extension UI") == 0 or not mcp_click("Open", exact=True, role="Button"):
        return "open"
    return None


def open_history_extensions(jar=None):
    """rclick this run's history row and open the Extensions submenu, all by
    accessible label (#706 item 13: no fixed coordinates). Returns False
    when no extension contributes items (the signature of the missing
    legacy shim, M1)."""
    if jar is not None:
        # By label: the row of THIS run's plant. The project persists across
        # runs, so a fixed row position can hold a stale row whose port is
        # dead (observed 2026-12-09: Param Miner probed :41331 while the
        # plant listened on :58095).
        return open_row_extensions_mcp(TARGET, jar)
    sh("xdotool", "key", "Escape", timeout=10)
    time.sleep(0.3)
    if not (mcp_click(TARGET) and mcp_click(TARGET, button="rclick")):
        # By label: this run's row, never a stale one from an earlier run.
        return False
    time.sleep(1)
    if find_label("Extensions", role="Button", exact=True) == 0:
        shot("menu", "no-extensions")
        sh("xdotool", "key", "Escape", timeout=10)
        return False
    key("Down", HISTORY_MENU_EXTENSIONS_AT)
    key("Right")
    time.sleep(0.8)
    shot("menu", "extensions-open")
    key("Down")   # into the extension-name submenu
    key("Right")
    time.sleep(0.8)
    shot("menu", "items-open")
    return True


# Scan-type BApps (active-scan / probe checks): plant traffic and scanner
# findings never attribute to the extension on their own - WebProbe's own
# scanner sends the same shapes (#706 items 6-7). These run their driver
# twice, with the jar and without (the control), and the gate verdict is
# the comparison: PASS only on an attributable difference.
SCAN_TYPE = {
    "backslash": (backslash_evidence, gate_backslash),
    "smuggler": (smuggler_evidence, gate_smuggler),
}

# The app persists its project on exit (qa.sh down), and scan state
# DEDUPLICATES across scans of one project: a second pass over the same
# seed audits nothing, so a control pass run after the jar pass measures
# an empty baseline and the gate reports a false PASS (observed
# 2026-12-08: '26 shapes the control never sent'). Each gate pass therefore
# runs with its own empty WEBPROBE_DATA_DIR (the app keeps its project
# there), created for the pass and removed after it. The QA project is never
# moved, so there is nothing to restore if the harness dies (#1071).


def run_scan_type(name):
    tag = {"bapp": name, "jar": BAPPS[name][0], "loaded": "no"}
    collect, gate = SCAN_TYPE[name]
    pass_dirs = []

    def fresh_data_dir(label):
        path = tempfile.mkdtemp(prefix=f"bapps-{name}-{label}-")
        pass_dirs.append(path)
        return path

    try:
        jar = verify_jar(name)  # a bad jar fails THIS case, not the sweep
        up(name, jar, data_dir=fresh_data_dir("jar"))
        time.sleep(8)  # sidecar + extension settle
        load_check(name)
        tag["loaded"] = "yes"
        shot(name, "loaded")
        jar_ev = collect(name)
        shot(name, "final")
        down()
        up(name, None, data_dir=fresh_data_dir("control"))  # same driver, no jar
        time.sleep(8)
        ctl_ev = collect(name, control=True)
        shot(name, "control-final")
        with open(os.path.join(RESULTS, f"{name}-gate.json"), "w") as fh:
            def _plain(ev):
                return {k: (sorted(v) if isinstance(v, (set, frozenset))
                            else v) for k, v in ev.items()}
            json.dump({"jar": _plain(jar_ev), "control": _plain(ctl_ev)},
                      fh, indent=1)
        ok, detail = gate(jar_ev, ctl_ev)
        return ok, f"[control-run gate] {detail}", tag
    except Harness as e:
        try:
            shot(name, "fail")
        except Exception:
            pass
        return False, str(e), tag
    except Exception as e:  # keep the sweep going
        try:
            shot(name, "error")
        except Exception:
            pass
        return False, f"HARNESS: {type(e).__name__}: {e}", tag
    finally:
        try:
            down()  # the app saves into its data dir on the way out
        finally:
            for path in pass_dirs:
                shutil.rmtree(path, ignore_errors=True)


def run_bapp(name):
    tag = {"bapp": name, "jar": BAPPS[name][0], "loaded": "no"}
    if name in SCAN_TYPE:
        return run_scan_type(name)
    try:
        jar = verify_jar(name)  # a bad jar fails THIS case, not the sweep
        if name in PREPARE:
            PREPARE[name]()
        up(name, jar)
        time.sleep(8)  # sidecar + extension settle
        if name != "sharpener":  # its own driver reads the #627 signature
            load_check(name)
            tag["loaded"] = "yes"
        else:
            tag["loaded"] = "driver"
        shot(name, "loaded")
        detail = DRIVERS[name](name)
        shot(name, "final")
        return True, detail, tag
    except Harness as e:
        best_effort_shot(name, "fail")
        return False, str(e), tag
    except Exception as e:  # keep the sweep going
        best_effort_shot(name, "error")
        return False, f"HARNESS: {type(e).__name__}: {e}", tag
    finally:
        down()


# Set-up before the app starts (saved extension state).
PREPARE = {
    "reshaper": seed_reshaper_rule,
}

DRIVERS = {
    "paramminer": drive_paramminer,
    "turbointruder": drive_turbointruder,
    "wsturbointruder": drive_wsturbointruder,
    "stepper": drive_stepper,
    "reshaper": drive_reshaper,
    "sharpener": drive_sharpener,
}


def require_private_display():
    """xroot.py captures the whole X root, so every window on the display
    lands in evidence PNGs. The harness runs only on its own Xvfb display,
    never a desktop one (#706 item 16)."""
    if re.fullmatch(r":0(\.\d+)?", DISPLAY):
        sys.exit(f"QA_DISPLAY {DISPLAY} is a desktop display; the harness "
                 "captures the whole screen and runs only on its own Xvfb")
    r = subprocess.run(["pgrep", "-f", rf"(^|/)Xvfb {re.escape(DISPLAY)}( |$)"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"no Xvfb serves {DISPLAY}; start the QA display first "
                 "(qa/qa.sh up starts it)")


def plant_owned():
    """True when both plant ports answer with this run's token."""
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    got = direct.open(f"http://127.0.0.1:{PLANT_HTTP}/__plant",
                      timeout=1).read().decode()
    if got != PLANT_TOKEN:
        return False
    with socket.create_connection(("127.0.0.1", PLANT_WS), timeout=1) as s:
        s.sendall(b"GET /__plant HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                  b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                  b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                  b"Sec-WebSocket-Version: 13\r\n\r\n")
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk
    return f"X-Plant-Token: {PLANT_TOKEN}".encode() in resp


def main():
    names = sys.argv[1:] or list(BAPPS)
    unknown = [n for n in names if n not in BAPPS]
    if unknown:
        sys.exit(f"unknown BApp(s): {unknown}; known: {sorted(BAPPS)}")
    # One harness run at a time: concurrent runs would share the display,
    # the proxy port and qa.sh's pid/wid files.
    lock = open_lock(LOCK_PATH)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit(f"another harness run holds {LOCK_PATH}")
    # Checked while holding the lock: a run that finished between a check
    # and the lock would otherwise leave its results in this run's directory.
    if (os.path.isdir(RESULTS) and os.listdir(RESULTS)
            and not env_flag("BAPP_RESULTS_ALLOW_REUSE")):
        sys.exit(f"BAPP_RESULTS {RESULTS} is not empty; stale records can "
                 "satisfy a later run. Use a fresh directory, or set "
                 "BAPP_RESULTS_ALLOW_REUSE=1 to override.")
    os.makedirs(RESULTS, exist_ok=True)
    require_private_display()
    start_dbus()
    # Kill only THIS clone's leftover plants (absolute path match): the QA
    # box is single-lane, but a pkill on the bare script name could still
    # hit another lane's plant if that ever changes.
    # Kill leftover plants from earlier runs (matches both relative and
    # absolute invocations; the QA box is single-lane) and never let a
    # stale plant log satisfy this run's predicates.
    subprocess.run(["pkill", "-f", "qa/bapps/planted_server.py"], check=False)
    time.sleep(1)
    if os.path.exists(PLANT_LOG):
        os.remove(PLANT_LOG)
    plant = subprocess.Popen(["python3", PLANT, PLANT_LOG,
                              str(PLANT_HTTP), str(PLANT_WS)],
                             stdout=open(os.path.join(RESULTS, "plant.out"), "w"),
                             stderr=subprocess.STDOUT,
                             env=dict(os.environ, PLANT_TOKEN=PLANT_TOKEN),
                             start_new_session=True)
    try:
        # Preflight: THIS run's plant must own and serve BOTH ports. A
        # dead plant process means a bind failure (a stale plant holding
        # the ports would pass a bare port probe and void every
        # plant-anchored criterion - observed 2026-12-07).
        live = False
        for _ in range(30):
            rc = plant.poll()
            if rc is not None:
                sys.exit(f"planted server exited rc={rc}; see plant.out in "
                         "the results dir - a stale plant may hold the ports")
            try:
                if plant_owned():
                    live = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not live:
            sys.exit("planted server did not answer with this run's token; "
                     "see plant.out in the results dir - a stale plant may "
                     "hold the ports")
        rows = []
        for n in names:
            print(f"[{n}] running...", flush=True)
            ok, detail, tag = run_bapp(n)
            rows.append((n, ok, detail, tag))
            verdict = "PASS" if ok is True else "INCONCLUSIVE" if ok is None else "FAIL"
            print(f"[{n}] {verdict}: {detail}", flush=True)
    finally:
        plant.terminate()
    report = os.path.join(RESULTS, "REPORT.md")
    with open(report, "w") as fh:
        fh.write("# BApp exercise harness results\n\n")
        fh.write(f"display {DISPLAY}, proxy 127.0.0.1:{PROXY}, "
                 f"plant http:{PLANT_HTTP} ws:{PLANT_WS}\n\n")
        fh.write("| BApp | jar | loaded | exercised | result |\n"
                 "|---|---|---|---|---|\n")
        for n, ok, detail, tag in rows:
            verdict = "PASS" if ok is True else "INCONCLUSIVE" if ok is None else "FAIL"
            fh.write(f"| {n} | {BAPPS[n][0]} | {tag['loaded']} | {verdict} "
                     f"| {detail} |\n")
    print(f"report: {report}")
    return 0 if all(ok for _, ok, _, _ in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
