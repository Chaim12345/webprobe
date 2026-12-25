#!/usr/bin/env python3
"""BApp registry check (roadmap F-23).

Load-tests store BApps against the Montoya sidecar and compares the outcome
with the pinned baseline in qa/bapps/registry.json. BApp bundles are
downloaded from the BApp Store at test time (never vendored) and verified
against the pinned SHA-256 of the store bundle, the same pins
qa/bapps/verify.py uses.

One invocation checks one BApp (the CI matrix) or every registry entry
(--all, the local sweep). For each BApp the outcome is one of:

  ok            loaded as the baseline records (or better)
  improved      loads where the baseline records a failure, or fewer
                unsupported calls than the baseline
  regression    fails where the baseline records a load, is unhealthy where
                the baseline is healthy, or reaches unsupported Montoya calls
                beyond the baseline
  store_updated the download no longer matches the pinned SHA-256 (the store
                serves a new build; the registry needs a re-pin)
  store_missing the BApp is no longer in the store list
  harness_error the survey itself did not produce a verdict

Exit status is 0 when every checked BApp is ok or improved, 1 when any is a
regression, store_updated, store_missing (unexpected) or harness_error, and 2
on setup errors. A markdown report is written with --report.

The third-party jar runs sandboxed like qa/bapps/run-sandboxed.sh: under
bubblewrap with /home and /root empty, a cleared environment and no network,
so no credentials are in reach of the jar. --no-sandbox disables this (the
report says so); when bwrap is unavailable or cannot create the sandbox the
run falls back to a cleared environment and the report names the gap.

Needs the engine lib test binary (cargo test -p webprobe-engine-base --locked
--lib --no-run), a JDK 21 java, the pinned Montoya API jar and the pinned
legacy Extender API jar (the same two .github/actions/montoya-api verifies
for the jvm-bridge job).
"""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

CURRENTLIST = "https://portswigger.net/bappstore/currentlist"
SURVEY_TEST = "ext_host::tests::bapp_compat_survey"
SURVEY_TIMEOUT = 240

# Worse-or-better order for the load outcome.
RANK = {"load_failed": 0, "unhealthy": 1, "loaded": 2}


def load_registry(path):
    with open(path) as f:
        data = json.load(f)
    return data["bapps"]


def fetch_with_retry(url, tries=4):
    """GET `url`, retrying a refusal or a dropped connection: the store
    answers several survey jobs started at once with a 403 now and then."""
    req = urllib.request.Request(url, headers={"User-Agent": "webprobe-bapp-registry-check"})
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as e:
            if attempt == tries - 1:
                raise
            wait = 10 * 2**attempt
            print(f"store list fetch failed ({e}); retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)


def fetch_currentlist(path=None):
    """Return {uuid: fields} from the store list (base64 entries)."""
    if path is None:
        raw = fetch_with_retry(CURRENTLIST)
    else:
        with open(path) as f:
            raw = f.read()
    entries = {}
    # The list is a "Version: 0" header followed by base64 data. Entries
    # come both one-per-line and inside wrapped multi-line blobs, and a
    # decoded blob can hold several records separated by blank lines, so
    # decode every candidate run both per line and with newlines stripped.
    candidates = [
        line.strip() for line in raw.split("\n") if len(line.strip()) >= 40
    ]
    candidates += re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", raw.replace("\n", ""))
    for blob in candidates:
        if not re.fullmatch(r"[A-Za-z0-9+/=]+", blob):
            continue
        blob += "=" * (-len(blob) % 4)
        try:
            text = base64.b64decode(blob).decode("utf-8", "replace")
        except Exception:
            continue
        if "Name:" not in text:
            continue
        for rec in text.split("\n\n"):
            if "Name:" not in rec:
                continue
            fields = dict(
                line.split(": ", 1)
                for line in rec.strip().split("\n")
                if ": " in line
            )
            if fields.get("Uuid"):
                entries[fields["Uuid"]] = fields
    return entries


def download_bundle(url, dest):
    with urllib.request.urlopen(url, timeout=300) as r, open(dest, "wb") as f:
        shutil.copyfileobj(r, f)
    return url


def ensure_bundle(url, want_sha, dest):
    """dest ends holding the store's bundle for re-verification by the
    caller. A cached file is hash-verified on every use (cache contents are
    untrusted) and a mismatch is re-fetched once: a partial or poisoned cache
    entry must not read as a store update. Returns True when this call
    downloaded."""
    if os.path.exists(dest) and sha256_of(dest) == want_sha:
        return False
    os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
    download_bundle(url, dest)
    return True


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_survey_line(text, bundle_path):
    """Extract the survey verdict for bundle_path from the test output."""
    file = os.path.basename(bundle_path)
    marker = "BAPP %s |" % file
    idx = text.find(marker)
    if idx < 0:
        return None
    # The test runner prefixes the verdict on the "test ..." line itself,
    # so match the marker anywhere and read to the end of that line.
    end = text.find("\n", idx)
    line = text[idx : end if end > idx else len(text)]
    if " | LOAD FAILED | " in line:
        return {
            "status": "load_failed",
            # Whole: the baseline's signature is looked for in it.
            "detail": line.split(" | LOAD FAILED | ", 1)[1],
        }
    m = re.search(r"loaded, healthy=(\w+)", line)
    # Rust prints a BTreeSet with braces and a Vec with brackets.
    u = re.search(r"unsupported=(?:\[([^\]]*)\]|\{([^}]*)\})", line)
    e = re.search(r"errors=\[([^\]]*)\]", line)
    if not m:
        return None
    ulist = next(g for g in u.groups() if g is not None) if u else ""
    unsupported = sorted(
        s.strip().strip('"') for s in ulist.split(",") if s.strip()
    )
    errors = [
        s.strip().strip('"') for s in (e.group(1).split(",") if e else []) if s.strip()
    ][:3]
    return {
        "status": "loaded" if m.group(1) == "true" else "unhealthy",
        "unsupported": unsupported,
        "errors": errors,
    }


def run_survey(test_binary, bundle, java, montoya_jar, legacy_jar, sandbox):
    def env_for(mjar, ljar, bnd):
        return {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": tempfile.mkdtemp(prefix="bapp-home-"),
            "LANG": "C.UTF-8",
            "WEBPROBE_BAPP_JARS": os.path.abspath(bnd),
            "WEBPROBE_BURP_JAR": os.path.abspath(mjar),
            "WEBPROBE_BURP_LEGACY_JAR": os.path.abspath(ljar),
            "WEBPROBE_JAVA": java,
            "WEBPROBE_REQUIRE_JAVA": "1",
        }

    cmd = [
        test_binary,
        SURVEY_TEST,
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]
    env = env_for(montoya_jar, legacy_jar, bundle)
    note = None
    if sandbox:
        bwrap = shutil.which("bwrap")
        usable = False
        if bwrap:
            try:
                probe = subprocess.run(
                    [bwrap, "--dev-bind", "/", "/", "--unshare-net",
                     "--die-with-parent", "/usr/bin/env", "-i", "true"],
                    capture_output=True, timeout=15,
                )
                usable = probe.returncode == 0
                if not usable:
                    note = "bwrap could not create the sandbox; ran with a cleared environment only"
            except Exception as exc:  # bwrap present but unusable
                note = "bwrap probe failed (%s); ran with a cleared environment only" % exc
        else:
            note = "bwrap not installed; ran with a cleared environment only"
        if usable:
            # Stage every input under /tmp first: the sandbox mounts empty
            # tmpfs over /home and /root, and on hosted runners the API jars
            # live in $RUNNER_TEMP under /home (the 2026-12-09 dispatch hid
            # them and every BApp read as a load failure).
            stage = tempfile.mkdtemp(prefix="bapp-stage-")
            copies = {}
            for src in (montoya_jar, legacy_jar, bundle):
                dst = os.path.join(stage, os.path.basename(src))
                shutil.copyfile(src, dst)
                copies[src] = dst
            env = env_for(copies[montoya_jar], copies[legacy_jar], copies[bundle])
            cmd = [
                bwrap,
                "--dev-bind", "/", "/",
                "--tmpfs", "/home",
                "--tmpfs", "/root",
                "--unshare-net",
                "--die-with-parent",
                "/usr/bin/env", "-i",
            ] + ["%s=%s" % kv for kv in env.items()] + cmd
            env = {}  # the sandboxed process gets only what env -i names
    if not sandbox:
        note = "sandbox disabled with --no-sandbox"
    try:
        r = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=SURVEY_TIMEOUT,
        )
        return r.stdout + r.stderr, r.returncode, note
    except subprocess.TimeoutExpired:
        return "survey timed out after %ds" % SURVEY_TIMEOUT, 124, note


def compare(entry, outcome):
    """Return (verdict, detail) for an outcome against the baseline."""
    base = entry.get("baseline") or {}
    want_status = base.get("status", "loaded")
    want_unsupported = set(base.get("unsupported", []))
    if outcome is None:
        return "harness_error", "the survey produced no verdict line"
    got_status = outcome["status"]
    if RANK[got_status] < RANK[want_status]:
        return "regression", "loads as %s, baseline is %s (%s)" % (
            got_status, want_status, outcome.get("detail", "")[:300],
        )
    if got_status == want_status == "load_failed":
        # A load failure for a DIFFERENT reason is drift too (the 2026-12-09
        # dispatch hid the API jars from the sandbox and four BApps read as
        # "ok" while failing for a harness reason).
        sig = base.get("failure_signature")
        if sig and sig.lower() not in outcome.get("detail", "").lower():
            return "regression", "fails differently from the baseline: expected %r in %s" % (
                sig, outcome.get("detail", "")[:200],
            )
        return "ok", "fails as the baseline records (%s)" % (sig or "no signature")
    beyond = sorted(set(outcome.get("unsupported", [])) - want_unsupported)
    if beyond and RANK[got_status] == RANK[want_status]:
        return "regression", "reaches unsupported Montoya calls beyond the baseline: %s" % ", ".join(
            beyond
        )
    if RANK[got_status] > RANK[want_status]:
        return "improved", "loads as %s, baseline is %s" % (got_status, want_status)
    missing = sorted(want_unsupported - set(outcome.get("unsupported", [])))
    if missing:
        return "improved", "no longer reaches: %s" % ", ".join(missing)
    return "ok", "as the baseline records (%s)" % got_status


def check_one(entry, args, store):
    key = entry["key"]
    row = {"key": key, "name": entry["name"]}
    if entry.get("store_missing"):
        # A delisted BApp may have no recorded uuid; match by name.
        back = entry.get("uuid") in store or any(
            f.get("Name") == entry["name"] for f in store.values()
        )
        if not back:
            row.update(verdict="store_missing", detail="not in the store list, as the registry records")
        else:
            row.update(verdict="ok", detail="back in the store list; re-enable the load check")
        return row
    se = store.get(entry["uuid"])
    if se is None:
        row.update(verdict="store_missing", detail="no longer in the store list")
        return row
    os.makedirs(args.bundle_dir, exist_ok=True)
    bundle = os.path.join(args.bundle_dir, "%s-%s.bin" % (key, entry["serial"]))
    url = se.get("DownloadUrl") or (
        "https://portswigger.net/bappstore/bapps/download/%s/%s"
        % (entry["uuid"], entry["serial"])
    )
    if ensure_bundle(url, entry["sha256"], bundle):
        row["url"] = url
    got = sha256_of(bundle)
    if got != entry["sha256"]:
        row.update(
            verdict="store_updated",
            detail="store serves sha256 %s, the pin is %s" % (got, entry["sha256"]),
        )
        return row
    out, rc, note = run_survey(
        args.test_binary, bundle, args.java, args.montoya_jar, args.legacy_jar,
        not args.no_sandbox,
    )
    if note:
        row["sandbox_note"] = note
    outcome = parse_survey_line(out, bundle)
    verdict, detail = compare(entry, outcome)
    if outcome and outcome.get("unsupported"):
        detail = "%s; unsupported calls reached: %s" % (
            detail, ", ".join(outcome["unsupported"]))
    row.update(verdict=verdict, detail=detail)
    if outcome:
        row["outcome"] = outcome
    return row


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--registry", default="qa/bapps/registry.json")
    p.add_argument("--bapp", action="append", help="registry key; repeatable")
    p.add_argument("--all", action="store_true", help="check every entry")
    p.add_argument("--bundle-dir", default=None,
                   help="download cache (default: a temp dir)")
    p.add_argument("--currentlist", default=None,
                   help="use this saved store list instead of fetching it")
    p.add_argument("--test-binary", required=True,
                   help="the engine lib test binary (webprobe_engine_base-*)")
    p.add_argument("--java", default=os.environ.get("WEBPROBE_JAVA", "java"))
    p.add_argument("--montoya-jar", default=os.environ.get("WEBPROBE_BURP_JAR"))
    p.add_argument("--legacy-jar", default=os.environ.get("WEBPROBE_BURP_LEGACY_JAR"))
    p.add_argument("--report", help="write a markdown report here")
    p.add_argument("--no-sandbox", action="store_true")
    args = p.parse_args()

    if not args.bapp and not args.all:
        p.error("name --bapp at least once or pass --all")
    for jar in (args.montoya_jar, args.legacy_jar):
        if not jar or not os.path.exists(jar):
            print("setup error: API jar missing: %s" % jar, file=sys.stderr)
            return 2
    if not os.path.exists(args.test_binary):
        print("setup error: test binary missing: %s" % args.test_binary, file=sys.stderr)
        return 2
    if args.bundle_dir is None:
        args.bundle_dir = tempfile.mkdtemp(prefix="bapp-bundles-")

    registry = load_registry(args.registry)
    if args.bapp:
        wanted = set(args.bapp)
        registry = [e for e in registry if e["key"] in wanted]
        missing = wanted - {e["key"] for e in registry}
        if missing:
            print("setup error: unknown registry keys: %s" % sorted(missing), file=sys.stderr)
            return 2

    store = fetch_currentlist(args.currentlist)
    rows = []
    for entry in registry:
        try:
            rows.append(check_one(entry, args, store))
        except Exception as exc:
            rows.append({"key": entry["key"], "name": entry["name"],
                         "verdict": "harness_error", "detail": "%s" % exc})
        print("%s: %s - %s" % (rows[-1]["name"], rows[-1]["verdict"], rows[-1]["detail"]))

    if args.report:
        lines = ["| BApp | Verdict | Detail |", "|---|---|---|"]
        for r in rows:
            lines.append("| %s | %s | %s |" % (r["name"], r["verdict"], r["detail"]))
        notes = [r["sandbox_note"] for r in rows if r.get("sandbox_note")]
        if notes:
            lines.append("")
            lines.append("Sandbox: " + "; ".join(sorted(set(notes))))
        with open(args.report, "w") as f:
            f.write("\n".join(lines) + "\n")

    bad = {"regression", "store_updated", "harness_error"}
    if any(r["verdict"] in bad for r in rows):
        return 1
    # store_missing only fails the run when the registry did not record it.
    if any(r["verdict"] == "store_missing" and "not in the store list, as the registry records" not in r["detail"] for r in rows):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
