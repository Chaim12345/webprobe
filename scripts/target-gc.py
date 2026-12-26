#!/usr/bin/env python3
"""Keep the cargo target directory to what this workspace's usual commands
reuse, and delete the rest.

Why: the shared target directory reached 134 GB (2026-12-20) and 65 GB again
two days later, and the nightly clean-up then wiped it whole, so every build
started cold. What filled it was not the usual builds (about 3.5 GB for the
two desktop binaries) but copies: each ad-hoc profile override
(--config profile...), feature set and cargo sub-command builds every crate
again under a new hash, and nothing removed the old ones. cargo-sweep, which
was meant to, does not understand cargo's current layout
(<profile>/build/<crate>/<hash>/) and deletes nothing.

How: each usual command below is run with a rustc wrapper that refuses to
compile. Cargo then reports every unit it could reuse (fresh) and compiles
nothing. Those unit directories are live. Any other unit directory older
than the grace period goes, as do stale incremental sessions. A command is
given a minute and a half: a build script that cargo decides to run again
(vendored OpenSSL, for one) is not rustc and would otherwise build for
minutes; what cargo reported before the limit still counts.

    scripts/target-gc.py                 # report only
    scripts/target-gc.py --apply         # delete
    scripts/target-gc.py --apply --max-gb 30   # delete only when the directory is larger

Run from anywhere; it works on the workspace it lives in (app/).
"""
import argparse
import fcntl
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "app")

# The commands whose artifacts are worth keeping warm: the desktop and headless
# binaries, the test binaries CI runs, and the lint build.
# One feature set for each kind of build, so the directory holds one copy of
# each: the binaries with `mcp` (what QA drives), tests and lints with every
# feature (what CI's widest job builds). A build with another feature set or
# an ad-hoc profile makes a second copy of every crate, which is what filled
# the directory to 33 GB in a day (2026-12-22).
USUAL = [
    ["build", "--locked", "--bin", "webprobe", "--bin", "webprobe-headless", "--features", "mcp"],
    # `cargo test --no-run` has no --keep-going; `build --tests` builds the same units.
    ["build", "--locked", "--workspace", "--tests", "--all-features"],
    ["clippy", "--locked", "--workspace", "--all-targets", "--all-features"],
    ["build", "--release", "--locked", "--bin", "webprobe", "--features", "mcp"],
]
LIMIT_S = 90
UNIT = re.compile(r"^(.*/build/[^/]+/[0-9a-f]{16})(?:/|$)")


def target_dir():
    out = subprocess.run(["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"],
                         cwd=APP, capture_output=True, text=True)
    if out.returncode == 0:
        return json.loads(out.stdout)["target_directory"]
    env = os.environ.get("CARGO_TARGET_DIR")
    if env:
        return env
    sys.exit("cannot find the target directory: " + out.stderr.strip()[-300:])


def deny_wrapper(tmp):
    """A rustc wrapper that answers cargo's probes and refuses to compile."""
    path = os.path.join(tmp, "no-compile")
    with open(path, "w") as f:
        f.write("#!/bin/sh\n"
                "# Probes (rustc -vV, --print ...) pass; a real compile does not.\n"
                "case \" $* \" in *\" --crate-name \"*) case \" $* \" in *\" --print\"*|*\" -vV \"*) ;; *) exit 1;; esac;; esac\n"
                "exec \"$@\"\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


def live_units(wrapper, app):
    live, notes = set(), []
    # CARGO_BUILD_RUSTC_WRAPPER wins over RUSTC_WRAPPER, so both. WP_USE_SCCACHE
    # tells this machine's /usr/local/bin/cargo wrapper to leave them alone
    # (it clears rustc wrappers otherwise, and the commands then really build).
    env = dict(os.environ, RUSTC_WRAPPER=wrapper, CARGO_BUILD_RUSTC_WRAPPER=wrapper,
               WP_USE_SCCACHE="1", CARGO_TERM_COLOR="never")
    for cmd in USUAL:
        p = subprocess.Popen(["cargo"] + cmd + ["--message-format=json", "--keep-going", "--offline", "-j", "4"],
                             cwd=app, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                             start_new_session=True)
        try:
            stdout, _ = p.communicate(timeout=LIMIT_S)
            cut = ""
        except subprocess.TimeoutExpired:
            # The whole group: cargo, a build script and whatever it started.
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
            stdout, _ = p.communicate()
            cut = " (stopped at %d s)" % LIMIT_S
        fresh = found = 0
        for line in stdout.splitlines():
            if not line.startswith("{"):
                continue
            try:
                m = json.loads(line)
            except ValueError:
                continue
            paths = []
            if m.get("reason") == "compiler-artifact":
                found += 1
                fresh += 1 if m.get("fresh") else 0
                paths = m.get("filenames", [])
            elif m.get("reason") == "build-script-executed":
                paths = [m.get("out_dir", "")]
            for f in paths:
                u = UNIT.match(f)
                if u:
                    live.add(u.group(1))
        notes.append("cargo %s: %d units reusable of %d reported%s" % (" ".join(cmd[:3]), fresh, found, cut))
    return live, notes


def size_of(path):
    total = 0
    for base, _, files in os.walk(path):
        for name in files:
            try:
                st = os.lstat(os.path.join(base, name))
                # A hard-linked file (the uplifted binaries) is counted once per link; near enough.
                total += st.st_blocks * 512
            except OSError:
                pass
    return total


def newest_mtime(path):
    newest = 0.0
    for base, _, files in os.walk(path):
        for name in files:
            try:
                newest = max(newest, os.lstat(os.path.join(base, name)).st_mtime)
            except OSError:
                pass
    return newest


def local_crates():
    """Names (with underscores) of the crates built from a path: the workspace's
    own and its vendored ones. Each checkout gets its own copy of these."""
    out = subprocess.run(["cargo", "metadata", "--format-version", "1", "--offline"],
                         cwd=APP, capture_output=True, text=True)
    if out.returncode != 0:
        return None
    return {p["name"].replace("-", "_") for p in json.loads(out.stdout)["packages"] if p.get("source") is None}


def units(target):
    """Every unit directory: (path, crate name with underscores)."""
    for profile in sorted(os.listdir(target)):
        build = os.path.join(target, profile, "build")
        if not os.path.isdir(build):
            continue
        for crate in os.listdir(build):
            cdir = os.path.join(build, crate)
            if not os.path.isdir(cdir):
                continue
            for h in os.listdir(cdir):
                if re.fullmatch(r"[0-9a-f]{16}", h):
                    yield os.path.join(cdir, h), crate.replace("-", "_")


def sessions(target):
    """Every incremental session directory: (path, crate name, profile)."""
    for profile in sorted(os.listdir(target)):
        inc = os.path.join(target, profile, "incremental")
        if not os.path.isdir(inc):
            continue
        for s in os.listdir(inc):
            yield os.path.join(inc, s), s.rsplit("-", 1)[0], profile


def builds_locked_out(target):
    """Take cargo's own locks of every profile, so that no build runs while
    directories go: one it has just made has no file yet that shows its age.
    None when a build holds one of them. The files are to be kept open."""
    held = []
    for profile in sorted(os.listdir(target)):
        for name in (".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"):
            path = os.path.join(target, profile, name)
            if not os.path.isfile(path):
                continue
            lock = open(path, "r+")
            held.append(lock)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                for lock in held:
                    lock.close()
                return None
    return held


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--apply", action="store_true", help="delete (default: report)")
    ap.add_argument("--max-gb", type=float, default=0, help="do nothing while the directory is smaller")
    ap.add_argument("--grace-hours", type=float, default=2,
                    help="leave units built within this time, for a build that is running (default 2)")
    ap.add_argument("--keep-sessions", type=int, default=2,
                    help="incremental sessions kept for each crate, the newest (default 2)")
    ap.add_argument("--also", action="append", default=[], metavar="APP_DIR",
                    help="another checkout's app directory whose builds are kept too (repeatable)")
    ap.add_argument("--hard", action="store_true",
                    help="the last resort before a wipe: delete every incremental session and every unit "
                         "of the workspace's own crates, whatever their age; third-party units stay")
    args = ap.parse_args()
    target = target_dir()
    gb = 1 << 30
    total = size_of(target)
    print("target directory: %s, %.1f GB" % (target, total / gb))
    if args.max_gb and total < args.max_gb * gb:
        print("under %.0f GB: nothing to do" % args.max_gb)
        return
    now = time.time()
    dead, dead_bytes, kept_recent = [], 0, 0

    def drop(path):
        nonlocal dead_bytes
        dead.append(path)
        dead_bytes += size_of(path)

    if args.hard:
        local = local_crates()
        if not local:
            sys.exit("cannot list the workspace's own crates: nothing is deleted")
        # A quarter of an hour, for a build that is running this minute.
        cutoff = now - 900
        for unit, crate in units(target):
            if crate in local:
                if newest_mtime(unit) > cutoff:
                    kept_recent += 1
                else:
                    drop(unit)
        for sess, _, _ in sessions(target):
            if newest_mtime(sess) > cutoff:
                kept_recent += 1
            else:
                drop(sess)
        print("hard: %d directories of the workspace's own crates and incremental sessions (%.1f GB); "
              "built in the last 15 min, left alone: %d" % (len(dead), dead_bytes / gb, kept_recent))
    else:
        live, notes = set(), []
        with tempfile.TemporaryDirectory() as tmp:
            wrapper = deny_wrapper(tmp)
            for app in [APP] + [os.path.abspath(a) for a in args.also]:
                if not os.path.isfile(os.path.join(app, "Cargo.toml")):
                    notes.append("%s: no Cargo.toml, skipped" % app)
                    continue
                found, more = live_units(wrapper, app)
                live |= found
                notes += ["%s: %s" % (os.path.basename(os.path.dirname(app)) or app, n) for n in more]
        for n in notes:
            print("  " + n)
        if not live:
            sys.exit("no reusable unit was reported (is the workspace built?): nothing is deleted")
        cutoff = now - args.grace_hours * 3600
        for unit, _ in units(target):
            if unit in live:
                continue
            if newest_mtime(unit) > cutoff:
                kept_recent += 1
            else:
                drop(unit)
        # Incremental state is only worth its size (about 0.5 GB a session for
        # the engine) in the checkout being edited: the newest few per crate.
        by_crate = {}
        for sess, crate, profile in sessions(target):
            by_crate.setdefault((profile, crate), []).append((newest_mtime(sess), sess))
        old_sessions = 0
        for group in by_crate.values():
            group.sort(reverse=True)
            for mtime, sess in group[max(args.keep_sessions, 0):]:
                if mtime > cutoff:
                    kept_recent += 1
                else:
                    old_sessions += 1
                    drop(sess)
        print("live units: %d; not reusable and older than %.0f h: %d units and %d incremental sessions "
              "(%.1f GB); newer, left alone: %d"
              % (len(live), args.grace_hours, len(dead) - old_sessions, old_sessions, dead_bytes / gb, kept_recent))
    if not args.apply:
        print("report only; --apply deletes")
        return
    locks = builds_locked_out(target)
    if locks is None:
        print("a build is running: nothing is deleted this time")
        return
    for d in dead:
        shutil.rmtree(d, ignore_errors=True)
    print("deleted %d directories, %.1f GB; the directory is now %.1f GB"
          % (len(dead), dead_bytes / gb, size_of(target) / gb))


if __name__ == "__main__":
    main()
