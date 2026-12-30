#!/usr/bin/env python3
"""Architecture ratchet (ADR 0002, phase 1).

Crate roots are derived by construction: the [workspace] members of
app/Cargo.toml (the authoritative list at this head) plus the root package.
Every crate root is analyzed; a crate root without src/ or a missing measured
file is a HARD ERROR (exit 2), so a moved or renamed crate can never read as
"no cycles" or "zero fields" again (issue #554).

Compares module cycles (per crate, tagged crate:module) and structural counts
with scripts/arch-baseline.json. A number may only go down:

- worse than the baseline: the check fails;
- better than the baseline: the check also fails, and asks for
  `python3 scripts/arch-gate.py --update`, so the gain is locked in.

Usage: python3 scripts/arch-gate.py [--update] [--app DIR] [--baseline FILE]
"""
import importlib.util, json, os, re, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("module_cycles", os.path.join(HERE, "module-cycles.py"))
mc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mc)


def die(msg):
    """Hard error (exit 2): the gate cannot measure, so it must never be
    read as a pass or as a ratchet failure (exit 1)."""
    print(msg, file=sys.stderr)
    sys.exit(2)


def workspace_members(app):
    """[workspace] members of app/Cargo.toml, by construction. Hard error
    when the section or the list is missing: the gate must never fall back
    to a guessed layout."""
    manifest = os.path.join(app, "Cargo.toml")
    if not os.path.exists(manifest):
        die(f"arch-gate: no workspace manifest at {manifest}")
    text = open(manifest, encoding="utf-8").read()
    m = re.search(r"(?ms)^\[workspace\]\s*(.*?)(?=^\[|\Z)", text)
    if not m:
        die(f"arch-gate: {manifest} has no [workspace] section")
    lst = re.search(r"members\s*=\s*\[(.*?)\]", m.group(1), re.S)
    if not lst:
        die(f"arch-gate: {manifest} [workspace] has no members list")
    members = re.findall(r'"([^"]+)"', lst.group(1))
    if not members:
        die(f"arch-gate: {manifest} [workspace] members list is empty")
    return members


def package_name(app):
    m = re.search(r'(?ms)^\[package\]\s*(.*?)(?=^\[|\Z)',
                  open(os.path.join(app, "Cargo.toml"), encoding="utf-8").read())
    if m:
        n = re.search(r'^name\s*=\s*"([^"]+)"', m.group(1), re.M)
        if n:
            return n.group(1)
    return "app"


def crate_roots(app):
    """{crate name: src dir} for every workspace member plus the root
    package. A member without a Cargo.toml or src/ is an empty crate root:
    hard error, never silently skipped. A crate dir on disk that is not in
    the members list would hide from every metric: hard error too."""
    members = workspace_members(app)
    unlisted = sorted(
        d for d in os.listdir(app)
        if os.path.exists(os.path.join(app, d, "Cargo.toml")) and d not in members)
    if unlisted:
        die(f"arch-gate: crate dir(s) not in workspace members: {', '.join(unlisted)}")
    roots = {}
    for member in members:
        d = os.path.normpath(os.path.join(app, member))
        src = os.path.join(d, "src")
        if not os.path.isdir(d) or not os.path.exists(os.path.join(d, "Cargo.toml")):
            die(f"arch-gate: workspace member {member!r} has no crate at {d}")
        if not os.path.isdir(src):
            die(f"arch-gate: crate root {member!r} has no src/ under {d}")
        roots[member] = src
    if re.search(r"(?m)^\[package\]", open(os.path.join(app, "Cargo.toml"), encoding="utf-8").read()):
        src = os.path.join(app, "src")
        if not os.path.isdir(src):
            die(f"arch-gate: root package at {app} has no src/")
        roots[package_name(app)] = src
    return roots


def rust_files(root, tests=False):
    for dirpath, dirnames, files in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != "target"]
        for f in sorted(files):
            if f.endswith(".rs") and (tests or not mc.is_test_file(f)):
                yield os.path.join(dirpath, f)


def read(path, tests=False):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    return text if tests else mc.strip_tests(text)


def count(roots, pattern, tests=False):
    rx = re.compile(pattern)
    return sum(len(rx.findall(read(f, tests))) for r in roots for f in rust_files(r, tests))


RAW_CONNECT = re.compile(r"\bconnect(?:_tls)?_target(?:_for)?\s*\(")


def raw_connects(roots):
    """Connections to a target opened past the send path that do not say, in a
    "// scope:" comment at most three lines above, where the drop rule for
    out-of-scope requests is asked or why it is not."""
    total = 0
    for f in (f for r in roots for f in rust_files(r)):
        lines = read(f).split("\n")
        for i, line in enumerate(lines):
            if RAW_CONNECT.search(line.split("//")[0]):
                total += not any("// scope:" in above for above in lines[max(0, i - 3):i + 1])
    return total


LONG = 300
FN_LINE = re.compile(r"^( *)(?:pub(?:\([a-z: ]+\))? )?(?:const )?(?:async )?(?:unsafe )?fn \w")


def long_functions(roots):
    """Functions of more than LONG lines, signature included. rustfmt puts the
    closing brace on a line of its own, as far in as the `fn`."""
    total = 0
    for f in (f for r in roots for f in rust_files(r)):
        lines = read(f).split("\n")
        for i, line in enumerate(lines):
            m = FN_LINE.match(line)
            if not m or line.rstrip().endswith((";", "}")):
                continue
            end = m.group(1) + "}"
            total += next((n for n, l in enumerate(lines[i:], 1) if l == end), 0) > LONG
    return total


def struct_fields(path, name):
    """Named fields of `struct <name> { .. }`; 0 when the struct is gone."""
    if not os.path.exists(path):
        return 0
    text = read(path)
    m = re.search(r"\bstruct\s+" + re.escape(name) + r"\b[^{;]*\{", text)
    if not m:
        return 0
    depth, j, body = 1, m.end(), []
    while j < len(text) and depth:
        ch = text[j]
        depth += ch == "{"
        depth -= ch == "}"
        if depth == 1 and ch != "}" or depth > 1:
            body.append(ch if depth == 1 else " ")
        j += 1
    body = re.sub(r"//[^\n]*", "", "".join(body))
    return len(re.findall(r"(?m)^\s*(?:pub(?:\([a-z:]+\))?\s+)?[a-z_][a-z_0-9]*\s*:", body))


def measured_file(path, what):
    """A file the baseline measures must exist: a moved crate or a renamed
    file is a hard error, never a silent 0 (issue #554)."""
    if not os.path.exists(path):
        die(f"arch-gate: measured file missing: {path} ({what})")
    return path


def test_files_of(crate_dir):
    """A crate's test code: everything under tests/, plus unit-test files in
    src/ (tests.rs / *_tests.rs and files mounted under #[cfg(test)])."""
    out = []
    src = os.path.join(crate_dir, "src")
    gated = mc.cfg_test_mounted(src) if os.path.isdir(src) else set()
    for base, want_all in ((os.path.join(crate_dir, "tests"), True), (src, False)):
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, files in os.walk(base):
            dirnames[:] = [d for d in dirnames if d != "target"]
            for f in sorted(files):
                if not f.endswith(".rs"):
                    continue
                p = os.path.join(dirpath, f)
                if want_all or mc.is_test_file(f) or any(p.startswith(g) for g in gated):
                    out.append(p)
    return out


def test_ca_default_shared(app, roots):
    """Sites where a test could still resolve the real user CA.

    Tests must build `Shared` with `Shared::in_memory()` (or `with_ca_dir`).
    Covers every crate's tests and tests/ dirs. A file that deliberately
    exercises the constructor marks itself `// test-ca-exempt: <reason>`;
    tests/ca_isolation.rs exists for exactly that.
    """
    sites = 0
    for crate_dir in [os.path.join(app, m) for m in workspace_members(app)] + [app]:
        for f in test_files_of(crate_dir):
            if os.path.basename(f) == "ca_isolation.rs":
                continue
            raw = read(f, tests=True)
            if "test-ca-exempt" in raw:
                continue
            sites += len(re.findall(r"\bShared::new\(", re.sub(r"//[^\n]*", "", raw)))
    return sites


def sidecar_java_lines(app):
    """Non-blank lines of app/sidecar/*.java (the bridge, not the stage
    tests); 0 when there is no sidecar."""
    d = os.path.join(app, "sidecar")
    if not os.path.isdir(d):
        return 0
    n = 0
    for name in sorted(os.listdir(d)):
        if name.endswith(".java"):
            with open(os.path.join(d, name), encoding="utf-8") as fh:
                n += sum(1 for line in fh if line.strip())
    return n


# The owners of a history, as files of the session crate's src/: the proxy
# history (DL-5) and the WebSocket history (DL-9).
HISTORY_OWNERS = ("history", "ws_history")


def history_lock_exposed(session):
    """Ways out of a history's owner (ADR 0002, DL-5 and DL-9) by which other
    code could run with the rows' lock held for as long as it likes: a public
    method that hands out the guard or lends the whole list to a closure, or
    the list itself made public. `session` is the session crate's src/."""
    sites = 0
    for name in HISTORY_OWNERS:
        owner = measured_file(os.path.join(session, name + ".rs"), "a history's owner")
        parts = os.path.join(session, name)
        for f in [owner] + (list(rust_files(parts)) if os.path.isdir(parts) else []):
            text = re.sub(r"//[^\n]*", "", read(f))
            sites += len(re.findall(r"\bpub(?:\([^)]*\))?\s+rows\s*:\s*(?:Mutex|RwLock)\b", text))
            for sig in re.findall(r"\bpub\s+fn\s+\w+[^{;]*", text):
                lends = re.search(r"\bFn(?:Once|Mut)?\s*\(\s*&\s*(?:mut\s+)?(?:\[|Vec\s*<)", sig)
                sites += bool("Guard<" in sig or lends)
    return sites


# A copy of every row of a history. `every_row` is the one meant for it; the
# others count on the names the two histories of rows go by.
WHOLE_COPY = (r"\.\s*every_row\s*\("
              r"|\b(?:history|items|store)\s*\.\s*(?:rows|snapshot|proxied_rows|proxied_snapshot)\s*\(\s*\)")


def measure(app):
    roots = crate_roots(app)
    all_src = sorted(roots.values())
    member_src = [roots[m] for m in sorted(workspace_members(app))]
    cycles = []
    for crate, src in sorted(roots.items()):
        modules, found, _ = mc.analyze(src)
        if modules == 0:
            die(f"arch-gate: no Rust modules under {src} (crate {crate!r})")
        cycles.extend(sorted(f"{crate}:{m}" for m in c) for c in found)
    engine = roots.get("engine")
    if engine is None:
        die("arch-gate: no 'engine' crate in the workspace members; "
                 "net::Shared has no measured home (issue #554)")
    session = roots.get("session")
    if session is None:
        die("arch-gate: no 'session' crate in the workspace members; "
                 "the proxy history has no measured home")
    readers = [src for src in all_src if src != session]
    desktop = roots[package_name(app)]
    return {
        "cycles": cycles,
        "metrics": {
            # net::Shared is the object ADR 0002 dissolves into owned subsystems.
            # After the crate split it lives in the engine crate.
            "shared_fields": struct_fields(measured_file(os.path.join(engine, "net", "shared.rs"), "engine Shared"), "Shared"),
            "app_fields": struct_fields(measured_file(os.path.join(desktop, "main.rs"), "desktop App"), "App"),
            "thread_locals": count(all_src, r"\bthread_local!"),
            "thread_spawns": count(all_src, r"\bthread::(?:spawn|Builder)\b"),
            "thread_sleeps": count(all_src, r"\bthread::sleep\b"),
            # #1783: files are moved, replaced and deleted by support's `files`,
            # which tries again when Windows says that one is held. The rest
            # is its own calls and the browser crate, which does without it.
            "direct_file_moves": count(all_src, r"\bfs::(?:rename|remove_file)\b"),
            # #2017: on Windows the desktop app has no console, so a program it
            # starts opens a window of its own. support's `program::command`
            # asks for none. The two here are that function and glenv's restart,
            # which is Unix alone.
            "direct_commands": count(all_src, r"\bCommand::new\("),
            # One level of nested generics is allowed (Result<Vec<T>, String>).
            # "_core" names stay so CI and baseline keys do not move; post-split
            # they cover the member crates, which is what core became.
            "result_string_core": count(member_src, r"Result<(?:[^<>;{}]|<[^<>;{}]*>)*,\s*String>"),
            "console_prints_core": count(member_src, r"\b(?:e?println|dbg)!"),
            "path_mounts_core": count(member_src, r"#\[path\s*="),
            "allow_attributes": count(all_src, r"#!?\[(?:cfg_attr\([^\]]*,\s*)?allow\(", tests=True),
            # F13: no test may build the persisted CA (tests/ca_isolation.rs).
            "test_ca_default_shared": test_ca_default_shared(app, roots),
            # G-7 (#635, Montoya M5): logic moves from the Java sidecar into
            # Rust, so its non-blank lines only go down; a new Java feature
            # (a stub the JVM must hold) raises it with --update, in review.
            "sidecar_java_lines": sidecar_java_lines(app),
            # DL-5, DL-9: readers ask a history for what they need. None of them
            # holds its lock, and only a save or an export copies the list.
            "history_lock_exposed": history_lock_exposed(session),
            "history_whole_copies": count(readers, WHOLE_COPY),
            # DL-6: a view keeps the ids of what it lists. Whole items kept in
            # a field are few and bounded (the Dashboard's 2,000 audit items).
            # docs/SEND-PATH-PLAN.md: a tool names its target and send_to picks
            # the transport; the four older names are for tests.
            "sender_by_scheme": count(all_src, r"(?<!fn )\bsend(?:_tls)?_raw(?:_with)?\s*\("),
            "raw_connects": raw_connects([src for name, src in roots.items() if name != "upstream"]),
            # docs/PROXY-PATH-PLAN.md: the proxy's was 695 lines, and four of its
            # ways out left no trace in history.
            "long_functions": long_functions(all_src),
            "whole_items_in_views": count([desktop], r"(?m)^\s*(?:pub(?:\([a-z:]+\))?\s+)?\w+:\s*[^;=()\n]*\bHistRow\b"),
        },
    }


def compare(base, cur):
    worse, better = [], []
    allowed = [set(c) for c in base["cycles"]]
    for c in cur["cycles"]:
        if not any(set(c) <= a for a in allowed):
            extra = sorted(set(c) - set().union(*allowed)) if allowed else c
            worse.append(f"module cycle grew or is new: {', '.join(c)}" + (f" (new members: {', '.join(extra)})" if extra else ""))
    if not worse and sorted(map(tuple, cur["cycles"])) != sorted(map(tuple, base["cycles"])):
        better.append(f"module cycles shrank: {len(base['cycles'])} cycle(s) of {sum(map(len, base['cycles']))} modules -> {len(cur['cycles'])} of {sum(map(len, cur['cycles']))}")
    for key, now in cur["metrics"].items():
        was = base["metrics"].get(key)
        if was is None:
            better.append(f"{key}: new metric ({now}), not in the baseline")
        elif now > was:
            worse.append(f"{key}: {was} -> {now}")
        elif now < was:
            better.append(f"{key}: {was} -> {now}")
    return worse, better


def main(argv):
    def opt(flag, default):
        return argv[argv.index(flag) + 1] if flag in argv else default
    app = opt("--app", os.path.join(HERE, "..", "app"))
    baseline = opt("--baseline", os.path.join(HERE, "arch-baseline.json"))
    cur = measure(app)
    if "--update" in argv:
        with open(baseline, "w", encoding="utf-8") as fh:
            json.dump(cur, fh, indent=2, sort_keys=True); fh.write("\n")
        print(f"arch-gate: baseline written to {os.path.relpath(baseline)}")
        return 0
    with open(baseline, encoding="utf-8") as fh:
        base = json.load(fh)
    worse, better = compare(base, cur)
    for line in worse:
        print(f"WORSE   {line}")
    for line in better:
        print(f"BETTER  {line}")
    if worse:
        print("arch-gate: FAILED. A structural count went up (ADR 0002: these only go down).")
        return 1
    if better:
        print("arch-gate: FAILED. The tree improved; run `python3 scripts/arch-gate.py --update` and commit the baseline.")
        return 1
    print("arch-gate: ok (" + ", ".join(f"{k}={v}" for k, v in sorted(cur["metrics"].items())) + f", cycles={[len(c) for c in cur['cycles']]})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
