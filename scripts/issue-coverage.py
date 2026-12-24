#!/usr/bin/env python3
"""Scanner issue-type coverage gate (roadmap F-08).

Burp's KnowledgeBase has one issue type per name in
app/core/src/kb_issue_names.txt. A type counts as *named by a check* when
its exact name is a string literal in non-test engine code outside the
registries (the name table and the scan-configuration library). That is an
upper bound on "reported": it proves a check can raise the type, not that a
lab run did.

The names that are not covered are listed, each with a status, in
scripts/issue-coverage-baseline.json. The check fails when

- a covered type loses its check (regression), or
- a listed type gains one (run with --update so the list shrinks for good).

Types a check names but a default scan never raises (DORMANT, each with
the decision that switched it off) still count as named; the summary also
says how many types are reachable in a default scan, and --list shows the
dormant ones with their reason.

Usage: python3 scripts/issue-coverage.py [--update] [--list] [--app DIR]
"""
import importlib.util, json, os, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("module_cycles", os.path.join(HERE, "module-cycles.py"))
mc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mc)

REGISTRIES = {os.path.join("scan_library.rs")}
# The shared issue vocabulary (name -> flag table, and name -> CVSS vector for
# the report; pure data): a name match
# there is the type being defined, not a check raising it, so it never
# credits coverage.
VOCABULARY = {os.path.join("support", "issues.rs"), os.path.join("report", "cvss.rs")}
# Types whose name is assembled at run time. Each is covered while every
# listed fragment is still in the named file (non-test code).
DYNAMIC = {
    # Not scanner checks: the type every issue from that source is filed under.
    "BCheck generated issue": [("scan/bcheck_checks.rs", 'issue_type_id("BCheck generated issue")')],
    "Extension generated issue": [("ext_host.rs", 'issue_type_id("Extension generated issue")')],
    # Raised by hand from the editors' "Record an issue" menu (burp.Zp_6 / Zcxr.ZD).
    "Manually generated issue": [
        ("scan/issue_types.rs", 'pub const MANUAL_ISSUE_TYPE: &str = "Manually generated issue";'),
        ("scan/issue_types.rs", "type_id: issue_type_id(MANUAL_ISSUE_TYPE)"),
    ],
    "External service interaction (HTTP)": [
        ("collab/oob.rs", 'format!("External service interaction ({kind})")'),
        ("collab/collaborator.rs", 'Self::Http => "HTTP"'),
    ],
    "External service interaction (SMTP)": [
        ("collab/oob.rs", 'format!("External service interaction ({kind})")'),
        ("collab/collaborator.rs", 'Self::Smtp => "SMTP"'),
    ],
}
STATUSES = ("todo", "decision", "excluded")
# Types a check names but a default scan never raises: the code path is
# switched off by a recorded decision. They count as named, and the summary
# also reports how many are reachable without them.
DORMANT = [
    (lambda n: n.endswith("(stored DOM-based)"),
     "stored DOM variants are opt-in, off by default (scan config stored_dom / --stored-dom; docs/decisions/OWNER-DECISIONS-2026-12-11.md, #1301)"),
]


def dormant_reason(name):
    return next((why for test, why in DORMANT if test(name)), None)


def measure(app):
    core = os.path.join(app, "core", "src")
    names = os.path.join(app, "engine", "src", "kb_issue_names.txt")
    if not os.path.exists(names):
        names = os.path.join(core, "kb_issue_names.txt")
    with open(names, encoding="utf-8") as fh:
        names = [line.strip() for line in fh if line.strip()]
    texts = {}
    # Phase 1 crate split: checks may live in any workspace crate, not only
    # webprobe-core. Walk every app/*/src; non-core paths are prefixed with
    # the crate dir so they never collide with a core file of the same name.
    roots = [(core, "")]
    roots += sorted(
        (os.path.join(app, d, "src"), d + "/")
        for d in os.listdir(app)
        if d != "core" and os.path.isdir(os.path.join(app, d, "src"))
    )
    for root, prefix in roots:
        for dirpath, _, files in os.walk(root):
            for f in sorted(files):
                path = os.path.join(dirpath, f)
                rel = os.path.relpath(path, root)
                if f.endswith(".rs") and not mc.is_test_file(f) and rel not in REGISTRIES:
                    key = prefix + rel
                    if key in VOCABULARY:
                        continue
                    with open(path, encoding="utf-8") as fh:
                        texts[key] = mc.strip_tests(fh.read())
    blob = "\n".join(texts.values())

    def covered(name):
        if '"' + name.replace('"', '\\"') + '"' in blob:
            return True
        parts = DYNAMIC.get(name)
        return bool(parts) and all(fragment in texts.get(rel, "") for rel, fragment in parts)

    missing = [n for n in names if not covered(n)]
    return names, missing


def main(argv):
    def opt(flag, default):
        return argv[argv.index(flag) + 1] if flag in argv else default
    app = opt("--app", os.path.join(HERE, "..", "app"))
    baseline = opt("--baseline", os.path.join(HERE, "issue-coverage-baseline.json"))
    names, missing = measure(app)
    if not names:
        sys.exit("issue-coverage: kb_issue_names.txt is empty")
    old = {}
    if os.path.exists(baseline):
        with open(baseline, encoding="utf-8") as fh:
            old = json.load(fh).get("not_covered", {})
    if "--update" in argv:
        data = {"total": len(names), "covered": len(names) - len(missing),
                "not_covered": {n: old.get(n, {"status": "todo", "note": ""}) for n in missing}}
        with open(baseline, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True); fh.write("\n")
        print(f"issue-coverage: baseline written, {data['covered']} of {data['total']} types named by a check")
        return 0
    dormant = [n for n in names if n not in missing and dormant_reason(n)]
    if "--list" in argv:
        for n in missing:
            print(f"{old.get(n, {}).get('status', 'unlisted'):9} {n}")
        for n in dormant:
            print(f"{'dormant':9} {n}: {dormant_reason(n)}")
    regressed = sorted(set(missing) - set(old))
    gained = sorted(set(old) - set(missing))
    bad_status = sorted(n for n, v in old.items() if v.get("status") not in STATUSES)
    for n in regressed:
        print(f"REGRESSED  {n}: no check names this type any more")
    for n in gained:
        print(f"GAINED     {n}: now named by a check")
    for n in bad_status:
        print(f"BAD STATUS {n}: status must be one of {', '.join(STATUSES)}")
    covered = len(names) - len(missing)
    if regressed or bad_status:
        print("issue-coverage: FAILED.")
        return 1
    if gained:
        print("issue-coverage: FAILED. Coverage improved; run `python3 scripts/issue-coverage.py --update` and commit the baseline.")
        return 1
    by = {s: sum(1 for v in old.values() if v.get("status") == s) for s in STATUSES}
    print(f"issue-coverage: ok, {covered} of {len(names)} Burp issue types named by a check, "
          f"{covered - len(dormant)} reachable in a default scan ({len(dormant)} dormant); "
          f"not covered: {by['todo']} todo, {by['decision']} awaiting a decision, {by['excluded']} excluded")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
