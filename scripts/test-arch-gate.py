#!/usr/bin/env python3
"""Self-test of scripts/module-cycles.py and scripts/arch-gate.py on a
throwaway tree: the gate must derive crate roots from the workspace members,
follow a moved measured file, see a new cycle, a higher count, a lower count,
pick up a newly added crate, and hard-error on an empty tree, a nonexistent
member and a missing measured file. Run: python3 scripts/test-arch-gate.py"""
import importlib.util, json, os, shutil, subprocess, sys, tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mc = load("module_cycles", "module-cycles.py")
failures = []


def check(label, ok):
    print(("ok    " if ok else "FAIL  ") + label)
    if not ok:
        failures.append(label)


MANIFEST = '[package]\nname = "webprobe"\nversion = "0.1.0"\n\n[workspace]\nmembers = [\n    "core",\n    "engine",\n    "session",\n]\n'


def tree(files, manifest=MANIFEST):
    root = tempfile.mkdtemp(prefix="arch-gate-")
    files = dict(files)
    files["Cargo.toml"] = manifest
    for rel, text in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    return root


def gate(app, *args):
    cmd = [sys.executable, os.path.join(HERE, "arch-gate.py"), "--app", app,
           "--baseline", os.path.join(app, "baseline.json"), *args]
    return subprocess.run(cmd, capture_output=True, text=True)


# strip_tests: a brace-less test item must not swallow the item after it.
kept = mc.strip_tests('#[cfg(test)]\n#[path = "x_tests.rs"]\nmod tests;\nuse crate::net::A;\n')
check("brace-less cfg(test) item ends at its semicolon", "crate::net::A" in kept and "mod tests" not in kept)
kept = mc.strip_tests("#[cfg(test)]\nmod tests {\n    use crate::scan::B;\n}\nuse crate::net::A;\n")
check("braced cfg(test) item is dropped whole", "crate::net::A" in kept and "scan::B" not in kept)
kept = mc.strip_tests("struct S {\n    a: u8,\n    #[cfg(test)]\n    t: Vec<u8>,\n    b: u8,\n}\nfn f() {\n    #[cfg(test)]\n    if x { crate::scan::T; } else { crate::scan::U; }\n    crate::net::keep();\n    S { a: 1, #[cfg(test)] t: vec![], b: 2 }\n}\n")
check("gated fields, statements and if/else chains are dropped alone",
      "Vec<u8>" not in kept and "vec![]" not in kept and "scan::" not in kept and all(s in kept for s in ("a: u8", "b: u8", "crate::net::keep()", "b: 2")))
kept = mc.strip_tests("struct S {\n    a: u8,\n    #[cfg(test)]\n    last: u8\n}\nuse crate::net::A;\n")
check("a gated last field stops at the closing brace", "last" not in kept and kept.count("}") == 1 and "crate::net::A" in kept)
kept = mc.strip_tests('#[cfg(test)]\nfn t() { let s = "}"; let c = \'{\'; }\nuse crate::net::A;\n')
check("braces in string and char literals do not end an item", "crate::net::A" in kept and "let s" not in kept)
check("grouped crate import is read", sorted(mc.crate_refs("use crate::{net::Shared, scan::{A, B}, util};")) == ["net", "scan", "util"])

# compound cfg forms: all(test, ...) is test code; any(test, ...) and
# not(test) also gate production code and are never stripped.
kept = mc.strip_tests("#[cfg(all(test, unix))]\nmod tests {\n    use crate::scan::B;\n}\nuse crate::net::A;\n")
check("cfg(all(test, unix)) item is dropped whole", "crate::net::A" in kept and "scan::B" not in kept)
kept = mc.strip_tests("#[cfg(all(test, target_os = \"linux\"))]\nfn t() { std::thread::sleep(d); }\nuse crate::net::A;\n")
check("cfg(all(test, target_os)) item is dropped", "crate::net::A" in kept and "thread::sleep" not in kept)
kept = mc.strip_tests("#[cfg(any(test, unix))]\nfn f() { std::thread::sleep(d); }\nuse crate::net::A;\n")
check("cfg(any(test, unix)) gates production too and stays", "thread::sleep" in kept and "crate::net::A" in kept)
kept = mc.strip_tests("#[cfg(not(test))]\nfn f() { std::thread::sleep(d); }\nuse crate::net::A;\n")
check("cfg(not(test)) is production and stays", "thread::sleep" in kept and "crate::net::A" in kept)
kept = mc.strip_tests("#[cfg(all(not(test), unix))]\nfn f() { std::thread::sleep(d); }\nuse crate::net::A;\n")
check("cfg(all(not(test), unix)) is production and stays", "thread::sleep" in kept)
kept = mc.strip_tests("#[cfg(any(all(test, unix), all(test, windows)))]\nfn t() { std::thread::sleep(d); }\nuse crate::net::A;\n")
check("cfg(any(all(test, ...), all(test, ...))) is dropped", "thread::sleep" not in kept and "crate::net::A" in kept)

# a cfg(all(test, ...))-mounted file is test code even without a test name.
import tempfile as _tf
_mounted = os.path.join(_tf.mkdtemp(prefix="arch-gate-cfg-"), "src")
os.makedirs(os.path.join(_mounted, "net"))
open(os.path.join(_mounted, "mod.rs"), "w").write("#[cfg(all(test, unix))]\nmod helper;\n")
open(os.path.join(_mounted, "helper.rs"), "w").write("use crate::net::A;\n")
check("cfg(all(test, ...))-mounted file is gated", any(p.endswith("helper.rs") for p in mc.cfg_test_mounted(_mounted)))

# The moved-root case: net::Shared lives in the engine crate, not core; the
# gate must follow the workspace members and measure it there.
acyclic = {
    "core/Cargo.toml": '[package]\nname = "webprobe-core"\nversion = "0.1.0"\n',
    "core/src/lib.rs": "pub mod a;\npub mod b;\n",
    "core/src/a.rs": "use crate::b::B;\npub struct A;\n",
    "core/src/b.rs": "pub struct B;\n",
    "engine/Cargo.toml": '[package]\nname = "webprobe-engine"\nversion = "0.1.0"\n',
    "engine/src/lib.rs": "pub mod net;\n",
    "engine/src/net/mod.rs": "pub mod shared;\n",
    "engine/src/net/shared.rs": "pub struct Shared {\n    pub one: u8,\n    two: Vec<u8>,\n}\n",
    "session/Cargo.toml": '[package]\nname = "webprobe-session"\nversion = "0.1.0"\n',
    "session/src/lib.rs": "pub mod history;\npub mod ws_history;\n",
    "session/src/ws_history.rs": "pub struct W {\n    rows: RwLock<Vec<Row>>,\n}\n",
    "session/src/history.rs": "pub struct H {\n    rows: Mutex<Vec<Row>>,\n}\n",
    "src/main.rs": "pub struct App {\n    x: u8,\n}\nfn main() {}\n",
}
app = tree(acyclic)
count, cycles, _ = mc.analyze(os.path.join(app, "core", "src"))
check("acyclic tree has no cycle", count == 3 and cycles == [])
check("baseline is written", gate(app, "--update").returncode == 0)
base = json.load(open(os.path.join(app, "baseline.json")))
check("struct fields are counted at the moved root", base["metrics"]["shared_fields"] == 2 and base["metrics"]["app_fields"] == 1)
check("unchanged tree passes", gate(app).returncode == 0)

check("the test CA metric starts at zero", base["metrics"]["test_ca_default_shared"] == 0)
check("no sidecar counts zero Java lines", base["metrics"]["sidecar_java_lines"] == 0)

ca_test = os.path.join(app, "src", "ui", "tests.rs")
os.makedirs(os.path.dirname(ca_test), exist_ok=True)
with open(ca_test, "w") as fh:
    fh.write("fn t() { let s = net::Shared::new(); }\n")
r = gate(app)
check("a test calling Shared::new() fails",
      r.returncode == 1 and "WORSE   test_ca_default_shared: 0 -> 1" in r.stdout)
with open(ca_test, "w") as fh:
    fh.write("// test-ca-exempt: asserts the constructor\nfn t() { let s = net::Shared::new(); }\n")
check("a documented exemption passes", gate(app).returncode == 0)
os.remove(ca_test)

# DL-5: the history's lock stays with its owner, and whole copies are counted.
history = os.path.join(app, "session/src/history.rs")
owned = open(history).read()
for label, leak in {
    "lends the list to a closure": "impl H {\n    pub fn with_rows<R>(&self, f: impl FnOnce(&[Row]) -> R) -> R { f(&self.rows.lock()) }\n}\n",
    "hands out the guard": "impl H {\n    pub fn lock(&self) -> MutexGuard<'_, Vec<Row>> { self.rows.lock() }\n}\n",
    "makes the list public": "pub struct P {\n    pub rows: Mutex<Vec<Row>>,\n}\n",
}.items():
    with open(history, "w") as fh:
        fh.write(owned + leak)
    r = gate(app)
    check(f"a history that {label} fails",
          r.returncode == 1 and "WORSE   history_lock_exposed: 0 -> 1" in r.stdout)
with open(history, "w") as fh:
    fh.write(owned + "impl H {\n    fn locked(&self) -> MutexGuard<'_, Vec<Row>> { self.rows.lock() }\n    pub fn walk(&self, f: impl FnMut(&Row) -> bool) {}\n}\n")
check("a private guard and a closure over one row pass", gate(app).returncode == 0)
os.makedirs(os.path.join(app, "session/src/history"))
part = os.path.join(app, "session/src/history/walk.rs")
with open(part, "w") as fh:
    fh.write("impl H {\n    pub fn all(&self, f: impl FnOnce(&Vec<Row>)) {}\n}\n")
check("the owner's submodules are measured too", "history_lock_exposed: 0 -> 1" in gate(app).stdout)
shutil.rmtree(os.path.dirname(part))
os.rename(history, history + ".bak")
check("a history that moved is a hard error", gate(app).returncode == 2)
os.rename(history + ".bak", history)
with open(history, "w") as fh:
    fh.write(owned)
# DL-9: the WebSocket history is measured the same way.
sockets = os.path.join(app, "session/src/ws_history.rs")
owned_sockets = open(sockets).read()
with open(sockets, "w") as fh:
    fh.write(owned_sockets + "impl W {\n    pub fn with_rows<R>(&self, f: impl FnOnce(&[Row]) -> R) -> R { f(&self.rows.read()) }\n}\n")
check("a WebSocket history that lends its list fails",
      "WORSE   history_lock_exposed: 0 -> 1" in gate(app).stdout)
with open(sockets, "w") as fh:
    fh.write(owned_sockets + "impl W {\n    pub fn lock(&self) -> RwLockReadGuard<'_, Vec<Row>> { self.rows.read() }\n}\n")
check("a WebSocket history that hands out its guard fails",
      "WORSE   history_lock_exposed: 0 -> 1" in gate(app).stdout)
os.rename(sockets, sockets + ".bak")
check("a WebSocket history that moved is a hard error", gate(app).returncode == 2)
os.rename(sockets + ".bak", sockets)
with open(sockets, "w") as fh:
    fh.write(owned_sockets)
for call in ("shared\n        .history\n        .rows()", "shared.crawl.items.snapshot()", "h.every_row()"):
    with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
        fh.write("pub struct B;\nfn f() { let all = " + call + "; }\n")
    check(f"a whole copy is counted: {' '.join(call.split())}",
          "WORSE   history_whole_copies: 0 -> 1" in gate(app).stdout)
with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\nfn f() { let shown = cache.rows(); let issues = shared.issues.snapshot(); }\n")
check("rows and snapshots of other things are not", gate(app).returncode == 0)

with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\nfn f() { std::fs::rename(a, b); }\n#[cfg(test)]\nmod tests { fn g() { std::fs::remove_file(a); } }\n")
check("a file moved without the helper is counted, a test's is not",
      "WORSE   direct_file_moves: 0 -> 1" in gate(app).stdout)

with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\npub fn send_raw() {}\nfn f() { net::send_tls_raw_with(a); send_to(a); }\n#[cfg(test)]\nmod tests { fn g() { send_raw(a); } }\n")
check("a sender picked by scheme is counted, a definition and a test's are not",
      "WORSE   sender_by_scheme: 0 -> 1" in gate(app).stdout)
with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\nfn f() {\n    // scope: asked by the caller\n    let a = connect_target(b);\n    let c = 1;\n    let d = 2;\n    let e = connect_tls_target_for(b);\n}\n")
check("a connection that does not state its scope check is counted",
      "WORSE   raw_connects: 0 -> 1" in gate(app).stdout)

for lines, counted in ((298, False), (299, True)):
    with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
        fh.write("pub struct B;\nimpl B {\n    pub fn f(&self) {\n" + "        a();\n" * lines + "    }\n}\n#[cfg(test)]\nmod tests {\n    fn g() {\n" + "        a();\n" * 400 + "    }\n}\n")
    check(f"a function of {lines + 2} lines is {'' if counted else 'not '}counted, a test's never",
          ("WORSE   long_functions: 0 -> 1" in gate(app).stdout) == counted)

with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("use crate::{a::A};\npub struct B;\n")
r = gate(app)
check("a new cycle fails", r.returncode == 1 and "module cycle grew or is new: core:a, core:b" in r.stdout)

with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\nfn f() { std::thread::sleep(d); }\n")
r = gate(app)
check("a higher count fails", r.returncode == 1 and "WORSE   thread_sleeps: 0 -> 1" in r.stdout)

check("baseline accepts the new state", gate(app, "--update").returncode == 0)
with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\n")
r = gate(app)
check("a lower count asks for a baseline update", r.returncode == 1 and "BETTER  thread_sleeps: 1 -> 0" in r.stdout and "--update" in r.stdout)
check("baseline is back at the clean state", gate(app, "--update").returncode == 0)

# A crate root added to the workspace members is picked up by construction.
os.makedirs(os.path.join(app, "extra/src"))
with open(os.path.join(app, "extra/Cargo.toml"), "w") as fh:
    fh.write('[package]\nname = "webprobe-extra"\nversion = "0.1.0"\n')
with open(os.path.join(app, "extra/src/lib.rs"), "w") as fh:
    fh.write("pub fn f() { std::thread::sleep(d); }\n")
with open(os.path.join(app, "Cargo.toml"), "w") as fh:
    fh.write(MANIFEST.replace('"engine",', '"engine",\n    "extra",'))
r = gate(app)
check("a new crate dir is picked up", r.returncode == 1 and "WORSE   thread_sleeps: 0 -> 1" in r.stdout)
shutil.rmtree(os.path.join(app, "extra"))

# A member without a crate dir is a hard error, not a silent skip.
with open(os.path.join(app, "Cargo.toml"), "w") as fh:
    fh.write(MANIFEST.replace('"engine",', '"engine",\n    "ghost",'))
r = gate(app)
check("a nonexistent member path is a hard error", r.returncode == 2 and "ghost" in (r.stdout + r.stderr))
with open(os.path.join(app, "Cargo.toml"), "w") as fh:
    fh.write(MANIFEST)

# A missing measured file is a hard error, never a silent 0.
os.rename(os.path.join(app, "engine/src/net/shared.rs"), os.path.join(app, "engine/src/net/shared.rs.bak"))
r = gate(app)
check("a missing measured file is a hard error", r.returncode == 2 and "shared.rs" in (r.stdout + r.stderr))
os.rename(os.path.join(app, "engine/src/net/shared.rs.bak"), os.path.join(app, "engine/src/net/shared.rs"))
check("restored tree passes again", gate(app).returncode == 0)

# A crate dir on disk that is not in the members list must not hide.
os.makedirs(os.path.join(app, "rogue/src"))
open(os.path.join(app, "rogue/Cargo.toml"), "w").write('[package]\nname = "webprobe-rogue"\nversion = "0.1.0"\n')
open(os.path.join(app, "rogue/src/lib.rs"), "w").write("pub fn f() { std::thread::sleep(d); }\n")
r = gate(app)
check("an unlisted crate dir is a hard error", r.returncode == 2 and "rogue" in (r.stdout + r.stderr))
shutil.rmtree(os.path.join(app, "rogue"))
check("tree passes with the rogue crate gone", gate(app).returncode == 0)

# Test code behind cfg(all(test, ...)) does not count as production.
with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\n#[cfg(all(test, unix))]\nmod b_tests {\n    fn t() { std::thread::sleep(d); eprintln!(\"x\"); }\n}\n")
r = gate(app)
check("cfg(all(test, ...)) code stays out of the counts", r.returncode == 0)
with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\n")

# A baselined cycle ratchets by membership, not size: a joining module or a
# swapped member must fail even though the cycle count stays the same.
with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("use crate::a::A;\npub struct B;\n")
check("baseline accepts a first cycle", gate(app, "--update").returncode == 0)
with open(os.path.join(app, "core/src/lib.rs"), "w") as fh:
    fh.write("pub mod a;\npub mod b;\npub mod c;\n")
with open(os.path.join(app, "core/src/c.rs"), "w") as fh:
    fh.write("use crate::a::A;\npub struct C;\n")
with open(os.path.join(app, "core/src/a.rs"), "w") as fh:
    fh.write("use crate::{b::B, c::C};\npub struct A;\n")
r = gate(app)
check("an extra module joining a baselined cycle fails",
      r.returncode == 1 and "module cycle grew or is new" in r.stdout and "core:c" in r.stdout)
with open(os.path.join(app, "core/src/a.rs"), "w") as fh:
    fh.write("use crate::c::C;\npub struct A;\n")
r = gate(app)
check("a swapped cycle member fails",
      r.returncode == 1 and "module cycle grew or is new" in r.stdout and "core:c" in r.stdout)
os.remove(os.path.join(app, "core/src/c.rs"))
with open(os.path.join(app, "core/src/lib.rs"), "w") as fh:
    fh.write("pub mod a;\npub mod b;\n")
with open(os.path.join(app, "core/src/a.rs"), "w") as fh:
    fh.write("use crate::b::B;\npub struct A;\n")
with open(os.path.join(app, "core/src/b.rs"), "w") as fh:
    fh.write("pub struct B;\n")
check("baseline is back at the clean state after the cycle tests", gate(app, "--update").returncode == 0)

mounted = tree({
    "core/src/scan/mod.rs": '#[path = "../checks.rs"]\nmod checks;\npub struct S;\n',
    "core/src/checks.rs": "use crate::scan::S;\n",
})
count, cycles, _ = mc.analyze(os.path.join(mounted, "core", "src"))
check("a #[path]-mounted file belongs to its parent module", count == 1 and cycles == [])

empty = tree({"README": ""})
r = subprocess.run([sys.executable, os.path.join(HERE, "module-cycles.py"), os.path.join(empty, "core", "src")], capture_output=True, text=True)
check("an empty tree is an error, not 'no cycles'", r.returncode == 2)
check("the gate refuses an empty tree", gate(empty).returncode != 0)

print(f"{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
