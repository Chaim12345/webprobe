#!/usr/bin/env python3
"""Pack the built binaries for users (#1774): a .deb and a .tar.gz on Linux, a
.zip on Windows, a .dmg with WebProbe.app on macOS, each with its SHA-256.
packaging/windows-setup.sh makes the Windows installer from the .zip.

Usage: package.py --bin-dir app/target/dist --out dist [--features LIST] [--tag vX.Y.Z]

The binaries hold everything WebProbe reads at run time, so a package adds only
the install notes and the licences of what is compiled in.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"
PROGRAMS = ["webprobe", "webprobe-headless", "webprobe-mcp"]
HOME = "https://github.com/Chaim12345/webprobe"
LICENCE = re.compile(r"(licen[cs]e|copying|notice|copyright|unlicense|.*ofl\.txt$)", re.I)

# Loaded with dlopen when a window opens, so dpkg-shlibdeps cannot see them.
# webprobe-glenv names the same ones when they are missing.
WINDOW_LIBRARIES = [
    "libx11-6", "libx11-xcb1", "libxcursor1", "libxi6",
    "libxkbcommon0", "libxkbcommon-x11-0", "libgl1", "libegl1",
]


def run(*cmd, **kw):
    # Windows would read it in its own code page.
    return subprocess.run(
        cmd, check=True, stdout=subprocess.PIPE, encoding="utf-8", **kw
    ).stdout


def cargo_metadata(features):
    host = re.search(r"^host: (.+)$", run("rustc", "-vV"), re.M).group(1)
    cmd = ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", host]
    if features:
        cmd += ["--features", features]
    return json.loads(run(*cmd, cwd=APP))


def compiled_in(meta):
    """The packages the desktop crate is built from, without test-only ones."""
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo = [p["id"] for p in meta["packages"] if p["name"] == "webprobe"]
    seen = set()
    while todo:
        here = todo.pop()
        if here in seen:
            continue
        seen.add(here)
        for dep in nodes[here]["deps"]:
            if any(k["kind"] != "dev" for k in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    return sorted((p for p in meta["packages"] if p["id"] in seen),
                  key=lambda p: (p["name"], p["version"]))


def licence_files(top, depth=2):
    """Licence files in `top` and, for bundled C code, a little below it."""
    for path, dirs, files in os.walk(top):
        dirs.sort()
        if len(Path(path).relative_to(top).parts) >= depth:
            dirs.clear()
        for name in sorted(files):
            # Not a source file with such a name.
            if LICENCE.match(name) and re.search(r"(^[^.]*|\.(md|txt|mit|apache.*))$", name, re.I):
                yield Path(path) / name


def licences(meta):
    """Who wrote what is in the binaries, and each licence text once."""
    listed, texts = [], {}

    def add(name, about, top):
        found = []
        for path in licence_files(top):
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            number = texts.setdefault(text, len(texts) + 1)
            found.append(number)
        where = ", ".join(f"[{n}]" for n in sorted(set(found))) or "no licence file in the package"
        listed.append(f"{name}: {about}. {where}")

    for p in compiled_in(meta):
        top = Path(p["manifest_path"]).parent
        if p["source"] or not top.is_relative_to(APP):
            about = p["license"] or "see its licence file"
            by = ", ".join(a.split(" <")[0] for a in p["authors"]) or f"the {p['name']} authors"
            add(f"{p['name']} {p['version']}", f"{about}, by {by}, {p['repository'] or 'crates.io'}", top)
    for data in ["engine/data/retirejs", "engine/data/wordlists", "assets/fonts"]:
        add(data, "data in the binaries", APP / data)
    out = ["WebProbe is built with the following components.", "", *listed]
    for text, number in texts.items():
        out += ["", "=" * 78, f"[{number}]", "", text]
    return "\n".join(out) + "\n"


def checksum(path):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_name(path.name + ".sha256").write_bytes(f"{digest}  {path.name}\n".encode())
    print(f"{digest}  {path.name}  {path.stat().st_size >> 20} MB")


def linux(files, bins, version, out):
    arch = run("dpkg", "--print-architecture").strip()
    name = f"webprobe-{version}-linux-{os.uname().machine}"
    with tarfile.open(out / f"{name}.tar.gz", "w:gz") as tar:
        for path in bins + files:
            def owned_by_root(info, mode=0o755 if path in bins else 0o644):
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                info.mode = mode
                return info
            tar.add(path, f"{name}/{path.name}", filter=owned_by_root)
    checksum(out / f"{name}.tar.gz")

    with tempfile.TemporaryDirectory() as work:
        # dpkg-shlibdeps wants a source package around it.
        control = Path(work, "source/debian/control")
        control.parent.mkdir(parents=True)
        control.write_text("Source: webprobe\n\nPackage: webprobe\nArchitecture: any\n", encoding="utf-8")
        linked = run("dpkg-shlibdeps", "-O", *map(str, bins), cwd=control.parent.parent)
        linked = re.search(r"^shlibs:Depends=(.*)$", linked, re.M).group(1).split(", ")
        names = {d.split()[0] for d in linked}
        depends = linked + [d for d in WINDOW_LIBRARIES if d not in names]

        root = Path(work, "root")
        docs = root / "usr/share/doc/webprobe"
        for path in bins:
            install(path, root / "usr/bin" / path.name, 0o755)
        for path in files:
            install(path, docs / path.name, 0o644)
        desktop = root / "usr/share/applications/webprobe.desktop"
        install(ROOT / "packaging/webprobe.desktop", desktop, 0o644)
        size = sum(p.stat().st_size for p in root.rglob("*") if p.is_file()) >> 10
        debian = root / "DEBIAN/control"
        debian.parent.mkdir()
        debian.write_text(f"""Package: webprobe
Version: {version}
Architecture: {arch}
Maintainer: The WebProbe project <{HOME}>
Installed-Size: {size}
Depends: {", ".join(depends)}
Recommends: ca-certificates, curl
Section: net
Priority: optional
Homepage: {HOME}
Description: web security testing workbench
 Intercepting proxy with HTTPS interception, Repeater, Intruder, a scanner
 and a crawler, as a desktop app and as a command-line program.
""", encoding="utf-8")
        for path in [root, *root.rglob("*")]:
            if path.is_dir():
                path.chmod(0o755)
        deb = out / f"webprobe_{version}_{arch}.deb"
        run("dpkg-deb", "--root-owner-group", "--build", str(root), str(deb))
        checksum(deb)


def install(source, target, mode):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(mode)


def windows(files, bins, version, out):
    name = f"webprobe-{version}-windows-x86_64"
    with zipfile.ZipFile(out / f"{name}.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for path in bins + files:
            z.write(path, f"{name}/{path.name}")
    checksum(out / f"{name}.zip")


def macos(files, bins, version, out):
    name = f"webprobe-{version}-macos"
    with tempfile.TemporaryDirectory() as work:
        top = Path(work, name)
        app = top / "WebProbe.app"
        for path in bins:
            install(path, app / "Contents/MacOS" / path.name, 0o755)
        for path in files:
            install(path, top / path.name, 0o644)
        (app / "Contents/Info.plist").write_bytes(plistlib.dumps({
            "CFBundleName": "WebProbe",
            "CFBundleIdentifier": "io.github.chaim12345.webprobe",
            "CFBundleExecutable": "webprobe",
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": version,
            "CFBundleVersion": version,
            "LSMinimumSystemVersion": "11.0",
            "NSHighResolutionCapable": True,
        }))
        # Apple silicon runs signed code only; this signature names nobody.
        for path in [*(app / "Contents/MacOS").iterdir(), app]:
            run("codesign", "--force", "--sign", "-", str(path))
        (top / "Applications").symlink_to("/Applications")
        image = out / f"{name}.dmg"
        make = ["hdiutil", "create", "-volname", "WebProbe", "-srcfolder", str(top),
                "-fs", "HFS+", "-format", "UDZO", "-ov", str(image)]
        # A virus scanner on the build machine can hold the new volume for a moment.
        for wait in [5, 15, None]:
            try:
                run(*make)
                break
            except subprocess.CalledProcessError:
                if wait is None:
                    raise
                time.sleep(wait)
    checksum(image)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--bin-dir", type=Path, required=True)
    args.add_argument("--out", type=Path, required=True)
    args.add_argument("--features", default="")
    args.add_argument("--tag", default="")
    args = args.parse_args()
    meta = cargo_metadata(args.features)
    version = next(p["version"] for p in meta["packages"] if p["name"] == "webprobe")
    if args.tag and args.tag != f"v{version}":
        sys.exit(f"the tag is {args.tag} and app/Cargo.toml says {version}")
    suffix = ".exe" if sys.platform == "win32" else ""
    bins = [(args.bin_dir / (p + suffix)).resolve() for p in PROGRAMS]
    args.out.mkdir(parents=True, exist_ok=True)
    out = args.out.resolve()
    with tempfile.TemporaryDirectory() as work:
        texts = [Path(work, "README.md"), Path(work, "THIRD-PARTY-LICENSES.txt")]
        shutil.copyfile(ROOT / "packaging/INSTALL.md", texts[0])
        texts[1].write_text(licences(meta), encoding="utf-8")
        pack = {"linux": linux, "win32": windows, "darwin": macos}[sys.platform]
        pack(texts, bins, version, out)


if __name__ == "__main__":
    main()
