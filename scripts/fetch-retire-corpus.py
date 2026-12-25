#!/usr/bin/env python3
"""Real library files for the comparison of #2034: what the Retire.js
patterns find in them compiled as byte patterns and as Unicode patterns.

Usage: python3 scripts/fetch-retire-corpus.py SCRATCH_DIR CORPUS_DIR

Takes up to six versions of each package below from the npm registry (`npm
pack`, which runs none of their scripts), and unpacks up to 40 of each one's
JavaScript files into CORPUS_DIR/PACKAGE@VERSION/. Nothing of them is run.
About 9,700 files and 570 MB on 2026-12-25. Then:

    WEBPROBE_RETIRE_CORPUS=CORPUS_DIR cargo test --release -p webprobe-passive-checks \
        --lib retire_corpus -- --ignored --nocapture
"""
import json, os, subprocess, sys, tarfile
tar_dir, out_dir = sys.argv[1], sys.argv[2]
PACKAGES = """jquery jquery-ui jquery-migrate jquery-validation lodash underscore backbone angular moment
handlebars mustache bootstrap vue react react-dom preact knockout dompurify tinymce highlight.js marked
markdown-it axios chart.js d3 three select2 swiper video.js jszip ua-parser-js pdfjs-dist quill svelte
mootools datatables.net alpinejs gsap echarts zrender highcharts plupload protobufjs next es-toolkit
bootstrap-select c3 mathjax dojo yui jplayer easyxdm froala-editor alasql blueimp-file-upload
jquery-mobile scheduler react-is @angular/core ember-source ckeditor4 flowplayer pdfobject swfobject
jquery.terminal tableexport.jquery.plugin jquery-deparam""".split()
PER_PACKAGE, PER_TARBALL, MAX_FILE = 6, 40, 4 << 20
for name in PACKAGES:
    try:
        out = subprocess.run(["npm", "view", name, "versions", "--json"], capture_output=True, text=True, timeout=120).stdout
        versions = json.loads(out)
    except Exception as e:
        print("skip", name, e); continue
    if isinstance(versions, str):
        versions = [versions]
    stable = [v for v in versions if "-" not in v] or versions
    step = max(1, (len(stable) - 1) // (PER_PACKAGE - 1)) if len(stable) > PER_PACKAGE else 1
    picked = stable[::step][:PER_PACKAGE - 1] + [stable[-1]] if len(stable) > PER_PACKAGE else stable
    for version in dict.fromkeys(picked):
        r = subprocess.run(["npm", "pack", f"{name}@{version}", "--pack-destination", tar_dir, "--ignore-scripts", "--silent"],
                           capture_output=True, text=True, timeout=300, cwd=tar_dir)
        tarball = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
        path = os.path.join(tar_dir, tarball)
        if not tarball or not os.path.isfile(path):
            print("no tarball", name, version); continue
        kept = 0
        dest = os.path.join(out_dir, f"{name.replace('/', '__')}@{version}")
        try:
            with tarfile.open(path) as tar:
                members = [m for m in tar.getmembers() if m.isfile() and m.name.endswith(".js") and m.size <= MAX_FILE]
                # Built files first: what a page would load.
                members.sort(key=lambda m: (not any(d in m.name for d in ("/dist/", "/build/", "/umd/", ".min.")), m.name.count("/"), m.name))
                for m in members[:PER_TARBALL]:
                    data = tar.extractfile(m).read()
                    os.makedirs(dest, exist_ok=True)
                    with open(os.path.join(dest, m.name.replace("/", "__")), "wb") as f:
                        f.write(data)
                    kept += 1
        except Exception as e:
            print("bad tarball", name, version, e)
        os.remove(path)
        print(name, version, kept, flush=True)
