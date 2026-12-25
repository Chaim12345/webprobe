# Parity run 2026-12-25 (#1306)

Results: `../parity-scores-2026-12-25.md`. `compare.md` and `compare.json` are `compare.py` on the stopped Burp scan and WebProbe's default run; `misses.md` is `../baseline-2026-12-12/triage.py` on the latter.

## Inputs (first 16 characters of sha256)

| Input | sha256 |
|---|---|
| demo-target binary | 7e29dd82bb683ec1 |
| manifest.json | c91544be5c5efdab |
| urls.json (586 GET seeds) | 71b4b429d3f1b906 |
| webprobe-headless (68e59241) | af9a314d1525432c |
| Burp 2026.11.3 jar | 2284d7337bc0d3f1 |

The target binary was built with local changes, so the hash identifies it, not a commit. The manifest, the seed list, the raw scan results and Burp's issue definitions are not committed.

## Scorer

    python3 -I compare.py --manifest manifest.json --burp burp-issues.json --webprobe wp-report.xml \
      --burp-issue-types issue-definitions.json --stopped --title T --burp-build B --wp-build W

`issue-definitions.json` is the answer of Burp's REST `/v0.1/knowledge_base/issue_definitions`. Without `--stopped` the Burp scan must have succeeded. A missing report is an error. No folded-issue credit.

## Scripts

They run from a work folder `W` (`export W=...`; `start_target.sh` also needs `REPO`, a checkout of this repository; replace `HELPER_JAR` in `user.json` with the path of the jar built from `Helper.java`) with these files in `W/tools`, the target in `W/target` and Burp's files in `W/burp`. They need a network namespace `parity` with loopback up (`ip netns add parity; ip -n parity link set lo up`).

- `full.sh`: the Burp scan. Starts target, relay, Xvfb and Burp inside the namespace, exports both option levels and starts no scan unless Collaborator is off. `trial.sh` is the same for one page. `burp.sh` needs `BURP_JAR` and `PREFS` (the licence preferences file, copied into a private home and removed on exit). `Helper.java` is the small extension that exports options.
- `watch.py`: stops the Burp run on a Collaborator name in any byte sent, low memory, or a process outside the namespace. `nsmem.py` records memory. `hosts_in_trial.py` counts requests and host names.
- `wp_scan.sh`: the WebProbe default run (`scan <seeds> --crawl`, empty data folder). For this run `sample.sh` was called without `bash` and failed at first; the copy here is fixed.

The Burp scan was stopped from its dashboard and closed with its own Exit dialog; `full.sh` does not do that.
