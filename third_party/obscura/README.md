# Obscura, WebProbe build

[Obscura](https://github.com/h4ckf0r0day/obscura) (Apache-2.0) is the headless browser behind the
`Obscura` crawl engine (`webprobe-headless scan --crawl-engine obscura`, Settings > Crawl, or a config
file's `crawl_engine`). WebProbe drives it over DevTools behind a confining proxy
(`app/engine/src/crawl_confine.rs`; see `docs/parity/2026-11-24-obscura-evaluation.md`).

This directory is the WebProbe fork, kept as a patch series on a pinned upstream tag:

- `UPSTREAM`: the upstream repository, tag and commit the patches apply to.
- `upstream/`: that upstream source as a git submodule, pinned to the same commit
  (`git submodule update --init third_party/obscura/upstream`). `build.sh` clones from it.
- `patches/`: the changes, applied in order.
- `build.sh`: clones upstream, checks that the tag matches the pinned commit, applies the patches,
  builds `obscura` and `obscura-worker`, and installs them to `~/.local/opt/obscura`.

Upstream Obscura works too. Without the fork's `--ignore-certificate-errors`, HTTPS targets with
self-signed or internal-CA certificates fail; WebProbe passes the flag only when `obscura --help` lists it.

## Patches

`0001-WebProbe-ignore-certificate-errors-and-Network.setBy.patch`
- `--ignore-certificate-errors` (or `OBSCURA_IGNORE_CERT_ERRORS=1`): accept invalid upstream TLS
  certificates on the page loader and the JavaScript `fetch`/XHR client, like Chromium's switch of the
  same name. Strict by default.
- `Network.setBypassServiceWorker` is accepted (Obscura runs no service workers) instead of failing
  as an unknown method.

`0002-WebProbe-postData-and-request-headers-in-Network.req.patch`
- `Network.requestWillBeSent` reports `postData`/`hasPostData` and the page's request headers, for
  JavaScript `fetch`/XHR and for form POST navigations (with their `Content-Type`), as Chromium does.
  Over HTTPS the confining proxy sees only a tunnel, so this is the only way the crawl gets those
  bodies there.

Verified (2026-12-19, on v0.2.9):
- `qa/obscura-eval/cdp-capability-probe.py` reports `postData` for XHR and form POSTs, and
  `setBypassServiceWorker` succeeds.
- A self-signed HTTPS lab is crawled, and its form and `fetch` POSTs are audited with their bodies.
- `cargo test --release -p obscura-cdp -p obscura-browser -p obscura-js`: the failures under full
  parallel load all pass when run alone, except
  `runtime::tests::snapshot_core_methods_have_bytecode_before_first_use`, which fails on unpatched
  v0.2.9 too.

Still open upstream, and covered on WebProbe's side:
- No page socket from `/json/list`: WebProbe attaches a flat session instead.
- Stylesheets bypass `Fetch` interception: the DOM probes stay on Chromium.
- No host confinement switch: the confining proxy refuses every host but the target.

Never build or run with `--stealth`: it fakes the browser fingerprint and blocks trackers, which hides
traffic from the tester.
