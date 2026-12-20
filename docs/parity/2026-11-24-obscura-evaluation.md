# Obscura as a Chromium replacement — evaluation (2026-11-24)

**Question:** can [Obscura](https://github.com/h4ckf0r0day/obscura) (Rust headless browser, V8, CDP server,
Apache-2.0) replace the Chromium that WebProbe launches for the browser crawl (`crawl.rs` `browser_crawl`)
and the dynamic DOM probe (`crawl.rs` `dom_analysis_probe`, R-13)?

**Answer:** not today, for these two DevTools-driven paths. It runs the page JavaScript correctly, but over
DevTools it fails three things those paths depend on, one of them a safety guarantee. Chromium stays the only
engine for `browser_crawl` and `dom_analysis_probe`; nothing in the product was switched.

**Scope.** WebProbe already uses Obscura elsewhere, and this document does not change that.
`app/core/src/headless.rs` has a `HeadlessBrowser` trait whose first choice is Obscura (then Lightpanda, then
Chromium) for the JS-aware crawl (`headless::js_crawl`, task P-16, `docs/EVAL-OBSCURA.md`). That path runs
`obscura fetch --dump html` as a one-shot process through the WebProbe proxy with the WebProbe CA in
`SSL_CERT_FILE`, so it needs none of the DevTools features measured here. The results below apply only to the
two paths in `crawl.rs` that drive a browser over DevTools.

## What was tested

- Obscura **v0.2.7** release binary (`obscura-x86_64-linux.tar.gz`, sha256 `11b53d27…baf9cad`),
  `obscura serve --allow-private-network`.
- Baseline: the Chromium WebProbe already uses on this box (147.0.7727.101, `--headless=new`).
- Two loopback lab probes, kept in `qa/obscura-eval/` with their raw results. They issue the same DevTools
  calls WebProbe makes: `Page.enable`, `Network.enable`, `Page.addScriptToEvaluateOnNewDocument`,
  `Page.navigate`, `Runtime.evaluate`, `Network.getResponseBody`, `Network.setBypassServiceWorker`,
  `Network.setBlockedURLs`, `Fetch.enable` + `Fetch.fulfillRequest` / `Fetch.failRequest`.

## Results

| Capability WebProbe needs | Chromium 147 | Obscura 0.2.7 |
| --- | --- | --- |
| Page socket from `/json/list` (WebProbe's connect flow) | works | **fails**: `No page for session`; needs `Target.createTarget` + `attachToTarget` and `sessionId` framing |
| Page JS, `fetch`, XHR, links and forms via `Runtime.evaluate` | works | works |
| Init-script sink hooks (`addScriptToEvaluateOnNewDocument`), `innerHTML` sink capture, `__proto__` pollution | works | works |
| `Network.requestWillBeSent` / `loadingFinished` / `getResponseBody` | works | works (every event delivered twice) |
| POST body on `requestWillBeSent` (`postData`) | present | **absent** — crawled POSTs would lose their bodies |
| `Network.responseReceivedExtraInfo` (raw response head) | emitted | **not emitted** |
| `Fetch` interception of the document | fulfilled | fulfilled |
| `Fetch` interception of sub-resources | all 6 requests paused, **0** reached the server | paused events arrive, but `/s.css` and `/app.js` **still went to the server directly** and the fulfilled script body was ignored |
| `Network.setBypassServiceWorker` | works | **unknown method** |
| `Network.setBlockedURLs` | works | works (off-target script and image were not fetched) |
| Self-signed / untrusted HTTPS target, direct | works with `--ignore-certificate-errors` | **fails** (`invalid peer certificate`), no flag to accept it; a custom CA can be trusted through `SSL_CERT_FILE` |
| Egress with `--proxy` (`fetch` mode) | not measured here | document, stylesheet, script, image, `fetch` and XHR POST all went through the proxy, none direct; the proxy saw the POST body |
| Host confinement (`--host-resolver-rules`) | available | no equivalent |
| Startup on this box | ~0.2 s to DevTools ready | ~instant; 26 MB RSS idle |

## Why this blocks replacement

1. **DOM probe safety.** The DOM probe forwards every same-origin request through the scanner transport and
   fails everything else closed (`DomRoute`, budget `DOM_MAX_REQUESTS_PER_PROBE`). With Obscura, sub-resources
   bypass interception, so the "zero direct egress" property proved by
   `host_probe_unknown_routed_batch_has_zero_direct_egress` and the DOM route tests would not hold.
2. **Untrusted certificates.** Test targets routinely present self-signed or internal-CA certificates.
   Connecting directly, Obscura refuses them and offers no override, so both paths would silently lose
   HTTPS targets. This does not affect the existing `headless.rs` crawl: there Obscura talks to the WebProbe
   proxy and trusts the WebProbe CA, and WebProbe makes the connection to the target.
3. **Fidelity.** DOM-based findings are compared against Burp, whose embedded browser is Chromium. Obscura is
   an independent engine (its README lists long-tail CSS and Web API differences), so sink reachability can
   differ from what a real victim browser does.

The crawl alone is closer (it needs no interception), but it still loses POST bodies, raw response heads and
HTTPS targets with untrusted certificates, and would need a second CDP connection flow.

## What would change the answer

Re-run `qa/obscura-eval/*.py` against a newer Obscura when it has: enforced sub-resource `Fetch`
interception, a certificate-error override, and `postData` on requests. Until then an Obscura backend for
these two paths would be a weaker, separately-maintained path for no user-visible gain: Chromium start-up
measured here is 0.2 s.

Two things were measured that shorten the distance, neither of them built into WebProbe:

- **Proxy routing.** With `--proxy`, all six request classes of a test page went through the proxy and none
  went direct (`proxy-egress-probe.py`, result in `obscura-0.2.7-proxy.json`). A design that points Obscura
  at the WebProbe proxy, as `headless.rs` already does, could therefore take egress control, POST bodies and
  raw response heads from the proxy instead of from DevTools. This was measured in `fetch` mode only, not
  under `serve`.
- **Certificate override.** A 13-line source patch (`obscura-ignore-cert.patch`, against commit `0ecc417`)
  adds `OBSCURA_IGNORE_CERT_ERRORS=1`. Built without the render feature and run under `serve`, navigation
  to the self-signed lab returned no error with the variable set and `invalid peer certificate` without it.
  Using it means maintaining a fork.

Sub-resource `Fetch` interception stays open: script and stylesheet loads call the HTTP client directly at
about 13 places in `obscura-browser/src/page.rs`.

## Limits of this evaluation

One Obscura version, one Linux x86_64 box, loopback labs only. The stealth build and the multi-worker server were not exercised;
proxy mode was exercised for `fetch` only. In `egress-and-tls-probe.py` read `nav_err` for the certificate
result: its `self_signed_https` value can repeat the marker of the page loaded just before. The Chromium self-signed row rests on WebProbe's existing
live-browser tests rather than the second probe, whose Chromium run was cut short.

## 2026-12-18: Obscura 0.2.9 drives the browser crawl

Re-measured with `qa/obscura-eval/cdp-capability-probe.py PORT obscura-0.2.9 browser` (raw result in
`qa/obscura-eval/obscura-0.2.9-browser.json`). Release `obscura-x86_64-linux.tar.gz` v0.2.9, sha256
`c96b3997f6a9993b113d3f680d4c0799583dace51bc6329803b34d9ec9c71b25` (matches the release's `SHA256SUMS`).

| Capability | 0.2.7 | 0.2.9 |
| --- | --- | --- |
| Page through `/json/list` | fails | still fails (`No page for session`); `Target.createTarget` + `attachToTarget` (flat sessions) works |
| Page JS, init-script hooks, Network events | works | works (events still delivered twice) |
| `postData` on `requestWillBeSent` | absent | still absent; request headers are left out too |
| `Fetch` interception of sub-resources | scripts went to the server | document, script, `fetch` and XHR are paused; stylesheets still go to the server |
| `Network.setBypassServiceWorker` | unknown | still unknown |

**What changed in WebProbe.** Setting the crawl engine to Obscura (Settings > Crawl, a config file's
`crawl_engine`, or `webprobe-headless scan --crawl-engine obscura`) now runs the same DevTools browser crawl
as Chromium (`crawl::browser_crawl`), not the one-shot `obscura fetch` link dump:

- `obscura serve --allow-private-network --proxy http://127.0.0.1:<port>`, never `--stealth`.
- The proxy (`engine/src/crawl_confine.rs`) forwards only to the start URL's host and port and refuses
  every other host with 403, standing in for Chromium's `--host-resolver-rules`.
- The proxy records each request it forwards; the crawl takes the headers and POST bodies from there,
  since DevTools leaves them out.
- Commands go to a flat session (`Cdp::attach_new_page`), and repeated events are dropped.

On 31 BurpSy start URLs the Obscura crawl gives the same 63 (path, issue) pairs as Chromium, in the same
95 s (116 crawl requests against Chromium's 125).

**WebProbe build of Obscura (2026-12-19).** `third_party/obscura/` keeps a fork as a patch series on
v0.2.9, with a `build.sh` that installs it to `~/.local/opt/obscura`. It adds `--ignore-certificate-errors`
(WebProbe passes it when `obscura --help` lists it, so self-signed HTTPS targets are crawled), reports
`postData` and request headers in `requestWillBeSent` (so HTTPS form and `fetch` POSTs keep their bodies;
the proxy only sees a tunnel there), and accepts `Network.setBypassServiceWorker`.

**Still Chromium only:** the DOM probes (`dom_analysis_probe`, stored DOM). They depend on fail-closed `Fetch`
routing, and Obscura still lets stylesheets past it. **HTTPS targets:** Obscura reaches them through a
CONNECT tunnel and checks the target's certificate itself. Upstream Obscura refuses a self-signed target;
the WebProbe build accepts it. Obscura is found at `$WEBPROBE_OBSCURA`, `obscura` on `PATH`,
`~/.local/bin/obscura`, or `~/.local/opt/obscura/obscura`.

**Default engine (2026-12-19).** The crawl engine setting's default (`""`, shown as "Automatic") now uses
the WebProbe build of Obscura when it is installed (recognised by its `--ignore-certificate-errors`), and
Chromium when it is not, or when an Obscura crawl fails. "Chromium" is now its own choice, in the settings
list and as `webprobe-headless scan --crawl-engine chromium`; `--crawl-engine auto` selects the default.
On the 31 BurpSy start URLs the automatic default gives the same 63 issues as Chromium, in 94 s.
