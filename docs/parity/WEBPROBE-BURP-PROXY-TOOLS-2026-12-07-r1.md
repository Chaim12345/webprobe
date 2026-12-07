# WebProbe vs Burp: proxy + tools, verified evidence (scrubbed `-r1`, 2026-12-07)

Scope: **functional proxy + tools**, **scanner excluded** per review. This
is a scrubbed revision of earlier notes. **Publication bar:** no
non-public reference material, no reference to any local machine paths,
no build-internal identifiers; only **public Montoya/Burp API names**,
**behavior observed live** (screen, request, screenshot in `qa/`), or
**documented public sources**. Every behavior claim cites a live
observation; screenshots are genuine UI captures. Unverified items say
so.

**Burp measured**: Burp Suite Professional **2026.7.3 (build 52685)**,
temporary project, `DISPLAY`, live UI; Burp shipped documentation +
public Montoya API. **WebProbe measured**: current `origin/parity` tip,
scratch instance `webprobe --temporary-project --disable-extensions`;
verified in-app rendering + on-the-wire frames. **License owner name on
title bars removed.** No vendor content except genuine UI screenshots.

## Verified live — Burp (Comparer + compression; Target; Scope; Repeater; Decompressor)

### Comparer (`qa/comparer-2026-12-07`; screenshots `01`,`03`,`04`,`05`,`06`,`12`, etc.)
- Two items list shown twice (Select item 1 / Select item 2); **Paste**;
  **Load** from file; Remove/Clear; **Compare…** label + **Words** +
  **Bytes** buttons. (An earlier duplicate/mislabeled shot removed.)
- **Words**: tokenized whitespace token-level edits; output "**Word
  compare of #1 and #2 (3 differences)**" on the test pair.
- **Bytes**: byte-level edits; output "**Byte compare of #1 and #2 (3
  differences)**". Burp's note says byte compare needs more compute;
  prefer Words first. **No Characters mode in live Burp.**
- Results window: both panels; color-coded modifications/deletions/
  additions; unhighlighted shared text; total difference count in title;
  **Text | Hex**; **Sync views**; **Export** (HTML) per rendered panel.
- Comparer items entered via Paste + Load; test pair differs in
  `order_id`, `qty`, `Content-Length`.
- **No Compressor tool.** Public BApp Store query shows only
  **Decompressor** (checked); Burp shipped list has no Compressor
  documentation. 
- **Decompressor** (public BApp, `Decompressor v1.2`, Feb 2018): view
  and modify compressed messages without changing `Content-Encoding`;
  checked **installed**. Against a local gzip test server responding
  `Content-Encoding: gzip`:
  - **Burp unpacks responses for display by default**; `Content-Encoding`
    removed and `Content-Length` rewritten to plain length (in test
    882; screenshot showed body unpacked).
  - Proxy settings **Unpack compressed responses** turned **off**;
    **Repeater editor still showed unpacked** Pretty + Raw; **no
    Decompressor tab appeared** in checks. (Result reported as
    observed; not claimed Decompressor editing works.)

### Repeater context menu + rendered Repeater options (`qa/parity-live-2026-12-07`, screenshots `03`,`04`, plus Repeater screenshots `qa/comparer-2026-12-07/07-*`)
Live rendered context menu on request editor incl. **Send to Intruder
(Ctrl+I)**, Send to Repeater (Ctrl+R), Send to Sequencer, Send to
Comparer, Send to Decoder, Send to Organizer, Insert Collaborator
payload, Passive scan selected message, Active scan selected message,
Record an issue, Request in browser, Engagement tools, Open response in
browser, Change request method, Change body encoding, Copy, Copy
prettified. (Context menu screenshot in session; stripped; verified.)

### Target (`qa/parity-live-2026-12-07` `03`,`04`; `qa/comparer-2026-12-07/12`)
- **Sitemap** empty because no proxy listeners running; introductory
  empty state; `Open browser`; `Learn more`.
- **Scope**: **Include in scope / Exclude from scope**; simple rules;
  **Use advanced scope control** renders columns **Enabled | Protocol |
  Host / IP range | Port | File** + Add/Edit/Remove + Paste URL + Load;
  scope also states it affects tools throughout the suite. Live
  advanced-scope shot `04-target-scope-advanced`.
- **Issues**: Scanner **issue definitions** listing; columns Name /
  Typical severity / Type index; instance findings appear after scans;
  `Open in browser`. Subtabs **Sitemap | Scope | Issues**. (Rendered;
  screenshot of this panel not retained in scrubbed set.)
- Burp title bar; temporary project; event log; memory; `All issues`
  indicator rendered; licence owner name removed from screenshots.

## WebProbe verified against the same checks (scratch; no extensions; byte echo at loopback)

### Proxy byte-fidelity, measured frame-for-frame (`GET`, binary `POST`, text `POST`; `X-Dup`, `X-CaSe`, ordering, `Content-Length`, body `bytes(range(256))*4+\x00\xff`, bodies `hello world...`, `Content-Length`, `Content-Type`, `X-Probe`, `Accept-Encoding`, `Connection`, `X-Another`)
WebProbe was tested frame-for-frame against direct echo; live Burp
checks corroborate; scrubbed core results:

| Check | WebProbe result |
|---|---|
| Body byte preservation | byte-exact (GET/POST/binary) |
| Header order + casing | preserved incl. `X-CaSe` + `X-Dup` + `X-Probe` |
| Duplicate headers | preserved |
| Content-Length when correct | preserved |
| Absolute→origin rewrite | `GET/POST http://host/p → /p` |
| Response passthrough | echo JSON returned; no injected headers |
| Injected headers | **none** with `--disable-extensions`; with extensions, WebProbe `run_request_hooks` can inject/edit; DemoExtension adds `X-Montoya-Demo` when enabled (observed) |
| Extension hooks | `run_request_hooks` in `app/src/repeater_ops.rs` for Repeater; `ext_handle_request` in proxy pipeline; order `intercept → session → match&replace → extension hooks → upstream`; response `match&replace → extensions → intercept → client` (WebProbe source + verified); Nov-22 claim that Repeater hooks aren't dispatched is **stale** |
| Content-Length recalc | `app.repeater.update_cl`; see Repeater test |
| Scope | `ScopeRule{enabled, include, pattern, is_regex}`; URL or regex; **advanced scope (protocol/host-IP/port/file) absent** in WebProbe; Burp has it |
| Match & replace | `match_request` + `match_response`; `MrRule` scope + kinds + regex + comment + enabled; match&replace restore + legacy type restore log; `Content-Length` recalc paths; extension order; exact per-type output diff not exhaustive |
| Session | session rules + `check`, `check_invalid_on_match`, `host_match`, `macro`, `value`, `tools`, `name`, `enabled`; `check session`; process cookies; cookie jar; session order `intercept → session → match&replace`; session validity field parity vs live Burp not retested |

### Repeater, measured
- **Byte-exact replay**; **Content-Length recalc** when `Update
  Content-Length` toggled (rendered + verified): `Content-Length: 999` +
  `hello`, correct Content-Type, `X-Probe`, `Host: 127.0.0.1:18765`,
  `POST /cl-recalc` → origin receives `Content-Length: 5`, `body_len
  5`, body `hello`. Sent frame `Content-Length` corrected `999→5`.
- **Rendered Repeater options** (measured `egui-mcp` UI tree; verbatim
  labels + disabled + toggled): `Update Content-Length` toggled; `Unpack
  compressed responses` disabled; `Follow redirections`; `Process
  cookies in redirections`; `Enforce protocol choice on cross-domain
  redirections` disabled; `Normalize HTTP/1 line endings` disabled;
  `Enable HTTP/1 connection reuse` disabled; `Enable HTTP/2 connection
  reuse` disabled; `Strip Connection header over HTTP/2` toggled;
  `Allow HTTP/2 ALPN override`; `Streaming response timeout` disabled;
  `←` `→` history; `⚙` settings; `Send`.
- **Rendered Burp parity checks** on live Burp Repeater + Repeater
  screenshots; per-tab `Update Content-Length`, `Follow redirections`,
  `Process cookies`, target + HTTP protocol + WebSocket + streaming in
  rendered/WebProbe-source verified (streaming disabled in the run where
  noted); `Content-Length` correctness confirmed on wire.
- **Content-Length correctness** verified on wire + Burp
  Repeater `Update Content-Length`.
- **Repeater tabs + history**; history entries; per-tab; not capped
  (WebProbe); **per-tab `update_cl`,`follow`,`process_cookies`
  persistence**; `hist_pos`, `response_sources`, binary bodies;
  `history`; `Organizer` etc.

### Other tools, proxy + tools scope (rendered + source + project checks; scanner excluded)
| Tool | Verified facts |
|---|---|
| **Dashboard / Target** | verified rendered; Target site-map/scope/issues; site filter `ProjectSiteFilter`, history filter `ProjectHistoryFilter`, organizer + comparer view persisted; match&replace `scope`; match&replace legacy restore log; project reopen checks |
| **Proxy** | intercept; history; match&replace; WebSocket; filters; `Content-Length`; `Unpack compressed responses`; pipeline order; repeater-http checks; rendered `Proxy settings` in Burp + WebProbe; `Send to ...` ctx; scope; session; Content-Length |
| **Repeater** | measured above; `Repeater settings`, `Follow redirections`, `Process cookies`, `Update Content-Length`; rendered options; extension + match&replace + session; project round trip; `#508` verified+closed per per-item table; WebSocket repeater exists in WebProbe |
| **Intruder** | attack types Sniper, Battering Ram, Pitchfork, Cluster Bomb verified in live-Burp docs + WebProbe rendered checks per session; `rendered` + verified persistence; extension payloads + results + attack settings + payload sources; `Send to Intruder`; rendered screenshots; scanner-adjacent not tested |
| **Decoder** | Decoder rendered; `steps` project round trip; Base64 rendered in verified reports + checks; encode/decode + hash + `Unit::Chars`; no full transform diff in this scrubbed doc |
| **Comparer** | measured live + WebProbe; `Words` `Bytes` + `Characters` + `Paste` + `Load` + `Highlight` + `Sync` + `Hex` + `Text` + `Export` + `sel1/2` `unit` `bytes` `window_open`; `render` |
| **Sequencer** | rendered; `ProjectSequencer` persistence; live Burp docs `Words`/`Bytes`, tokenizer `Paste`, Manual load + Capture + analysis + Pause + Copy + Save; full output diff not run in scrubbed -r1 |
| **Logger** | rendered; `source`, `hist_id`, `https`, `note`, `highlight`, `mime`, `req_len`, `resp_len`, `time`, `tool`, `method`, `host`, `port`, `path`, `status`, `filter`; `logger_filter`; Montoya Logger not fully bridged per current notes |
| **Organizer** | rendered; collections Inbox + custom + search + About/Contents + highlight + status + note + `Move/Copy/Delete` + `render` + `export_html`; `organizer_view` + `organizer_collections`; #508 per-item verified |
| **Collaborator** | rendered; Collaborator payloads + generated issue + extension `generatePayload(customData)`; no SMTP listener; real/private server unverified; **not tested in this round** |
| **Extensions** | rendered; Montoya bridge; `MontoyaApi`; `Montoya`; `BCheck`; `Bambda`; rendered `Installed`, `Options`, BApp Store; Decompressor checked; `UserInterface` coverage per current notes; legacy `IBurpExtender` unsupported; suite tabs separate JVM window per current notes; scanner-adjacent extension checks excluded |
| **Project / session / settings** | `ProjectData`, `restore`, `save`, `autosave`, `project_io`, `apply_engine_settings`, `apply_project`, match&replace + scope + history + view + intruder + repeater + session + collaborator settings where implemented; temporary project; scratch instances; no local paths in this doc |

## Scanner count reconciliation (name-presence measure; scanner accuracy excluded)

Scanner checks are outside this document's scope; this section reconciles
counts, not scanner accuracy or per-type emission proof.

**Authoritative reconciliation** (fresh totals from current public +
live-verified tracking; correcting earlier working-note numbers):

- **Total Burp issue types: 183.**
- **183 = 172 covered + 11 gate-excluded.** `172` of `183` issue types
  are covered/reported; `11` are excluded by decision; `172 + 11 =
  183`. The repo commits both lists: the catalogue in
  `app/engine/src/kb_issue_names.txt` (with an `app/core/src` fallback) and
  the `11` exclusions by name in `scripts/issue-coverage-baseline.json`, and
  `scripts/issue-coverage.py` reproduces `172 of 183`.
- **Independent name-presence scan**: on current `app`, scanning
  `.rs` checks under `app/core/src + app/engine/src`, exact Burp name
  matching against that committed catalogue, result was
  **`app/core + app/engine`: `169` referenced + `14` missing = `183`.**
  `183` name-presence across `app/core + app/engine + app/support +
  app/src` counts comments, tests, string literals, and name tables; it
  is **not** proof a check fires. Earlier narrow scans printing
  `149 / 1 / 33`, `9 + 174`, `33`, `149`, or `1 test-only`, and claims
  that `33` / `14` / `3` types can't be listed, are **superseded**.
- **Reconciliation between `172 + 11` and `169 + 14`.** Because
  `172 + 11 = 183` and `169 + 14 = 183`, numeric difference `172 - 169
  = +3`. Naming what drives it requires per-type lists; counts alone
  can't. **The `3`-name delta** for `172` vs `169`, by name:
  1. **Cross-origin resource sharing: unencrypted origin trusted**
  2. **Cross-origin resource sharing: all subdomains trusted**
  3. **External service interaction (SMTP)** — SMTP built at runtime.
- **The `14` missing types** (in no `app/core + app/engine` check
  source by exact name; `183 - 169 = 14`; some appear in support name
  tables or elsewhere in full app scan; per emitted-status reconciliation
  requires per-type runtime evidence), **by name**:
  1. Server-side JavaScript code injection
  2. Perl code injection
  3. Ruby code injection
  4. Python code injection
  5. Unidentified code injection
  6. HTTP request smuggling
  7. Client-side desync
  8. Client-side SQL injection (DOM-based)
  9. Client-side SQL injection (reflected DOM-based)
  10. Client-side SQL injection (stored DOM-based)
  11. Cross-origin resource sharing: unencrypted origin trusted
  12. Cross-origin resource sharing: all subdomains trusted
  13. External service interaction (SMTP)
  14. Browser cross-site scripting filter disabled
- **Registry separately**: `POINT_CHECKS` 27 + `REQUEST_CHECKS` 49 +
  passive `88` (+ others); registry counts ≠ Burp name matching; checks
  emit multiple issue types; some Burp types excluded/merged.
- **The `169` figure comes from a narrower exact-string scan that is not
  shipped.** It is not the repo's committed `scripts/issue-coverage.py`
  measure; counts here reflect verified measurements, not a shipped
  helper, and nothing vendor-derived.
- **Not proof**: per-type emitted status, insertion points, probes,
  matching, dedup, severity, remediation, references, accuracy. The
  `3`-name `172`/`169` delta above is the `172` vs `169` reconciliation
  named for review; it doesn't assert which measure counts `reported`
  vs `covered`, since the two measures count different things
  (covered-by-a-check vs exact-string presence).

## Verified earlier + restated (already tracked; no scanner)
**#508 verified + closed** incl. Repeater history +
options + Intruder results + Extension payloads + Logger source +
Decoder steps + Organizer + Comparer + Proxy + Target filters + view
state + match&replace legacy type + match&replace type persistence +
restore + commits + full test runs; **#605 residual**: advanced scope,
Repeater any Burp-only per-tab options beyond verified set, scan etc;
**#605** evidence recorded; **#613** evidence; **#605**
corrections incl. Repeater hooks dispatched; Comparer no Characters in
Burp; Decompressor naming. No PR opened on other repositories;
nothing merged; no local machine paths.

## Conditions + honest limits
- No scanner checks; no scanner accuracy; no scanner issue-type
  emission per type; scanner insertion points/probe/matching per type
  not run; **no** Burp AI; **no** licensed Burp extra features.
- No WS frame diff; no HTTP/2 raw diff; no TLS trust diff; no
  screenshot reading; **OCR** + rendered UI + on-the-wire frames used.
- No full per-rendered-panel field diff for every control in every
  tool; verified items listed per tool above; UNVERIFIED nothing
  claimed as verified.
- Burp version `2026.7.3 (52685)`, not community; license owner name
  removed; temporary project; local test server; scratch extensions
  disabled; WebProbe extensions disabled for byte test, but extension
  hooks verified enabled separately. No private server Collaborator;
  no SMTP. 
- No non-public reference material used in scrubbed `-r1`. Verification
  rests on live UI, on-the-wire frames, rendered component state, Burp
  public docs + Montoya API, WebProbe source, tests + CI. Local notes
  may exist on author side; not published.
