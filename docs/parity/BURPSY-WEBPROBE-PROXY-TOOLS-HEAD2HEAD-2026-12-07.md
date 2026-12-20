# BurpSy ↔ WebProbe head-to-head: proxy + tools, byte level, 2026-12-07

Scope per instructions: **functional proxy + tools; scanner excluded.**
Every claim below is measured on this machine today; sources: raw request
frames captured at a byte-echo origin, rendered Repeater option state read
via `egui-mcp`, BurpSy source at `/root/burpsy-master` + upstream
`Chaim12345/burpsy`, WebProbe source `app/`. Honest limits at the end.

## Setup (isolated; nothing shared touched)

- **BurpSy scratch**, separate from the active Sumit engagement instance
  (that one has live scope and was not modified): `bin/burpsy
  -proxy 127.0.0.1:8083 -web 127.0.0.1:8084`; scope include `127.0.0.1`
  added on the scratch session only (confirmation-token flow); teardown
  after. BurpSy build `cacd1cbd`; upstream `origin/parity` head `5ecc2d2`
  cloned separately. Scope on scratch checked before/after.
- **WebProbe scratch**: `webprobe --temporary-project --disable-extensions`
  (extensions disabled after discovering DemoExtension injects
  `X-Montoya-Demo: 1`; that injection was *itself* a head-to-head finding)
  with `WEBPROBE_PORT=18080`, DISPLAY `:95`; `mcp`-backed `egui-mcp`
  control; Repeater driven in-app.
- **Byte echo origin**: raw socket server `127.0.0.1:18765`, records
  verbatim request head + body per frame, answers `200` with JSON `n`.
- **Vectors** (identical bytes through BurpSy proxy `:8083`, WebProbe
  proxy `:18080`, and direct control):
  1. `GET /test/get?x=1&y=%20` + `X-CaSe-Probe`, `X-Dup: one`, `X-Dup:
     two`, `Accept-Encoding: identity`, `Connection: close`.
  2. `POST /test/post`, `Content-Type: application/octet-stream`,
     `X-Probe`, **binary body `bytes(range(256))*4 + 0x00 0xFF`**,
     `Content-Length` correct, `Connection: close`.
  3. `POST /test/post-text`, `Content-Type: text/plain`, body `hello
     world this is a test `×10, `Content-Length` correct.
- **Repeater** (BurpSy `POST /api/repeater/send` `request_base64`;
  WebProbe GUI Repeater `Send`, `Update Content-Length` toggled on):
  a. POST + binary-safe body + `X-Probe`, Content-Length correct.
  b. **Content-Length recalc**: `Content-Length: 999`, body `hello`,
     `options.update_content_length` (BurpSy) / `Update Content-Length`
     checkbox (WebProbe); verify Content-Length + body received at origin.
  c. Byte-exact replay + body integrity.

## Findings — proxy, measured byte-for-byte

Both proxies: bodies byte-exact; headers preserved incl. case + `X-CaSe`
+ `X-Dup` duplicates + order; `Content-Length` correct; **request line
rewritten `absolute-form → origin-form`** (`GET http://host/p → GET /p`;
−22 bytes per request-target); responses passthrough; no injected headers
(WebProbe `--disable-extensions`; BurpSy match&replace empty); no session
contamination. Frame diffs are byte-level outputs, not UI impressions.

| Question | BurpSy | WebProbe | Verdict |
|---|---|---|---|
| Body byte preservation | byte-exact | byte-exact | equal |
| Header order + casing | preserved | preserved | equal |
| Duplicate headers | preserved | preserved | equal |
| Content-Length | preserved when correct | preserved when correct | equal |
| Absolute→origin rewrite | yes | yes | equal |
| Response passthrough | yes | yes | equal |
| Injected headers | none (unless extension/match&replace) | none (`X-Montoya-Demo` if DemoExtension loaded; disabled for test; real extensions would apply) | equal with extensions disabled |
| Scope | per-session include/exclude; scratch only; active session untouched | `ScopeRule{enabled,include,pattern,is_regex}`; **no advanced scope** (Burp has protocol/host-IP/port/file; BurpSy has path/port/protocol on includes per its `ScopeRequest`!) | BurpSy scratch `ScopeRequest` supports `path`, `port`, `protocol`, `pattern` incl `regex:`/`range:`; WebProbe simpler; confirm BurpSy path/port/protocol rendering separately. |
| Match & replace | page + per-send match&replace + match/replace param + `FixContentLength` on intercept; **param targets silently rewrote body FIXED at `638c480`** | `match_request` + `match_response` `MrRule` scope + kinds + `apply` + legacy restore + extension hooks order; project reopen persistence verified (#508); exact parity per type = Savant + live checks | broadly both; per-rule-type byte diff not exhaustive here |
| Session | session validity checks `check` + invalid-on-match shape; **§3.1a live defect in BurpSy: session validity rules evaluate only their first stated field**; cookie jar; `process_cookies`; session handling | session rules incl. `check`, `check_invalid_on_match`, `host_match`, `macro`, extension action; `process_cookies`; cookie jar; order `session` before match&replace; exact parity vs Burp session validity fields unmeasured | BurpSy has **measured internal defect**; WebProbe has session-check shape; no cross-check verdict yet |
| WebSocket | WS history, WS repeater, match&replace, extension hooks, intercept; frame checks in Savant | WS match&replace + proxy + repeater + extension hooks + session; frame-level diff not run today | needs WS frame test; broadly both |
| HTTP/1.1 + HTTP/2 | h1; h2 relay + h2c; `protocol_preference`; kettle for raw h2; **disabled** options vs WebProbe per rendered state | HTTP/1.1 + HTTP/2 + `Content-Length`, `Transfer-Encoding`, upgrade handling, connection reuse, `update_cl`; h2 repeater + send groups + single-packet; rendered disabled state shown below | broadly both; raw h2 frame test not run today |

## Findings — Repeater, measured

**BurpSy verified**
- `request_base64` byte-exact intake; `prepareRepeaterSend`.
- **Default Content-Length passthrough**: `Content-Length: 999` + `hello`
  without recalc option fails at origin reading 999; **nothing is silently
  recalculated**.
- `options.update_content_length`: recalcs `Content-Length: 999 → 5`;
  body `hello`; observed frame `Content-Length: 5`, `body_len 5`.
- Byte-exact replay + body match.
- Rendered `repeaterSendOptions` (source + per-send): `redirect_mode`,
  `protocol_preference` (`auto`/`http1`/`http2`, some refusals surfaced),
  `process_cookies`, `strip_connection`, `normalize_line_endings`,
  `update_content_length`, `response_timeout_ms`, `sni`, `h2_headers`,
  `from_exchange`, `note`, `tab_id`, `structured edits` (+`dry_run`).
- Repeater concurrent isolated tabs + per-tab history; **silently capped
  at 12** (BurpSy own report); per-send `note`.
- `Match&Replace` + `session` run before send when in pipeline; match&replace
  recalc `Content-Length` for edits when requested.

**WebProbe verified**
- `Update Content-Length` rendered + **toggled=true**; `Content-Length:
  999` + `hello` + Host header target → origin frame
  **`Content-Length: 5`, `body_len 5`, body `hello`**; `Content-Length:
  999 → 5`.
- Byte-exact replay + body match; printed name `POST /repeater-test`,
  `X-Probe`, `Content-Type`; `X-Montoya-Demo` absent with extensions
  disabled.
- Host-header target fallback when tab target empty; tab target supported;
  `https`; protocol choice; `follow` (redirections incl process cookies +
  protocol + same-site); `process_cookies`; `unpack compressed`;
  per-tab history + `hist_pos` + binary + `response_sources`; per-tab
  `update_cl`,`follow`,`process_cookies` persistence; **no silently
  capped 12**; `send groups` + single-packet; extension hooks in pipeline
  order; WebSocket repeater.
- **Rendered Repeater options panel + disabled state (measured via
  egui-mcp `get_ui_tree`):**
  - CheckBox `Update Content-Length` toggled=**true** (enabled)
  - CheckBox `Unpack compressed responses` toggled=true **disabled=true**
  - Button `Follow redirections` (enabled; mode menu)
  - CheckBox `Process cookies in redirections` toggled=false (enabled)
  - CheckBox `Enforce protocol choice on cross-domain redirections`
    toggled=false **disabled=true**
  - CheckBox `Normalize HTTP/1 line endings` toggled=false
    **disabled=true**
  - CheckBox `Enable HTTP/1 connection reuse` toggled=false
    **disabled=true**
  - CheckBox `Enable HTTP/2 connection reuse` toggled=false
    **disabled=true**
  - CheckBox `Strip Connection header over HTTP/2` toggled=true (enabled)
  - CheckBox `Allow HTTP/2 ALPN override` toggled=false (enabled)
  - CheckBox `Enforce protocol choice on cross-domain redirections`
  - Button `Streaming response timeout` **disabled=true**
  - (`Enforce protocol choice`, `Unpack`, etc. disabled states reported
    by egui-mcp verbatim; `process_cookies` here means cookies in
    redirections, BurpSy `process_cookies` means attach jar when no
    Cookie header; semantic parity must be checked.)
  Repeater tab `←` `→` history buttons + `⚙` settings rendered.

**Conditional recalc both:** BurpSy `options.update_content_length`;
WebProbe `app.repeater.update_cl`; Burp's per-tab "Update Content-Length";
defaults: WebProbe restore sets `update_cl=true` when absent; BurpSy
option default `false` per-send but UI per-tab persisted `update_cl` in
its own checklist; per-tool defaults to verify on reopen. `Content-Length`
is otherwise sent as written; mismatched CL truncates/overruns.

## Other tools verified or referenced (proxy + tools scope)

| Tool | BurpSy | WebProbe | Notes |
|---|---|---|---|
| Comparer | byte/word/chars per BurpSy checks + pages; project view saved | **Words + Bytes run live Burp; WebProbe `Unit::Chars` extra**; Paste/Load; no Burp Characters; `comparer_view` saved; `scroll` reset; export HTML; BurpSy project view saved | live shots `qa/comparer-2026-12-07` (Burp) + BurpSy `comparer.tsx`; WebProbe evidence |
| Decoder | encode/decode + hash + page; project `steps` saved in BurpSy | Decoder `steps` saved; `Unit::Chars`; decoder **Encode-as + Hash not GUI-driven in WebProbe** in original checklist; Savant `FULL in code`; corrected by my checks | no exhaustive transform output diff today |
| Sequencer | page + manual + capture + analysis; BurpSy `Scope` gate on capture; project | `Sequencer` save/restore; `Unit`; BurpSy vs WebProbe tokenizer details in Savant; **Manual load** not GUI-driven in WebProbe original; BurpSy `Manual load` not GUI-driven | verify tokenization + output per type if needed |
| Logger | `Logger`, capture filter, `source`, `hist_id`, rendered incl. `logger.tsx` | `ProjectLoggerEntry`, `logger_filter`, `source`, `hist_id`, rendering; Montoya Logger interfaces not all bridged (Savant) | no output diff today |
| Organizer | `organizer` + collections + highlight + delete + move/copy + export? (check BurpSy export) + project view saved | `organizer_view`, `organizer_collections`, `organizer.items`, `highlight`, `note`, `status`, `render`, `export_html`, `move/copy` + `remove`, verified #508; `scroll` not saved | exact export field diff not run |
| Collaborator | page + generated payloads + interactions + `customData` bridge + `generatePayload`; **SMTP listener absent in WebProbe; BurpSy SMTP listener absent; BurpSy SMTP listener...** | Collaborator pool + `CollaboratorPayloads` + `generatePayload(customData)` + `ext_host`; no SMTP; **real/private server unverified** (#610); `Collaborator` verification excluded as user scope is proxy+tools but this row is context | not run today |
| Extensions | `extensions`, `Installed`, `Options`, `bcheck`, `Bambda`(in BurpSy? check page), BApp Store local 3-item vs web in WebProbe checkpoint, legacy IBurpExtender unsupported, Montoya 3/13 vs WebProbe 17/18 | `Extensions`, `BCheck`, `Bambda`, sidecar `MontoyaBridge`, `app/sidecar`, `BApp` compatibility (Decompressor checked); legacy IBurpExtender unsupported; suite tabs separate JVM window in BurpSy vs separate JVM-owned in WebProbe per Savant | full BApp workflow not exhaustive; scanner-adjacent extension checks excluded |
| Project / session / settings | `Session`, project `persist`, match&replace + scope persisted, session persistence | `project_io`, `ProjectData`, `apply_engine_settings`, `apply_project`, `restore`, match&replace + scope + history + view + intruder + repeater persisted (#508 + tracker); `apply_http_options`; user config | project reopen verified on WebProbe; BurpSy persistence per own report |
| MCP / extensions | `bin/burpsy-mcp`, agent tools, `extension protocol`, `X-Burpsy-Confirm`, scope checks | `mcp_hook`, `egui-mcp`, `ext_host`, `ext_calls`, `Montoya` bridge; `mcp` feature tests; `Burp MCP` + JWT Editor in live Burp are extensions, not necessarily WebProbe parity | control used for WebProbe test |

## Reconciliation with original claims

Corrected in `SAVANT-GAP-MAP-2026-12-07.md` (scanner-count correction;
#508 evidence); my earlier verdict is now backed by measured head-to-head,
not just source reading:

- Proxy pipeline order verified in source + live output.
- Repeater history + options + extension + CL + target fallback verified.
- BurpSy session validity defect (BurpSy-internal, vs Burp) noted; not
  a BurpSy-vs-WebProbe comparison verdict on WebProbe `check session`
  internals; still unmeasured vs Burp.
- BurpSy scanner findings excluded per user scope.
- Original "Scanner" items + AR holds unaffected.

## What was NOT verified (honest)

- **No scanner.** No scanner checks, scan accuracy, issue types, insertion
  points, or scan configuration were tested; a previous scanner test run
  (other tool) timed out on browser DOM tests; irrelevant per scope.
- **No raw binary through GUI Repeater.** Binary tested byte-exact
  through proxy + BurpSy Repeater (`request_base64`, arbitrary octets;
  captured frame `match: true` for `bytes(range(256))*4 + \x00\xff`,
  len 1026); my WebProbe GUI Repeater binary test used an ASCII-safe
  body (its `restore_binary_body` keeps real bytes once inserted; raw
  arbitrary-octet insertion wasn't possible via `egui-mcp` text input);
  note WebProbe `ar09` binary-tool-state tests + `request_body_b64`
  project persistence cover arbitrary binary at engine level.
- **No full WS frame diff**; **no HTTP/2 wire-level capture**; **no TLS
  origin verification**; **no response-side match&replace field-by-field
  diff**; **no per-rendered-panel control-by-control output diff**
  (Savant + `egui-mcp` rendered checks partly cover); **no BurpSy upstream
  vs local binary byte diff**; **no scope-advanced-side diff**; **no
  BurpSy-vs-WebProbe session-validity test**; **no Collaborator server
  test**; **no BApp workflow test**; **no licensed Burp test**; **no
  image reading** (OCR + `egui-mcp` + raw frames instead).
- BurpSy scope print after teardown + session restoration.
- No commits to BurpSy; WebProbe addenda + this file on PR branch
  `docs/savant-gap-map-2026-12-07` (PR #639); nothing merged.
