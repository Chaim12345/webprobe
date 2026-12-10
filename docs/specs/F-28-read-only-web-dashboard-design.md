# F-28 design: read-only web dashboard (2026-12-10)

Part of #1319. Research/design only, per the lane assignment: no implementation. F-28's gate is cleared (F-11's REST API landed); it remains a wave-5 bet, so implementation starts only on the owner's go after this design.

## Scope and acceptance

Read-only web dashboard served from the REST API for reviewing results from any device. Acceptance per #1319, as reworded by the owner during review: the dashboard's routes are GET-only and the dashboard adds no mutation endpoints (the shared listener keeps F-11's Burp-parity `POST /v0.1/scan`, which is not a dashboard endpoint); the dashboard lists scans/issues from F-11's API; a mobile viewport renders issue detail. Constraint: bind loopback with token auth by default.

## What F-11's REST API already gives this design

`app/core/src/rest_api.rs` (R-15, Burp-compatible `/v0.1`):

- Listener from `user_options.misc.api` (`burp_config::ApiConfig`): loopback only (127.0.0.1) by default, port 1337, API key required in the path (`/{key}/v0.1/...`); a keyless start is refused when `insecure_mode` is off (rest_api.rs:172), `insecure_mode` on a non-loopback bind is refused (rest_api.rs:197), and the key is never logged or returned. Both refusals verified against the tree.
- Routes today: `POST /v0.1/scan` (start a crawl-and-audit, JSON-only bodies), `GET /v0.1/scan/{task_id}` (status plus issue events), `GET /v0.1/knowledge_base/issue_definitions`.
- Hardening already in place: bounded clients (32) and tasks (256), idle-client isolation, oversized-body rejection without buffering, Host-header loopback checks, cross-origin form-POST resistance via the JSON content-type requirement.
- Data sources the dashboard reads are in place: `shared.tasks` (every scan task, not only API-started ones) and `shared.issues` (`ScanIssue`: id, sev, name, host, path, detail, confidence, ts, type_id, evidence exchanges).

## Design

### Where it lives

On the existing REST API listener, under the keyed path, as GET-only routes. No second port, no second network surface: the dashboard inherits the loopback default, the keyed path, the Host-header checks and the client-slot bounds that F-11 already built and tested.

### Routes

- `GET /{key}/v0.1/dashboard` — the HTML shell. One self-contained document: inline CSS and one small inline script, no external assets, `<meta name="viewport" content="width=device-width, initial-scale=1">`. Headers: `Content-Type: text/html; charset=utf-8`, a tight CSP (`default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-<random>'` with a fresh random nonce generated per response and stamped on the inline script tag, so an escaping slip in attacker-controlled text cannot smuggle an executable script), `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`.
- `GET /{key}/v0.1/dashboard/data` — the JSON snapshot the shell polls: scans from `shared.tasks` and issues from `shared.issues`. Fields verified against the tree: `shared.tasks` is a `Mutex<Vec<ScanTask>>` (app/engine/src/net/shared.rs:33) and `ScanTask` carries id, name, kind, state, done, total, issues_found, errors, created, finished and config_name (app/support/src/tasks.rs:68); the snapshot uses id, name, state label, done/total, issues_found, created and finished. Issues take id, sev, name, host, path, confidence, ts and type_id from `ScanIssue` (app/support/src/issues.rs:32). Capped at 500 issues (see the snapshot rule below).
- `GET /{key}/v0.1/dashboard/issue/{id}` — one issue in full: all `ScanIssue` fields plus its evidence exchanges (request/response), so the detail view works on a phone without the desktop app (owner decision: evidence included, #1319). Each request/response message is truncated at 64 KiB with a truncation marker. Evidence is never passed through `sanitize_issue_html`: that sanitizer emits HTML, which is wrong for raw request/response bytes; evidence travels as plain text and the shell renders it via `textContent` only. Issue text fields (name, host, path, detail) pass through `webprobe_support::util::sanitize_issue_html`, the #980 choke point, per the owner decision, and the shell renders the sanitizer's output as HTML: the sanitizer's contract is an HTML string (its SAFE_TAGS allowlist keeps inert formatting tags without attributes and entity-encodes everything else, so script, handlers, links and frames come out as text), which means `innerHTML` on its output renders the intended formatting and nothing else. The two paths are deliberately different: issue text is HTML after the #980 choke point; evidence is text end to end.

The shell is a small single-page app: it fetches the data JSON, renders the scan list and issue list (severity colors from the DarkTheme palette), and opens an issue into a detail view. Under a mobile viewport the layout is a single column and the detail view is full-width; the issue's request/response evidence renders in horizontally scrollable blocks. Snapshot rule (owner decision, #1319): the data route returns at most 500 issues, ordered severity-then-recency (high, medium, low, info; most recent first within a severity), with a total-count field so the shell renders "showing 500 of N".

### The read-only guarantee

The dashboard contributes GET routes only, and its HTML never references the mutation route. `POST /v0.1/scan` is part of the Burp-compatible API surface F-11 shipped and stays exactly as it is; it is not a dashboard endpoint. A `dashboard_only` config flag (owner decision on #1319: added, default off — defaulting on would break F-11's scan-via-REST out of the box) makes the listener refuse every non-GET method when set. The flag is not a Burp field: Burp config imports leave it at its default, and exports to Burp's shape omit it, so the import/export round trip is unaffected. One behavior change to F-11 falls out of the fail-closed rule and must be called out in the listener's docs and the release notes: on a keyed `all_interfaces` listener today, `POST /v0.1/scan` works; after F-28 it is refused there without TLS (loopback is unchanged).

### Auth and "any device"

The keyed path is the token: bookmarkable on a phone, never logged, same as Burp. The default bind stays loopback, so "from any device" in practice means one of:

- SSH port-forward (`ssh -L 1337:127.0.0.1:1337 <desktop>`) — the documented, supported path, no config change;
- an explicit `listen_mode: all_interfaces` opt-in, which already exists in `ApiConfig` and keeps the key requirement. The docs must warn plainly: the listener is plain HTTP, so with `all_interfaces` the API key (in the URL) and all scan results and request/response evidence cross the LAN in cleartext — anyone on the network can read them and replay the key. This is the same exposure the F-26 review raised. The F-26 rule therefore applies to this listener (owner decision on #1319): a non-loopback bind without TLS fails closed into GET-only, refusing mutation endpoints with a loud log line, regardless of `dashboard_only`; mutation endpoints require TLS when exposed off loopback. Loopback behavior is unchanged. Fail-closed GET-only limits what an on-path reader can do — a replayed key can no longer drive scans — but it changes nothing about confidentiality: the key, the results and the evidence still cross the LAN in cleartext on every request, TLS or no mutation surface. Since F-28 does not build TLS, a non-loopback bind serves GET-only in practice until TLS lands; the SSH tunnel stays the recommendation.

The key travels in the URL, so it lands in browser history on the device; that is Burp's model and is accepted, and it is worth one line in the user-facing docs.

### Rendering safety

Every issue field is attacker-controlled text from scanned targets. Issue text fields pass through `webprobe_support::util::sanitize_issue_html` (#980) per the owner decision and are rendered as the HTML that sanitizer emits (its allowlist keeps only inert formatting tags without attributes; everything else is entity-encoded). Evidence never takes that path and renders via `textContent` only (see the route list). The per-response CSP nonce means even a sanitizer regression cannot yield an executable script, and `style-src 'unsafe-inline'` covers only the shell's own static stylesheet. `Cache-Control: no-store` and `Referrer-Policy: no-referrer` ride on every dashboard response, shell and JSON, so results do not linger in a shared browser cache and the keyed URL does not leak via Referer. `X-Content-Type-Options: nosniff` keeps evidence text from being reinterpreted.

### Shell behavior and listener load

The shell polls the data route on a fixed interval of 5 seconds while the page is visible and backs off to 30 seconds when hidden (`visibilitychange`), with at most one fetch in flight. Each API connection is short-lived (`connection: close`), so the 32-client cap (`MAX_API_CLIENTS`) bounds concurrent connections, not cumulative ones: at this cadence a handful of phones cannot exhaust it, and a client that does see the cap hit retries on its next interval. The shell derives its fetch URLs from its own path prefix, so the key is never embedded in the HTML or the JS.

### Testing (when implemented)

Extend the existing `rest_api.rs` test harness (`start_test_server`/`request`): the shell returns HTML with the viewport meta, a nonce-bearing CSP and the no-store/no-referrer headers; the data route lists a seeded scan and issue and reports the total count when over the cap; the issue route returns detail plus evidence and truncates at 64 KiB with the marker; non-GET methods on the dashboard routes are refused under `dashboard_only`; a non-loopback bind without TLS fails closed into GET-only (POST refused, loud log line) regardless of the flag; keyless access is refused (already covered by the API key tests).

## Estimate

M against the roadmap's L: the auth surface, listener and bounds are F-11's; what remains is one HTML shell, two read routes, escaping and tests.
