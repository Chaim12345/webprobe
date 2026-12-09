# F-28 design: read-only web dashboard (2026-12-10)

Part of #1319. Research/design only, per the lane assignment: no implementation. F-28's gate is cleared (F-11's REST API landed); it remains a wave-5 bet, so implementation starts only on the owner's go after this design.

## Scope and acceptance

Read-only web dashboard served from the REST API for reviewing results from any device. Acceptance per #1319: the dashboard lists scans/issues from F-11's API, a mobile viewport renders issue detail, and no mutation endpoints are exposed. Constraint: bind loopback with token auth by default.

## What F-11's REST API already gives this design

`app/core/src/rest_api.rs` (R-15, Burp-compatible `/v0.1`):

- Listener from `user_options.misc.api` (`burp_config::ApiConfig`): loopback only (127.0.0.1) by default, port 1337, API key required in the path (`/{key}/v0.1/...`); keyless start is refused, imported `insecure_mode` on all interfaces is refused, and the key is never logged or returned.
- Routes today: `POST /v0.1/scan` (start a crawl-and-audit, JSON-only bodies), `GET /v0.1/scan/{task_id}` (status plus issue events), `GET /v0.1/knowledge_base/issue_definitions`.
- Hardening already in place: bounded clients (32) and tasks (256), idle-client isolation, oversized-body rejection without buffering, Host-header loopback checks, cross-origin form-POST resistance via the JSON content-type requirement.
- Data sources the dashboard reads are in place: `shared.tasks` (every scan task, not only API-started ones) and `shared.issues` (`ScanIssue`: id, sev, name, host, path, detail, confidence, ts, type_id, evidence exchanges).

## Design

### Where it lives

On the existing REST API listener, under the keyed path, as GET-only routes. No second port, no second network surface: the dashboard inherits the loopback default, the keyed path, the Host-header checks and the client-slot bounds that F-11 already built and tested.

### Routes

- `GET /{key}/v0.1/dashboard` — the HTML shell. One self-contained document: inline CSS and a small inline script, no external assets, `<meta name="viewport" content="width=device-width, initial-scale=1">`. Headers: `Content-Type: text/html; charset=utf-8`, a tight CSP (`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'`), `X-Content-Type-Options: nosniff`.
- `GET /{key}/v0.1/dashboard/data` — the JSON snapshot the shell polls: scans from `shared.tasks` (id, name, state label, done/total, issues_found, created/finished) and issues from `shared.issues` (id, severity, name, host, path, confidence, time, type index). Capped at 500 issues (see the snapshot rule below).
- `GET /{key}/v0.1/dashboard/issue/{id}` — one issue in full: all `ScanIssue` fields plus its evidence exchanges (request/response), so the detail view works on a phone without the desktop app (owner decision: evidence included, #1319). Each request/response message is truncated at 64 KiB with a truncation marker, HTML-escaped, and issue text passes through `webprobe_support::util::sanitize_issue_html`, the #980 choke point.

The shell is a small single-page app: it fetches the data JSON, renders the scan list and issue list (severity colors from the DarkTheme palette), and opens an issue into a detail view. Under a mobile viewport the layout is a single column and the detail view is full-width; the issue's request/response evidence renders in horizontally scrollable blocks. Snapshot rule (owner decision, #1319): the data route returns at most 500 issues, ordered severity-then-recency (high, medium, low, info; most recent first within a severity), with a total-count field so the shell renders "showing 500 of N".

### The read-only guarantee

The dashboard contributes GET routes only, and its HTML never references the mutation route. `POST /v0.1/scan` is part of the Burp-compatible API surface F-11 shipped and stays exactly as it is; it is not a dashboard endpoint. For a pure read surface, the design adds a `dashboard_only` config flag (default off, owner decision on #1319): with it set, the listener refuses every non-GET method, leaving Burp-parity POST behavior unchanged whenever the flag is off.

### Auth and "any device"

The keyed path is the token: bookmarkable on a phone, never logged, same as Burp. The default bind stays loopback, so "from any device" in practice means one of:

- SSH port-forward (`ssh -L 1337:127.0.0.1:1337 <desktop>`) — the documented path, no config change;
- an explicit `listen_mode: all_interfaces` opt-in, which already exists in `ApiConfig` and keeps the key requirement; the dashboard docs should warn that this puts a results-reading surface on the LAN and that the key is the only barrier.

The key travels in the URL, so it lands in browser history on the device; that is Burp's model and is accepted, and it is worth one line in the user-facing docs.

### Rendering safety

Every issue field is HTML-escaped at render (issue detail is attacker-controlled text from scanned targets), and rendered issue text additionally passes through `webprobe_support::util::sanitize_issue_html` (#980). The CSP above plus no external assets keeps a malicious issue string from exfiltrating anything; `X-Content-Type-Options: nosniff` keeps evidence text from being reinterpreted.

### Testing (when implemented)

Extend the existing `rest_api.rs` test harness (`start_test_server`/`request`): the shell returns HTML with the viewport meta and CSP header; the data route lists a seeded scan and issue; the issue route returns detail plus evidence; non-GET methods on the dashboard routes are refused; keyless access is refused (already covered by the API key tests).

## Estimate

M against the roadmap's L: the auth surface, listener and bounds are F-11's; what remains is one HTML shell, two read routes, escaping and tests.
