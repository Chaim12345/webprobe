# UAT evidence: read-only web dashboard over the REST listener (PR #1343, part of #1319)

Drive owner: WebProbe gate UAT box. Two rounds: r2 head `035de1fc` (a blocking
finding, fixed) and r3 head `32a423a2` (all checks pass).

## Environment

- App built from the PR head, debug profile, Rust 1.100.0.
- Run A (`dashboard_only`): `--user-config-file` with
  `user_options.misc.api = {enabled, port 11337, keys ["uat-dash-key"], dashboard_only: true}`,
  proxy on 127.0.0.1:16566, data dir seeded with 7 history rows through the local
  origin fixture (`qa/uat/fixtures/local_origin.py`, port 17666). 2 passive issues.
- Run B (fail-closed): `listen_mode: all_interfaces`, port 11338, key
  `uat-allif-key`, proxy 16568.
- Browser: Google Chrome 157 on Xvfb :97 (windowed; headless --screenshot fires
  before the page's fetch completes, so the rendered shots are window captures).

## Finding (r2, fixed in r3)

At `035de1fc` the shell's CSP was `default-src 'none'` with no `connect-src`.
`connect-src` falls back to `default-src`, so Chrome blocked the page's own
`fetch()` of `/v0.1/dashboard/data` and the dashboard rendered its shell with
empty lists forever (shot 01). Chrome console: the fetch "violates the following
Content Security Policy directive: default-src 'none'". Unit tests exercised the
routes over raw sockets and could not see this; only a live browser drive does.
r3 adds `connect-src 'self'` plus a regression test asserting the header carries it.

## Results at r3 (`32a423a2`) — all PASS

| # | Check | Result |
|---|-------|--------|
| 1 | GET /v0.1/dashboard without key | 403 |
| 2 | GET /{key}/v0.1/dashboard | 200, `text/html` |
| 3 | CSP header | `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-…'; connect-src 'self'` |
| 4 | Nonce freshness + binding | fresh per response; header nonce == script tag nonce |
| 5 | Key secrecy | key string appears 0 times in the served HTML |
| 6 | Other headers | `x-content-type-options: nosniff`, `cache-control: no-store`, `referrer-policy: no-referrer` |
| 7 | Populated dashboard in Chrome | "showing 2 of 2 issues": LOW Unencrypted communications (127.0.0.1/, Certain), INFO Frameable response (/seed/html, Firm) — shot 03 |
| 8 | Issue detail in-page | Back button, severity badge, confidence/timestamp/host, detail text, full request+response evidence with `---- response ----` divider — shot 04 |
| 9 | POST /v0.1/scan with `dashboard_only` | 405 `{"error":"this listener is read-only"}` |
| 10 | Fail-closed on all_interfaces bind | GET dashboard 200 keyed / 403 unkeyed; POST /v0.1/scan 405 read-only; `tracing::warn!` line `rest_api.get_only_no_tls` in the process log |
| 11 | Loudness in-app | same GET-only warning lands in the app's Event log via `shared.log` — shot 05 (shot 02 shows the same at r2) |

## Shots

- `1343-01-dashboard-rendered.png` — r2 bug state: shell renders, lists empty (CSP blocks the data fetch).
- `1343-02-allif-eventlog.png` — r2: Event log carries the GET-only fail-closed line (shared.log).
- `1343-03-dashboard-populated.png` — r3: dashboard populated, 2 of 2 issues.
- `1343-04-issue-detail.png` — r3: in-page issue detail with the confirming request/response.
- `1343-05-allif-eventlog-r3.png` — r3: Event log carries the GET-only line at the pinned head.

## Notes

- `GET /{key}/v0.1/dashboard/issue/1` serves JSON by design; the detail view is
  rendered in-page by the shell from that JSON (shot 04 is the in-page render).
- Project data persisted across the r2/r3 restart (`/tmp/wp1343-data`), so the
  seeded issues were served immediately at r3 without re-seeding.
