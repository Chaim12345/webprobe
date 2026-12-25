# API tab: a full Postman-style client

Status: plan, nothing here is built unless it says so. Date: 2026-12-22.

## What it is for

A tester opens a collection or an API definition, sets up auth once, sends
requests by hand, and then scans the same requests with the same auth, without
leaving WebProbe or copying anything between tools.

## What exists today

| Piece | Where | State |
| --- | --- | --- |
| Import: OpenAPI/Swagger, Postman, curl, WSDL | `api_client/src/api_defs.rs` | Done. Flattens everything to raw requests: folders, descriptions and body modes are lost. |
| Variables, auth (bearer, basic, API key, JWT, cookie), bulk params and headers | `api_client/src/api_workbench/` | Done |
| Pre-request and post-response scripts | `api_workbench/scripts/` | Done (phase 3): JavaScript on QuickJS, with `pm`. Run by the runner, collection scans, API scans and Send in the API tab, which also edits them (AC-7). |
| Credential refresh during an audit | `api_workbench/session.rs` | Done |
| Desktop screen | New scan > API-only scan | A set-up panel for one scan. Nothing can be sent by hand, and there are no saved requests. |
| CLI and agent | `--api-*` options, `api_operations`, `api_scan_start` | Done for scans only |
| Saved collections and environments (phase 1) | `api_client/src/api_client/` | Done. Structured requests, raw conversion, Postman 2.1 import and export, a project section. |
| OpenAPI import that keeps structure | `api_client/openapi.rs` | Done. Response examples are not imported. |
| Tools for collections (CLI, REST, MCP) | `agent/artex/collections.rs` | Done: list, import, get, export, delete, environments, send one request. No cookie jar, session rules or scripts on that send. |

The gap is the rest of the client: a request builder, a response view and a
runner.

## Decisions

1. **A top-level API tab.** It can be hidden or moved like the other tabs.
   The New scan panel stays, and gets "Use a collection".
2. **Requests are kept structured.** A saved request holds the method, URL,
   params, headers, body mode, auth and scripts, not a raw message. Raw is a
   view of it, editable in both directions; what cannot be structured (a
   malformed request, for example) stays raw and is sent as typed. Testers
   need that, and Postman does not offer it.
3. **One sending path.** Requests go through the same engine as Repeater, so
   the upstream proxy, session rules, TLS settings, scope and Logger all
   apply.
4. **A real JavaScript engine: QuickJS, through `rquickjs`.** Growing the
   hand-written interpreter towards JavaScript has no end. This decision
   first named `boa_engine`; the measurements of 2026-12-23 (phase 3) ruled
   it out. The build needs a C compiler already, for SQLite and `ring`.
   Scripts get no file, process or network access except `pm.sendRequest`,
   which uses the path in decision 3, and they have time, memory and stack
   limits.
5. **Stored in the project**, in one new `#[serde(default)]` section, so older
   projects still load. A variable can be marked secret: it is masked on
   screen, left out of exports, and saved only if the user says so.
6. **Ideas, not dependencies,** from Rustman, Bruno and Postman.

## Screen

```
+ API ------------------------------------------------------------------+
| Collections | Env | History |  GET /users x | POST /login x |  +       |
|-----------------------------|----------------------------------------|
| v Shop API                  | [POST v] [{{base}}/login      ] [Send]  |
|   v Auth                    | Params  Auth  Headers  Body  Scripts    |
|     POST Login              |  [x] name   value        description    |
|     POST Refresh            |  Bulk edit              Env: [Staging v]|
|   > Users                   |----------------------------------------|
|   > Orders                  | 200  142 ms  3.1 KB                     |
| + New   Import   Run        | Body  Headers  Cookies  Tests (3/3)     |
+-----------------------------------------------------------------------+
```

- `{{name}}` is coloured by whether it resolves; hovering shows its value and
  where it comes from.
- The right-click menu on a request offers Send to Repeater, Send to Intruder,
  Active scan, Copy as curl, Duplicate, Rename and Delete.
- Messages from Proxy history, the site map, Repeater and Logger can be saved
  into a collection.

## Phases

Each phase is one pull request, or two where noted, and is useful by itself.
Every phase works from the desktop, the CLI and the agent tools before it is
called done.

### 1. Model and storage (size M)

`api_client/src/api_client/`: `Collection`, `Folder`, `SavedRequest`, `Body`
(none, raw, form, multipart, GraphQL, binary file), `Environment`. Conversion
to and from a raw request. The Postman 2.1 and OpenAPI importers keep folders,
descriptions, examples and body modes. Postman 2.1 export. Project section.

*Done when* a collection survives import, save, load and export with nothing
lost that the format can hold, and existing API scans send the same bytes as
before.

### 2. The tab (size L, two pull requests)

First: the collection tree, request tabs, the builder, Send, and the response
view, reusing `msgpane` and `table`. Second: environments, bulk edit, history,
save from other tools, drag to reorder, and undo for deletes.

*Done when* a tester can import a collection, log in, and send an
authenticated request without typing a header, and a collection of 2,000
requests draws a frame in under 2 ms (`frame_cost`).

### 3. Scripts (size L)

QuickJS behind a `ScriptEngine` trait. `pm.*` including `pm.sendRequest`,
`pm.expect`, `pm.response.to`, `pm.execution.setNextRequest`,
`pm.collectionVariables`, `pm.iterationData`, and `console.log` into a console
pane. The library calls scripts use most: `CryptoJS` hashes, HMAC and Base64,
`atob`/`btoa`, `uuid`. Folder and collection scripts run in Postman's order.

*Measured* on 2026-12-23, one scratch program for each engine (release,
stripped, thin LTO; the machine was busy, so the times are rough):

| | rquickjs 0.15.0 | boa_engine 0.22.0 | v8 158.1.0 |
| --- | --- | --- | --- |
| Binary (0.32 MB without an engine) | 1.68 MB | 9.36 MB | 49.95 MB |
| Fresh engine, a 500-line prelude and a one-line test | 1.6 to 2.0 ms | 9.2 ms | 3.5 ms |
| Memory after 1,000 runs | 4.3 MB | 13.7 MB | 18.4 MB |
| A mixed script | 49 to 65 ms | 465 ms | 17.5 ms |
| Endless loop, 300 ms limit | stopped | stopped by its loop count | stopped |
| Runaway regular expression, same limit | stopped | not in 15 s | stopped |
| Runaway `indexOf` in native code, same limit | stopped | not in 15 s | not in 15 s |

*Done when* every script the current interpreter runs gives the same
result, and an endless loop is stopped without holding up the proxy.

### 4. Runner (size M)

Run a collection or folder in order, with iterations, a delay, a CSV or JSON
data file, stop on failure, and results per test. Export as JUnit XML and
JSON. On the command line: `webprobe-headless api run COLLECTION --env E
--data F`, exiting non-zero when a test fails.

### 5. Security testing from the collection (size M)

This is what a plain API client does not have:

- Scan a request, folder or collection with its auth and credential refresh.
- **Auth matrix**: send every request as each of several identities and none,
  and show the responses side by side with the differences marked. It feeds
  the existing access-control checks.
- Fuzz a parameter: opens Intruder with the position set.
- Coverage: which operations were sent, scanned, or never reached.

### 6. The rest (size M, two pull requests)

OAuth 2.0 (authorization code with PKCE, client credentials, refresh), Digest,
AWS SigV4 and HMAC auth. Code generation (curl, Python, JavaScript, Go). Bruno,
Insomnia and HAR import. GraphQL schema fetch with completion. WebSocket and
server-sent event requests. Definition diff: what changed since the last
import.

## Order and risks

1 → 2 → 3 → 4 is a chain. Phase 5 needs only 1 and 2, so it can go before 3 if
scanning matters more than scripts.

| Risk | What limits it |
| --- | --- |
| The script engine turns out wrong | Only `scripts/quickjs.rs` knows it; `pm` is a JavaScript prelude over one host call. |
| Structured editing changes the bytes sent | The raw text is kept until a structured field is edited; a round-trip test covers every importer fixture. |
| Secrets leak in project files or exports | Secret variables are masked and left out by default, with a test that searches the written file for the value. |
| Scripts from an imported collection are untrusted | No file or process access, limits on time and memory, and `pm.sendRequest` goes only to the project's scope or, without one, to the collection's hosts and those allowed for the run. |
| Another large UI file | One module per pane under `app/src/api_client/`, and no new `App` field beyond the one the architecture gate would need raised for it. |

## Not planned

Cloud sync, accounts, mock servers and hosted documentation. Shared
collections belong with the team server.
