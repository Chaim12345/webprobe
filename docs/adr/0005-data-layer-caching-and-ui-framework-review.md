# ADR 0005: Data layer, caching and UI framework: review and recommendation

**Status:** Proposed (owner to decide). **Date:** 2026-12-22.
**Asked by the owner:** "review the idea of integrating a full DB and caching layer and evaluate if a different UI framework/architecture would improve the app".
**Relates to:** ADR 0002 (engine architecture), `docs/PROJECT-DATABASE.md`, issues #1690, #1694, #1696, #1684, #1707.

## Summary

| Question | Answer |
|---|---|
| A full database as the system of record? | **Yes, SQLite, in steps.** It is already bundled. Today it is only a save format for one table. Make it the live store for history, WebSocket messages, issues and the Logger. |
| A separate database server or cache server (PostgreSQL, Redis)? | **No.** One user, one process: a server adds installation and failure modes and removes nothing that is slow today. |
| A caching layer? | **Yes, in process, three small pieces** (row index, message cache, derived-view cache) behind one helper. Six hand-built caches exist already. |
| A different UI framework? | **No, not now.** The measured UI costs were in how data reaches the frame, and they were fixed inside egui (a hover frame went from 104 ms to 3.5 ms). A rewrite of about 80,000 lines of UI would not have fixed them. |
| A different UI architecture? | **Yes.** Finish ADR 0002's "commands down, events and snapshots up", and put a view-model layer between the engine and the frame. This is also what makes a later framework change, or a web client, cheap. |

## 1. Where the app is today

### Data

- Proxy history is a `Vec<HistEntry>` under one mutex (`session/src/history.rs`). Message bytes live in memory-mapped segment files (`support/src/body.rs`), which are **unlinked as soon as they are created**: nothing survives a crash except the last project save.
- A project is one JSON document, or a SQLite file (`.wpdb`, the default for new desktop projects since this week). In the SQLite form only `history` is stored row by row; issues, WebSocket history, the Logger and settings are one `document` blob rewritten on every save (`engine/src/project/db.rs`: three tables, `meta`, `history`, `history_order`).
- Autosave runs once a minute. Search, filters and the site map walk the in-memory rows.

### Measured (issues #1690, #1694, #1696; release build, 2026-12-21)

| Measure | Value |
|---|---|
| Heap per exchange, besides the bodies | 1.65 KB in the app (1,755 bytes in the engine test, 816 after #1736) |
| 100,000 rows: resident memory | 280 MB; 330 MB with HTTP history or the site map open (each view kept a copy) |
| 100,000 rows: time before the window appeared | 4.4 s (now shown first, #1694 item 2) |
| Save after 100 new rows, 100,000-row project | JSON 1,039 ms, SQLite 129 ms |
| Frame build, 56,000 rows while 760 requests/s arrive | 36.7 ms average, 112 ms worst |
| Hover frame over Proxy history | 104 ms before the caching work, 3.5 ms after |

### What these numbers say

1. Memory grows with the history and has no ceiling: a million exchanges is about 1 to 1.6 GB of heap before a view is opened.
2. Durability is one minute at best, and a crash loses the bodies of everything since the last save.
3. Every derived view (filter result, site map, Logger mirror, issue list) is rebuilt or copied by hand-written code, each with its own invalidation rule. Two of those rules were wrong in review (#1675, #1684).
4. None of the frame-time problems came from egui drawing. They came from parsing, sorting and cloning inside the frame.

## 2. Data layer

### Options

| Option | What it is | For | Against |
|---|---|---|---|
| A. Keep going | In-memory rows, mmap bodies, snapshot saves | No migration | Memory ceiling, crash loss, every view hand-cached |
| **B. SQLite as the live store** | Rows written as they are recorded; the in-memory side is an index and caches | Crash-safe, bounded memory, instant open, one place for search and filters, already a dependency | Write path needs a writer thread; schema migrations; a WAL file beside the project while it is open |
| C. Embedded key-value store (redb, sled, RocksDB) | Rows as values under ids | Fast writes | No queries, no full-text search, another dependency, our own indexes again |
| D. DuckDB | Column store | Fast analytics | Poor at many small writes, large dependency, not what a proxy does |
| E. Server database (PostgreSQL) | Separate process | Multi-user | Installation, upgrades, ports; the team server (F-26) already covers sharing |

### Recommendation: B, in four steps

Each step is useful alone and can be reverted alone.

1. **Row-level storage for the rest.** Issues, WebSocket messages, Logger rows and Repeater tabs get their own tables. `document` keeps only settings. A save then writes what changed, for every kind of row. *Done when* a save after one new issue in a 100,000-row project takes under 50 ms.
2. **Write as recorded (WAL, one writer thread).** *(Status below.)* The proxy thread hands a finished exchange to a queue; the writer commits in batches every 50 to 100 ms. Bodies go into a `body` table keyed by a content hash (the same response served 1,000 times is stored once) with zstd compression above a size threshold. The mmap segment store stays as the read cache in front of it. On clean close the WAL is checkpointed, so a closed project is still one file. *Done when* killing the process at 760 requests/s loses at most the last 100 ms, and the proxy's added latency stays under the current figure.
3. **Memory becomes an index.** `HistEntry` in memory shrinks to what tables sort and filter on (id, method, host id, path, status, length, MIME, flags: about 100 bytes, with hosts and methods interned). Everything else is read on demand through the caches in section 3. *Done when* a million-row project holds under 250 MB of heap and opens in under a second.
4. **Search and filters in SQL where it pays.** FTS5 over headers (and optionally bodies, per project, because it roughly doubles the file) for the Search tool; plain indexes for the filter bar's host, status and MIME terms. Bambda filters stay in process. *Done when* a search over 100,000 messages answers in under 300 ms without holding the history lock.

### Status (2026-12-22)

- Step 1 is in the code (format 2). Step 2's body table is too (format 3),
  with deflate in place of zstd, which needs no new dependency.
- Step 2's "write as recorded" is written, not yet measured:
  `engine/src/project/db/writer.rs`, with `project/recording.rs` as the
  session's side of it. It is on in `webprobe-headless proxy` and `api`. The
  desktop app still saves once a minute. How it behaves is in
  `docs/PROJECT-DATABASE.md`, "While a project is open".
- The queue between the proxy and the writer has no hard limit. The rows in
  it are in memory anyway while step 3 is open, so a limit would save nothing
  and would mean blocking the proxy or dropping items. Step 3 has to decide
  this again, because the queue is then the only holder of a new item's
  messages.
- For step 3: every change to the history now goes through one place that
  can be listened to (`ProxyHistory::attach`, the `Journal` trait), in order
  and with nothing missed between the rows at the start and the first change.
  Readers still take the rows from memory.

Kept as they are: the JSON form (export and small projects), `rusqlite` with the bundled SQLite, the rollback-safe single file on close.

### Risks

- **Write throughput.** SQLite commits tens of thousands of rows a second in batched transactions; the measured peak here is 760 exchanges/s. The risk is latency on the proxy thread, which is why it only enqueues.
- **Migrations.** A `schema_version` in `meta` and forward-only migrations, tested with files from each released version.
- **Two representations during the move.** Steps 1 and 2 keep the in-memory rows authoritative; step 3 flips it. The flip is the only step that touches every reader, and ADR 0002's phase "state ownership" should land first so that readers go through one API.

## 3. Caching layer

Not a product, three things in process:

| Cache | Holds | Bound | Invalidated by |
|---|---|---|---|
| Row index | The small per-row fields, always in memory (step 3) | By row count | Row writes (a revision counter per table, as `Logger.revision` and the issue list have now) |
| Message cache | Parsed messages, pretty-printed and highlighted bodies, decoded text | LRU by bytes (for example 64 MB) | Never: an exchange does not change once recorded; edits get a new id |
| Derived views | Filter results, sort orders, the site map tree, issue groupings | One per open view | The revision of what they were built from |

The third kind exists six times already (history, site map, Audit log, Logger, issues, BApp Store), some keyed by a formatted string and some by a hash. One `RowCache<K, R>` helper keyed by revision (#1684 item 5) replaces them and makes the next view cheap to add.

A cache server is not recommended for the same reason as a database server.

## 4. UI framework

### What was measured

| Symptom | Cause | Fixed in egui? |
|---|---|---|
| Hover highlight lags, 104 ms frames | MIME type parsed from the body for every visible row every frame | Yes (label kept on the row) |
| 15 frames/s | Software rendering, frame copied through XPutImage | Yes (Wayland, d3d12) |
| 36.7 ms frames under traffic | The whole row list moved and cloned for each batch of new rows | Partly; the rest is section 2 step 3 and section 5 |
| 13% of a frame | AccessKit tree, only while an assistive client is attached | Not needed |

After these, a release build draws Proxy history in 3.5 to 4.6 ms per frame at 100,000 rows. Immediate mode costs nothing when nothing changes, because the app repaints on events.

### Alternatives

| Framework | Strong at | Weak at, for this app | Cost |
|---|---|---|---|
| **egui (stay)** | Fast iteration, one language, virtualised tables already written, automation through AccessKit | Rich text editing of very large messages, native menus, no embedded web view | None |
| Tauri or another web view with a TypeScript UI | Mature tables and editors (CodeMirror, Monaco), a rendered-page view for free | A serialisation boundary on the hottest path (history rows), two languages, WebKitGTK quality on Linux, memory | Full UI rewrite |
| Slint | Retained scene, low idle cost, good tooling | Large virtual tables and custom editors are less proven; licence terms need a read | Full UI rewrite |
| Iced | Elm-style architecture, retained widgets | Smaller widget set than egui today; tables and editors to write | Full UI rewrite |
| GPUI (Zed's) | Very fast text and lists | Young outside Zed, API still moving, Linux and Windows newer | Full UI rewrite |
| Qt (through cxx-qt) | The most complete desktop toolkit: model/view tables, docking, accessibility | C++ toolchain in the build, licence care, bindings | Full UI rewrite, harder builds |

The desktop crate is about 80,000 lines and several hundred tests. A rewrite is months, during which Burp parity work stops, and none of the measured problems would have been solved by it.

### Recommendation

Stay on egui. Revisit when one of these becomes a requirement and cannot be met:

- a real rendered-page view (#1707: Render shows extracted text). A child web-view window (`wry`) beside egui covers this without changing framework;
- editing messages of tens of megabytes with full highlighting, if the virtualised viewer (#1693) cannot be extended to an editor;
- a frame budget that is still missed after section 5 is done.

If that day comes, the cheap test is a two-day spike: Proxy history with a million rows and live traffic in one candidate, measured with the same frame-time recording.

## 5. UI architecture (the change that does pay)

1. **Finish ADR 0002's boundary.** The UI sends commands and receives events and snapshots. In November it read or wrote 59 fields of `Shared` directly and used 1,542 engine symbols; every one of those is a lock taken inside a frame.
2. **View-models.** Each screen owns a small state object: the ids in view, the sort and filter, a `RowCache`. The frame only draws from it. Workers build it; the frame never parses, sorts or clones rows. The frame-time work this week moved five screens most of the way there by hand.
3. **A frame-time guard in CI** (#1684 item 4): draw Proxy history, the site map and the Dashboard with 10,000 rows headlessly and count calls, so a per-frame parse cannot come back unseen.
4. **The same boundary serves other clients.** The REST API, the MCP tools, the headless binary and the read-only web dashboard (F-28) already sit on the engine. With the boundary finished, a web or other client is a new front end, not a rewrite of the app.

## 6. Order of work

| Step | Size | Depends on |
|---|---|---|
| `RowCache` helper, replace the six caches | S | — |
| Frame-time guard in CI | S | — |
| Row-level tables for issues, WebSocket, Logger (2.1) | M | — |
| Write as recorded, body table (2.2) | M | 2.1 |
| ADR 0002 state ownership for history readers | L | — |
| Memory as an index (2.3) | L | 2.2, state ownership |
| FTS search (2.4) | M | 2.2 |
| Web-view child window for Render | M | — |

## 7. What would change this recommendation

- A requirement for several testers in one live project: then a server store, and the team server design (F-26) is the place for it.
- Histories of tens of millions of rows: SQLite still holds them, but the row index would need paging too.
- A decision to ship a browser-based client as the main UI: then section 5 is the migration path and section 4's table should be read again.
