# Database projects (`.wpdb`)

A WebProbe project is normally one JSON document. A project whose file
name ends in `.wpdb` is stored as a SQLite database instead. The choice is
made by the file name on save, from every entry point: the desktop app
(New project, Save as), `webprobe-headless proxy|scan|api --project
FILE.wpdb`, and the `project_save` / `project_open` tools. On load the
format is read from the file itself, so a database opens whatever it is
named.

The desktop app's own project (the one it keeps in its data directory when
no file is named) is a database, `webprobe-project.wpdb`, unless a
`webprobe-project.json` from an earlier version is already there; that one
keeps being used. A project named in the start window is a `.wpdb` file
unless "Store a project named here as a single .burp file" is ticked.

## When to use it

| | JSON (`.burp`, any other name) | Database (`.wpdb`) |
|---|---|---|
| A save | rewrites the whole file | writes only what is new or changed: history items, their bodies, and the elements of the other long lists (below) |
| Size limit | 1 GB | none |
| Repeated and compressible bodies | written out every time | stored once, compressed |
| Readable with | a text editor | `sqlite3` (bodies are deflated) |

The database form helps a long session with a large history, where the
once-a-minute autosave otherwise rewrites the whole project; it keeps each
message body once, compressed; and it is the only form that holds more than
1 GB. In `webprobe-headless proxy` and `api` it is also the only form whose
history is written as it is recorded ([below](#while-a-project-is-open)); so
it is in the desktop app.

## Measurements

Rerun with
`cargo run --release -p webprobe-engine --example proj_bench -- N DIR [RATE]`. The
traffic is HTML and JSON responses of a few KB built from repeated words,
with 20% of responses exact repeats and 10% incompressible. The benchmark
writes the format 2 rows itself, since this build no longer does.

| History items | Form | First save | Save after 100 new items | Load | File |
|---:|---|---:|---:|---:|---:|
| 20,000 | JSON | 351 ms | 354 ms | 384 ms | 126 MB |
| 20,000 | database, format 2 | 539 ms | 12 ms | 545 ms | 140 MB |
| 20,000 | database, format 3 | 694 ms | 35 ms | 281 ms | 70 MB |
| 100,000 | JSON | 2,067 ms | 2,187 ms | 1,940 ms | 626 MB |
| 100,000 | database, format 2 | 3,458 ms | 51 ms | 3,104 ms | 696 MB |
| 100,000 | database, format 3 | 3,961 ms | 122 ms | 1,699 ms | 344 MB |

Measured 2026-12-22 on a 10-thread machine under WSL2 with other work running
(load average about 6), the second of two runs; a run under heavier load
took twice as long for format 3, so read the times as ratios, not absolutes.
Format 3 is about half the size of either other form, loads faster than
both, and its first save costs about 15% more than format 2's (the
compression, spread over up to eight cores). The save after 100 new items is
slower than format 2's in this table because the benchmark's format 2 writer
does less than a real save did; it is 18 times faster than the JSON form's.

Earlier figures for format 2, from one 4-core Linux container (release
build, every response the same 6 KB of text, so they do not compare with the
table above):

| History items | Form | First save | Save after 100 new items | Load | File |
|---:|---|---:|---:|---:|---:|
| 20,000 | JSON | 205 ms | 207 ms | 163 ms | 129 MB |
| 20,000 | database, format 2 | 346 ms | 31 ms | 200 ms | 165 MB |
| 100,000 | JSON | 877 ms | 1,039 ms | 697 ms | 644 MB |
| 100,000 | database, format 2 | 1,670 ms | 129 ms | 856 ms | 822 MB |

The same command ends with a "recorded live" run: N items pushed into a
history that is written as it is recorded, as fast as they come or RATE a
second. It prints what a push costs with and without the writer, the
longest time an item waited for its commit, the time of a save after 100
more items, and the size of the closed file. No figures are given here yet:
this mode has not been measured. The file is expected to be larger than one
saved whole, because bodies arrive in no order and leave the pages of the
`body` table less full.

## What is in the file

- `meta`: `format`, `document` (the same JSON document as the file form,
  without its history and without the lists below) and `generation`, which
  every write to the file changes. `unswept` is there while bodies may be
  left that no history item uses (below).
- `history`: one row per proxy history item: the JSON the file form writes
  for it with its messages left empty, and the hashes of its messages (the
  request, and when present the response, the original request and the
  original response).
- `body`: one row per distinct message: `hash`, `codec`, `raw_len` and
  `data`.
- `history_order`: the order of the items.
- `section_rows` and `section_order`: the other lists that grow with a
  session, one row per element: issues, the Audit log, WebSocket messages,
  Logger rows, Organizer items, crawl items, site map items and links,
  Intruder attacks and Repeater tabs. A row is kept under the hash of its
  saved form, so a save adds the rows the file does not hold yet, drops the
  ones nothing names any more, and appends to the order (or rewrites it when
  elements moved).

Settings and small tool state are in `document` and are rewritten on every
save.

## Bodies

A body is kept under the SHA-256 of its bytes, so a response served a
thousand times (static files, error pages, a scanner's baselines) is in the
file once. An empty body has no row.

`codec` 0 is the bytes as they are. `codec` 1 is raw deflate (level 6), used
for a body of at least 256 bytes that it makes at least 10% smaller, so
images and already compressed downloads are not slowed down for nothing.
Higher numbers are unused.

A save hashes only the bodies of the history items it writes, and writes
only the bodies the file does not hold. Hashing and compression run on all
cores (up to eight), 64 MB of bodies at a time, and new bodies are written
in key order so the table grows at its end. The order of the items is
appended to when items were only added, not rewritten. When it deletes or replaces items,
bodies that no remaining item names are removed in the same transaction.
The file does not shrink when that happens: SQLite reuses the free pages for
later saves, and nothing rewrites the whole file on a save.

Opening a project reads the body table once from end to end and checks
every body against its length and hash, on all cores. A missing
or damaged body is an error that names the history item; it never loads as
an empty message.

Only proxy history uses the body table. Crawl items are the same kind of
item but are kept in `section_rows` with their messages inside, as before,
and so are the messages in the other lists.

## Formats

| Format | History | Other long lists |
|---:|---|---|
| 1 | one row per item, messages inside | inside `document` |
| 2 | as format 1 | one row per element |
| 3 | one row per item, messages in `body` | as format 2 |

A file of format 1 or 2 still opens, and becomes format 3 the next time it
is saved. The space the old rows used stays in the file for later saves; to
get a smaller file at once, use Save as under a new name. A build from before
a format refuses such a file with "not a WebProbe project database" instead
of opening it with data missing.

A project that is not open uses the rollback journal, not WAL, so it is a
single file that can be copied. A save is one transaction: a failed save
leaves the previous project intact.

The first save of a process to an existing database rewrites its history
rows, as does a save after another process wrote the file. Bodies the file
already holds are not written again. Neither is true of a project that is
open as the next section describes.

## While a project is open

The desktop app, `webprobe-headless proxy --project FILE.wpdb` and
`webprobe-headless api` (for the project it opens, or saves first) write proxy
history to the file as it is recorded. JSON projects can only be written
whole: the desktop app saves them once a minute, as before.

**In the desktop app** the recording starts when a database project was opened
or restored, or with its first save. The autosave, once a minute, then writes
only what is not history. Work on the file is done on the save worker, and the
status bar names it while it lasts. Opening another project, starting a new
one, Restore project, a Burp import into a new project and closing the window
first write and close the file; the window shows that instead of the tools.
Saving under another path moves the recording there and closes the old file.
Save copy, the automatic backup and a file saved by a REST API or MCP tool do
not move it. A project file that such a tool opens replaces the session but is
not recorded into. With `WEBPROBE_NO_AUTOSAVE` set nothing is recorded, nor in
a second window that starts on a project another one has open.

**How.** Each change to the history (an item added, a note, a highlight, a
late response or IP address, a removal, an undo) is put in a queue. One
thread, `history-writer`, commits the queue when its oldest change is 50 ms
old, or at once when 512 are waiting. An item's row, its bodies and its place
in the order are in the same transaction. The proxy only adds to the queue
and never waits for the disk.

**A disk that cannot keep up.** Then the queue grows. Past 8,192 changes this
is logged once and counted (`Stats::late`), and the changes are written like
any others: none is dropped. The queue holds handles to items that the
history in memory holds anyway, so it needs little memory of its own. A
commit that fails (a full disk) is tried again every second, with a notice.

**What a kill loses.** The history recorded since the last commit: the part of
the 50 ms that had passed, and the time of the commit itself. This is meant to
stay under 100 ms. It takes longer when one batch does: a body of tens of
megabytes to compress, or a slow disk when the WAL is written back into the
database (every 16 MB). Issues, WebSocket messages, the Logger, settings and
the rest are written by a save only, so a kill loses what changed in them
since the last one. A power cut can lose the last commits too, because each is
not forced to the disk by itself; an explicit save is. Neither leaves a
broken file.

**The `-wal` file.** While the project is open the database is in WAL mode:
`FILE.wpdb-wal` holds the last commits and `FILE.wpdb-shm` is a scratch
index. Do not copy or move the project alone while they are there. When the
project is closed the WAL is written back, both files go, and the project is
one file again. After a kill `FILE.wpdb-wal` stays. The next open reads it
and joins the two files; nothing has to be repaired. The event log then says
how many items were recorded after the last save, when the file can tell
(`saved_seq` in `meta`: how far the last save had seen the order of items).
Until the next open, keep the two files together. If another program has the database open, the last one to close it
does the joining.

**A save** commits what is queued together with everything but the history, in
one transaction. What it costs depends on those other lists, not on how long
the history is.

**Two writers.** Every commit changes `generation` and first checks that the
last one is still there. If another program wrote the file, or it was moved
or deleted, the writer stops with a notice and adds nothing to it. The history
in memory is whole, and the next save writes the whole project, as described
above: the last one to save wins.

**Opening** a format 3 file writes only what differs from it, usually
nothing. A new project, an older format, or a file that changed after it was
read is saved whole first.

**Removed items.** Their rows go at once. Finding the bodies that no other
item uses means reading every row, so that is done when the project is
closed; `unswept` in `meta` keeps the note if the process is killed first,
and the next session that records into the file does it. Clearing the whole
history removes the bodies at once.

If the file system cannot hold a WAL (some network and shared folders), the
run says so and saves the project when it stops, as before.

## Converting

Open the project and save it under the other kind of name: Save as in the
desktop app, or `project_open` followed by `project_save` through the API.
