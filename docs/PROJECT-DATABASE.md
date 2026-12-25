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
1 GB.

## Measurements

Rerun with
`cargo run --release -p webprobe-engine-base --example proj_bench -- N DIR`. The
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

The save after new items was made cheaper on 2026-12-23 (#1763): a copy of
the history is shared until one side changes it, and the state of a row that
did not change stays where it is. Before and after on one 4-core Linux
container, 100,000 items, three and four runs of the same benchmark: 160 to
200 ms before, 41 to 52 ms after. It still computes a signature for every
item, so it grows with the history. What is recorded between two saves goes
to the recovery log (below).

Earlier figures for format 2, from one 4-core Linux container (release
build, every response the same 6 KB of text, so they do not compare with the
table above):

| History items | Form | First save | Save after 100 new items | Load | File |
|---:|---|---:|---:|---:|---:|
| 20,000 | JSON | 205 ms | 207 ms | 163 ms | 129 MB |
| 20,000 | database, format 2 | 346 ms | 31 ms | 200 ms | 165 MB |
| 100,000 | JSON | 877 ms | 1,039 ms | 697 ms | 644 MB |
| 100,000 | database, format 2 | 1,670 ms | 129 ms | 856 ms | 822 MB |

For more items than a JSON project can hold, and for memory, run the same
benchmark as `-- N DIR build` and then `-- N DIR open`, or `open heap` to
count the heap. It opens the project as the app does, searches every response
body, and saves it unchanged, with 100 new items and with those deleted.

### A million items, format 3 and format 4

Measured on 2026-12-24 at e1135035: a release build on the same 10-thread
machine under WSL2 with an ext4 disk, nothing else compiling (load average 3 to
5, but 12 when the format 3 build began, so the two build times do not compare
exactly). Each format was built with `build` or `build 3` and then run four
times: `open` and `open now` with the page cache dropped before them (cold), and
`open` and `open heap` straight after another run (warm). Where runs differ, both
ends are given.

| | Format 3 | Format 4 |
|---|---:|---:|
| Written 50,000 items a save | 291 s | 102 s |
| File | 3,713 MB | 2,198 MB |
| Opened cold: the table can be used | 0.62 and 0.97 s | 1.23 and 0.51 s |
| Opened cold: titles and notes are in too | 0.88 and 1.42 s | 1.34 and 0.52 s |
| Opened warm: the table can be used | 0.24 and 0.30 s | 0.39 and 0.28 s |
| Heap after opening, and after a save | 133 MB | 133 MB |
| Most resident memory of a run | 530 to 557 MB | 525 to 552 MB |
| Messages of one item, cold | 5.4 ms | 4.8 ms |
| Messages of one item, warm | 0.11 to 0.12 ms | 0.10 to 0.13 ms |
| Search of every response body, cold | 10.7 s (3.0 GB read) | 13.2 s (1.5 GB read) |
| The same, warm | 5.0 to 6.3 s | 4.2 to 5.9 s |
| Save, nothing changed | 0.09 to 0.15 s | 0.09 to 0.12 s |
| Save after 100 new items, warm | 0.12 to 0.20 s | 0.12 to 0.15 s |
| The same, cold | 1.17 s | 0.28 s |
| Save after deleting those 100 | 2.5 to 3.0 s | 2.5 to 3.2 s |
| Everything saved to a new file (always format 4) | 36 to 49 s | 28 to 35 s |

Of the index, the rows are 11.7 MB and the titles, cookies, notes and hashes
153 MB. The cold figures are of one or two runs each.

**Searching bodies, and a save after a deletion.** The messages are read and
unpacked from the project file for a search. A save after a deletion has to learn
which messages no other item uses. Both were made faster later that day: messages
are unpacked with libdeflate (the bytes in the file are the same raw deflate), and
such a save looks messages up in the index and no longer in every history row.
Old and new build in turn on one file of a million items (2,198 MB), three times,
in memory, with other programs running (load average 5 to 11):

| | Before | After |
|---|---:|---:|
| Search of every response body | 4.4 to 7.8 s | 2.5 to 3.4 s |
| The same, cold (one run) | 9.8 s | 7.1 s |
| Save after deleting 100 items | 2.7 to 4.3 s | 0.9 to 1.5 s |

While every message was copied to the temporary files at opening, a warm search
took 1.2 to 3 s (measured in another session, so only roughly comparable).

### Why a save after opening could take ten seconds

A save ends when the disk has it, and on ext4 a commit also waits for what else
is on its way to the same disk. Opening a project used to copy every message to
the temporary files. Measured on 2026-12-23 with a million items (3.6 GB), the
saves straight after opening:

| Opened | Not written yet before the save | First save, nothing changed | Of it the commit |
|---|---:|---:|---:|
| with the messages copied | 825 MB | 10.6 s | 6.4 s |
| the same, second save | 108 MB, and 533 MB given to the disk during it | 10.8 s | 10.7 s |
| from the index | 169 MB | 0.30 s | 0.10 s |
| the same, second save | 169 MB | 0.17 s | 0.02 s |

The rollback journal was empty each time, so the save itself had next to
nothing to write. A JSON project still copies its messages when it is opened.

## What is in the file

- `meta`: `format`, `document` (the same JSON document as the file form,
  without its history and without the lists below) and `generation`.
- `history`: one row per proxy history item: the JSON the file form writes
  for it with its messages left empty, and the hashes of its messages (the
  request, and when present the response, the original request and the
  original response).
- `body`: one row per distinct message: `id` (not in format 3), `hash`,
  `codec`, `raw_len` and `data`.
- `history_order`: the order of the items.
- `history_index` and `history_texts`: what tables show of the items, in
  blocks of up to 1,024: the index (number, time, host, path, status, length,
  MIME type and so on; deflated), and the titles, cookies, notes, timing and the hashes
  of the messages. `meta` names the
  blocks in order (`history_index`) with the `generation` they belong to. A
  save writes the blocks whose items changed. They repeat what `history` and
  `body` say: with another `generation` in the file, as after a save by an
  older build, or in another form, they are not used, and the next save writes
  them again. A damaged block of titles and notes is made anew from the two.
- `history_names`: for each block of `history_texts`, the first four bytes of
  every message hash in it. A save after a deletion looks here first and reads
  only the blocks that may name a deleted item's messages. A row belongs to the
  block with the checksum in `texts`; without one that fits, the block is read
  and the row written.
- `section_rows` and `section_order`: the other lists that grow with a
  session, one row per element: issues, the Audit log, WebSocket messages,
  Logger rows, Organizer items, crawl items, crawled pages, site map items and links,
  Intruder attacks and Repeater tabs. A row is kept under the hash of its
  saved form, so a save adds the rows the file does not hold yet, drops the
  ones nothing names any more, and appends to the order (or rewrites it when
  elements moved).

- `unreadable`: only in a file of which something could not be read (see
  Opening): `source` (the table it was in), `key` (its key there), `item`
  (the number of its history item, when known), `reason`, `found` (when, Unix
  seconds), `codec` and `raw_len` of a message, and `data`, its bytes as they
  were. Builds that do not know the table ignore it and leave it in place, so
  the format number is the same.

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

A save reads only the history items it writes, some thousand at a time: their
rows first, then the bodies those name and the file does not hold. Hashing and compression run on all
cores (up to eight), 64 MB of bodies at a time, and new bodies are written
in key order so the table grows at its end. The order of the items is
appended to when items were only added, not rewritten. When it deletes or replaces items,
bodies that no remaining item names are removed in the same transaction.
The file does not shrink when that happens: SQLite reuses the free pages for
later saves, and nothing rewrites the whole file on a save.

## Opening

The desktop app and a headless run open a project from its index: what
tables show of the items is read, and the messages stay in the file. A
message is read when something asks for it (a pane, a scan, a search), and
its length and hash are checked then. The rows come first, and the table can
be used with them: they are deflated and lie one after the other in the file.
The titles, cookies, notes and hashes follow behind it, the newest 2,048 items'
at once; until they are in, the table says so, their cells are empty and an
item has no menu. A save waits for them. Nothing is copied to the temporary
files but the titles, cookies, notes and hashes, about 150 bytes an item. A search
of the history reads the body table once from end to end after the first
2,048 items.

A missing or damaged message is an error that names the history item. It is
shown when the message is read, and every message is also checked once in the
background after opening: by one thread, 4 MB at a time with a rest of a
tenth of a second after each step, and only when nothing was recorded or saved
for three seconds. The check ends when the project is closed. A message that
cannot be read is never written to another file as an empty one: a JSON save
fails and names it, and a database keeps its hash.

A file of format 3 or 4 without an index this build can use, because an earlier build
saved it or the index is damaged, opens the same way after one pass over its
messages: what tables show of them is worked out, and they stay in the file. Its
first save writes the index, so this happens once.

When the index has to be worked out or the project is read whole (below), a
history row that cannot be read does not keep the project closed (#1838). The
item is left out of the session, and the user is told. Its row goes to the
table `unreadable` with the first save, byte for byte, and so do the messages
that no readable item names, since they may be its own. Of a row that is gone,
its number and place are kept. In a project read whole, a message that is
missing or damaged is empty in the session and kept in the same way; one that
the file does not have is kept by its hash. A save to another file, JSON too,
takes all of it along. The Project file window counts what is kept, exports it
to a SQLite file with this one table, and removes it.

Two cases lose these entries:

- An older build drops them when it saves the project to another file, or saves
  a JSON project again. When it saves a `.wpdb` in place, they stay.
- A backup of in-scope items only leaves them out: whether something that cannot
  be read is in scope cannot be known. The project itself keeps them.

A project is read whole instead, with every message checked and copied to the
temporary files, when:

- it is of format 1 or 2, or two of its items have the same number;
- another running WebProbe has it open, which may remove messages from it.

Tools that read a project without opening it for work (comparing site maps, a
team server) read it whole too, and so is a JSON project.

While a project is open its messages are needed from the file. A message of a
deleted item is copied to the temporary files before a save removes it, so
that Undo works. After Save as, both files are looked in. If another program
removes messages from the file meanwhile, and no other copy was saved, they are
lost to the session too.

On Windows a database that is open cannot be moved, renamed or deleted by
another program; that works again when the project is closed. Saves write into
the file in place, and a backup is a file of its own. A database whose name does
not end in `.wpdb` is saved as JSON, which replaces the file, so it is read
whole and not kept open.

Another WebProbe does not take messages out. While a session has a project open, of
either form, it holds a lock on `.<file name>.open` beside it. A second
WebProbe that opens the project reads it whole, says that the other one has it,
and may not save over it: its autosave skips the file, and Save is refused with
the reason. That lasts until it opens the project again, also when the other
one was closed meanwhile, because what it read is then an old state. Save as
under another name works. The lock ends with the process; after a crash the
empty file may stay, and is used again.

A headless run that would save to such a project (`proxy`, `scan`,
`collection run` and `authz` with `--project`) stops at the start with the
reason and status 1, before it sends anything. A run that only reads it goes on:
`scan --baseline`, `fast --project` and `api --project`, where the
`project_save` tool is refused.

Not covered, so the last save wins there as before:

- a build from before the lock, on either side;
- a file system without locks, or a directory that cannot be written;
- a session with `WEBPROBE_NO_AUTOSAVE` set, or `api --project`, unless it
  opened a database from its index: it keeps no recovery log, and does not take
  the lock.

Only proxy history uses the body table. Crawl items are the same kind of
item but are kept in `section_rows` with their messages inside, as before,
and so are the messages in the other lists.

## Formats

| Format | History | Other long lists |
|---:|---|---|
| 1 | one row per item, messages inside | inside `document` |
| 2 | as format 1 | one row per element |
| 3 | one row per item, messages in `body`, whose key is the hash | as format 2 |
| 4 | as format 3, with `body` an ordinary table and an index of the hashes | as format 2 |

A file of format 1 or 2 still opens, and becomes format 4 the next time it
is saved. One of format 3 stays format 3, which is read and saved in place; Save
as under a new name writes format 4, and the Project file window and the start
window say so. In format 3 the hash is the key of the table the messages are in, and
SQLite compares it inside each row it passes. With a million items the format 4
file is 41 % smaller, and storing the messages of 100 new items in a file that is
not in memory takes 0.12 s instead of 0.98 s. Reading one item takes about the
same in both.

The space the old rows used stays in the file for later saves; to
get a smaller file at once, use Save as under a new name. A build from before
a format refuses such a file instead of opening it with data missing. Since
format 4 the refusal names the file's format and the newest one the build reads;
before, it says "not a WebProbe project database".

The rollback journal is used, not WAL, so a closed project is a single
file that can be copied. A save is one transaction: a failed save leaves
the previous project intact.

A save writes only what changed since this process last saved or opened the
file. A save after another process wrote the file, or over a database this
process did not open, rewrites its history rows; bodies the file already
holds are not written again. For this WebProbe remembers 16 bytes for each
history item. Which bodies a deleted item leaves behind is read from the
index in the file, which names the messages of every item. A block of the index
that is missing or damaged is not trusted: the save then goes through all history
rows once (without their messages), as it did before.

## Backups

An automatic backup of a database project is a copy of its file, made with
SQLite's backup call, with what is not saved yet written to the copy. The
project's file is only read, and the backup has the format of that file. When
the file is not as this session last saved or opened it, the backup is written
from the start.

A backup of in-scope items only is always written from the start: what is
deleted from an SQLite file can still be read in the pages it was in, so a copy
would hold the traffic that was to be left out. For the same reason the project
file itself, and a backup of everything, can still hold the bytes of items that
were deleted from the project. "Save as" to a new file leaves them behind.

## The recovery log

This holds for both forms. Between two saves (once a minute in the desktop
app, only at the end of a headless run) every change to Proxy history,
WebSocket history and the crawl's site map items goes to
`.<file name>.recovery-<number>` beside the project file. When WebProbe is
killed or crashes, the next load of the project applies it and says how many
items came back, also when the project had never been saved. A save deletes
what it covers, and a clean exit leaves only the project file.

- One thread writes it; recording an exchange only hands over a handle to it.
- Issues, Repeater tabs, Logger rows and settings are not in it: after a
  crash they are as old as the last save.
- It holds the messages uncompressed and is readable only by the user, like
  the project. In a headless run it grows until the run ends.
- A project another running WebProbe has open is read whole, as last saved, and no
  second log is kept for it.
- With `WEBPROBE_NO_AUTOSAVE` set the desktop app keeps none.

### What is lost, and when

**When WebProbe is killed or crashes and the machine goes on running** (a
`kill -9`, the out-of-memory killer, a panic that ends the process, the task
manager), the exchanges answered in the last 100 ms can be lost, and nothing
older. The writer collects changes for 5 ms and then writes them, and a row in
a large batch is written after 10 ms of work at the latest, so on a machine
that is not overloaded the loss is a few milliseconds of small pages and a few
hundredths of a second of large ones. The figures and how they were taken are
in `qa/recovery-log-2026-12-25/`.

The 100 ms hold while the machine can keep up with the traffic. They do not
hold in these cases:

- **The proxy is given more traffic than the machine handles.** An exchange is
  recorded by the thread that relayed it, right after the answer went to the
  client. When all processors are busy that thread waits for its turn, and so
  does the writer. Measured with 64 clients fetching 100 KB pages through a
  proxy that already took 40 ms or more for each exchange, a kill lost
  exchanges answered up to half a second before it.
- **The disk does not take the log as fast as the traffic arrives**, for
  example a network drive, or a disk that is full: then the log cannot be
  written at all, and the event log says so.
- **One exchange is larger than the disk takes in that time.** Its row is
  written in one piece.

When a change took longer than 100 ms from being recorded until it was in the
file, the event log says "The recovery log is behind", once a minute at most.
That covers the writer and the disk. It does not cover the wait before an
exchange is recorded on an overloaded machine.

**When the power is cut or the operating system crashes**, the 100 ms do not
hold. The log is handed to the operating system without waiting for the disk,
and the operating system writes it out in its own time, which is seconds to
tens of seconds on the usual settings. After a power cut the log can therefore
miss that much, or end in a record that was only partly written; a record that
does not match its checksum ends the reading, and what is before it is
recovered. The project file itself is as it was last saved. Waiting for the
disk on every write would make this case as safe as the first; what that costs
has not been measured.

## Converting

Open the project and save it under the other kind of name: Save as in the
desktop app, or `project_open` followed by `project_save` through the API.

The desktop app offers this once for a JSON project of 256 MB or more, which is
about 40,000 items of a few kilobytes. The database is written beside the JSON
file, under its name with `.wpdb` (or `-2.wpdb` and so on when that is taken),
while work goes on. When it is complete the session continues in it; the JSON
file stays as it was last saved. When it cannot be written the session goes on
in the JSON file. Which projects were asked about is kept in
`database-offers.json` beside the list of recent projects.
