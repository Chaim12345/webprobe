# Why Burp project files grow, and what WebProbe does instead

Date: 2026-12-22. Asked by the owner: "review the reason for large project files in Burp's Java code and make sure our space saving doesn't reduce data quality".

Sources: the decompiled classes of Burp Suite Professional 2026.7.1 (build 51467) and one real project file written by Burp 2026.11.3 on this day (a new project, 13 small proxied requests, 524,288 bytes on disk). Nothing below was measured on a large Burp project. Statements marked *inferred* rest on class schemas or names, not on a trace.

## What the file is

Burp's own memory-mapped object store, not a database: a 72-byte header, then records that point at each other by 8-byte absolute offsets.

- **Append only.** The allocator only advances a "next free" offset. No free list was found: space from a deleted item, a cleared history or a record rewritten to gain a field is not reused. A record that is moved leaves a forward pointer behind.
- **Grown by doubling.** The file starts at 32 KiB and doubles, by at most 128 MiB a step.
- **Only a copy compacts.** "Save copy", the automatic backup and repair write the reachable objects to a new file. The live file is never compacted in place.

## Why it gets large

| Cause | Evidence |
|---|---|
| Message bytes are stored uncompressed | Request and response text is readable in the file; the whole 512 KiB test file deflates to 16 KB |
| No deduplication | No hashing in the store's code; identical messages sit at different addresses |
| Each tool keeps its own copy | Traced on disk: every exchange is stored once under its Proxy history item and again under its site map node. By schema (*inferred*): Repeater tabs, Intruder results, Organizer items, scanner audit items, issue evidence and crawler records each hold message bytes too |
| Deleted and replaced data stays | The append-only allocator |
| Structure overhead and preallocation | 453,879 bytes allocated for 2,641 bytes of distinct messages in the test file; 96% of the file is zero bytes |
| A full backup copy every 30 minutes (the default) | The backup routine writes the whole project to a second file, then swaps it in |

No size cap on what Proxy history or the site map store was found. The Logger has one (1 MB per request and per response by default) and appears to live outside the project file (*inferred*).

## WebProbe's rules, and why none of them costs data

| Burp's cause | WebProbe's rule | What protects the data |
|---|---|---|
| A copy per tool | A body is stored once, under the SHA-256 of its bytes; history rows name it (format 3 of the database project, `docs/PROJECT-DATABASE.md`). In memory, messages are shared handles too | A body is only shared with another that has the same SHA-256. Deleting a row removes a body only when no row names it (tested with two rows sharing a body) |
| No compression | A body is deflated when that makes it at least 10% smaller, and stored as is otherwise | Deflate is lossless. On load every body is decompressed and its SHA-256 is compared with its key: a difference is an error that names the item, never a silently different or empty message |
| What was sent on the wire | The bytes are kept exactly as captured, a compressed `Content-Encoding` included; nothing is decoded, normalised or re-encoded for storage | Byte-for-byte round-trip tests for text, binary and empty bodies, in all four slots |
| Edited messages | The original and the edited request and response are four separate references | Same tests |
| Space never reused | SQLite reuses freed pages; a save writes only rows that changed | A save is one transaction: a failed save leaves the previous project whole |
| Truncation | None. WebProbe has no cap on a stored message | If a cap is ever added it must be opt-in, and record the original length where the user sees it |

What is not done yet, so not claimed: the other lists that hold messages (crawl items, WebSocket messages, Repeater tabs, issue evidence) still store their bytes inline, one copy each; an upgraded file does not shrink until SQLite reuses its free pages (Save as under a new name gives a small file); history is written at save time, not as it is recorded.

## Reading a Burp project without Burp

The same reading produced a prototype parser that walks a `.burp` file from its root and reaches the Proxy history items with their raw messages (9 items and 18 messages from the test file). It is not complete (maps, and so the site map, are not decoded) and is not in this repository. An importer would be its own task; today WebProbe imports Burp's XML items export.
