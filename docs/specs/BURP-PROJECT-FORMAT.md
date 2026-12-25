# Burp Suite project file (.burp) format

What WebProbe's importer (`app/project/src/burp_project.rs`) relies on. It was
worked out from a decompile of Burp Suite Professional 2026.7.1 and checked
against two projects written by 2026.11.3 (schema 231): one of 512 KiB holding
nine proxied exchanges, one Repeater tab, one Organizer item, one scope entry
and a site map, and one of 4 MiB with data in every tool. **C** marks a fact confirmed on that file; **I** marks one inferred
from code alone. Recovered class names are themselves inferred names.

## 1. Container

A memory-mapped object store. All integers are big-endian. Space is only ever
appended: there is no free list, so deleted or moved data stays in the file.

### Header (72 bytes)

| Offset | Type | Meaning | |
|---|---|---|---|
| 0 | u32 | magic `66 85 82 80` | C |
| 4 | i32 | container format, 1 | C |
| 8 | i32 | constant `80 52 79 74` | C |
| 12 | u16 | schema version (second copy) | C |
| 14 | u16 | schema version | C |
| 16 | i32 | random project id | C |
| 40 | u64 | address of a record whose field 0 is the comment chunk pool (see "Notes") | C |
| 48 | u64 | segment size; `i64::MAX` means one file | C |
| 56 | u64 | next free address | C |
| 64 | u64 | address of the project root record | C |

Addresses are absolute byte offsets. 0 means "no value".

### Segments and growth

With a finite segment size the address space continues in `<file>.1.cont`,
`<file>.2.cont`, ...: address `a` is byte `a % size` of segment `a / size` (I).
Records do not cross segments. Files grow from 32 KiB by doubling, in steps of
at most 128 MiB (C for the first steps).

## 2. Encodings

### Record

`[flags u8][variant u8][version u8][count u8][count x (field id u8, offset u16)][values]`
where `offset` is from the start of the record (C).

* `flags & 1`: the record moved; a u64 at offset 1 gives the new address (I).
  Burp follows **one** such pointer when it opens a record, not a chain: when a
  moved record moves again, the address at its first place is replaced. It
  moves a record when it must write a field the record does not have.
* `variant` selects the subclass of a polymorphic type (C for site-map nodes
  and Repeater tabs).
* `version` is the version of the record's class: 0 for most, 7 for the project
  root, 4 for an Organizer item, 2 for the Repeater, a Repeater tab and the site
  map, 1 for the Organizer (C). Burp upgrades a record with a lower version than
  its own class and refuses one with a higher (I).
* A record does not name its class. That comes from the field that points at
  it, so readers walk from the root by schema.
* A record has 1 to 79 fields. A field a record lacks reads as its default
  (zero, null, or -1 for a few), so records from older versions stay valid (I).
* A record may hold fields of its base class and fields its writer added after
  the reader's version. Look fields up by id; ignore the rest.

### Field kinds

| Kind | Stored value |
|---|---|
| bool, byte | 1 byte |
| short | 2 bytes |
| int | i32 |
| long | i64 |
| string, byte array, record, list, map | u64 address |

### Array

`[i32 total][i32 count][data]`, `total = 8 + data length`, or 9 for no data. Burp
calls the project corrupt when the total is anything else (I). A byte array holds
`count` bytes; a character array holds `count` UTF-16BE units; a pointer array
holds `count` u64 addresses (C).

### String, editable string, notes

* **String**: record `{0: char array, 1: int}` (C).
* **Editable string** (names, methods, comments): record `{0: int length in
  chars, 1: int hash, 2: int chunk size, 3: plain list of char arrays}`; the
  text is the concatenation cut to the length (C).
* **Notes** (the newer comment form): record `{1: pool, 2: chunk}`, chunk
  `{1: char array, 2: int length, 3: next chunk}`. A comment is the chunk at
  field 2, in an array of 100 characters whatever its length (C); a longer one
  continues at field 3 (I). Field 1 is the same record in every comment, the one
  the header names at 40 (C): `{1: paged list of chunk}`, the chunks of deleted
  comments, each emptied, which Burp uses again (I). Nothing in it is part of a
  comment.

### Lists

* **Plain list**: record `{0: int size, 1: pointer array}`; the first `size`
  slots are the items (C). The array may be longer than the size.
* **Paged list**: record `{0: int size, 1: int page size, 2: plain list of
  pointer arrays, 3: int start}`; item `i` is slot `(start + i) % page size`
  of page `(start + i) / page size` (C for start 0; the start offset is from
  Burp's list code). An empty page slot still holds its place.

### Hash map and hash set

A map field points at record `{0: set}`; a set field points at the set itself.
The set is `{0: f32 load factor, 1: int threshold, 2: int size, 3: paged list of
buckets, 4: short}`. A bucket is `{0: int count, 1: array}` whose data is
`count` entries of 24 bytes: `{i64 hash, u64 key, u64 value}` (C). In a set the
key is the element and the third word is a flag.

Field 1 is the size at which Burp doubles the number of buckets: load factor
times buckets, 24 of 32 in a new map. Bucket slots lie in pages of 16 times the
first bucket count (512). An entry's hash word is the signed 32-bit hash code
`h` of its key, spread: `h ^= (h >>> 20) ^ (h >>> 12)`, then `h ^ (h >>> 7) ^
(h >>> 4)`; its bucket is that value `& (buckets - 1)` (C on every index of the
4 MiB project). A map with numbers as keys, such as an issue's texts, uses the
number as the hash code (C). Field 4 is the version of the hash functions, 3 in
2026.11.3 (C); when it is not Burp's own, Burp hashes every key again on opening
the map (I). Maps with numbers as keys have no field 4.

Hash codes, in 32-bit arithmetic with 31-hash meaning `h = 31 * h + unit` (all
C):

| Key | Hash code |
|---|---|
| string | 31-hash of its UTF-16 units from 0 |
| service | `((267 + host) * 89 + port) * 89 + (1 if TLS)` |
| URL | `(267 + service) * 89 + path`, the path's 31-hash over its bytes as signed values with A to Z in lower case |
| site-map node, variants 1 to 3 | that of its URL |
| site-map node, variant 4 | `((url * 89) * 31 + field 35) * 31 + field 36` |

A URL also compares its path without regard to case. Burp first cuts session
identifiers such as `;jsessionid=` out of the path (I).

### Confirmed by Burp

All on 2026-12-22 with Burp Suite Professional 2026.11.3, schema 231.

1. **Layout check** (`scripts/burp-format-check.py`): a new request byte array
   appended, the first history item repointed and highlighted. Opened with no
   error or repair prompt; row 1 red with the added header.
2. **Appended records** (`scripts/burp-append-check.py`): two items appended to
   a copy. Opened with no error; rows 10 and 11 as written (method, URL,
   status, length, MIME, the comment from field 12, the parameters mark, exact
   request and response bytes). A request then sent through Burp's proxy
   became row 12, and rows 10 to 12 were there after closing and reopening. A
   copy with 110 pairs appended opened and listed items up to 229, so the new
   list page and the doubled file were accepted.
3. **The writer** (`burp_project/write.rs`): on a project of 31 items with
   every tool filled, one item for a service the file had never seen (TLS)
   appeared as row 32 with its comment. Then import into a new session, four
   requests recorded by WebProbe's proxy (GET with a query, form POST, JSON
   POST, a 404) and export: rows 32 to 35 with requests and responses, a
   further request recorded by Burp as row 36, and the base file's SHA-256
   unchanged.

Not covered by these: edited request and response pairs, HTTP/2 messages,
items without a response, the origin-form rewrite, and every record type that
is only read.

## 3. Record types read by the importer

"Burp class" is obfuscated name / recovered name of the schema class in
2026.7.1. Field ids are those of that build; the 2026.11.3 file used the same
ids, sometimes with extra ones, which are ignored.

### Project root: Zys / ProjectRecordSchema

| id | kind | meaning | |
|---|---|---|---|
| 1 | record | Proxy history (Zdn) | C |
| 2 | record | Repeater (Zdq) | C |
| 3 | record | site map (Zk6) | C |
| 4 | record | tool settings (Zdk) | C |
| 6 | string | project file name | C |
| 13 | record | Organizer (Zyy) | C |

Not imported: 7 tasks and audit items, 8 blob, 9 shared message list, 10 Intruder
and others, 11, 12 crawl data, 16 AI.

### Proxy history: Zdn / ProxyHistoryItemsRecordSchema

| id | kind | meaning | |
|---|---|---|---|
| 0 | paged list | HTTP history items | C |
| 1 | paged list | the filtered view the history table shows: items passing the display filter (read too; duplicates removed) | C |
| 2, 3 | paged list | WebSocket history and its filtered view | I |
| 4 | int | number of the last HTTP item; 0 means "take the last item's" | C |
| 5 | int | number of the last WebSocket message | I |

### HTTP history item: Zdr / ProxyHistoryItemRecordSchema

| id | kind | meaning | |
|---|---|---|---|
| 0 | int | item number | C |
| 1 | string | method | C |
| 2 | record | URL (Zy4) | C |
| 3 | string | file extension | C |
| 4 | string | resolved IP address | C |
| 5 | bool | request has parameters | C |
| 6 | short | response status | C |
| 7 | short | MIME type code | I |
| 8 | int | response length | C |
| 9 | string | page title | C |
| 10 | string | cookies set | C |
| 11 | long | time, epoch ms | C |
| 12 | editable string | comment, plain form: read when field 27 is null; usually absent from the record | I |
| 13 | byte | highlight: 0 none, 1 red, 2 orange, 3 yellow, 4 green, 5 cyan, 6 blue, 7 pink, 8 magenta, 9 gray | C for 1 and 6 |
| 14 | int | proxy listener port | C |
| 15 | byte array | request as received | C |
| 16 | byte array | request after automatic modification | I |
| 17 | byte array | request as edited by the user | I |
| 18 | byte array | response as received | C |
| 19 | byte array | response after automatic modification | I |
| 20 | byte array | response as edited by the user | I |
| 21, 22, 23 | plain list | HTTP/2 header pairs of the three requests | I |
| 24, 25, 26 | byte | protocol of the three requests: -1 unknown, 0 auto, 1 HTTP/1, 2 HTTP/2 | C for 1 and -1 |
| 27 | notes | comment (newer form); Burp writes an empty notes record for no comment | C |
| 28, 29 | long | ms to response start, ms to response end; 0 is a measured time (a local server) | C |
| 30 | long | time the response ended, epoch ms | I |
| 127 | int | class constant, 2048079167 | C |

For an HTTP/2 message the byte-array field holds only the **body** and the head
is the header-pair list (I). A header pair is Zky `{1: name, 2: value}`, both
byte arrays. No wire form exists, so the importer writes an HTTP/2 head from the
pairs and reports how many messages it rebuilt.

### URL: Zy4 / HttpMessageRecordSchema

| id | kind | meaning | |
|---|---|---|---|
| 0 | record | service (Zy9) | C |
| 1 | byte array | path and query | C |
| 2 | int | offset of `?` in field 1, or -1 | C |
| 3 | int | length of field 1 if it has a query, or -1 | C |
| 4 | byte array | cache Burp fills when it is null | I |
| 5 | int | cached hash, 0 until computed | C |

### Service: Zy9 / HttpServiceRecordSchema

| id | kind | meaning | |
|---|---|---|---|
| 0 | string | host | C |
| 1 | int | port | C |
| 2 | bool | TLS | C (false) |
| 5 | byte array | IP address, 4 or 16 bytes | C |

### Stored message: Zkp / StoredHttpMessageRecordSchema (site map)

| id | kind | meaning | |
|---|---|---|---|
| 0 | byte array | request | C |
| 1 | byte array | response | C |
| 2 | int | response length | C |
| 3 | long | time, epoch ms | C |
| 4 | editable string | method | C |
| 5 | short | status | C |
| 6 | short | MIME type code, as in a history item | C |
| 7 | editable string | page title | C |
| 8 | int | 0 in every node seen | I |

### Site map: Zk6

| id | kind | meaning | |
|---|---|---|---|
| 0 | map | service to host node | C |
| 1 | map | URL to folder node | C |
| 2 | map | URL to path node | C |
| 3 | set | all nodes, each with a byte of flags as its value | C |
| 4 | plain list | empty in the files seen | C |

Every node has the base fields (Zkb / SiteMapNodeRecordSchema2): 0 URL, 1 name
string, 2 parent node, 3 plain list of child nodes (C). The variant byte is 1
host, 2 folder, 3 path (Zkk), 4 query or body variant of a path (Zk2) (C).
Variants 3 and 4 hold their stored message at field 33, and at field 34 a record
`{1: byte highlight, 2: notes comment}` (C for none of either). Variant 3 holds
at field 35 a record `{0: plain list of issues}` (C). The importer walks both maps and every child list, visiting each
node once.

### Target scope

Root 4 (Zdk) field 7 (Zko / SiteMapDisplayFilterDataSchema) holds 27 include
scope (C) and 28 exclude scope (I). Each is Zk9: 1 plain list of advanced rules,
2 plain list of simple rules.

| Rule | id | kind | meaning | |
|---|---|---|---|---|
| Zk5 (simple) | 0 | bool | enabled | C |
| | 1 | string | URL prefix | C |
| | 2 | bool | include subdomains | I |
| Zk4 (advanced) | 0 | bool | enabled | I |
| | 1 | int | protocol: 0 any, 1 HTTP, 2 HTTPS | I |
| | 2, 3, 4 | string | host, port, file regular expressions | I |

### Repeater: Zdq; tabs Zdu / RepeaterRequesterRecordSchema

Zdq field 1 is a plain list of tabs (C). Variant 0 is an HTTP tab; variant 1 a
WebSocket tab, which is not imported.

| id | kind | meaning | |
|---|---|---|---|
| 0 | editable string | tab name | C |
| 2 | plain list | sent history (Zdg) | I |
| 3 | record | service | C |
| 4 | byte array | current request | C |
| 5 | plain list | current request's HTTP/2 header pairs | I |

History entry Zdg: 0 service, 2 request, 3 response, 4 time, 10 HTTP/2 header
pairs (all I: the tab was never sent). The tab has no response field of its own;
the importer shows the newest history response when that entry's request equals
the tab's.

### Scanner issue: Zti / ScanIssueRecordSchema

Checked on two issues an extension raised, so C means "for those"; no issue of
Burp's own scanner was seen.

| id | kind | meaning |
|---|---|---|
| 1 | record | service |
| 2 | byte array | path |
| 6 | byte | severity, used when 8 is 0 (C) |
| 7 | byte | confidence, used when 9 is 0 (C) |
| 8 | byte | severity override: -1 false positive, 1 info, 2 low, 3 medium, 4 high |
| 9 | byte | confidence override: 1 tentative, 2 firm, 3 certain |
| 10 | int | read as the type when 15 is 0; 0 in the issues seen |
| 15 | int | issue type index, 0x08000000 for an extension's issue (C); names come from WebProbe's table |
| 16 | map | the issue's own texts: the field is the set itself, the key a code, the value a string (C) |
| 12 | plain list | evidence (polymorphic; its fields 32 to 35 point at message records) |

The keys of field 16 are 0x0f name, 0x10 background, 0x11 remediation
background, 0x26 detail and 0x27 remediation (C). Name, detail and remediation
are imported, the last two as untrusted HTML. For its own issue types Burp
generates the text from the type: that text is not in the file and **not
imported**.

Evidence message: Ztm `{0: service, 1: URL, 2: request, 3: response, ...}` (I).
The importer treats a record reached from evidence fields 32 to 36 as a message
when field 2 is a byte array that starts like a request line.

### Organizer: Zyy; items Zyq / OrganizerItemRecordSchema2

Zyy field 2 is a paged list of items (C).

| id | kind | meaning | |
|---|---|---|---|
| 1 | byte array | request | C |
| 2 | plain list | request HTTP/2 header pairs | I |
| 4 | byte array | response | C |
| 6 | editable string | source tool | C |
| 7 | notes | comment | I |
| 8 | byte | highlight, as for history | I |
| 10 | record | URL | C |
| 13 | long | time, epoch ms | C |
| 14 | byte | status: 1 new, 2 in progress, 3 postponed, 4 done, 5 ignored | C for 1 |
| 16 | editable string | collection key | C |

Collections (Zyy field 1, Zyg) are not imported; items land in the Inbox.

### WebSocket history: Zdj / ProxyInterceptedMessageRecordSchema (all I)

| id | kind | meaning |
|---|---|---|
| 0 | int | number |
| 1 | record | upgrade URL |
| 3 | int | opcode |
| 4 | long | time, epoch ms |
| 8 | bool | client to server |
| 9, 10, 11 | byte array | payload as received, auto-modified, edited |
| 14 | int | connection id |

## Writing

`scripts/burp-append-check.py` (history), `scripts/burp-tools-check.py` (the
rest) and `app/project/src/burp_project/write.rs` with its modules write this
layout; change them together. Burp has accepted plain HTTP/1 history items from
the first script and from the Rust writer (see "Confirmed by Burp"), and, on
2026-12-23, an export of every kind: annotations, site map entries, issues, a
Repeater tab and an Organizer item. Not shown to Burp yet: a history item with
no response, an HTTP/2 message, and an edited request or response pair (#1761).

**What may be written.** A copy of a project Burp wrote, never the original,
with a schema version on the writer's checked list (231), one segment, and a
new file name; or a new project ("A project with no base"). Build it under a temporary name and link it into place, so a
failure leaves nothing behind.

**Allocation.** Take next-free (header 56), round up to an even address, write
there, set next-free to the end. Never overwrite a live structure except the
fixed-width slots named below. If the end passes the file length, extend the
file first by doubling its length until it fits, adding at most 128 MiB at a
time; Burp maps whatever length it finds. (Burp has opened files grown by
doubling below 128 MiB; the larger steps are not checked.)

**A history item** is one record, variant 1, with the fields of the table above
in the order 127, 0 to 11, (12), 13 to 30. Null pointers are 0. A plain HTTP/1
item sets 24 to 1, and 25 and 26 to -1; 16, 17, 19 to 23 are null. Field 14 is
the listener port. Field 7 is 0x0100 HTML, 0x0103 script, 0x0102 CSS, 0x0203
PNG, 0x0104 JSON (seen values; the rest are unknown). The URL record (variant
0) points at a service record, which existing items share.

**A Repeater tab.** A record of variant 0 and version 2 with the fields in the
order 127, 0, 1, 32, 2 to 11, 33, appended to the plain list at Repeater field 1.
The order of that list is the order of the tabs; nothing else counts them.

| id | kind | value of a new tab |
|---|---|---|
| 127 | int | class constant 367242080 |
| 0 | editable string | name |
| 1 | int | index of the history entry shown, -1 for none |
| 32 | record | tab group, null |
| 2 | plain list | history (room for 10) |
| 3 | record | service |
| 4, 5, 6 | byte array, list, byte | request, HTTP/2 headers (null), protocol 1 |
| 7 | record | settings: 0, 1, 4, 6 and 7 true, 3, 5, 8 and 9 false, 2 int 0, 10 null, 11 int 600000 (timeout, ms); what Burp gives a tab made from its defaults |
| 8 | bool | false |
| 9 | notes | no comment |
| 10 | record | `{0: empty plain list}` |
| 11 | record | `{0: int -1}` |
| 33 | record | `{0: long, 1: long}`, a random UUID |

(All C but the group.) With field 1 at -1 or an empty history Burp shows field 4;
otherwise it shows the history entry in its place (I). So a last response is
written, as one history entry with field 1 at 0, only when it answers the
request in the tab. A history entry (all I, no project with one was seen) is
variant 1: 0 service, 1 URL, 2 request, 3 response, 4 long time sent, 5 long 0,
6 int response length, 7 short status, 8 and 9 int 0, 10 null, 11 byte protocol,
12 to 14 null strings, 15 long 0.

**A site map entry.** History rows do not make site map entries: Burp shows only
the nodes in the file. An exchange belongs to

* a **path node** for the URL without its query, when it is a GET with neither
  query nor body, or else
* a **variant 4 node** below that path node, one for each different query, body
  and method. The path node is then made without a message if it is new.

Above a path node are a **folder node** for every `/` of the path but the first
and a **host node**. `/a/b/c?x=1` has the host, folders `/a` and `/a/b`, path
`/a/b/c` and a variant node. Records, with the fields in this order:

| Variant | Fields |
|---|---|
| 1 host | 0 URL with path `/`, 1 name `scheme://host` and the port when it is not the scheme's own, 2 null, 3 children, 32 editable string IP address (null until Burp has looked it up) |
| 2 folder | 0 URL without a slash at the end, 1 last part of the path, 2 parent, 3 children |
| 3 path | 127 int 518968532, 32 state, 33 message, 34 marks, 35 `{0: issues}`, 36 null, 0 URL, 1 last part of the path or `/` when it ends in one, 2 parent, 3 children |
| 4 query or body | 127 int 968708621, 32 to 34 as above, 35 int hash, 36 byte kind, 0 URL with the query, 1 name, 2 path node, 3 null |

Field 3 is null until there is a child. State (32) is `{0: byte, 1: short 0, 2:
null, 3: empty plain list, 4: short 0, 5: byte 0}`, byte 0 being 2 for a node
that was requested and 0 for one that was not. The message (33) and marks (34)
records are there in both cases, empty in the second.

Kind and hash of a variant 4 node (C for 1 and 2; Burp computes both when the
kind is 0, I):

| Kind | When | Hash | Name |
|---|---|---|---|
| 1 | GET with a query | `q`, the 31-hash from 1 of the query's bytes | the query |
| 2 | any body, or a query with another method | `((31 + q) * 31 + method) * 31 + body`, where `q` is 0 without a query and the body's hash is a 31-hash from 0 | the body, or the query without one |
| 3 | another method with neither | that of the method's text | empty |

Names are cut at 100 characters.

What a writer must update, all of it required:

1. The map of the node's variant (site map field 0 host by service, 1 folder and
   2 path by URL): the key is the service record or the node's own URL record.
   Burp finds nodes only by these. Variant 4 nodes are in none.
2. The parent's list of children, appended.
3. Field 36 of a path node that got a variant 4 child: an index of such children
   that Burp makes again when it is null. Set it to null.
4. The set of all nodes (field 3), with the node's flags: 1 shown, 2 requested,
   bits 2 to 4 the confidence and bits 5 to 7 the severity of the most serious
   issue at or below the node (severity 7 for a false positive), stored as a
   signed byte widened to a long. **A node that is not in this set is not shown.**
   Burp keeps it instead of filtering again on opening the project. A new path or
   variant 4 node gets 1, and 2 when requested; the nodes above it get 2, and are
   entered with 0 if they were missing.
5. In each index: the entry count, and the buckets when they must double (section
   2).

A path node without a message, one Burp knows from a link or made for a variant
4 child, takes the message of a later request in place: its message slots, the
state byte and the null comment are fixed-width slots. One that has a message
keeps it. Paths compare without regard to case.

Left out: a request without a response, a path with a `;` (Burp hashes it
without session identifiers) or a `#`, and the whole site map when an index has
another hash version than 3.

**An issue.** The record of section 3 with the fields 0 to 17 in order: 0 a random
positive long, 1 service, 2 path without the query (bytes), 3 the same as a
string, 4 and 5 null, 6 and 7 severity and confidence, 8 the user's severity (-1
for a false positive, else 0), 9 and 10 zero, 11 byte 0, 12 plain list of
evidence, 13 and 14 null, 15 type, 16 texts, 17 false (C). The texts are a hash
set with numbers as keys (no field 4) of 32 buckets.

* A type Burp defines (WebProbe's table and Burp's have the same 183): field 15
  is that type, and the texts hold only 0x26, the detail, and 0x27. Burp takes
  the name and background from the type. For an issue of its own it fills 0x26
  and 0x27 itself when they are first shown, and reads them from there afterwards,
  so a detail written there is shown in place of Burp's (I).
* Any other: field 15 is 0x08000000 and the texts also hold 0x0f, the name (C).

Evidence is a record of variant 1 `{32: null, 33: message}`, the message `{0:
service, 1: URL, 2: request, 3: response, 4 and 5: empty plain lists (highlight
marks), 6: short status, 7: int response length, 8: long time, 9: false, 10:
null, 11: byte protocol, 12: null, 13: false}` (C).

What must be updated:

1. The list of issues at field 35 of the **path node** for the issue's path. When
   the site map has no such node it is made, holding the evidence's exchange.
2. The flags of that node and of every node above it, when the issue is more
   serious than what they carry. Order of severity and confidence, most serious
   first: 4/3, 4/2, 3/3, 4/1, 3/2, 2/3, 3/1, 2/2, 2/1, 1/3, 1/2, 1/1, false
   positive.
3. The Dashboard's list, which Burp does not make from the site map: root field 7
   field 3 is a paged list of `{0: int index from 0, 1: byte 1 (issue found), 2:
   long time, 3: byte 0, 4: null, 5: the issue, 6: int task, -1 for none}`.
   2026.11.3 writes three more fields, 8 to 10, all zero (C).

**An Organizer item.** A record of variant 0 and version 4 with the fields 1 to 18
in order, appended to the paged list at Organizer field 2 (all C):

| id | value of a new item |
|---|---|
| 1, 2, 3 | request, HTTP/2 headers (null), byte protocol |
| 4 | response, or null |
| 5 | int number: Organizer field 3 plus one |
| 6, 7, 8 | tool name (editable string), notes, highlight |
| 9 | string method |
| 10 | URL |
| 11 | int count of query and body parameters |
| 12 | short status |
| 13 | long time, epoch ms |
| 14 | byte item status |
| 15 | short MIME type code |
| 16 | editable string `DEFAULT`, the collection every project has |
| 17, 18 | int ms to response start and end, 0 when not known |

Set Organizer field 3 to the new number. Nothing else refers to an item.

**Services.** Root field 5 is a plain list of every service record. Use the one
with the same host, port and TLS flag; otherwise write `{0: host, 1: port, 2:
TLS, 3: 0, 4: 0, 5: null, 6: 0}` (the form of a service Burp has not resolved;
field 6 is a hash it computes when 0) and append it to the list.

**Request line.** Burp stores requests in origin form. A request a client sent
to WebProbe as an HTTP proxy is in absolute form: when its scheme and authority
name the item's service, those bytes alone are removed.

**Changed messages.** Where the message was changed before sending, the
received form goes in field 15 (18) and the sent one in 17 (20), with 26 set
for the request. Field 8 and the status describe the sent response.

**MIME codes** (field 7): 0 none, 1 unrecognised, 256 HTML, 257 text, 258 CSS,
259 script, 260 JSON, 262 XML, 515 PNG.

**No comment.** Field 27 points at `{1: the pool, 2: null}`, with the pool from
header 40. When header 40 is 0, write an empty pool and its holder and put the
holder's address there, as Burp does.

**A changed comment or highlight** of an item in the file. The highlight is one
byte at field 13: write it in place. For the comment write new chunks and a new
notes record (field 2 null for no comment) and put its address in field 27,
which is a fixed-width slot; when the record also has field 12, set that to
null, because Burp reads it when 27 is null. The old chunks stay behind unused.
Only when the record lacks field 13 or 27 is it written again with them, same
variant and version, and the nine bytes at its first place become the forward
pointer. The item keeps its place in both lists, and nothing else changes.

**Unknown values.** 28, 29 and 30 are -1 when not measured. A record without a
response has status, length and MIME 0 and field 18 null. An HTTP/2 message
kept as text is written as it is with protocol -1: Burp's own header-list form
is not written.

**Numbers.** New items are numbered from the larger of proxy field 4 and the
last item's number.

**Strings** have 0 as field 1. An **editable string** holds the Java
`String.hashCode` in field 1, 32 in field 2, and a plain list of 32-character
arrays (array count 32, padded with zeros), the list's pointer array having at
least 10 slots.

**Adding to the history.** Append the record's address to proxy field 0 and, if
it passes the display filter, to field 1; set proxy field 4 to its number (the
previous value plus one).

**Appending to a paged list.** With `n = start + size`: while the page list has
`n / page size` pages or fewer, append a new pointer array of page-size slots to
it (one page at most: a larger gap is damage). Put the address in slot
`n % page size` of page `n / page size`, then set size to `size + 1`.

**Appending to a plain list.** Put the address in slot `size` of the pointer
array, first replacing the array by a longer copy when it is full; then set the
size.

Not needed for history rows: any index by item number, or any checksum. The site
map does not follow the history: see "A site map entry".

### A project with no base

A new project is the records below, all empty; everything else is then added to
it as to a copy. `scripts/burp-new-check.py` and
`burp_project/write/fresh.rs` write it, record by record, from this section.
"Needed" is read from the 2026.7.1 code (I), and the shapes are those of the
2026.11.3 file (C). Burp 2026.11.3 opened files of both writers on 2026-12-23
with no error or repair prompt; it asks once about a project of another
installation. In the script's files every kind was in place. In the Rust
writer's file the history rows, highlight and note were; its site map, issues,
Repeater and Organizer were not looked at once Burp had finished loading.

**What Burp needs.** On opening, Burp calls a project corrupt when one of these
is null: the root, root 8, the site map's fields 0 to 3, the Proxy history's 0
to 3, the tasks' 1 to 3, Repeater's 1, root 5. The code behind each tool then
follows most of the others without a test, so every record is written. The null
fields are the ones Burp tests or fills:

* Root 0, the installation the project belongs to. A project of another
  installation, or of none, may make Burp ask whether to trust the file; Burp
  then sets the field.
* Root 4, the project options. Burp makes a record of its defaults, applies the
  user's default project configuration to all sections, and notes the repair in
  the event log. So no options are written, and none are invented here.

**Header**: as the table in section 1, with 12 and 14 both 231, a random number
above 0 at 16, `i64::MAX` at 48, and 0 between 20 and 40. The file starts at 32
KiB and doubles until the records fit: about 82 000 bytes, so 128 KiB.

**Empty structures**, in bytes of the record itself:

| Structure | Record | Size |
|---|---|---|
| plain list | `{0: 0, 1: array of 10 null slots}` | 22, array 88 |
| paged list of width w | `{0: 0, 1: w, 2: plain list, 3: 0}`, no page until the first item | 36 |
| index table | `{0: 32, 1: 512, 2: plain list of one page of 512 null slots, 3: 0}` | 36, page 4104 |
| keyed set | `{0: 0.75, 2: 0, 1: 24, 3: table, 4: 3}`, fields in that order | 41 |
| number set | `{0: 0.75, 2: 0, 1: 24, 3: table}` | 36 |
| member set | `{0: 0.75, 1: 24, 2: 0, 3: table, 4: 3}` | 41 |
| map | `{0: keyed set}` | 15 |

**Comment pool** (header 40): `{0: {1: paged list, 10}}`.

**Root**: variant 0, record version 7, the fields in this order. A version is 0
where none is named.

| id | Record |
|---|---|
| 0 | null |
| 1 | Proxy history `{0, 1, 2, 3: paged list, 200; 4: int 0; 5: int 0}` |
| 2 | Repeater, version 2: `{0: int 0, 1: list, 2: int 0, 4: list, 5: {0: list, 1: int 0}}` |
| 3 | site map, version 2: `{0, 1, 2: map; 3: keyed set; 4: list}` |
| 4 | null |
| 5 | list of services |
| 6 | string, the file name |
| 7 | tasks, below |
| 8 | `{0: null}` |
| 9 | paged list, 50 |
| 10 | `{0: {0: null}, 1: int 0, 2: int 0, 3: list, 4: false}` |
| 11 | `{1: map, 2: map}` |
| 12 | crawl data, below |
| 13 | Organizer, below |
| 15 | string, 20 random characters of `a-z0-9` |
| 16 | `{0, 1, 2, 3: map; 4: null; 7: null}` |

**Tasks**: `{1: list of tasks, 2: list of resource pools, 3: paged list, 200, 4:
{1: byte 2, 2: int 3}, 5: false, 6: int -1, 7: int -1, 8: int tasks, 9: int
tasks}`. The one pool is Burp's default, its fields in the order 1 int 0, 2
true, 3 string "Default resource pool", 4 true, 5 int 10 (requests at a time), 6
false, 7 int 500, 12 true, 13 true, 14 false, 15 false, 16 null, 8 false, 9
false, 10 int 0, 11 int 0.

**Crawl data**: `{1: variant 3 {1: list of 2: variant 1 {1: number set} and
variant 2 {1: number set}, 2: member set}, 2: version 1 {1: map, 2: {1: int 1}},
3: number set, 4: number set, 5: null, 6: number set, 7: null, 8: true}`.

**Organizer**, version 1: `{1: paged list, 10, with one collection; 2: paged
list, 10; 3: int 0; 4: display filter}`. The collection is `{1: string
"DEFAULT", 2: string "default", 3: null, 4: null, 6: long 0, 5: null, 7: null}`.
The filter, version 1, has 1 to 15, 23 to 37 and 40: 4 to 15 and 33 to 37 true;
23, 28 and 30 editable strings (empty, `asp,aspx,jsp,php`,
`js,gif,jpg,png,ico,css,woff,woff2,ttf,svg`); 40 a member set; the rest false.

**No live task.** Burp makes its two live tasks only in a project it creates
itself, not on opening a file. Without them the Dashboard is empty, and Proxy
traffic is recorded in the history but not added to the site map, until the user
adds a live task. `burp-new-check.py --crawl-task` writes one, "Live passive
crawl" (task variant 4), to learn whether Burp takes it; the exporter writes
none until that is confirmed. A live audit task would need a whole scan
configuration and is not tried.

### Knowing what a file holds

A WebProbe project remembers the file it was imported from: which history rows
came from it, with Burp's number, note and highlight of each. A row whose note
or highlight differs from that was changed in WebProbe, and only such rows are
written back; one changed in Burp too since the import gets WebProbe's. Every
export adds a record of the same form for the file it wrote (the last eight are
kept), so an export onto an earlier output adds only what is new to it. Of the
other tools the records keep a digest of each item: for a Repeater tab its
target and request, without carriage returns; for an Organizer item its service
and request likewise; for an issue its type, name, host and path.

### Not written (open)

* WebSocket history, Intruder tabs.
* Organizer collections (every item goes to the default one), changes to an item
  the file holds, and items whose service is not known.
* Changes to an issue the file holds (its severity, or that it is a false
  positive), the highlight marks of evidence, and an issue whose port and
  protocol WebProbe does not know.
* Changes to a site map entry the file holds, and its comments and highlights.
* Changes to a Repeater tab the file holds: a tab whose request was edited is
  written as a new one, and a new name alone is not written. Earlier sends of a
  tab, tab groups and WebSocket tabs are left out.
* Other changes to imported items than their note and highlight.
* In a project with no base: target scope, project options and a live task.
* Rows of the Scanner and crawler are written as Proxy history, and counted. The
  Scanner's make no site map entry.
* Burp's display filter is not evaluated: every new item joins the filtered
  view.

## 4. Not imported

Logger, Intruder attacks and results, Sequencer, Comparer, Decoder, Collaborator
interactions, scan tasks and audit items, crawl data, content discovery, shared
collections, settings and configuration (other than target scope), Organizer
collections, WebSocket Repeater tabs, match-and-replace rules, extension data, AI
records, the text Burp generates for its own issue types and highlight marks.

## 5. Schema versions

The file seen declares 231; the 2026.7.1 build the ids come from writes 226.
For any other version the importer reads what it can by field id, says so in its
report, and counts whatever it could not read. It never assigns a meaning to a
field id it does not know.

## 6. Reading a file safely

Check every address and length against the file; follow at most 64 forwards;
visit each site-map node once; bound list sizes by their arrays; copy each byte
array once, and stop copying once the copied total passes twice the file size.
Records may overlap or be shared, so every total is bounded by the file size
too: list slots, characters of text, bytes searched for a request line, and
items (one for each 64 bytes). Check a message rebuilt from HTTP/2 headers
against the limit before building it. An include rule whose text cannot be read
is left out, because an empty expression matches every host. Close Burp before
importing: the file is mapped.

## Import of a large project, measured (BP-5)

Measured 2026-12-23 with `project/examples/burp_open.rs` (release build), which prints counts, times and sizes only.

The file: a project made by Burp Suite Professional 2026.11.3 from a local demo target through its proxy: 4,400 requests with a 270 KB body each (half random text that does not compress or repeat, half repetitive text) and 600 small ones, on top of a small seeded project. Burp was stopped by killing it, so the count Burp itself would show was not read off its window.

| | |
|---|---|
| Burp project file | 1,152 MB, schema 231 |
| Read (the whole file parsed) | 2.20 s |
| Found | 4,979 history items, 5 site map entries, 3 Repeater tabs, 2 issues, 2 scope rules, 3 Organizer items; 35,047 records, 9,981 messages holding 1,122 MB |
| Converted to a WebProbe project in memory | 1.58 s |
| Saved as a database project | 18.80 s, 446.6 MB (39% of the Burp file) |
| Loaded back | 2.63 s, 4,979 history items |
| Whole run | 30.1 s wall, 86 s of processor time |
| Peak resident memory | 1,226 MB |

What this shows and what it does not:

- The time is dominated by the save (compressing and hashing the bodies), not by reading Burp's format.
- Peak memory is about the size of the Burp file: the import holds every message in memory before the save. A project of several gigabytes needs that much memory today; importing in batches is the fix, and it belongs with the history index work (DL-6).
- The size ratio depends on the traffic: half of these bodies were random and do not compress. Text-heavy traffic gives a smaller ratio.
- Machine: 16 GB, shared with other work at the time (load average about 7); the figures are one run, not a mean.
