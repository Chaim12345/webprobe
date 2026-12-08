# UI parity inventory, 12 partial tabs (part of #605, #258)

Prepared on 2026-12-08, the day this PR was opened, against `parity/2026-11-17` at `52ae9b76`. The evidence
files below are dated 2026-12-07, so they predate this page. Built from the existing
evidence only: `qa/parity-scores-2026-12-07.md` (GUI-driven scorecard),
`qa/drive-2026-12-07/README.md` (#674), `qa/burp-comparison-2026-12-07/README.md`
(#738, Burp driven end to end) and the merge history of `parity/2026-11-17`
since. No row below was driven fresh by this document; rows that still need a
live drive on the current head say so in the last column. Logger scored
**match** and is not listed.

Columns: **Burp public behaviour** is what Burp's published documentation or
the live Burp run shows. **Driven in WebProbe** names the evidence. **Live Burp**
says whether the surface was compared against a running Burp (#738), as
opposed to documentation only. **Open divergence** is what is still different
on the current head, with the tracking issue where one exists.

| # | Tab | Driven in WebProbe | Live Burp | Open divergence on current head | Needs a fresh drive |
|--:|---|---|---|---|---|
| 1 | Dashboard | Task cards, Summary, Audit items, Event log (#674). Merged but not driven: Live crawl view (#816, UI-DB-03) and per-task progress/log/audit items (#588, for #578). The scorecard found the view absent and these details global | No (docs only; #738 scoped Dashboard out) | Task configuration text: the live crawl and live audit lines are fixed strings, and a queued scan shows the placeholder "The scan configuration selected for this task" because `ScanTask` stores no configuration name (`app/src/dash_view.rs` `task_configuration`). Burp shows the chosen configuration per task. The Event log also clips text (reported by the CTO review; no issue linked here). The Task log card still reads the global event list (last eight events of all tasks), so the per-task log is an open divergence, not delivered. | Live crawl view, per-task counters and per-task log on 52ae9b76 |
| 2 | Target | Site map, contents, Scope add/remove, Issues subtab (#674) | Scope behaviour confirmed from Burp docs; advanced scope fields confirmed in the live run (#605 comment) | Advanced scope control landed (#729, #747). Out-of-scope request handling (drop or intercept by scope) is not on Target: WebProbe has Proxy "Drop all" only. Not re-driven since #729 | Advanced scope table, Paste URL / Load, columns |
| 3 | Proxy | HTTP history, filters, HTTP and WebSocket intercept, Match and replace end to end (#674, #686), history counts and empty states (#807) | Yes: intercept hold/forward, history (#738) | Proxy settings open the global Settings window, not an in-tab panel (deliberate, `app/src/ui/proxy.rs`). Hop-by-hop headers normalised differently upstream (`Connection`, `Proxy-Connection`) | History hover and tooltips (#807) |
| 4 | Intruder | All four attack types, seven payload types, Resource pool, Settings, CSV export, attack config save/load (#674, #682, #812), Pitchfork (#819) | Yes: Sniper substitution (#738) | Burp sends one extra unmodified baseline request, WebProbe does not | Auto-pause and Save/Load attack config on the current head |
| 5 | Repeater | Send cycle, tab groups (#674), connection reuse and options export (#799, #823) | Yes (#738) | None recorded. Not re-driven since the options and connection-reuse merges | Groups menu, options export |
| 6 | Collaborator | Loopback HTTP and DNS listeners, payload, interaction row (#674) | Partly: #738 ran live Burp and checked payload generation; its comparison records that polling tools exist, not an exercised poll. Remote registration was blocked by sandbox egress | Public/private interactsh registration unverified (#610); private server CA via `WEBPROBE_EXTRA_CA` merged (#815) | Private server path needs a configured server |
| 7 | Sequencer | Manual load (20 tokens), live capture (11,530 tokens), Stop and live counts (#587, #596) | Yes: capture and entropy (#738) | Burp's statistical suite is deeper (bit-level analysis, more tests). Pause/Resume, Copy and Save tokens, Analyze now: not checked on the current head | Controls row on the capture window |
| 8 | Decoder | Smart decode, Decode-as, Encode-as Base64, SHA-256 known answer (#674) | Yes: Base64 and SHA-256 (#738) | None recorded | Hash list vs Burp's list (count differs in the notes: about 100 here) |
| 9 | Comparer | Paste, file Load, Words, Bytes, Characters, HTML export (#674) | Yes: Words (#738) | None to fix. Characters mode is an extra (see Extras) | Bytes view |
| 10 | Organizer | Collections, rename, Move, Share JSON export, Delete, Highlight, Status menu (#674, #817) | Yes: add and list (#738) | Different model: Burp keeps Organizer separate from the site map (#738 note). Copy to collection not clicked separately | Copy to collection |
| 11 | Extensions | Installed > Add (Java and process), Details/Output/Errors, six subtabs, Bambda compile-and-preview, BCheck load (#674, #687, #701) | No (Burp docs only; #738 scoped it out) | Suite tabs open in a separate extension-owned window, not embedded. BApp Store is a 3-item local catalogue, not an online store. Both recorded as honest divergences | Open-tab window, Bambda cold compile (#687) |
| 12 | Discover | Setup checklist live values, Send sample traffic (#674) | No (docs only) | Cards are mostly external-document links; Copy/Export CA certificate not clicked | CA copy and export actions |

## Evidence slices merged since this page was written (#1044)

Each slice left a qa directory with a README, shots and the divergences it
found. Every slice drove WebProbe and the reference Burp on the same surface
except the Decoder slices r1b and r1c, which record Burp's behaviour only (known
answers for the codec work); they are not cross-tool comparisons. The tracking
issues below are the open "match Burp or keep WebProbe" owner decisions that
came out of it. The numbered rows above are not rewritten: where a row says
"Needs a fresh drive" or "docs only", read it together with the slice here.

| Tab | Slice (PR) | Evidence | Open divergence issues |
|---|---|---|---|
| Dashboard (row 1) | #1032 tasks rail, summary and configuration surfaces | `qa/dashboard-r1` | #1027 (new scan configuration surface), #1028 (new live task has no dialog), #1029 (task cards), #1030 (Issues sub-tab), #1031 (audit items surface) |
| Target (row 2) | #957 site map, scope surface and issues | `qa/target-r1` | #951 (leaf label with query string), #952 (contents columns), #953 (scope tab surface), #954 (site map filter), #955 (Issues sub-tab), #956 (Inspector pane absent) |
| Proxy: match and replace (row 3) | #943 | `qa/proxy-matchreplace-r1` | #938 (rule editing surface), #939 (HTTP in-scope toggle absent), #940 (default rule set), #941 (WebSocket match-and-replace placement), #942 (history keeps the original message) |
| Repeater (row 5) | #977 send cycle, tabs and send-groups | `qa/repeater-r1` | #969 to #976 (group creation, group strip, group send, new-tab affordance, untargeted send, tab menu, send footer, Inspector cookies) |
| Decoder (row 8) | #950 ASCII hex decode separator behaviour (part of #926) | `qa/decoder-r1` (both tools); `qa/decoder-r1b` and `qa/decoder-r1c` (Burp only: hex encode known answers, ASCII hex decode separators) | #925 (Smart decode heuristic) and #928 (invalid Smart decode) are intended-difference candidates awaiting the owner decision; #958 (String-based stage cannot hold lone non-UTF-8 bytes) |
| Comparer (row 9) | #1019 identical-request Repeater menus | `qa/comparer-r1` (and `qa/comparer-2026-12-07`) | #988 (Characters mode), #989 (byte-diff count), #990 (HTML export), #991 (Load affordance), #992 (Send-to-Comparer entries) |
| Organizer (row 10) | #934 send-to-organizer, collections, status and notes | `qa/organizer-r1` | #930 (Share transport), #931 (Contents table columns), #932 (Notes/About editors), #933 (item context menu) |
| Extensions (row 11) | #1017 custom-checks tab, loading frame, selected output | `qa/extensions-r1` | #1002 to #1009 (Add dialog, Installed columns, Details schema, BApp Store, APIs tab, custom checks, Bambda library, settings surface) |
| Discover (row 12) | #1041 hero, setup checklist and CA actions | `qa/discover-r1` | #1036 (hero), #1037 (setup checklist), #1038 (CA actions), #1039 (send sample traffic) |

Intended-difference rows (owner decision pending; WebProbe is kept as it is until
the owner decides):

| Tab | Issue | What differs | Evidence |
|---|---|---|---|
| Decoder | #925 | Smart decode on ambiguous strings: `68656c6c6f` is read as Base64 by Burp and as hex (`hello`) by WebProbe; `deadbeef` is read as a hex integer (`3735928559`) by Burp and rejected by WebProbe (`no decoder layer recognised`). WebProbe keeps its printable-result layer detection | `qa/decoder-r1` (#924) |
| Decoder | #928 | Invalid Smart decode input: Burp gives empty output (`!!!not-base64!!!`) or a transformed string with no error (`%%%invalid%%%`); WebProbe shows the inline error `no decoder layer recognised` | `qa/decoder-r1` (#924) |

Rows still without a slice: Intruder, Collaborator, Sequencer, and Proxy
outside match-and-replace (row 3 keeps its own evidence above). Dashboard,
Extensions and Discover are now driven against Burp, so "docs only" in their
Live Burp column is out of date; Target already recorded live confirmation of
its advanced scope fields and is extended by its slice. The slice READMEs say
what was compared.

## Extras (WebProbe has it, the live Burp run did not)

- Comparer Characters mode. The live Burp run (#605 comment) found no
  Characters mode; WebProbe has Words, Bytes and Characters. Kept as an extra,
  not treated as a divergence to remove.

## What the table shows

- The "never driven" list in #605 is closed on the WebProbe side. Many rows
  still need a fresh drive on the current head (last column), so some surface
  is unverified as well as divergent.
- Three divergences are choices, not bugs: Proxy settings window, separate
  extension window, local BApp catalogue.
- Two Dashboard divergences are still open on this head: the task
  configuration text (row 1) and clipping in the Event log.
- Target out-of-scope request handling is not tracked by an issue I could find.
- Collaborator remote registration and Discover have no live comparison. #738
  ran Burp Suite Professional live: remote registration was blocked by sandbox
  egress and Discover was out of its scope. Polling was not exercised.

## Method and limits

- Driven-vs-not comes from the evidence files named above, read at the base
  commit. Nothing was built or run to write this page. Live-drive rows will be
  added when a binary is available.
- No licence, account or host text in any image referenced here.
