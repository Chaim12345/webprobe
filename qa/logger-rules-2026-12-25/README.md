# Logger rules on 100,000 rows: what they cost, and what the window waits for

Taken on 2026-12-25 for row 11 (Logger++) of `docs/BAPP-NATIVE-COVERAGE.md`,
issue #1752. A filter expression, highlight rule or regex column that reads
headers or bodies was evaluated on the window's thread for every row whose
messages were at hand, all in the frame after the rule was set. A worker does
that now, and the rows join the table in parts.

## Result

- **The window no longer waits for the messages.** With bodies of 2 KB the
  longest frame was 167 to 201 ms and is 95 to 117 ms. About 90 to 110 ms of
  that is building the table of 100,000 rows, which happens without any rule
  too and is not changed here.
- **The whole answer takes longer than before**: 0.2 to 0.3 s instead of
  0.2 s, and 0.8 s when the filter keeps every row and the table is sorted by
  a column. The table takes in at most 1,000 rows in a frame, and each finds
  its place among the others. The window can be used meanwhile.
- **The gain grows with the bodies.** The old wait was the table and the
  reading together. Reading 100,000 bodies of 20 KB takes 0.4 to 0.65 s (second
  table), which is now the worker's. This case was measured in the engine
  only, not in the window.
- Later frames look the answers up: at most 1.4 ms, as without rules. No body
  is read again.
- **The Logger keeps 5,000 rows unless its limit is raised.** 100,000 is the
  number that was asked for; the limit was raised in the test. At 5,000 rows
  all of this is about a twentieth.

## Frames of the Logger tab

Three runs of each version in turn, lowest to highest, in ms. 100,000 rows
with bodies of 2 KB held in memory. "Longest" is the longest frame until the
answer was complete, "all" the time until it was.

| Expression | Rows kept | Longest, before | Longest, after | All, before | All, after |
|---|---:|---:|---:|---:|---:|
| none (first frame) | 100,000 | 89 to 102 | 101 to 110 | | |
| `status >= 400 OR path matches ...` | 100 | 116 to 130 | 133 to 139 | 116 to 130 | 133 to 139 |
| `response.body contains "admin"` | 100 | 193 to 201 | 101 to 104 | 193 to 201 | 275 to 279 |
| `response.body matches /"role":"(admin\|root)"/` | 100 | 174 to 182 | 95 to 104 | 174 to 182 | 209 to 266 |
| `response.body contains "lorem"` | 100,000 | 167 to 182 | 94 to 101 | 167 to 182 | 291 to 333 |
| `response.body contains "ipsum"`, sorted by a column | 100,000 | 192 to 201 | 100 to 117 | 192 to 201 | 766 to 821 |

The first two rows do not use the worker and run the same code before and
after; their difference is the spread of the machine.

## The rules alone

The engine's part on one thread, without the window, one run. The messages
are history items in the body store.

| Rules | Reads messages | Bodies of 2 KB | Bodies of 20 KB |
|---|---|---:|---:|
| `status >= 400` | no | 7 ms | 7 ms |
| `path matches /items\/\d+00$/` | no | 8 ms | 9 ms |
| `response.header.content-type contains "json"` | yes | 110 ms | 103 ms |
| `response.body contains "admin"` | yes | 146 ms | 484 ms |
| `response.body matches /"role":"(admin\|root)"/` | yes | 132 ms | 384 ms |
| column from a response header | yes | 112 ms | 143 ms |
| filter on status, highlight and column from the body | yes | 169 ms | 651 ms |

## How it was taken

```sh
cd app
cargo test --release -p webprobe --bin webprobe logger_rules_frames -- --ignored --nocapture
cargo test --release -p webprobe-engine --lib logger_rules_cost -- --ignored --nocapture
```

"Before" is the same report added to the view's files of parity `7bb9265`.
`frames.txt` has the raw lines. Machine: Linux 6.18, 4 processors (Intel Xeon
2.1 GHz), release build. The frames are made without a graphics card or a
display: painting on the screen is not in them.

## What this does not show

- Messages that are only in a project file: they were already read by a
  worker before. How long that takes depends on the disk and was not measured.
- Compressed bodies, bodies of different sizes, and other machines.
