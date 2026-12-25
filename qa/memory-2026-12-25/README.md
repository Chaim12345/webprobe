# Memory of a whole process, 100,000 exchanges (#1696)

Measured 2026-12-25 for issue #1696, on the parity head `71a7978d` and on the
branch that makes a Logger row refer to its history item.

## Result

| What | Figure |
|---|---|
| `webprobe-headless proxy`, idle (after 200 exchanges) | 88.5 MB resident, of which 69.6 MB anonymous |
| The same after 100,000 exchanges of 1,440 bytes | 286 MB resident, of which 117 MB anonymous |
| Anonymous memory per exchange | 500 bytes |
| Mapped body store per exchange (the messages, in files) | 1,573 bytes |
| The Logger at its 5,000 rows, before the change | 4.8 MB |
| The Logger at its 5,000 rows, after | 1.0 MB |
| **Largest single cost found: the Retire.js patterns, compiled** | **46 to 48 MB, fixed, from the first passive audit on** |

MB here is 1,024 kB as `/proc` counts them.

The Logger was not the large part. It holds at most 5,000 rows
(`logger::DEFAULT_CAP`), so its copy of the rows could never be more than a
few megabytes, however long the history. A row is now 48 bytes instead of 438.

The large fixed part is not fixed here: see "Reported, not changed".

## How it was taken

- Machine: Linux 6.18 in a container, 4 cores, 15 GB. Rust 1.97. Release build (`cargo build --release --locked`), default features.
- `python3 scripts/measure-proxy-memory.py BINARY 100000`. The script starts an
  origin on 127.0.0.1 that answers every GET with a 1.1 KB HTML page and a
  `Set-Cookie`, starts `webprobe-headless --data-dir TMP proxy --port N`, and
  sends the exchanges through it over 16 kept-alive connections (about 14,000 a
  second). Each exchange has its own path; all are to one host. A request is
  about 350 bytes with its cookie header.
- Memory is read from `/proc/PID/status` (`VmRSS`, `RssAnon`, `RssFile`) after
  200 exchanges ("idle": what the first use of each part costs is then paid),
  and again after the 100,000, each time once `RssAnon` has stopped moving.
- Each case was run five times. The table gives the median; the spread of the
  anonymous growth was 2.4 MB at most between runs of one case.
- With `--logger-export FILE.csv` the Logger follows the traffic, as it always
  does in the desktop app. Without it nothing reads the Logger in a headless
  proxy, and it has no rows. The difference between the two is the Logger's
  cost (and the export's own state, which is in both columns).
- The raw figures of every run are in `results.json`.

## Headless proxy

Median of five runs, in kB.

| Build | Logger follows | Resident, idle | Resident, end | Anonymous, idle | Anonymous, end | Anonymous growth | Bytes per exchange |
|---|---|---|---|---|---|---|---|
| parity `71a7978d` | no | 90,660 | 292,996 | 71,316 | 120,172 | 48,868 | 500 |
| parity `71a7978d` | yes | 91,948 | 299,624 | 72,348 | 126,164 | 53,816 | 551 |
| this branch | no | 95,568 | 298,984 | 71,332 | 121,112 | 49,776 | 510 |
| this branch | yes | 96,724 | 301,176 | 72,180 | 123,012 | 50,812 | 520 |

- The mapped body store grew by 153,640 kB in every run: 1,573 bytes per
  exchange, the 1,440 bytes of the messages and the item's record. These pages
  are file pages of the store's segment files, not heap.
- Without the Logger the two builds run the same code; their 0.9 MB of
  difference is inside the spread between runs.
- The Logger at its cap: 53,816 - 48,868 = 4,948 kB before, 50,812 - 49,776 =
  1,036 kB after.
- The idle resident figure of this branch is 4.9 MB higher in `RssFile` only:
  pages of the binary file itself, which the kernel maps around the ones that
  are used. It is not memory the process allocates.

## Where the heap goes

`valgrind --tool=massif` on this branch's binary, the same 100,000 exchanges
without the Logger (the run takes several minutes under valgrind). 84.3 MB
of heap was live at the end, and massif adds 23.2 MB for the allocator's own
bookkeeping.

| Owner | Live at the end | Per exchange |
|---|---|---|
| Retire.js patterns (`retirejs::Repository::parse`), compiled once | 43.2 MB, and about 3 MB more in other parts of the same regexes | fixed |
| History index (`session/history`: row 80, record 36, path 35) | 14.4 MB | 151 bytes |
| Diff tracker (`net::types::DiffTracker`) | 11.3 MB | 119 bytes |
| Crawl progress (`net::crawl_state::CrawlProgress::note_response`) | 8.5 MB | 89 bytes |
| About 680 smaller places together | 3.9 MB | about 40 bytes |

- The three per-exchange owners add up to 359 bytes, about 400 with the small
  places. The counting allocator of `app/engine/tests/history_memory.rs` gives
  390 bytes per exchange for the engine alone, so the two agree.
- The process shows 500 bytes per exchange of anonymous memory. The rest
  beside the 400 is the allocator: its bookkeeping (44 bytes per exchange by
  massif) and room it keeps between allocations.
- The diff tracker and the crawl progress count locations, and every exchange
  of this run has a new one. Traffic that repeats its URLs costs less there.

### The Logger, by the counting allocator

`cargo test -p webprobe-engine --test history_memory -- --nocapture`

| Row | Before | After |
|---|---|---|
| A proxied exchange | 438 bytes (a struct of 360 and its texts) | 48 bytes |
| The same once its item left the history | 438 | 228 (48, and 180 for its copy) |
| A tool's send, without its messages | 483 | 227 |

The test guards the three "after" figures. The "before" figures were taken
with the same steps on parity `71a7978d`.

## Reported, not changed

**The Retire.js repository holds 46 to 48 MB of heap once compiled.** The first
passive audit compiles its 317 patterns (`engine/src/retirejs.rs`), and they
stay for the life of the process: more than half of the anonymous memory of
an idle proxy, and as much as 100,000 exchanges add.

- Compiled alone under a counting allocator, the 317 patterns hold 47.8 MB.
  Twenty of them hold 37.7 MB. They have long bounded gaps, such as
  `.{0,8000}` and `[\s\S]{1,5000}`, and a gap over Unicode characters is large
  in the `regex` crate's automaton. The two largest are 8.1 MB each.
- Compiled as byte patterns without Unicode (`regex::bytes`, `unicode(false)`),
  the same 317 hold 9.6 MB. Java, which Burp runs them on, treats `\d`, `\w`
  and `\s` as ASCII too. A gap would then count bytes, not characters, which
  differs for text that is not ASCII.
- Not changed here: the passive checks are being moved to a crate of their
  own in #2001, and the change alters what the patterns match, so it needs
  its own tests against the repository's self-tests.

### After #2034

The patterns are byte patterns now. The same measurement on that branch
(parity `0515cb1`, three runs, each within 0.5 MB of the others):

| | Before | After |
|---|---|---|
| Resident, idle | 90,660 kB | 41,324 kB |
| Anonymous, idle | 71,316 kB | 18,676 kB |
| Resident after 100,000 exchanges | 292,996 kB | 240,076 kB |
| Anonymous memory per exchange | 500 bytes | 483 bytes |

## Desktop app

Measured too, with limits. The release build of the desktop app was run on
Xvfb at 1440x900 with Mesa's software renderer
(`LIBGL_ALWAYS_SOFTWARE=1 xvfb-run -s "-screen 0 1440x900x24" python3 scripts/measure-proxy-memory.py BINARY 100000 --desktop`),
as a private instance with its own data directory and proxy port, the window
as it opens, nothing clicked. Median of three runs, in kB.

| Build | Resident, idle | Resident, end | Anonymous, idle | Anonymous, end | Anonymous growth | Bytes per exchange |
|---|---|---|---|---|---|---|
| parity `71a7978d` | 160,072 | 354,652 | 44,804 | 85,744 | 40,940 | 419 |
| this branch | 151,276 | 342,788 | 44,564 | 82,000 | 37,400 | 383 |

- The Logger follows the traffic in the desktop app, so the change shows:
  the anonymous memory grows by 3.5 MB less.
- About 100 MB of the idle resident memory is file pages: the binary and the
  software renderer's libraries.
- The anonymous memory did not show the Retire.js patterns in these runs. I
  did not look into why the live passive audit did not load them here.

What the desktop adds and was **not** measured:

- A real graphics driver. Its textures and buffers are not in a software
  renderer's figures, and differ by driver.
- Any view but the one the window opens with. HTTP history, the site map and
  the Logger table keep lists of what they show once they are opened; the
  issue measured about 50 MB for a view at 100,000 rows before the history
  became an index. Nothing was opened, sorted or filtered here.
- The message panes, a search, an open project file, a save.
- Extensions (the Java sidecar is its own process), the embedded browser, a
  scan.
- The app with a person in front of it: frames are drawn only when something
  changes, and nothing moved the pointer.
