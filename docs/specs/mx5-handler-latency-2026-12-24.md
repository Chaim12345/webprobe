# Per-message handler latency, before and after MX-5 (2026-12-24)

What an extension's message handlers cost the proxy, measured before the change,
with its first part and with all of it. The earlier measurement is
`m0-dispatch-measurements-2026-12-09.md`.

## What changed

| # | Change | Commit |
|---|---|---|
| 0 | the harness: `m0_dispatch_in_traffic` | `b07a80a1` |
| 1 | a stage without a handler is not sent to the extension | `ec72cd81` |
| 2 | a frame is one write | `7a33244c` |
| 3 | the bridge's stdin reader puts messages on their lane itself | `705e7ec5` |
| 4 | the host writes on the thread that has the message | `71977da6` |
| 6 | large bodies are copied less | `8081e9ea` |
| 5 | engine calls run on threads that are kept | `df9737a2` |

## Method

- Command: `cargo test -p webprobe-engine --lib --release --all-features -- --ignored m0_dispatch --nocapture`
- Three release test binaries: **base** (`b07a80a1`), **one** (`ec72cd81`) and
  **all** (`df9737a2` with two build fixes). A binary carries its own copy of the
  bridge's Java. The bench extensions, read from the checkout, are the same at
  all three.
- Five rounds, one binary at a time, the order reversed each round (base one
  all, all one base).
- WSL2, 10 cores. The load average when a run began was 1.8 to 4.2, except for
  the first run (base, round 1), which began at 10.4.
- A cell is the median of the five runs' values, with the smallest and largest
  in brackets, in microseconds unless it says otherwise.

An *exchange* is the four stages the proxy runs for a request and its response.
A *round trip* is one message to one handler.

## Results

| Case | | base | one | all |
|---|---|---|---|---|
| Exchange, no handler, 4 KB | p50 | 1470 (1281-2423) | 1 (0-1) | 0 (0-1) |
| Exchange, no handler, 100 KB | p50 | 4111 (3481-5695) | 7 (6-7) | 6 (6-15) |
| Exchange, HTTP handler only, 4 KB | p50 | 2194 (1699-2726) | 1016 (794-1874) | 562 (534-883) |
| | p99 | 5297 (4873-6141) | 2928 (2048-3915) | 1797 (1565-2122) |
| Exchange, HTTP handler only, 100 KB | p50 | 4397 (4135-7066) | 2664 (2235-3534) | 1187 (1077-1704) |
| Exchange, handlers at all stages, 4 KB | p50 | 1942 (1250-4156) | 2409 (1266-4213) | 1183 (845-1973) |
| | p99 | 4989 (3842-6651) | 6406 (3888-13320) | 3001 (2767-4527) |
| Exchange, handlers at all stages, 100 KB | p50 | 5414 (4295-9669) | 4780 (3577-6810) | 2152 (1944-4758) |
| Round trip, 4 KB | p50 | 851 (309-1334) | 363 (351-582) | 264 (246-465) |
| | p99 | 1659 (1011-5762) | 1155 (1038-1332) | 915 (774-1230) |
| Round trip, 100 KB | p50 | 2236 (1330-3392) | 1423 (1333-1851) | 656 (580-1295) |
| | p99 | 5483 (3250-7973) | 4060 (3299-4606) | 2932 (2094-4057) |
| Round trip, 4 KB, handler calls WebProbe once | p50 | 1721 (728-2231) | 730 (676-1497) | 350 (287-1181) |
| Eight callers, fast handlers | p50 | 4529 (2880-4759) | 4183 (2933-5056) | 1670 (1635-2450) |
| | exchanges per second | 1665 (1610-2659) | 1840 (1450-2642) | 4562 (3122-4574) |
| Eight callers, one handler takes 5 ms | p50 | 44301 (43324-44605) | 43610 (42965-46383) | 43082 (42882-44504) |
| | exchanges per second | 179 (179-184) | 183 (172-185) | 185 (178-186) |

One round trip by the bridge's own time stamps, p50:

| Message | Leg | base | one | all |
|---|---|---|---|---|
| 4 KB | host to line read | 161 (124-223) | 112 (99-319) | 73 (65-109) |
| | parse | 32 (25-53) | 23 (22-74) | 6 (4-9) |
| | to the lane | 144 (113-210) | 102 (88-308) | 62 (52-104) |
| | handler and reply | 78 (55-119) | 43 (41-198) | 51 (41-93) |
| | reply to host | 145 (111-197) | 101 (91-292) | 110 (96-174) |
| 100 KB | host to line read | 835 (542-1206) | 610 (512-915) | 442 (394-617) |
| | parse | 620 (473-742) | 491 (436-665) | 24 (23-31) |
| | to the lane | 213 (116-296) | 143 (112-256) | 49 (46-103) |
| | handler and reply | 204 (133-286) | 151 (128-242) | 134 (123-185) |
| | reply to host | 244 (122-334) | 163 (110-255) | 112 (105-218) |

## Why base looks slow in cases that change 1 cannot touch

The machine was slower during some runs, and more of those runs were base. The
harness has a control for this: the time the host takes to encode a 100 KB
message. It is a loop on one thread with no JVM, and its code is the same in all
three binaries, yet it took from 125 to 289 µs.

| Round | Build | Load at start | Encode 100 KB (control) | Round trip, 4 KB | Round trip, 100 KB |
|---|---|---|---|---|---|
| 1 | base | 10.42 | 264 | 1334 | 3392 |
| 1 | one | 2.79 | 151 | 476 | 1660 |
| 1 | all | 3.22 | 136 | 246 | 780 |
| 2 | all | 3.04 | 135 | 271 | 588 |
| 2 | one | 2.30 | 126 | 351 | 1403 |
| 2 | base | 2.43 | 174 | 1217 | 2236 |
| 3 | base | 2.91 | 224 | 851 | 2246 |
| 3 | one | 2.51 | 135 | 359 | 1423 |
| 3 | all | 2.35 | 134 | 247 | 580 |
| 4 | all | 1.79 | 156 | 264 | 656 |
| 4 | one | 2.10 | 125 | 363 | 1333 |
| 4 | base | 2.19 | 126 | 309 | 1330 |
| 5 | base | 2.43 | 150 | 395 | 1651 |
| 5 | one | 3.74 | 289 | 582 | 1851 |
| 5 | all | 4.22 | 288 | 465 | 1295 |

- Within each build the 100 KB round trip follows the control: correlation 0.94
  for base, 0.89 for one, 0.96 for all, over five runs each.
- In the runs where the control took less than 160 µs, base needs 1330 and
  1651 µs for 100 KB and one needs 1333 to 1660 µs: no difference, as it should
  be. All needs 580 to 780 µs.
- The order of the two tests, which varies from run to run, does not explain it:
  base gave 1333, 851, 309 and 395 µs for 4 KB when the single calls ran first
  and 1217 µs when they ran second. Nor can one test leave lanes or threads
  behind for the other, since each starts JVMs of its own.
- What slowed the machine was not found out. The load average does not show it:
  base in round 2 began at 2.4 and was slow.

So the medians above make base look worse than it is. A slow machine can only
add time, so the smallest of the five values is the fairer comparison:

| Smallest of five, p50 | base | one | all |
|---|---|---|---|
| Round trip, 4 KB | 309 | 351 | 246 |
| Round trip, 100 KB | 1330 | 1333 | 580 |
| Round trip, 4 KB, handler calls WebProbe once | 728 | 676 | 287 |
| Exchange, HTTP handler only, 4 KB | 1699 | 794 | 534 |
| Exchange, HTTP handler only, 100 KB | 4135 | 2235 | 1077 |
| Exchange, handlers at all stages, 4 KB | 1250 | 1266 | 845 |
| Exchange, handlers at all stages, 100 KB | 4295 | 3577 | 1944 |
| Eight callers, fast handlers, most exchanges per second | 2659 | 2642 | 4574 |

## How far each line can be trusted

Between base and all:

- **Certain: the ranges are apart.** Every exchange of an extension with no
  handler or an HTTP handler only, eight callers with fast handlers, and parsing
  at both sizes. The worst run after is better than the best run before.
- **Apart, but only just.** The 100 KB round trip, "to the lane" at both sizes
  and "host to line read" at 4 KB. The direction is sure, the size is not: use
  the smallest values.
- **The ranges overlap.** Exchanges with handlers at all four stages, the 4 KB
  round trip, the round trip with a call to WebProbe, and "host to line read" at
  100 KB. The smallest values say a third less (4 KB) for the four stages and a
  fifth less for a 4 KB round trip. The medians say 39 % and 69 %, and the second
  of these is wrong.
- **No statement.** "Reply to host" and "handler and reply".

## Reading

- **An extension with only a tab or a menu costs next to nothing now** (1 µs at
  4 KB, 6 µs at 100 KB), where it added
  about 1.5 ms to each exchange at 4 KB and 4 ms at 100 KB.
- **An extension with an HTTP handler only costs between a quarter and a third of
  what it did**: change 1 takes about half off, the others almost half of the
  rest.
- **With handlers at every stage the gain is a third at 4 KB** (smallest values
  1250 and 845 µs) and more than half at 100 KB.
- **Parsing at 100 KB went from about 500 to 24 µs**, the clearest single effect
  (change 6).
- **"To the lane" fell by about 40 µs at 4 KB** (change 3), and "host to line
  read" by about as much (changes 2 and 4, which cannot be told apart here).
- **One slow handler still holds up every connection.** With 5 ms in one handler,
  eight callers get about 180 exchanges a second in all three builds: an
  extension's messages are handled one after another.
- **The largest leg left is "host to line read" at 100 KB**, about 440 of 660 µs.
  The line is about 137 KB and a pipe holds 64 KB, so part of it still goes
  through the writer thread. A larger pipe is measured next.
- The budget of ADR 0004, 53 µs at p50, is still missed about five times over at
  4 KB. By the split, what is left is mostly the two wake-ups between processes
  and one thread hop in each of them; the two were not measured apart.

The "reply to host" leg says nothing about change 2. The bench handler returned
its message unchanged, so the reply was a few bytes in every build. The harness
has a case with an edited 100 KB message since, and the next round decides by it
whether the bridge's half of change 2 stays.

The "host JSON encode" column of `m0_dispatch_latency` times the encoding as it
was before change 6. It is kept as the control.

## The two costs the M5 note names

- **Thread hops:** two of six are gone (the host's writer thread and the
  bridge's main loop).
- **A thread for each engine call:** gone. A handler that calls WebProbe once
  took 287 µs at best against 676 to 728 before; that includes the gain of the
  round trip around it, and the thread's share was not measured by itself.
