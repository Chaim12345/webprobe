# The recovery log: what a kill loses, and what the log costs (#1771)

Taken on 2026-12-25 for issue #1771. The question was whether a WebProbe that
is killed loses at most the last 100 ms of traffic, and what holding that
costs.

## Result

- **Before** (parity `58f63a6`, the writer collects changes for 20 ms): on the
  four ordinary loads below a kill lost at most 69 ms. So the code already
  kept within 100 ms there; only its test allowed 500 ms.
- **After** (the writer collects for 5 ms, counted from the oldest change, and
  writes a large batch in parts): at most 47 ms on the same loads, and 6 to
  13 ms for small pages.
- **Neither holds 100 ms on a machine that has more traffic than it can
  handle.** With 64 clients fetching 100 KB pages every kill lost more: 280 to
  410 ms before, 315 to 365 ms after. The log is not what is late there: in a
  run with that load its own longest wait was 84 ms (with 20 ms). The rest is
  the proxy's thread waiting for a processor between sending the answer and
  recording it.
- **Latency:** for small pages the log costs at most 0.03 ms at p95 with one
  client, and nothing these runs can show with 16. For 100 KB and 1 MB pages, with the machine near its limit, the
  median is the same within the spread of the runs and p95 and p99 are 5 to
  15 % higher with the log on. That cost is the log's, not the 5 ms: with
  20 ms it was 0 to 27 %.
- **Disk writes:** 5 ms instead of 20 ms means about 190 writes a second
  instead of 50 for small pages, and 110 to 150 instead of 45 to 60 for large
  ones. The bytes written are the same. They are writes to the operating
  system's cache, not to the disk.

## Machine and build

Linux 6.18, 4 processors (Intel Xeon 2.1 GHz), 15 GB of memory, ext4. Rust
1.97.0, `cargo build --release` (opt-level 2). The proxy, the clients and the
site all ran on these four processors, so the clients and the site take time
a real proxy would have for itself. Every figure is from this one machine;
another machine gives other figures.

## How it was taken

Two programs in `app/core/examples`:

- `proxy_bench` is a proxy with interception off. `--project FILE` makes it
  keep the recovery log beside FILE, as the desktop app and
  `webprobe-headless proxy --project` do. When its input ends it prints how
  often the log was written, how many bytes, and the longest time a change
  waited from being recorded until it was in the file.
- `recovery_bench` starts a site on 127.0.0.1 that answers `GET /n` with a
  body of a set size, starts `proxy_bench`, and sends requests through it
  from a number of clients, each on one connection that stays open. Every
  answer is checked. No traffic leaves the machine.

```sh
cd app
cargo build --release -p webprobe-core --example proxy_bench --example recovery_bench
target/release/examples/recovery_bench kill 40
target/release/examples/recovery_bench kill 15 64x100000 16x1000000 64x1000
target/release/examples/recovery_bench latency 5
python3 ../qa/recovery-log-2026-12-25/table.py kill-after.jsonl latency-after.jsonl
```

**`kill`**: the clients send for 300 to 700 ms, then the proxy gets SIGKILL.
The project is loaded the way WebProbe loads it, which applies the log. An
exchange is lost when the client had its whole answer before the kill and the
loaded project does not have the exchange with its whole response. "Oldest
lost" is how long before the kill the earliest lost exchange was answered:
that is the figure the 100 ms are about. Each kill is a new proxy and a new
project.

**`latency`**: a new proxy for each run, off and on in turn, a short warm-up,
then a fixed number of exchanges. The time of an exchange is from sending the
request to reading the last byte of the answer. The table gives the median of
the runs and, in brackets, the lowest and highest run.

The "before" lines were taken with the same `recovery_bench` and a
`proxy_bench` built from parity `58f63a6` with only `--project` added.

## What a kill loses

Clients, body in bytes, kills, exchanges answered before the kill (median),
exchanges lost (median), oldest lost in ms (median and highest), kills that
lost an exchange older than 100 ms.

Before, `kill-before.jsonl`:

| Clients | Body | Kills | Answered | Lost | Oldest lost, median | highest | Over 100 ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1,000 | 40 | 3900 | 96 | 11.3 | 20.6 | 0 |
| 16 | 1,000 | 40 | 11720 | 310 | 15.0 | 31.2 | 0 |
| 16 | 100,000 | 40 | 414 | 22 | 34.9 | 69.1 | 0 |
| 4 | 1,000,000 | 40 | 132 | 7 | 23.6 | 42.5 | 0 |

After, `kill-after.jsonl`:

| Clients | Body | Kills | Answered | Lost | Oldest lost, median | highest | Over 100 ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1,000 | 40 | 2964 | 15 | 2.5 | 6.2 | 0 |
| 16 | 1,000 | 40 | 10600 | 80 | 4.6 | 12.8 | 0 |
| 16 | 100,000 | 40 | 388 | 14 | 25.1 | 47.4 | 0 |
| 4 | 1,000,000 | 40 | 119 | 4 | 15.8 | 23.7 | 0 |

### More than the machine handles

Before, `kill-before-heavy.jsonl`:

| Clients | Body | Kills | Answered | Lost | Oldest lost, median | highest | Over 100 ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | 100,000 | 15 | 477 | 60 | 279.0 | 406.8 | 15 |
| 16 | 1,000,000 | 15 | 125 | 21 | 107.8 | 130.9 | 10 |
| 64 | 1,000 | 15 | 11869 | 440 | 34.3 | 44.0 | 0 |

After, `kill-after-heavy.jsonl`:

| Clients | Body | Kills | Answered | Lost | Oldest lost, median | highest | Over 100 ms |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | 100,000 | 15 | 354 | 61 | 315.4 | 364.2 | 15 |
| 16 | 1,000,000 | 15 | 109 | 15 | 67.8 | 95.1 | 0 |
| 64 | 1,000 | 15 | 11095 | 83 | 7.2 | 18.3 | 0 |

With 64 clients and 100 KB pages the proxy passes about 70 to 100 MB a second
and an exchange takes 40 to 60 ms at the median and 240 to 410 ms at p95 and
p99, with the log or without (one run of `latency 1 64x100000`, not kept
here). A proxy that slow is waiting for processors, and
so is the thread that records an exchange after it was answered. Many small
pages (64 clients, 1 KB, 20,000 exchanges a second) are no problem.

`kill-before-pinned.jsonl` is the old code with the proxy kept to two
processors of its own and everything else on the other two
(`RECOVERY_BENCH_PROXY_CPUS=0,1 taskset -c 2,3 recovery_bench kill 15 ...`).
It lost more, not less (64 clients, 100 KB: 386 ms at the median), so the
clients taking the proxy's time is not the cause: two processors are too few
for that load.

To hold 100 ms there as well, an exchange would have to be recorded, and
written, before its last bytes go to the client. That makes every exchange
wait for the log and was not done.

## What the log costs a request

Milliseconds for one exchange: median of five runs, lowest and highest run in
brackets. "Writes/s" and "longest wait" are the log's own count: how often it
wrote to its file, and the longest time any change waited from being recorded
until it was in the file, in ms, over all five runs.

After (5 ms), `latency-after.jsonl`:

| Clients | Body | Log | Runs | Exchanges/s | p50 | p95 | p99 | Writes/s | Longest wait |
|---:|---:|---|---:|---:|---|---|---|---:|---:|
| 1 | 1,000 | off | 5 | 6517 | 0.13 (0.12 to 0.13) | 0.17 (0.15 to 0.27) | 0.40 (0.20 to 2.11) |  |  |
| 1 | 1,000 | on | 5 | 6361 | 0.13 (0.12 to 0.14) | 0.20 (0.18 to 0.27) | 0.49 (0.42 to 2.05) | 186 | 11.8 |
| 16 | 1,000 | off | 5 | 22800 | 0.61 (0.57 to 0.61) | 1.50 (1.36 to 1.52) | 2.29 (2.15 to 2.49) |  |  |
| 16 | 1,000 | on | 5 | 23350 | 0.59 (0.56 to 0.62) | 1.46 (1.35 to 1.69) | 2.44 (2.03 to 3.22) | 189 | 8.6 |
| 16 | 100,000 | off | 5 | 844 | 19.19 (16.50 to 21.03) | 31.33 (30.12 to 33.39) | 41.81 (36.93 to 42.62) |  |  |
| 16 | 100,000 | on | 5 | 756 | 20.70 (17.77 to 21.51) | 35.68 (33.51 to 36.48) | 47.92 (42.38 to 50.20) | 151 | 31.1 |
| 4 | 1,000,000 | off | 5 | 251 | 16.58 (16.19 to 17.03) | 21.56 (20.99 to 21.87) | 25.64 (24.00 to 26.01) |  |  |
| 4 | 1,000,000 | on | 5 | 250 | 16.21 (16.05 to 17.25) | 22.66 (22.01 to 23.11) | 27.38 (25.41 to 29.25) | 113 | 19.3 |

The same code with 20 ms, `latency-gather20.jsonl`:

| Clients | Body | Log | Runs | Exchanges/s | p50 | p95 | p99 | Writes/s | Longest wait |
|---:|---:|---|---:|---:|---|---|---|---:|---:|
| 1 | 1,000 | off | 5 | 7756 | 0.13 (0.12 to 0.13) | 0.16 (0.16 to 0.18) | 0.27 (0.19 to 0.31) |  |  |
| 1 | 1,000 | on | 5 | 7368 | 0.13 (0.11 to 0.13) | 0.18 (0.14 to 0.23) | 0.29 (0.21 to 0.61) | 50 | 24.9 |
| 16 | 1,000 | off | 5 | 22844 | 0.58 (0.53 to 0.63) | 1.49 (1.32 to 1.61) | 2.57 (2.15 to 2.84) |  |  |
| 16 | 1,000 | on | 5 | 21481 | 0.61 (0.56 to 0.64) | 1.67 (1.49 to 1.75) | 2.80 (2.45 to 3.19) | 50 | 39.0 |
| 16 | 100,000 | off | 5 | 761 | 20.59 (19.11 to 21.44) | 33.72 (31.33 to 34.55) | 42.27 (38.69 to 47.79) |  |  |
| 16 | 100,000 | on | 5 | 742 | 21.00 (19.45 to 21.46) | 33.70 (31.94 to 36.14) | 44.82 (38.43 to 47.80) | 45 | 46.5 |
| 4 | 1,000,000 | off | 5 | 239 | 16.96 (16.56 to 17.17) | 21.47 (21.15 to 23.33) | 25.69 (23.31 to 28.54) |  |  |
| 4 | 1,000,000 | on | 5 | 217 | 18.01 (17.54 to 18.23) | 25.22 (23.55 to 26.11) | 32.62 (31.57 to 36.41) | 59 | 41.3 |

## What these figures do not show

- One machine, loopback only, plain HTTP. No HTTPS, HTTP/2 or WebSockets.
- Five runs for each line. The two "off" columns are the same code and differ
  by up to 20 % between the two tables, so a difference smaller than that
  between "on" and "off" is not shown by these runs.
- The disk was never the limit: the log goes to the operating system's cache.
  A slow or a network disk was not tried.
- A power cut or a crash of the operating system was not tried. The log is
  not written through to the disk, so the 100 ms do not hold for those;
  `docs/PROJECT-DATABASE.md` says so.
- The desktop app was not measured. It keeps the same log with the same
  writer, and saves once a minute besides.
