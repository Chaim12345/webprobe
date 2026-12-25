# Passive checks on a 2 MB body: time before and after #2053

Taken on 2026-12-25. #2053 lets the byte-level passive checks read 2 MB of a
response body instead of 256 KB. This is what one passive audit of one
response costs before and after.

## Result

| Body | Before | After | Issues before | Issues after |
|---|---:|---:|---:|---:|
| HTML page, 222 KB | 11.8 ms | 11.3 to 12.7 ms | 6 | 6 |
| HTML page, 2 MB | 64.9 ms | 81.4 to 84.6 ms | 6 | 6 |
| JSON export, 2 MB | 14.8 ms | 20.0 to 20.1 ms | 2,053 | 104 |
| Log, 2 MB | 3.0 ms | 17.8 to 17.9 ms | 1 | 1 |
| Connection strings only, 2 MB | not taken | 23.8 ms | not taken | 101 |

- A body of 2 MB costs 5 to 20 ms more than before, for reading eight times
  as much of it. The time grows with the length, not faster.
- A page under 256 KB costs the same: nothing changed for it.
- The 2 MB page is slow before and after because of the static JavaScript
  analysis, which read the whole body already and is not changed here.
- The export has a social security number, an email address, a private IP
  address and a card number in every record, about 16,000 records. Before,
  the first 256 KB of it gave 2,050 issues, one for each social security
  number. Now a response gives at most 100 of those, and the last says that
  there are more.

- The last row is a body made of 110,000 different database connection
  strings (`server=h<n>;uid=a"`), found in review. That check reported every
  string as an issue and looked each one up in a list: with the 2 MB limit
  and without a limit of its own it took the reviewer about 49 s on such a
  body, and 1.2 s on the 256 KB it read before. It now reports at most 100,
  kept in a set, like the social security numbers.

The checks that now read 2 MB, slowest first, on the 2 MB page: database
connection strings 5.1 ms, social security numbers 2.5 ms, card numbers
2.3 ms, private keys 2.0 ms, private IP addresses 1.7 ms, source code 1.6 ms,
database connection URIs 1.6 ms. Each was 0.2 to 0.6 ms on 256 KB.

## How it was taken

The test `passive_check_cost_on_large_bodies` in
`app/passive_checks/src/passive/passive_checks.rs`, which is not run with the
others:

```sh
cd app
cargo test --release -p webprobe-passive-checks --lib passive_check_cost -- --ignored --nocapture
```

It builds the four bodies, runs the whole passive audit (`run_passive_budgeted`,
every check on, the static JavaScript analysis limited to one second) ten times
on each and prints the mean, then each check by itself. "Before" is the same
test on parity `fb129e2`, before any other change. "After" is two runs of it.

Machine: Linux 6.18, 4 processors (Intel Xeon 2.1 GHz), Rust 1.97.0, release
build (opt-level 2).

## What this does not show

- One machine, ten runs for each figure, made-up bodies.
- The time of a whole scan or of browsing through the proxy was not measured:
  only the audit of one response.
- What Burp reads for each of these checks is still not known. No capture was
  compared.
