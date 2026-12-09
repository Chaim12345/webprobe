# support/data

## sequencer-tables.json

The significance tables of Burp Suite's Sequencer FIPS bit tests, used by
`support/src/seq_bits/tables.rs` (compiled in with `include_str!`).

- Source: Burp Suite Professional 2026.7.1, build 51467. The tables were read
  at run time from the classes burp.Zpix calls (burp.Zw_0 for monobit and
  correlation, burp.Zcmb for the runs tests, burp.Zphy for the long run) and
  written out unchanged on 2026-12-09.
- They are measured probability tables, not formulas: for each sample size of
  Burp's grid (`sample_sizes`, 100 to 20,000 tokens) they map a count to its
  two-sided significance. A count that is not in a table means 1e-6.
- Keys: `monobit` (number of ones), `runs_len_1` to `runs_len_6` (the runs
  array index; 5 and 6 are the same table), `long_run` (Burp's longest-run
  value, the longest run minus one).

Do not edit the values: the Sequencer results match Burp's only with these
exact numbers. The truth vectors in `support/tests/fixtures/sequencer/` check
them end to end.
