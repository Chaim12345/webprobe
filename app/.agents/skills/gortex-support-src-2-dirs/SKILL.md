---
name: gortex-support-src-2-dirs
description: "Work in the support/src +2 dirs area — 209 symbols across 15 files (74% cohesion)"
---

# support/src +2 dirs

209 symbols | 15 files | 74% cohesion

## When to Use

Use this skill when working on files in:
- `core/src/fuzz_tests.rs`
- `core/src/inspector.rs`
- `src/main.rs`
- `support/src/analysis.rs`
- `support/src/compare.rs`
- `support/src/decoder_ops.rs`
- `support/src/haraka.rs`
- `support/src/logger.rs`
- `support/src/mime.rs`
- `support/src/paths.rs`
- `support/src/rules.rs`
- `support/src/streaming.rs`
- `support/src/tls.rs`
- `support/src/util.rs`
- `support/src/variations.rs`

## Key Files

| File | Symbols |
|------|---------|
| `core/src/fuzz_tests.rs` | patch_header_handles_empty_and_headerless_messages |
| `core/src/inspector.rs` | item, Edit, section, index |
| `src/main.rs` | path, ctx, done, schedule_grab, rect |
| `support/src/analysis.rs` | removed_row, left_offset, lcs_lengths, left, out, ... |
| `support/src/compare.rs` | unit, tokens, Words, very_different_inputs_are_capped, utf8_len, ... |
| `support/src/decoder_ops.rs` | ascii_hex_decode, input, url_decode, input |
| `support/src/haraka.rs` | haraka256_bc_vector, hex, haraka_length_parity, data, digest256, ... |
| `support/src/logger.rs` | len, is_empty, entry, push |
| `support/src/mime.rs` | body, burp_mime, content_type |
| `support/src/paths.rs` | no_developer_paths_outside_tests |
| `support/src/rules.rs` | first_line, find_subslice, base_offset, MatchEngine, bytes, ... |
| `support/src/streaming.rs` | bytes, payload |
| `support/src/tls.rs` | label, pem_armor, der |
| `support/src/util.rs` | needle, data, R, adler32, status, ... |
| `support/src/variations.rs` | tokenize, s, html, parse_attrs |

## Connected Communities

- **scan +7 dirs** (7 cross-edges)
- **core/src +5 dirs · any** (2 cross-edges)
- **support/src +1 dirs · rule** (2 cross-edges)
- **src +2 dirs** (1 cross-edges)
- **core/src +5 dirs · lock** (1 cross-edges)
- **support/src · aes_enc** (1 cross-edges)
- **support/src · haraka512_256** (1 cross-edges)
- **support/src · build** (1 cross-edges)
- **support/src · compare** (1 cross-edges)
- **scan_checks +4 dirs** (1 cross-edges)
- **support/src · html_attributes** (1 cross-edges)
- **support/src +1 dirs · Alg** (1 cross-edges)
- **core/src +4 dirs · filter** (1 cross-edges)

## How to Explore

```
analyze(operation:"communities", id:"community-261")
explore(operation:"context", task:"understand support/src +2 dirs", format:"gcx")
```

_`format: "gcx"` returns the [GCX1 compact wire format](../../docs/wire-format.md) — round-trippable, ~27% fewer tokens than JSON. Drop it for JSON output; agents using `@gortex/wire` or the Go `github.com/gortexhq/gcx-go` package decode either._
