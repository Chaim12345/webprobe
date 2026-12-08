# Intruder payload processing rules — Match/replace (part of #605)

Third slice of the Intruder payload-processing evidence target:
Match/replace. Slice 1 (prefix/suffix + encode, #892) and slice 2
(Hash, #905) precede it; Skip-if-matches follows in its own slice.
Every claim cites a screenshot (`shots/`) or an origin capture
(`upstream/`, the request exactly as the recording origin received
it). No decompile-derived material and no Burp-internal identifiers;
screenshots are client-area crops with the top-right toolbar label
area blacked out.

## Setup

- Burp: the slice-1/2 attack lineage (Sniper, one § position in `x`,
  payloads `a b/c` and `hello`), driven through its UI. Origin:
  recording echo server on 127.0.0.1:18765.
- WebProbe: same request shape sent to Intruder from HTTP history,
  Payloads panel inspected live.
- Request templates differ as in slices 1–2 (Burp editor-authored;
  WebProbe curl-via-proxy); the payload position and body shape are
  the same, which is what the observations depend on. Burp's separate
  Payload-encoding URL-encoding stage (charset shown in slice 1)
  still applies after processing rules.

## Burp observations

| Claim | Evidence |
|---|---|
| Match/replace rule: two fields, “Match regex:” and “Replace with:” | `shots/01` |
| Rules apply in list order, each feeding the next: with URL-encode-all, Hash SHA-1 and Match/replace all enabled, `a b/c` arrives as SHA-1 of `%61%20%62%2f%63` (`085630b5…`) and `hello` as SHA-1 of `%68%65%6c%6c%6f` (`8d8b1130…`) — i.e. encode first, then hash, then match/replace (no `l` in either digest, so the last rule is a no-op there) | `upstream/01`–`03` |
| Isolated Match/replace `l+` → `L`: `a b/c` unchanged (arrives `a%20b%2fc` via the payload-encoding stage), `hello` → `heLo` — regex search with replace-all semantics over the run | `upstream/04`–`06` |
| Group references use `$1` syntax: `(l+)` → `[$1]` turns `hello` into `he[ll]o` on the wire (brackets unencoded: `[`/`]` are not in the payload-encoding charset) | `shots/03`, `upstream/07`–`09` |
| Rule summary in the table reads “Match [l+] replace with [L]” | `shots/02` |

## WebProbe observations

| Claim | Evidence |
|---|---|
| No Match/replace (or any processing) rule can be configured: the Payloads panel ends after the payload list editor; widget-tree searches for “processing” and “Match/replace” in this view (dock open, § set) return no nodes | `shots/05`, `mcp/webprobe-tree-searches.txt` |
| The engine already implements it: `Processor::MatchReplace { regex, replacement }` applies Rust-regex `replace_all` with `$1`-style group references (`app/intruder/src/intruder.rs`), but no production caller applies user rules and there is no UI — same unwired state as slices 1–2 | code: `app/intruder/src/intruder.rs` |

Dialect note for the eventual wiring (code-level, not live-probed):
Burp's regex/replacement behaviour above is Java-style; WebProbe's
engine uses the Rust `regex` crate, whose syntax and replacement
grammar differ in edge cases (e.g. lookaround is unsupported). The
`l+` and `(l+)`/`[$1]` probes above behave identically under both.

## Gaps filed

- #891 (slice 1) covers this slice too: no payload processing rules
  UI or wiring. No new issue for Match/replace.

## Evidence index

- `shots/01` Burp Match/replace dialog filled (`l+` → `L`).
- `shots/02` Burp isolated-run results.
- `shots/03` Burp group-reference dialog (`(l+)` → `[$1]`).
- `shots/04` Burp group-reference results (`he[ll]o`).
- `shots/05` WebProbe Payloads panel (no processing section).
- `upstream/01`–`09` origin captures in arrival order: chained
  encode→hash→match run, isolated match/replace run, group-reference
  run (each with its baseline interleaved by threading).
- `mcp/webprobe-tree-searches.txt` — widget-tree searches with their
  exact queries recorded; both return no nodes.
