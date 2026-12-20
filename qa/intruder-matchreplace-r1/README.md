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

## Rule text as typed

Literal Match regex / Replace with field contents for every run
(dialog screenshots in `shots/`):

| Run | Match regex | Replace with | Evidence |
|---|---|---|---|
| Chained (encode + hash + match/replace enabled) | `l+` | `L` | `upstream/01`–`03` |
| Isolated match/replace | `l+` | `L` | `shots/01`, `shots/02`, `upstream/04`–`06` |
| Group reference | `(l+)` | `[$1]` | `shots/03`, `shots/04`, `upstream/07`–`09` |
| Chain order (encode + hash + match/replace enabled) | `a` | `Z` | `shots/05`, `shots/06`, `upstream/10`–`12` |
| Case sensitivity | `L` | `X` | `shots/07`, `upstream/13`–`15` |
| Invalid regex | `[` | `X` (left over from the previous probe; rule never saved) | `shots/08` |
| Whole-match reference | `l+` | `[$0]` | `shots/09`, `upstream/16`–`18` |
| Literal dollar | `l+` | `$` | `shots/10`, `shots/11`, `upstream/19`–`21` |
| Empty match | `x*` | `-` | `shots/12`, `shots/13`, `upstream/22`–`24` |
| Literal backslash | `l+` | `\` | `shots/14`, `shots/15`, `upstream/25`–`27` |

Runs after the chain-order run have only the Match/replace rule
enabled; the payloads are `a b/c` and `hello` throughout.

## Burp observations

| Claim | Evidence |
|---|---|
| Match/replace rule: two fields, “Match regex:” and “Replace with:” | `shots/01` |
| Rules apply in list order, each feeding the next — encode before hash: with URL-encode-all and Hash SHA-1 enabled, `a b/c` arrives as SHA-1 of `%61%20%62%2f%63` (`085630b5…`) and `hello` as SHA-1 of `%68%65%6c%6c%6f` (`8d8b1130…`) | `upstream/01`–`03` |
| Match/replace runs after hash (final position proven): in the chain-order run (`a` → `Z` as the last rule), the wire values are those same digests with every hex `a` replaced by `Z` — `085630b5f92eZ9Z6750cf52711804028c2929be0` and `8d8b1130fe348e12463Z0ee45f4cd08Z170d6c4b`, verified against the digests above | `shots/05`, `shots/06`, `upstream/10`–`12` |
| Isolated Match/replace `l+` → `L`: `a b/c` unchanged (arrives `a%20b%2fc` via the payload-encoding stage), `hello` → `heLo` — regex search with replace-all semantics over the run | `upstream/04`–`06` |
| Group references use `$1` syntax: `(l+)` → `[$1]` turns `hello` into `he[ll]o` on the wire (brackets unencoded: `[`/`]` are not in the payload-encoding charset) | `shots/03`, `upstream/07`–`09` |
| Matching is case-sensitive: `L` → `X` leaves `hello` (and `a b/c`) unchanged on the wire | `shots/07`, `upstream/13`–`15` |
| An invalid regex is rejected in the dialog before the rule can be saved: typing `[` shows “Invalid regex” and disables OK; nothing runs | `shots/08` |
| `$0` is the whole match: `l+` → `[$0]` turns `hello` into `he[ll]o` | `shots/09`, `upstream/16`–`18` |
| A lone `$` replacement makes no substitution: `l+` → `$` still sends `hello` unchanged (no `$` inserted); the run finishes with 200s and no Error entries, so the failure is silent at run level | `shots/10`, `shots/11`, `upstream/19`–`21` |
| A lone `\` replacement behaves the same way: `hello` arrives unchanged, run finished, no Error entries | `shots/14`, `shots/15`, `upstream/25`–`27` |
| Empty matches insert at every boundary, including both ends: `x*` → `-` sends `hello` as `-h-e-l-l-o-` and `a b/c` as `-a- -b-/-c-` before the payload-encoding stage (`-a-%20-b-%2f-c-` on the wire) | `shots/12`, `shots/13`, `upstream/22`–`24` |
| Rule summary in the table reads “Match [l+] replace with [L]” | `shots/02` |

## WebProbe observations

| Claim | Evidence |
|---|---|
| No Match/replace (or any processing) rule can be configured: the Payloads panel ends after the payload list editor; widget-tree searches for “processing” and “Match/replace” in this view (dock open, § set) return no nodes | `shots/16`, `mcp/webprobe-tree-searches.txt` |
| The engine already implements it: `Processor::MatchReplace { regex, replacement }` finds matches with the Rust regex crate and expands the replacement with Java's `Matcher.replaceAll` rules (`java_replace_all` in `app/intruder/src/intruder.rs`, #919), but no production caller applies user rules and there is no UI — same unwired state as slices 1–2 | code: `app/intruder/src/intruder.rs` |

Dialect notes for the eventual wiring (code-level, not live-probed
in WebProbe — there is no UI to type a rule into):

- Burp validates the pattern in the dialog and refuses to save an
  invalid one; the engine's `process()` instead skips a rule whose
  pattern does not compile and leaves the payload unchanged
  (documented on `process()` and covered by
  `invalid_regex_is_skipped_not_fatal`).
- The engine reads the replacement with Java's `Matcher.replaceAll`
  rules (`java_replace_all`, #919), not the Rust crate's expansion:
  `$n` (further digits only while the number is still a group), `${name}`
  and `\x` work; a group that did not take part adds nothing. A lone
  `$` or `\`, `$` followed by something else, an unknown group or name
  is an error in Java, which Burp reports as no substitution, so the
  payload is left unchanged: the captured outcome for `l+` → `$` and
  `l+` → `\`. Covered by `match_replace_follows_burps_replacement_syntax`.
  The Java rules for `$1x`-style text come from the documented
  `appendReplacement` contract, not a live Burp probe.
- `check_regex` is the validation for the dialog (Burp refuses an
  invalid regex there); WebProbe has no processing-rules dialog yet
  (#891), so nothing calls it from the UI today.
- Both engines are case-sensitive by default, and neither supports
  the other's full syntax surface (e.g. lookaround exists in
  Java-style patterns but not in the Rust `regex` crate). The
  `l+`, `(l+)`/`[$1]`, `a` → `Z`, `L` → `X`, `[$0]` and `x*` probes
  above behave identically under both except where noted.

## Gaps filed

- #891 (slice 1) covers this slice too: no payload processing rules
  UI or wiring. No new issue for Match/replace.

## Evidence index

- `shots/01` Burp Match/replace dialog filled (`l+` → `L`).
- `shots/02` Burp isolated-run results.
- `shots/03` Burp group-reference dialog (`(l+)` → `[$1]`).
- `shots/04` Burp group-reference results (`he[ll]o`).
- `shots/05` Burp processing-rules table for the chain-order run
  (URL-encode all, Hash SHA-1, Match `a` replace with `Z`, in order).
- `shots/06` Burp chain-order results (`…eZ9Z…`, `…63Z…08Z…`).
- `shots/07` Burp case-sensitivity dialog (`L` → `X`).
- `shots/08` Burp invalid-regex dialog (`[`, “Invalid regex”, OK disabled).
- `shots/09` Burp whole-match dialog (`l+` → `[$0]`).
- `shots/10` Burp literal-dollar dialog (`l+` → `$`).
- `shots/11` Burp literal-dollar results (finished, 200s, no errors).
- `shots/12` Burp empty-match dialog (`x*` → `-`).
- `shots/13` Burp empty-match results (`-h-e-l-l-o-`).
- `shots/14` Burp literal-backslash dialog (`l+` → `\`).
- `shots/15` Burp literal-backslash results (finished, 200s, no errors).
- `shots/16` WebProbe Payloads panel (no processing section).
- `upstream/01`–`27` origin captures in arrival order: chained
  encode→hash→match run, isolated match/replace run, group-reference
  run, chain-order run, and the case / `$0` / literal-`$` /
  empty-match / backslash probes (each with its baseline interleaved
  by threading; the invalid-regex probe has no capture because the
  rule cannot be saved).
- `mcp/webprobe-tree-searches.txt` — widget-tree searches with their
  exact queries recorded; both return no nodes.
