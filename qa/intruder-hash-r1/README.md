# Intruder payload processing rules — Hash (part of #605)

Second slice of the Intruder payload-processing evidence target: the
Hash rule. Prefix/suffix + Encode are slice 1
(`qa/intruder-rules-r1/`, #892, gap #891). Match/replace and
Skip-if-matches follow in sibling slices. Every claim cites a
screenshot (`shots/`) or an origin capture (`upstream/`, the request
exactly as the recording origin received it). No decompile-derived
material and no Burp-internal identifiers; screenshots are client-area
crops with the top-right toolbar label area blacked out.

## Setup

- Burp: the slice-1 attack (Sniper, one § position in `x`, payloads
  `a b/c` and `hello`), Prefix/Suffix/Encode rules disabled, driven
  through its UI. Origin: recording echo server on 127.0.0.1:18765.
- WebProbe: same request shape sent to Intruder from HTTP history,
  Payloads panel inspected live.
- Request templates differ as in slice 1 (Burp editor-authored,
  WebProbe curl-via-proxy); the payload position and body shape are
  the same, which is what the observations depend on.

## Burp observations

| Claim | Evidence |
|---|---|
| Hash is its own rule type (“Hash”) with a second dropdown of algorithms. The list mixes named algorithms (MD5, SHA-1/224/256/384/512, SHA3-224/256/384, RIPEMD128/160/256/320, BLAKE2B-160/256/384/512, BLAKE2S-128/224/256, BLAKE3-256, KECCAK-224/256/288/384/512, SKEIN, TIGER, WHIRLPOOL, SM3, GOST/HARAKA/DSTU7564/TUPLEHASH/PARALLELHASH families) with dotted-OID entries, some rendered with an `OID.` prefix and some bare; the list ends with “Unknown Hash Algorithm”. Default selection is the bare OID `1.0.10118.3.0.55` | `shots/02a`–`02b` |
| MD5: `a b/c` → `22ce5bc570ab75c20edf638fd60f61b9`, `hello` → `5d41402abc4b2a76b9719d911017c592` — lowercase hex, no separators; baseline request (`x=1`) sent unprocessed; results Payload column shows the digests | `shots/01`, `upstream/01`–`03` |
| SHA-256 (via Edit on the same rule): `a b/c` → `539138d518391ec4fc557ce35c37ead28f89fbf801332ce2d41446ae95beb2b5`, `hello` → `2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824` | `shots/03`, `upstream/04`–`06` |
| Request order at the origin varies run to run (baseline interleaved between payload requests in the MD5 run, first in the SHA-256 run) — attacks execute multi-threaded | `upstream/01`–`06` arrival order |

Known-answer check: both digests above match Python `hashlib.md5` /
`hashlib.sha256` of the same inputs byte-for-byte.

## WebProbe observations

| Claim | Evidence |
|---|---|
| No Hash (or any processing) rule can be configured: the Payloads panel ends after the payload list editor; widget-tree searches for “processing” and “Hash” in this view return no nodes | `shots/04`, `mcp/webprobe-tree-searches.txt` |
| The engine already implements Md5/Sha1/Sha256 (`Processor` in `app/intruder/src/intruder.rs`, digests via the same decoder ops that produce lowercase hex) — but, as in slice 1, no production caller applies it and there is no UI | code: `app/intruder/src/intruder.rs` |

## Gaps filed

- #891 (slice 1) covers this slice too: no payload processing rules UI
  or wiring. No new issue for Hash — it is the same gap, and the
  MD5/SHA-1/SHA-256 variants already exist in the engine enum.

## Evidence index

- `shots/01` Burp MD5 results (payload column = digests).
- `shots/02a`–`02b` Burp hash-algorithm list (OID entries + named tail).
- `shots/03` Burp SHA-256 results.
- `shots/04` WebProbe Payloads panel (no processing section).
- `upstream/01`–`06` origin captures (MD5 run, then SHA-256 run; each
  with its baseline interleaved).
- `mcp/webprobe-tree-searches.txt` — empty widget-tree searches.
