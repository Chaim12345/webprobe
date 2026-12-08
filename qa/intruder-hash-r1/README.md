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
| SHA-1 (via Edit): `a b/c` → `fa4fb713ddea8a2de316eebb6c7c7a2470987319`, `hello` → `aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d`. Only MD5, SHA-1 and SHA-256 are verified captures; every other algorithm named above is listed from the dropdown only | `shots/04`, `upstream/07`–`09` |
| The hash is computed over the **raw payload before Burp's separate Payload-encoding URL-encoding stage**: MD5/SHA-1/SHA-256 of `a b/c` match `hashlib` of the literal string (space byte 0x20 included), not of any percent-encoded form | `upstream/01`–`09` (vs slice 1's `%61%20…`) |
| Charset: the hashed bytes are one byte per character — the character's low byte, not UTF-8. `é` (U+00E9) hashes as the single byte `E9` (SHA-1 `1599e9fa…`, not the UTF-8 form `bf15be71…`); `日本` hashes as bytes `E5 2C` (SHA-1 `79de7b9d…`, neither UTF-8 `44da6bbc…` nor Shift-JIS `e0d56099…`). An empty payload is sent and hashes as `da39a3ee…` (SHA-1 of empty) | `shots/05`, `upstream/10`–`13` |
| Request order at the origin varies run to run (baseline interleaved between payload requests in the MD5 run, first in the SHA-256 run) — attacks execute multi-threaded | `upstream/01`–`06` arrival order |

Known-answer check: the MD5, SHA-1 and SHA-256 digests above match
Python `hashlib` of the same raw inputs byte-for-byte, and the charset
identification matches `hashlib.sha1` of the stated byte strings.

## WebProbe observations

| Claim | Evidence |
|---|---|
| No Hash (or any processing) rule can be configured: the Payloads panel ends after the payload list editor; widget-tree searches for “processing” and “Hash” in this view return no nodes | `shots/06`, `mcp/webprobe-tree-searches.txt` |
| The engine already implements Md5/Sha1/Sha256 (`Processor` in `app/intruder/src/intruder.rs`, digests via the same decoder ops that produce lowercase hex) — but, as in slice 1, no production caller applies it and there is no UI | code: `app/intruder/src/intruder.rs` |
| Code-level divergence to carry into any wiring: WebProbe's digests take the payload as a Rust `String` and hash its UTF-8 bytes (`decoder_ops` MD5/SHA-1/SHA-256 over `input.as_bytes()`), so `é` would hash as `C3 A9` where Burp hashes the single byte `E9` (above). Not live-verified — no UI reaches the code | code: `app/codec/src/decoder_ops.rs`, `app/intruder/src/intruder.rs` |

## Gaps filed

- #891 (slice 1) covers this slice too: no payload processing rules UI
  or wiring. No new issue for Hash — it is the same gap, and the
  MD5/SHA-1/SHA-256 variants already exist in the engine enum.

## Evidence index

- `shots/01` Burp MD5 results (payload column = digests).
- `shots/02a`–`02b` Burp hash-algorithm list (OID entries + named tail).
- `shots/03` Burp SHA-256 results.
- `shots/04` Burp SHA-1 results.
- `shots/05` Burp charset/empty-payload results.
- `shots/06` WebProbe Payloads panel (no processing section).
- `upstream/01`–`13` origin captures (MD5 run, SHA-256 run, SHA-1 run,
  charset run; each with its baseline interleaved by threading).
- `mcp/webprobe-tree-searches.txt` — widget-tree searches with their
  exact queries recorded (Intruder tab, request sent in, Auto § set,
  Payloads dock open); both return no nodes.
