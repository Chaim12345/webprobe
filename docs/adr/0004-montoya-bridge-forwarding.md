# ADR 0004: Montoya bridge forwarding (M0)

**Status:** Accepted for M0 on 2026-12-07 (prototype verdict PASS, #629). M5 (#635) stays gated on the follow-up measurements listed below.
**Date:** 2026-12-09 (written up from the recorded verdict and from the bridge as built)
**Relates to:** #628 (Montoya plan), #629 (M0), #635 (M5), #630 (M1 legacy shim), ADR 0002, ADR 0003.

## Context

Extensions run in a sidecar JVM against the user-supplied Montoya API jar. WebProbe ships no Burp classes (#636). Every Montoya interface an extension touches needs a Java object behind it. Most of the behaviour (HTTP, proxy, scope, scanner, site map) lives in the Rust host. M0 had to settle five questions before M5 moves the Montoya surface into Rust:
1. Reflective proxies or generated stubs over the Montoya jar.
2. Value objects as Rust handles or as Java copies.
3. The latency budget for synchronous calls on the per-message HTTP handler path.
4. Montoya version drift.
5. Whether the M1 legacy `burp.*` stubs reuse the same path.

## Decision

1. **Reflective `java.lang.reflect.Proxy`, no generated classes.** `sidecar/Api.java` builds each bridged object with `Api.obj().on(name, impl)...as(Interface.class)`:
   - A method is looked up by name, or by name and arity where overloads differ.
   - A default method of the interface runs its own body.
   - Any other method throws `UnsupportedOperationException("<Interface>.<method> is not supported by WebProbe")`, reported once on the extension's error output.
   - Calls to the host go through one generic forwarder: `Wire.call(op, json)`, a JSON line carrying a request id (`sid`). The host answers by id (`ext_calls::dispatch` in the engine).
2. **Value objects are Java copies.** Requests, responses, services and messages reach the extension as immutable Java proxy objects that hold the bytes and fields the host sent. They are not handles into Rust memory, so reading a value never crosses the wire.
3. **Version drift is absorbed by name lookup.** The bridge compiles against no fixed Montoya version, because the jar is the user's at runtime. A method that a newer API adds and the bridge lacks fails as "not supported", is logged once, and leaves the extension running. A default method keeps working.
4. **The legacy shim uses the same path.** `sidecar/Legacy.java` builds the `burp.*` interfaces with the same `Api.Handler` and forwards through the same `Wire.call` ops (M1, #630).

## Evidence (as recorded on #629, 2026-12-07)

- The generic forwarder costs about 1% more than a hand-written one at p50, over 200,000 calls.
- HTTP handler round trip: p50 about 53 µs, p99 about 75 to 79 µs, for bodies of 4 KB or less. With this, the latency budget for p50/p99 at 4 KB or less moved from proposal to accepted.
- The prototype measured against an echo peer, not the real host dispatch. **The prototype code and the raw data are not in the repository.** They were reported from the CTO lane's box. The follow-up run below should commit its harness and its numbers.

## Prerequisites before M5 (a follow-up measurement run, not a redesign)

1. Measure the real `ext_host` dispatch instead of the echo peer.
2. Measure 10 KB and 100 KB bodies; the result decides whether binary frames are needed instead of JSON with base64.
3. Measure re-entrancy: a host call made from inside a handler call.
4. Measure a Java-only dispatch baseline.
5. Do one run on a quiet machine.
6. M5 names the Persistence operations that stay cached on the Java side. Decided 2026-12-09: see "Persistence under M5" below.

## Persistence under M5 (prerequisite 6, decided 2026-12-09)

**How it works today (`sidecar/Persist.java`):**
- `extensionData()` is a store in the sidecar. Every `get*` and `*Keys` call reads it with no host call.
- Every change sends the whole store to the host as `{"type":"persist","data":{..}}` (`MontoyaBridge.java`). The host saves it with the project and hands it back at load.
- `preferences()` is a JSON file that the sidecar itself writes under WebProbe's config directory.

**Decision:** Persistence never makes a synchronous host round trip. Measured under load, one round trip costs p50 419 µs, with a fixed 340 to 370 µs per call (#1172, #1174). Extensions read their settings on the handler path, often once per message, so a read must stay a local lookup.

| Operation | Under M5 |
|---|---|
| `PersistedObject` / `Preferences` `get*`, `*Keys`, child-object navigation | **Stays cached in Java.** These are reads from the local store, as today. |
| `PersistedList` operations | **Stays cached in Java.** The list is a Java collection the extension mutates in place. |
| `set*`, `delete*` on extension data | **Write-through, asynchronous.** The Java cache changes first. Then one fire-and-forget delta frame (`persist.put` / `persist.delete`: path, kind, key, value) goes to the host, which never replies, so the extension never waits. This replaces today's whole-store message, which costs O(store size) on every write. Order is kept on the existing line. |
| `set*`, `delete*` on preferences | **Write-through, asynchronous**, as above (`prefs.put` / `prefs.delete`). The host owns the preferences file: the sidecar stops writing files. |
| Load (extension start, project open) | The host seeds the Java cache once, with one snapshot, as today. |

**What moves to Rust:** the canonical copy of extension data and preferences, its encoding in the project file and the preferences file, and applying deltas.

**Golden test for this step:** fixed sequences of `set`/`delete` calls on nested objects, lists, byte arrays and HTTP values. The state the host rebuilds from the deltas must equal the decoded form of today's `Persist.toJson` snapshot for the same sequence. A real BApp that saves on unload, Reshaper (#881), must still keep its rules across a restart.

**Progress:** extension data moved to delta frames on 2026-12-09 (#635). The golden test `persist_deltas_rebuild_the_bridge_snapshot` passes. One whole snapshot is still sent after the unloading handlers, because in-place edits of a `PersistedList` produce no delta. Preferences followed on 2026-12-09: `prefs.put` / `prefs.delete` frames name the file, WebProbe applies them to the preferences file and writes it, and the sidecar no longer has write access to the preferences directory. Reads still come from the file, read once by the sidecar at first use.

**Step 3, response attributes (2026-12-09):** `HttpResponse.attributes`, `createResponseVariationsAnalyzer` and `rankingUtils` read Burp's attribute engine in Rust (`app/variations`) over one `response.attributes` call per batch; the Java approximation (`VariationAnalysis` tag scan, about 300 lines) is deleted. The oracle is the Rust engine itself, already checked against Burp's scanner behaviour: `montoya_attributes_come_from_the_rust_engine` and `montoya_response_variation_analysis` compare what an extension sees with the engine's values on the same bytes.

**Step 4, keyword counts (2026-12-09):** `HttpResponse.keywordCounts` (newly implemented) and `createResponseKeywordsAnalyzer` count with Burp's search ported to Rust (`webprobe_variations::keyword_counts`, burp.Ziwz over burp.Zpbf) over one `response.keywords` call; the Java counting (Unicode `Locale.ROOT` folding) is deleted. Golden tests: the Rust unit test pins the measured Burp behaviour (case ignored, no overlap, empty keyword = length + 1), and `montoya_response_keyword_analysis` runs the analyzer and `keywordCounts` from a real JVM extension.

**Step 5, ranking (2026-12-09):** `rankingUtils().rank` is Burp's ANOMALY algorithm, read from Burp's own classes (burp.Zbrx, Zs00, Zcr8, Zuy3, Z_f; the loops' obfuscator guards read a static set to 19 in Zb1o's initialiser, so every loop runs in full) and ported to `webprobe_variations::anomaly_ranks`, reached through one `response.rank` call. It replaces WebProbe's own 0..100 formula, which also sorted the list and ranked an item with no response 0 where Burp keeps the order and ranks it -1. Golden tests: the Rust unit test works the formula by hand, and `montoya_ranking_utils` compares the ranks a real JVM extension sees with the Rust function on the same bytes.

**Step 6, utilities (2026-12-10):** the Montoya utilities are checked call by call against Burp's own implementation classes. `BurpUtilsProbe` runs a 624-call corpus (`UtilsCorpusExtension`) against burp.Zgjf, Zb3m, Zic, Zwxu, Zwgy, Zp9t and Zg0z from Burp 2026.7.1, headless and offline, with only `ByteArray` creation supplied (Burp's own burp.Zg_d), and `montoya_utilities_match_burp` runs the same corpus through the bridge and requires every line, exceptions included, to match the golden file. HTML encoding and decoding, Base64, number, string and byte utilities stay in Java: they are pure functions a host call (about 0.45 ms) would only slow down, and the corpus pins them to Burp. Two things move to the host because the JDK lacks them: digests outside the JDK (`crypto.digest`, the Decoder's hash list, which Burp takes from BouncyCastle) and Brotli decompression (`compression.brotli`, the engine's decoder). The HTML entity table and the case rule were extracted by running every HTML 5 entity name through Burp's decoder in three cases.

**Consequences:** values stay Java copies (decision 2). A crash of the sidecar loses only deltas not yet written to the line; a crash of the host loses unsaved project changes, as for any other project data.

## Amendment 2026-12-22: two transports

**Decision.** Behaviour that moves from the Java sidecar into Rust takes one of two routes:
- **Pure functions** are called in process, through JNI, from a Rust cdylib (`app/montoya_native`, loaded by `sidecar/Native.java`). JNI rather than the FFM API, because the minimum JDK is 17.
- **Stateful services** keep using the wire.

This replaces, for pure functions, the reasoning of step 6 above that left them in Java because a host call would slow them down.

**Why.** Measured (#635): a Java accessor costs 45 to 53 ns; a wire round trip costs p50 429 to 452 µs for bodies up to 4 KB. Value-object code therefore cannot go over the wire.

**Fallback.** Java keeps its copy of a function until the library ships on every platform and the corpus test has passed with the library loaded. Until then a missing library, a wrong ABI version or a failed call runs the Java copy. The host passes the library's path as `-Dwebprobe.native` only when it finds the file (`Lookup::montoya_native`).

**Panic containment.** Every JNI export catches unwinding panics and returns -1, as it does for any JNI error; the Java caller then falls back. This does not cover a stack overflow or an abort, which would end the sidecar JVM (hooks then pass traffic through, as for any sidecar death).

**First function:** the MIME sniffer (`MimeSniff.java`). It takes the whole message and the body offset, because Java's answer depends on both.

## Consequences

- M5 (#635) ports one interface at a time. Each step requires golden tests that show the Rust output equals the Java oracle on shared fixtures, and real BApps still passing. Only then is the Java copy deleted.
- An unsupported method is visible: the extension sees the exception, and the event log names the method once. Nothing returns a silent null.
- Large bodies pay for JSON and base64 framing until item 2 is measured.
