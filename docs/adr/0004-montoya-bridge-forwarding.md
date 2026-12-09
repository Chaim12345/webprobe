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
6. M5 names the Persistence operations that stay cached on the Java side.

## Consequences

- M5 (#635) ports one interface at a time. Each step requires golden tests that show the Rust output equals the Java oracle on shared fixtures, and real BApps still passing. Only then is the Java copy deleted.
- An unsupported method is visible: the extension sees the exception, and the event log names the method once. Nothing returns a silent null.
- Large bodies pay for JSON and base64 framing until item 2 is measured.
