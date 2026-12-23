# Rattle: is it useful for WebProbe?

Date: 2026-12-22. Asked by the owner after installing an unofficial prebuilt copy (`mikamika06/rattleup`). Sources: the README files of `anthropics/rattle` and of `mikamika06/rattleup` as published on that day. Nothing was built or run for this note.

## What it is

Rattle is a research preview that Anthropic published on 2026-12-17: a Rust-like, dependently typed language in which a function carries `requires` and `ensures` contracts, and the proof is carried by a verified backend down to the bytes of an x86-64 Linux executable. It comes with AnTT (the proof assistant the contracts are written in) and a formal model of x86 and Linux.

What matters for us, in the project's own words:

- It accepts a Rust dialect. Ordinary Rust without contracts gets a memory-safety proof, "often without manual proof effort"; `unsafe` blocks are verified too.
- "Research preview. Not maintained and not accepting contributions." It "is not security audited, so it should not be used for deployment or verification of untrusted or malicious code", and it has known holes.
- x86-64 Linux only, with no glibc. The language and standard library are incomplete. Builds are driven by Bazel; there is no package registry.
- A call into C takes its declared contract as an axiom, and then no theorem covers the executable. Using Rattle from inside an existing Rust crate graph is listed as an open question.
- A verified program can still abort on stack or heap exhaustion. Timing (constant time) is not covered.

`rattleup` is a third party's packaging of one bootstrap of that compiler (the bootstrap takes four to six hours). Its installer checks the download against a checksum published beside the archive, which its own README says "detects a damaged download, not a replaced one". The repository was four days old with three stars on the day of this note.

## Can WebProbe use it?

| Use | Answer | Why |
|---|---|---|
| Write part of the shipped product in Rattle | No | WebProbe ships for Linux, Windows and macOS; Rattle targets x86-64 Linux only, cannot be linked into our Rust crates with its guarantees intact, and its authors say not to deploy it. |
| Prove WebProbe's `unsafe` code | Little to gain | The workspace has 23 `unsafe` sites, most in tests and examples. The one that matters is the memory-mapped body store (`support/src/body.rs`), which is mostly system calls. |
| A proved reference for one parser of hostile bytes, used as a test oracle | **Worth a short trial** | See below. |
| Prove protocol or lifecycle state machines | No | That is what the TLA+ models in `docs/FORMAL-VERIFICATION.md` are for; Rattle proves one process's code, not a design. |
| The x86 model, AnTT's mathematics library | No | Not our problem domain. |

### The one trial worth doing

WebProbe parses bytes an attacker controls with hand-written code: HTTP/1 messages and chunked bodies, HPACK and HTTP/2 frames, WebSocket frames, the zip reader for BApp bundles, the Decoder's and Intruder's encoders. Today they have unit tests, property tests and a fuzz test.

A trial, two days at most:

1. Take one small, pure function: HPACK integer and Huffman decoding, or the chunked-body decoder.
2. Port it to Rattle's Rust dialect. Get the memory-safety proof, then add one contract that says something about behaviour (for a decoder: it terminates, never reads past its input, and `decode(encode(x)) = x`).
3. Run the proved executable beside the Rust implementation in a Linux-only, non-blocking CI job that feeds both the same generated inputs and fails on a difference.

That gives the Rust code a reference whose behaviour is proved, without shipping Rattle. It fits the evidence levels of `docs/FORMAL-VERIFICATION.md` as "theorem proving" for a critical algorithm. If the port needs more than a day of proof work for a function this small, stop: the cost does not scale to the parsers that matter.

Rattle's own verified zlib example is not such a candidate. WebProbe inflates with `flate2`, which is safe Rust already.

## If the trial is run

- Build the compiler from `anthropics/rattle` (four to six hours, 32 GiB of memory), or run the prebuilt copy only in a container that holds no credentials. The prebuilt binary is an unverified build by a third party, and this workstation holds client data and cloud credentials.
- In CI, pin the archive by SHA-256 (the `rattleup` GitHub Action does; its `install.sh` does not).
- Keep it out of the release build and out of every test that must pass on Windows and macOS.

## When to look again

- Rattle gains another target, or a supported way to call it from Rust with the theorem intact.
- The project says it is maintained, or the threat model's known holes are closed.
