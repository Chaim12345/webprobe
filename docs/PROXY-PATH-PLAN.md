# The proxy's path in named steps: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:executing-plans to carry out this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `deliver`, the function that takes a proxied request from interception to the client's answer, becomes a short list of named steps, and a history row is written in one place.

**Architecture:** What stays the same from the first step to the row (where the request goes, which listener it came in on, the annotations) becomes one value, `Exchange`. Each step is a function on it. A step that ends the request returns why, and one function answers the client, writes the row and logs.

**Tech stack:** Rust, blocking I/O, `scripts/arch-gate.py`, GitHub Actions for builds and tests.

**Spec:** `docs/SEND-PATH-PLAN.md`, "After this plan", item 1.

## Why

`deliver` has 695 lines, 16 ways out and 11 calls that write a history row, each with the same ten or eleven arguments. Four ways a request can end wrote none, and nobody noticed: a request dropped in interception (one step earlier), a response dropped there, a session rule that failed and a request that could not be signed. The next change to the row (#2398) would have to be made in all of them.

## Global constraints

- Each task is one PR to the parity branch, and changes no behaviour unless the task says so. A change of behaviour has a release note in `docs/release-notes/`.
- Builds, clippy and tests run in GitHub Actions. Locally: `cargo fmt`, `scripts/arch-gate.py`, `scripts/check-stray-paths.py`.
- No count in `scripts/arch-baseline.json` goes up. New tests use `Shared::in_memory()`.
- No step copies a whole message that is not copied today: bodies can be large.
- The order is fixed: own pages, stored request, cookie jar and session rules, match and replace (when it has not run), signing, "to be sent" proxy handlers, scope, HTTP handlers, exchange; then unpacking, HTTP handlers, match and replace, response modification, connection and version edits, proxy handlers, interception, client, history.

## Review focus

- An incomplete response that a rule changes: history keeps the bytes as received (Task 5).
- A request whose body is still on its way: history has the first part and the note about the rest (Task 5).
- A request that a handler sent to another server: scope is judged by that server, history shows the request's own host (Task 3).
- A client that closes while its response is held: the row is there and the connection thread ends (Task 1).
- HEAD: every page the proxy makes itself has headers only (Task 3).

## Files

| File | After this plan |
|---|---|
| `app/engine/src/net/proxy_exchange.rs` (new) | `Exchange`, its steps, and `deliver` |
| `app/engine/src/net/engine.rs` | Listeners, connections, tunnels, and the request up to the user's verdict |
| `app/engine/src/net/proxy_exits_tests.rs` | One test for each way a request can end |

---

### Task 1: Every way out has a row

**Files:** `engine.rs`, `intercept.rs`, `proxy_exits_tests.rs` (new).

**Behaviour change:** the four ways out named above write a row. Release note.

- [x] **Step 1:** Write the tests: a dropped request, a dropped response, a request that cannot be signed, and the proxy's own page, which has no row.
- [x] **Step 2:** `hold_request` gives a dropped request back, and `receive_request` writes its row.
- [x] **Step 3:** The other three write theirs in `deliver`.
- [x] **Step 4:** Add `a_client_that_leaves_while_its_response_is_held_has_a_row`.

### Task 2: One place that writes the row

**Interfaces:** produces

```rust
/// A proxied request on its way: what does not change until its row.
pub(super) struct Exchange<'a> {
    shared: &'a Shared,
    host: String,
    https: bool,
    /// The port a Host header without one means.
    default_port: u16,
    listener: u16,
    method: String,
    path: String,
    edited: bool,
    /// The request as it came, for history's original.
    arrived: &'a [u8],
    ann: Annotations,
}

/// What a row has besides its request.
#[derive(Default)]
struct Ended { response: Option<Vec<u8>>, note: Option<String>, original: Option<Body>, timing: Option<Timing> }

impl Exchange<'_> {
    fn keep(&self, request: &[u8], ended: Ended) -> u64;
}
```

- [x] **Step 1:** Add tests for the ways out that have none: a proxy handler's drop with its page, an HTTP handler's answer, a streamed response. Each asserts the client's bytes, the row and the event log line. They pass on today's code.
- [x] **Step 2:** Build `Exchange` where `ann` is made today. Replace the calls of `record` in `deliver` by `keep`. The two of `record_entry` (streamed, incomplete) become `keep_as_it_is`, which takes a `Body` and does not decode it.
- [x] **Step 3:** Run the network tests in Actions. No test is edited.

### Task 3: One way to refuse

**Interfaces:** consumes `Exchange`. Produces

```rust
/// Why a request does not go to its server, and what the client gets.
struct Refused { answer: Option<Vec<u8>>, ended: Ended, say: String }

impl Refused {
    /// A rule failed: the connection closes without an answer.
    fn stopped(why: String) -> Self;
    /// An extension answered in the server's place.
    fn answered(response: Vec<u8>, say: String) -> Self;
}

impl Exchange<'_> {
    /// One of Burp's error pages; the headers only for HEAD.
    fn page(&self, page: &str, say: String) -> Refused;
    /// Answer, row, log. True: the client's connection is closed.
    fn refuse<S: ProxyIo>(&self, stream: &mut S, request: &[u8], refused: Refused) -> bool;
}
```

- [x] **Step 1:** Add `a_head_request_gets_no_body_from_the_proxy_itself` over all the pages, and `a_request_moved_out_of_scope_is_dropped_under_its_own_host`.
- [x] **Step 2:** The own pages become `fn own_page(shared, stream, host, port, parts) -> Option<OwnPage>`. They have no row, so they are a type of their own.
- [x] **Step 3:** The other early ways out return a `Refused`.

**One decision:** a request that an extension sends back to this proxy has no row today. It gets one, as every other page of this kind has. Release note.

### Task 4: The request's steps

**Interfaces:** produces

```rust
impl Exchange<'_> {
    /// Cookie jar, session rules, match and replace, signing. The flag:
    /// match and replace applies to the response.
    fn prepare(&self, request: &[u8], ruled: bool) -> Result<(Vec<u8>, bool), Stopped>;
    /// The "to be sent" proxy handlers, and where the request goes after them.
    fn route<S: ProxyIo>(&mut self, stream: &S, request: &mut Vec<u8>, dropped: bool) -> Result<Route, Refused>;
    /// The HTTP handlers.
    fn http_handlers(&mut self, service: &HttpService, request: &mut Vec<u8>) -> Result<(), Refused>;
}
struct Route { host: String, port: u16, secure: bool, service: HttpService, moved: bool }
```

- [x] **Step 1:** Move the code. A request an extension dropped on arrival skips `prepare` and the handlers, and is refused in `route`.
- [x] **Step 2:** Run the network and extension tests in Actions. No test is edited.

### Task 5: The response's steps

**Interfaces:** produces

```rust
/// A response on its way to the client.
struct Answer {
    /// As the server sent it, unpacked and after the HTTP handlers.
    upstream: Vec<u8>,
    /// What the client gets.
    response: Vec<u8>,
    /// The bytes as received and what is missing, when it is incomplete.
    incomplete: Option<(Vec<u8>, String)>,
}
```

- [x] **Step 1:** `fn edit(&mut self, response, sent) -> Answer` has unpacking to version edits; `fn give(...)` has the proxy handlers, interception, the client and the row.
- [x] **Step 2:** The streamed response becomes `fn give_streamed(...)`.

### Task 6: Its own file, and a count that keeps it

- [x] **Step 1:** Move `deliver`, `Exchange` and the steps to `proxy_exchange.rs`. `deliver` has about 130 lines.
- [x] **Step 2:** Add the count `long_functions` to `scripts/arch-gate.py`, with a fixture in `scripts/test-arch-gate.py`: functions of more than 300 lines outside tests. There are 47, most of them views.

---

## After this plan

1. ~~A row that is there from the start (#2398).~~ Done as a list of open requests beside the history (`net/open_rows.rs`): a row still gets its number when it is written, because readers of the history go by the number.
2. ~~**One copy of a response less.**~~ Done: `Answer::upstream` is there only when a rule, an extension or interception can change the response, and `record` lets the received one go before it makes history's form. `app/engine/tests/response_memory.rs` measures it.
3. A macro step's target, item 3 of `docs/SEND-PATH-PLAN.md`.
