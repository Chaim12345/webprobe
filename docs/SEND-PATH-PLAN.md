# One sending path: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:executing-plans to carry out this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every request a tool sends goes through one function, in which each step (scope, cookies, session rules, extensions, authentication, logging) is written once.

**Architecture:** `send_raw_with` and `send_tls_raw_with` become one `send_to` that takes the target as a value. Its steps before and after the exchange become two functions, which the senders with a transport of their own (Repeater's groups) call as well. The two WebSocket handshake handlers become one. A count in `scripts/arch-gate.py` keeps each gain.

**Tech stack:** Rust, blocking I/O, `cargo nextest`, `scripts/arch-gate.py`.

**Spec:** ADR 0002, section 2.3 (explicit send context) and the rules of section 4. This plan prepares its phase 3.

## Why

The plain and the TLS sender are about 170 and 150 lines of the same steps in the same order. Repeater's groups and both WebSocket handlers repeat part of them by hand. A step added to one copy has to be remembered in the others, and past fixes had to be made again for WebSockets, groups and large uploads.

## Global constraints

- Each task is one PR to the parity branch, and changes no behaviour unless the task says so. A change of behaviour has a release note in `docs/release-notes/`.
- `cargo fmt --check`, clippy with `-D warnings` and all features, `scripts/arch-gate.py` and `scripts/check-stray-paths.py` pass.
- No count in `scripts/arch-baseline.json` goes up. New tests use `Shared::in_memory()`.
- Run the tests named in the task locally; the full suite runs in CI.
- The order of the steps is fixed: scope, cookie jar, session rules, extension request handlers, API authentication, platform authentication, NTLM, exchange, authentication answers, extension response handlers, cookie jar, session macros, log.

## Review focus

- A plain-HTTP send that asks for HTTP/3 is refused with `HTTP/3 needs HTTPS: the target is plain HTTP`, not sent over HTTP/1.1 (Task 2).
- A response already streamed to the caller is never sent for a second time after a 401 (Task 1).
- An extension that drops or answers one tab of a group: that tab gets the outcome, the others are sent and a parallel group does not hang (Task 4).
- A session macro that sends while a send is running does not run the extension handlers of the outer tool (Task 1).
- An upgrade to a TLS-only server through a listener redirect is judged by the client's target and connects to the redirect's (Task 5).

## Files

| File | After this plan |
|---|---|
| `app/engine/src/net/send.rs` | `SendTarget`, `send_to` and the choice of transport |
| `app/engine/src/net/send_stages.rs` (new) | `before_send`, `after_receive`: the steps on either side of an exchange |
| `app/engine/src/net/conn_reuse.rs` | Transports only: `send_inner`, `send_tls_inner`, the raw probes |
| `app/engine/src/net/ws.rs` | One handshake handler |
| `app/core/src/group_exchange.rs` | Connection and framing of a group; the steps come from `send_stages` |

---

### Task 1: Tests that hold both senders to the same steps

**Files:** create `app/engine/src/net/send_stages_tests.rs`; register it in `net/mod.rs` as the other `*_tests` modules are.

**Interfaces:** produces `fn both(f: impl Fn(&Shared, bool, u16))`, which runs `f` against a loopback origin over HTTP and over TLS (certificate setup as in `tls_alpn_h2_roundtrip` in `net/tests.rs`). Later tasks add their cases here.

- [x] **Step 1:** Write these tests, each through `both`:
  - `a_send_runs_its_steps_in_order`: an extension handler records the request it sees; a session rule adds `X-Rule: 1`; the jar holds `a=1` for the host. The handler sees both `X-Rule: 1` and `Cookie: a=1`; the origin receives what the handler wrote; the Logger row holds the same bytes.
  - `a_spoofed_answer_is_logged_and_not_sent`: the origin counts 0 connections, the Logger has 1 row, `up.handled` is `Some`.
  - `a_streamed_401_is_not_sent_again`: with a sink whose `streamed()` is true, the origin counts 1 request.
  - `a_session_macros_send_skips_the_handlers`: with `ctx.for_session()` the handler records nothing.
- [x] **Step 2:** Run `cargo nextest run -p webprobe-engine-base --all-features -E 'test(send_stages)'`. Expected: all pass on today's code. A test that fails for one scheme only is a difference between the copies: decide which is right, and note it in the PR.
- [x] **Step 3:** Commit.

### Task 2: One sender

**Files:** modify `send.rs`, `conn_reuse.rs`, `ntlm_auth.rs`, `platform_auth.rs`.

**Interfaces:** produces

```rust
/// Where a request goes, whatever its Host header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendTarget<'a> { pub host: &'a str, pub port: u16, pub https: bool }

pub fn send_to(
    shared: &Shared,
    ctx: &SendContext,
    to: SendTarget<'_>,
    request: &[u8],
    sink: Option<&mut (dyn ResponseSink + '_)>,
) -> Upstream;
```

- [x] **Step 1:** Add `plain_http_refuses_forced_http3` to `send_stages_tests.rs`; it asserts the text in Review focus and 0 connections. It passes today.
- [x] **Step 2:** Replace `ntlm_auth::Server` by `SendTarget` (`tls` becomes `https`).
- [x] **Step 3:** Move the body of `send_raw_with` into `send_to`. The transport is one `fn one_exchange(shared, ctx, to, request, sink) -> Upstream`, which calls `send_tls_inner` or `send_from`. Both keep what differs today: the HTTP/3 refusal for plain HTTP, and in test builds the budgeted transport, which TLS does not support. The `WB_TRACE` slow-exchange line now covers TLS too.
- [x] **Step 4:** `send_raw`, `send_raw_with`, `send_tls_raw` and `send_tls_raw_with` become calls of `send_to`. The body in `conn_reuse.rs` goes.
- [x] **Step 5:** Run `-E 'package(webprobe-engine-base) & test(net::)'`. Expected: all pass, no test edited.
- [x] **Step 6:** Commit.

### Task 3: Callers name a target, and connections state their scope check

**Files:** modify the 19 places that choose a sender with `if https` (`discovery`, `crawl_login`, `crawl_confine`, `simulate_testing`, `resource_pool`, `intruder_run`, `ext_calls` twice, `net/engine`, `net/session` twice, `net/rule_auth`, `core/sitemap_compare`, `repeater_ops`, `sequencer_ui`, `authz`, `graphql`, `api_client/send`, `api_workbench/sending`); `scripts/arch-gate.py`, `scripts/arch-baseline.json`, `scripts/test-arch-gate.py`.

**Interfaces:** consumes `send_to`. Produces two gate counts: `sender_by_scheme` (uses of the four old names outside tests) and `raw_connects` (calls of `connect_target`, `connect_tls_target` and their `_for` forms outside tests and the `upstream` crate, on lines not preceded by a `// scope: ` comment).

- [x] **Step 1:** Add a fixture case for each count to `scripts/test-arch-gate.py`; run it. Expected: FAIL, unknown count.
- [x] **Step 2:** Add the counts and run `arch-gate.py --update`.
- [x] **Step 3:** Change the callers to `send_to`; the four old functions stay as short forms for tests. `sender_by_scheme` reaches 0.
- [x] **Step 4:** At each direct connection, write `// scope: ` and where the request was checked, or why no check applies (TLS pass-through sees no request; WebProbe's own services are not targets). A place with neither gets the check. `raw_connects` reaches 0.
- [x] **Step 5:** Run `-E 'test(net::) | test(intruder) | test(authz) | test(graphql) | test(crawl)'` and the gate. Expected: pass. Commit.

### Task 4: Groups take the shared steps

**Files:** create `send_stages.rs`; modify `send.rs`, `app/core/src/group_exchange.rs`, `send_group.rs`, `h2_group.rs`; test in `send_group_regression_tests.rs`.

**Interfaces:** consumes `SendTarget`. Produces

```rust
pub struct Outgoing { pub request: Vec<u8>, /* private: handler tool, annotations, preempted */ }

/// Scope to platform authentication. Err: nothing is sent, and this is the outcome.
pub fn before_send(shared: &Shared, ctx: &SendContext, to: SendTarget<'_>, built: &[u8],
    caller_sink: bool) -> Result<Outgoing, Upstream>;

/// Extension response handlers to the log.
pub fn after_receive(shared: &Shared, ctx: &SendContext, to: SendTarget<'_>,
    out: Outgoing, up: &mut Upstream);
```

**Behaviour change:** extension HTTP handlers now run on requests sent as a group, under the tool name Repeater, as they do for a single send. Platform authentication sends its known credentials up front; a group does not answer a 401, since a second request would spoil its timing. Release note.

- [x] **Step 1:** Write `a_group_runs_the_extension_handlers` (each of the five ways to send: the handler sees every tab as `Repeater`, its header reaches the origin, its response change is in the result) and `a_dropped_tab_does_not_hold_up_a_parallel_group` (three tabs, the handler drops the second: tabs 1 and 3 have responses, tab 2 has `request dropped by extension`, the run ends within 5 s; over HTTP/1.1 and HTTP/2).
- [x] **Step 2:** Run them. Expected: FAIL, the handler saw nothing.
- [x] **Step 3:** Extract both functions from `send_to`; `send_to` calls them. Run the Task 1 tests. Expected: PASS.
- [x] **Step 4:** `group_exchange::hooked` becomes a call of `before_send`, `finish_item` one of `after_receive`. In `h2_group`, a tab that is not sent leaves the burst instead of failing the whole group.
- [x] **Step 5:** Run `-E 'test(group) | test(send_stages)'`. Expected: PASS. Commit.

### Task 5: One WebSocket handshake

**Files:** modify `app/engine/src/net/ws.rs` and its callers in `engine.rs`.

**Interfaces:** produces `pub fn handle_websocket<C: ProxyIo>(shared: &Shared, client: &mut C, req: Vec<u8>, to: SendTarget<'_>)`; `handle_tls_websocket` and `TlsWsTunnel` go.

- [x] **Step 1:** Write `plain_and_tls_upgrades_take_the_same_steps`: for both schemes the session rule, match and replace rule, extension handler and scope drop are each applied once and in that order; and `a_redirected_upgrade_keeps_the_clients_target` from Review focus. Expected: PASS today; the order found is the one to keep.
- [x] **Step 2:** Write one preparation, one `connect_upstream(shared, to) -> Result<UpstreamConn, _>` (plain, TLS, or the legacy TLS connector) and one finish. The event log now names the server for both kinds, and a client whose server cannot be reached for a TLS reason gets the 502 answer in every case.
- [x] **Step 3:** Run `-E 'test(websocket) | test(ws_) | test(tunnel)'`. Expected: PASS. Commit.

---

## After this plan

Each of these gets a plan of its own when its turn comes, in this order:

1. **The middle of `deliver`** (done; the proxy's 672-line function): see `docs/PROXY-PATH-PLAN.md`.
2. **Single Repeater sends** (done): they ran the extension handlers themselves, before the cookie jar and the session rules. `before_send` does it now, as for every other tool.
3. **A macro step's target** (done): `to=host:port` on the step line, written only when the Host header does not say it (`net::step_target`, `net::aim_step`). Old projects are read as before.
4. **A scope and limits for each scan** (done as far as it changes anything): a scan's exclusions hold for every request it sends (`exclusions.rs`, #2406). Its time limit does not yet end the page being audited (#2408). The remaining thread-locals can move into `SendContext` when something needs it; by itself that changes no behaviour.
5. **A crawl that can be replayed** (#2259).
6. **Settings beside what they configure:** `burp_config.rs` is split by section whenever a task touches one, not in one move.
