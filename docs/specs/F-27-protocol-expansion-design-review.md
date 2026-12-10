# F-27 design review: protocol expansion (2026-12-10)

Part of #1318. Design review only, per the lane assignment: no implementation. F-27 is an XL roadmap bet (`docs/ROADMAP-NEXT-2026-11-22.md`, wave 5) and stays unstarted until the owner signs off; this review is the input to that call.

## Scope under review

Protocol expansion, three slices:

1. HTTP/3/QUIC upstream
2. gRPC-aware message views
3. GraphQL subscriptions over WebSocket

Acceptance per #1318: lab servers for each protocol proxied, replayed and scanned; history shows protocol-native detail.

## Current state the design builds on

- HTTP/2 is hand-rolled in the workspace crate `webprobe_h2` (`app/h2/src/h2.rs`, `h2_server.rs`, ~3.5k lines excluding the 330-line coverage tests). The roadmap's own risk note for F-27: "hand-rolled h2 argues for vetted crates here".
- The proxy is thread-per-connection over TCP; TLS terminates with rustls 0.23 (ring). tokio exists only for the engine's own runtime and the optional mcp feature, not on the proxy path (see #44/#89 and the F-16 decision record).
- WebSocket is first-class: messages are stored as `WsEntry` rows and presented to scripts as synthetic `POST /websocket` requests (`app/core/src/bambda_rows.rs`); Burp-comparison research is in `docs/specs/R-07-websockets.research.md`.
- There is no GraphQL-over-WebSocket, gRPC, HTTP/3 or QUIC code today. GraphQL scanner checks do exist (`app/engine/src/scan_checks/graphql.rs` plus tests); slice 2 can reuse their document parsing. The proxy path has no UDP socket; the tree's only UDP is the Collaborator's OAST DNS socket (`app/collab/src/collaborator.rs`).

## Slice 1: gRPC-aware message views — review

gRPC runs over the existing h2 stack as length-prefixed protobuf messages carried across DATA frames, so this slice needs no new network stack. The design is a parse/view layer, unary-first:

- Reassemble each message across the DATA frames that carry it, then parse the 5-byte gRPC message prefix (1-byte compression flag, 4-byte big-endian length); handle compressed messages with the negotiated encoding or mark them undecodable. Unary RPCs (one request message, one response message) come first; streaming is a follow-up.
- Decode protobuf schema-less first (field numbers, wire types, nested guesses); server reflection or user-supplied protosets can come later as an enhancement, not a prerequisite.
- Present each gRPC message the way WebSocket messages are presented today: a protocol-native row in history and an editable payload in Repeater, reusing the synthetic-request precedent (`websocket_request` in `bambda_rows.rs`) with a gRPC-specific envelope rather than inventing a parallel mechanism.

Risk: low-medium. Everything consumed is already owned (the h2 stack, history, Repeater) and a bad parse degrades to the current opaque view, but three things bite:

- Trailers: `h2_server.rs` `headers()` (~line 640) dispatches a request only when it is complete and drops trailers, and `h2.rs` (~line 407) merges response trailers into the header view, so `grpc-status`, which travels in trailers, is not a separate round-trippable field today. The view needs trailer-aware handling first.
- Streaming: server-, client- and bidi-streaming gRPC needs h2 relay work (a streaming call is not a single complete request), so it stays out of the first slice.
- Reassembly: messages span DATA frames, so the parser must not assume one frame holds one message.

Size: S-M for unary. Recommendation: build this slice first.

## Slice 2: GraphQL subscriptions over WebSocket — review

GraphQL subscriptions ride the existing WebSocket channel (`graphql-ws` and the legacy `subscriptions-transport-ws` envelopes). The design is envelope awareness on top of the current WS implementation:

- Parse the JSON envelope (`connection_init`, `subscribe`, `next`, `error`, `complete` / legacy equivalents) and correlate messages by subscription id so a history row can show which stream an event belongs to.
- Present the GraphQL operation document and variables natively; keep the raw WS frame available, matching the R-07 finding that users expect Burp-like message-level detail.
- Keep intercept semantics unchanged: a subscription event is a WS message and follows the same hold/edit/release path.

Risk: low-medium. The parsing is easy; the correlation and history presentation touch shared UI/schema code, so a history schema migration is a prerequisite for this slice. Size: M. Recommendation: build second, after slice 1 proves the protocol-native history pattern.

## Slice 3: HTTP/3/QUIC upstream — review

This is the only slice that adds a new network stack, and the one the roadmap risk note targets. Design constraints:

- QUIC is UDP. The current proxy has no UDP path; the accept loop, connection workers and TLS termination are all TCP. HTTP/3 upstream means a separate QUIC connector used when Alt-Svc/HTTPS DNS records advertise h3, with silent fallback to h2/h1 — the client-facing side of the proxy stays TCP h1/h2 regardless.
- Do not hand-roll QUIC or H3. Use vetted crates: quinn (QUIC, works with the rustls/ring stack already in the tree) plus h3 for the HTTP/3 layer. QPACK and datagram handling come from those crates. This is the explicit lesson of the hand-rolled h2 crate and the roadmap note.
- Scanning and replay need the same owned-fixture treatment as the async benchmark: a lab h3 origin (e.g. a quinn/h3 example server) before any parity claim.

Risks: UDP egress blocked in user networks (must degrade cleanly), a second TLS code path (QUIC key schedule via rustls), and new dependencies on the supply chain. Size: L-XL even with vetted crates. Recommendation: build last, as its own owner-signed-off slice.

## Recommendation to the owner

1. Approve the slice order: gRPC views, then GraphQL subscriptions, then HTTP/3 upstream.
2. Approve vetted crates (quinn + h3) for HTTP/3 now, so no lane starts a hand-rolled QUIC/H3.
3. Keep F-27 unstarted until that sign-off, per the wave-5 "one at a time with owner sign-off" rule.
4. When slices start, each needs lab-server acceptance exactly as #1318 states: proxied, replayed, scanned, with protocol-native history detail.

## Out of scope for this review

No implementation, no crate vendoring, no history schema migration. Parity framing: this expansion goes beyond what Burp's history views offer for these protocols, so it is a WebProbe feature, not a parity claim.
