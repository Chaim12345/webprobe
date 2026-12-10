# License position: ARTEX and WebProbe, 2026-12-10

Status: DRAFT for owner ratification. Until ratified, the interim call (PR #133)
stays in force: artex stays private, separate process, no linking or shipping
together, no remote exposure.

## 1. Facts on record

- ARTEX (artex-rs) is licensed AGPL-3.0-only and lives in a private repository.
- WebProbe is a public repository with NO root license. Independent of ARTEX,
  this is a defect: a public repo with no license is all-rights-reserved by
  default, and every contribution's terms are ambiguous.
- Interim call (PR #133, amended #144): artex stays private, integration only
  as a separate process, no linking, no shipping together, no remote exposure.
- F-22's D1 ruling (2026-12-10, #1314): Route A native loop for v1, with the
  corpus contracts (typed ToolCall, budgets, journal, delivery certainty)
  preserved so an ARTEX kernel can replace the backend later. That ruling
  stands under every option below.

## 2. End-state options

### Option A: license WebProbe under AGPL-3.0 (or GPL-3.0)

Copyleft on WebProbe makes in-process linking with AGPL ARTEX license-clean.
Cost: copyleft spreads over the whole product; any future commercial or
closed distribution of WebProbe dies; every dependency and contributor
must accept it. Not recommended.

### Option B: strict separation forever

WebProbe picks its own license; ARTEX stays AGPL and private; integration
only as a separate process over an arm's-length transport (stdio/ACP), never
linked, never shipped together, never exposed over a network (AGPL section
13 treats network use as distribution). Works indefinitely. Costs: a
subprocess lifecycle to own, ACP's permission requests are advisory only
(enforcement must live on the WebProbe side), and no in-process performance.

### Option C: dual-license ARTEX (recommended end-state)

If the owner is the sole copyright holder of artex-rs, he may grant the
WebProbe project a separate non-copyleft license (Apache-2.0-style) while
ARTEX remains AGPL-3.0-only to everyone else. In-process linking then
becomes license-clean for WebProbe without copylefting WebProbe. Contingent
on: sole authorship confirmed (no outside contributors to artex-rs, or
their relicensing consent), and the grant executed in writing in the
artex-rs repo (a LICENSE-GRANT file naming the WebProbe project).

## 3. Recommendation

- End-state: Option C, contingent on the sole-authorship check.
- Operating posture until the grant is executed: Option B exactly as the
  interim call states. Nothing links, ships, or exposes ARTEX before then.
- WebProbe root license, independent decision needed regardless: propose
  Apache-2.0 (permissive, patent grant, compatible with every integration
  path above). MIT is the fallback if the owner prefers minimal text.

## 4. What each integration architecture permits

| Architecture | Under B (separation) | Under C (dual-license grant executed) |
|---|---|---|
| In-process linking (cargo dependency) | NO | YES |
| Separate process, stdio/ACP transport | YES (current) | YES |
| Shipping both together in one installer | NO | YES, grant permitting |
| Offering ARTEX functionality over a network | NO (AGPL s.13) | Only per the grant's terms |

## 5. Standing rules until ratification and grant

1. No in-process ARTEX linking (D-CEO-05 unchanged).
2. No shipping ARTEX artifacts with WebProbe.
3. No remote exposure of ARTEX functionality.
4. artex-rs stays private; WebProbe code never references ARTEX internals.
5. The F-22 transport contract (#135, being built as D3/D1 under #1314) is
   the only integration seam; the kernel, when revived, sits behind it.
