# UI parity re-score against Burp 2026.11 — 2026-12-10

Task: F-12 (#1306). Follows `qa/parity-scores-2026-12-09.md` (12 match, 1 partial against Burp 2026.7.3, re-checked after the fixes).

## Method

Burp Suite Professional 2026.11.3 (build 55239) was downloaded from PortSwigger on 2026-12-10 (SHA-256 checked against the release feed). `qa/r19-2026-12-10/TabInventory.java`, a purpose-built extension, selects each main tab in turn and writes a text inventory of what the tab shows: sub-tabs, labels, buttons and their tooltips, check boxes, radio buttons, table columns. It writes no class names, so two builds can be compared line by line. It ran on a fresh project in Burp 2026.7.1 (build 51467) and in Burp 2026.11.3, on Xvfb, with the same project and user configuration:

- `qa/r19-2026-12-10/burp-2026.7.1-tab-inventory.txt`
- `qa/r19-2026-12-10/burp-2026.11.3-tab-inventory.txt`

These are text only; no Burp images are committed (clean room). The diff between them is the UI that changed in 2026.11. The 2026-12-09 scores, which were driven by hand against 2026.7.3, carry over for everything that did not change. Each change was then checked in WebProbe.

## What changed between Burp 2026.7.1 and 2026.11.3

| Tab | Change in 2026.11.3 | WebProbe | Effect on score |
|---|---|---|---|
| Repeater | The side panel loses "Explanations" (Burp AI): Inspector, Notes, Custom actions | Inspector, Notes, Custom actions (`app/src/ui/repeater.rs`) | none; now the same set |
| Repeater | The "Burp AI" button becomes "Explore request in Burp AT" | no AI button | none: Burp AI and Burp AT are out of scope (Q-BURP-AI, #1036) |
| (new) Academy | A 14th main tab: "Sign in" and "About the Web Security Academy" | no such tab | none: a PortSwigger service and its sign-in, not a tool. Recorded as not copied, by the same rule as Discover's promotional content (#1036); owner to confirm on #1306 |
| all others | no change in the default view | — | — |

The "Extension loaded" check box on the Extensions tab differs only because the inventory extension had finished loading in one run and not in the other.

## Scores (against Burp 2026.11.3)

| # | Tab | 2026-12-09 (2026.7.3) | 2026-12-10 (2026.11.3) | Open items |
|---:|---|---|---|---|
| 1 | Dashboard | match | match | — |
| 2 | Target | match | match | — |
| 3 | Proxy | match | match | #1421 brings "Drop all out-of-scope requests" to Burp's answer (live Burp evidence) |
| 4 | Intruder | match | match | — |
| 5 | Repeater | match | match | — |
| 6 | Collaborator | partial | partial | #610 (real or private Collaborator server) deferred by the owner |
| 7 | Sequencer | match | match | — |
| 8 | Decoder | match | match | — |
| 9 | Comparer | match | match | — |
| 10 | Logger | match | match | — |
| 11 | Organizer | match | match | — |
| 12 | Extensions | match | match | — |
| 13 | Discover | match | match | — |
| — | Academy (new in 2026.11) | — | not copied | owner to confirm (#1306) |

**12 match, 1 partial, 0 gap** of WebProbe's 13 tabs. Burp 2026.11.3 has 14 main tabs; the 14th, Academy, is not copied.

## Limits

The inventory reads each tab's default view on a fresh project; it does not drive workflows. A workflow change in 2026.11 that does not show in a tab's default view would not appear in the diff. Restart behaviour was checked separately (`qa/burp-captures-2026-12-10/restart-2026.11.3/`, #1313).
