# 01 Shell

**Purpose.** Keep every tool one click away and show that traffic is flowing.

**Entry points.** App start; any tab; `View` menu; `Ctrl+K` palette.

**States.**
| State | Screenshot | Notes |
|---|---|---|
| Boot / empty | `01-boot.png` | No history yet, Dashboard guidance |
| Populated | `state-proxy-history-populated.png` | Status bar shows listener and memory |
| Palette open | `test-S06-palette.png` | Ctrl+K overlay |

**Controls.**
| Control | Behaviour | Test |
|---|---|---|
| 13 tool tabs | Switch tool, orange underline on active | S01, S02 |
| `View` menu | Lists all 13 tools alphabetically | M05 / MA5 |
| `Ctrl+K` | Command palette | S06 (fails, D-04) |
| Status bar text | `Proxy 127.0.0.1:6566 - intercept off` + memory | S03 |
| `Event log` / `All issues` | Open docked panel / Scanner | S04, S05 |

**Stories.** US-001, US-002, US-004.
