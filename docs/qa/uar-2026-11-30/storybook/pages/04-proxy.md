# 04 Proxy

**Purpose.** Intercept, inspect, filter and forward HTTP traffic.

**Entry points.** Tab row > Proxy.

**States.**
| State | Screenshot |
|---|---|
| Intercept on, queue empty | `tab-proxy--intercept.png` |
| HTTP history empty | `tab-proxy.png` |
| HTTP history populated | `state-proxy-history-populated.png` |
| Row selected (Request/Response/Inspector) | `state-proxy-history-selected.png`, `test-H02.png` |
| Request Raw / Hex / Pretty / Render | `tab-proxy--raw.png`, `--hex.png`, `--pretty.png`, `--render.png` |
| Filter dialog open | `test-H07.png` |
| Column chooser open | `test-H06.png` |
| Row context menu | `test-H09.png` |
| WebSockets history | `tab-proxy--websockets-history.png` |
| Match and replace | `tab-proxy--match-and-replace.png` |
| Proxy settings | `tab-proxy--proxy-settings.png` |

**Controls.**
| Control | Behaviour | Test |
|---|---|---|
| `Intercept is on/off` | Toggles interception | S05 |
| `Forward` / `Drop` | Release or discard the held request | inventory |
| History table row | Fills Request/Response/Inspector | H02 |
| Column header click | Sorts, arrow on the sorted column | H05 |
| Column header right-click | Column chooser | H06 |
| `Filter settings` | Opens the filter dialog | H07 |
| Top `Search` box | Quick filter, `Filter on` toggle | H08 |
| Row right-click | 8+ actions incl. Send to Repeater/Intruder/Organizer | H09 |
| `Ctrl+R` / `Ctrl+I` | Send selected row to Repeater / Intruder | H11, H12 |
| Find-in-message `Search` | Highlight count per pane | H04 |

**Stories.** US-010 to US-018.
