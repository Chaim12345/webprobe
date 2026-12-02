# 03 Target

**Purpose.** Decide what is in scope, browse discovered content, read issues.

**Entry points.** Tab row > Target; status bar > All issues (Issues sub-tab).

**States.**
| Sub-tab | Populated screenshot | Notes |
|---|---|---|
| Site map | `tab-target--site-map.png`, `state-target-sitemap-populated.png` | Tree + per-node table + request/response panes |
| Scope | `tab-target--scope.png`, `test-T01.png` | Rule list, include/exclude, in-scope toggle |
| Issues | `tab-target--issues.png`, `test-T03.png` | Severity/Confidence/Issue/Host/Path |

**Controls.**
| Control | Behaviour | Test |
|---|---|---|
| Site map filter box | Narrows the tree as you type | T02 |
| `URL view` / `Crawl paths view` | Switch tree grouping | inventory |
| `+ scope rule` | Adds an editable rule row | T01 |
| `Show only in-scope items` / `Hide unrequested items` | Filter checkboxes | inventory |
| Issues table header right-click | Column chooser | H06 |

**Stories.** US-028, US-029, US-026.
