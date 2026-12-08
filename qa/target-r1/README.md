# Target — site map, scope surface and issues parity (part of #605)

Evidence slice for the Target tab, next in series order after
Proxy match-and-replace (#943). Both tools are driven live on
the same recorded traffic against the local echo host
`127.0.0.1:18765` (paths `/mr-probe?case=…`, `/org-probe`,
`/held`, `/in-scope/yes`, `/logger-probe`, `/via-burp-proxy`
in both tools' histories from the earlier slices): site map
tree and Contents selection, the Scope sub-tab (including
WebProbe's advanced-scope toggle), and the Issues sub-tab.
Scope-rule semantics (empty include failing open) are owned
by #853 and are not re-evidenced here. Screenshots are
client-area crops with the main-window title/licence row
removed; no decompile-derived material and no Burp-internal
identifiers beyond observed UI text.

## Probes (literal as typed / observed)

| # | Input | Where |
|---|---|---|
| A | Host node `127.0.0.1:18765` expanded in the site map tree | Both tools |
| B | Contents row `/mr-probe?case=beta` (Burp) / tree leaf `mr-probe?case=alpha` then its Contents row (WebProbe) | Both tools |
| C | Scope rule present in Burp: enabled, Protocol `HTTP`, Host `127.0.0.1`, Port `18765`, File `/in-scope/.*` (observed, not created here) | Burp Scope tab |
| D | `Use advanced scope control` checkbox ticked | WebProbe Scope tab |

## Burp observations

Layout: Site map / Scope / Issues sub-tabs. Site map shows
URL view / Crawl paths view buttons, a one-line active-filter
summary, the host/path tree on the left, Contents table
(Host / Method / URL / Params / Status code / Length /
MIME type / Title / Notes / Time requested) and
Request/Response/Inspector panes below.

| Claim | Evidence |
|---|---|
| Expanding host `127.0.0.1:18765` shows path-segment nodes (`/`, `held`, `in-scope`, `logger-probe`, `mr-probe`, `out`, `two`, `via-burp-proxy`); query variants group under `mr-probe` in Contents | `shots/01` |
| Selecting the `/mr-probe?case=beta` row fills Request (body `org=replaced`, the auto-modified text), Response and Inspector panes (Request attributes 2, query parameters 1, body parameters 1, Request headers 6, Response headers 3) | `shots/01` |
| The filter summary line reads "Site map filter: Hiding not found items; hiding CSS, image and general binary content; hiding 4xx responses; hiding empty folders" | `shots/01` |
| Scope tab: "Use advanced scope control" ticked; separate Include/Exclude tables (Enabled / Protocol / Host-IP range / Port / File) with Add/Edit/Remove/Paste URL/Load buttons; one enabled include rule `HTTP 127.0.0.1 18765 /in-scope/.*` | `shots/02` |
| Issues tab: "Issue definitions" table (Name / Typical severity / Type index, first row OS command injection / High / 0x00100100) with Description/Remediation/References detail | `shots/03` |

## WebProbe observations

Layout mirrors the sub-tabs: Site map / Scope / Issues, with
URL view / Crawl paths view buttons, tree left, Contents
table (Host / Method / URL / Params / Status code / Length /
MIME type / Title / Comment) and Request/Response panes
below (no Inspector).

| Claim | Evidence |
|---|---|
| The tree lists one leaf per full URL including the query string (`mr-probe?case=alpha`, `…=delta`, `…=gamma`, `…=regexed`, `…=regexed9`, `org-probe?case=alpha` under the host); every path here is single-segment, so no path grouping is visible in this slice | `shots/04` |
| Selecting leaf `mr-probe?case=alpha` filters Contents to its single row; selecting the row fills Request (body `org=replaced`) and Response panes | `shots/05` |
| Toolbar shows a "Filter by host or path" text field plus "Show only in-scope items" / "Hide unrequested items" checkboxes; no filter summary line | `shots/04` |
| Scope tab defaults to simple mode: checkbox unticked, "+ scope rule" button, hint "With no include rules everything is in scope. A matching exclude rule always wins." | `shots/06` |
| Ticking "Use advanced scope control" shows one combined Enabled/Protocol/Host-IP range/Port/File table fed by a URL field (`https://host/path`) with Include URL / Exclude URL buttons | `shots/07` |
| Issues tab shows a Scanner panel (Run active scan on selected request, live passive scan toggle, severity/confidence filters, findings table with one seeded row: Low / Certain / Unencrypted communications) | `shots/08` |

## Comparison

Matches (same observed behaviour both tools): Site map /
Scope / Issues sub-tabs exist in both; URL view and Crawl
paths view buttons are present in both; expanding/selecting
a host filters the Contents table in both; selecting a
Contents row fills Request and Response panes in both; a
"Use advanced scope control" checkbox exists in both Scope
tabs (default state and layout differ — divergence 3).

Divergences — each filed separately as an owner decision
(match Burp or keep WebProbe's behaviour as an intended
difference):

1. Tree query handling (#951): Burp groups query variants
   under the path node; WebProbe's leaf label includes the
   query string (every path in this slice is single-segment,
   so path grouping itself is not exercised here).
2. Contents columns (#952): Burp shows Notes and Time
   requested; WebProbe shows Comment instead.
3. Scope tab surface (#953): Burp defaults to advanced
   control with separate Include/Exclude tables and
   Paste URL/Load buttons; WebProbe defaults to the simple
   list and its advanced mode is one combined table fed by
   a URL field. (Empty-include semantics stay with #853.)
4. Filter presentation (#954): Burp shows an active-filter
   summary line; WebProbe shows a text field plus
   in-scope/unrequested checkboxes.
5. Issues sub-tab (#955): Burp shows an issue definitions
   browser; WebProbe shows a scanner findings panel.
   (Scanner functionality itself is excluded from the
   parity goal; this is about the sub-tab surface.)
6. Inspector pane (#956): Burp's site map has a counted
   Inspector pane; WebProbe's has none.

Not driven: Crawl paths view switching in either tool,
filter checkbox effects, scope rule add/edit flows (Lane 2 /
#853 territory), issue-definition detail panes beyond the
first row, WebProbe's Run active scan action.

## Gaps filed

- #951 — Site map leaf label includes query string (owner
  decision).
- #952 — Contents table columns differ (owner decision).
- #953 — Scope tab surface differs (owner decision).
- #954 — Site map filter presentation differs (owner
  decision).
- #955 — Issues sub-tab content differs (owner decision).
- #956 — Site map Inspector pane absent (owner decision).

## Evidence index

- `shots/01` Burp site map expanded, row selected, panes filled.
- `shots/02` Burp Scope tab (advanced control, include rule).
- `shots/03` Burp Issues tab (issue definitions browser).
- `shots/04` WebProbe site map (query-string leaves, filter field).
- `shots/05` WebProbe site map leaf + row selected, panes filled.
- `shots/06` WebProbe Scope tab (simple mode default).
- `shots/07` WebProbe Scope tab (advanced mode ticked).
- `shots/08` WebProbe Issues tab (scanner panel).
