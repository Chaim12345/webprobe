# UAT evidence: #1329 r3 (Dashboard live passive crawl card, PR 1)

Part of #1329.

- Head driven: 81e14e46f13838898affa1ff6dc64434265adf76 (built and driven locally at this exact head)
- Driver: parity-lane UAT box (Xvfb :97 + openbox), fresh project, local origin fixture (qa/uat/fixtures/local_origin.py) on port 17666 through the app proxy
- Date: 2026-12-10
- Burp reference notes: qa/r19-2026-12-09/burp-dashboard-crawl-observed.txt (d01, d02)

## Shot-by-shot audit

| # | Shot | Claim | Result |
|---|------|-------|--------|
| 1 | 01-crawl-summary-tabs.png | Crawl card has exactly one sub-tab, Summary | PASS. Matches Burp d01 ("One sub-tab only: Summary"). |
| 2 | 02-crawl-summary-panels.png | After seeded traffic, "Items added to site map" lists rows as bare host + method + URL + status + MIME; Task configuration / Task progress / Task log on the right | PASS with two declared follow-ups. Rows read "127.0.0.1 GET /seed/json?case=json 200 JSON", matching Burp d02's row shape ("127.0.0.1 GET /rand 200 JSON"). Note A: Task progress counters are still audit-style labels (Total audit items / Audit items pending); declared in the PR body, real crawl counters are follow-up item C. Note B: the card's Task log shows raw "Proxied GET ... -> 200" and internal "scan.issues.merged" lines where Burp d02 shows "> Adding response ... to site map"; declared as follow-up item D. |
| 3 | 03-crawl-summary-empty.png | Fresh project shows the empty state | PASS. "No items to show / Items found in the crawl will display here." matches Burp d01's empty state. |
| 4 | 04-crawl-view-sitemap-link.png | "View site map" opens Target > Site map | PASS. Target > Site map opens with the seeded host tree and its 7 rows. |
| 5 | 05-audit-summary-unchanged.png | The live audit card is unchanged (six sub-tabs + issues card) | PASS. Six sub-tabs (Summary, Audit items, Issues, Event log, Logger, Audit log) and the issues card (2 information issues from the seeded traffic: Unencrypted communications, Frameable response). |
| 6 | 06-crawl-clear-history.png | After Clear history with Capturing OFF, new uncaptured traffic leaves the items panel empty | PASS. Sequence: Clear history (Proxy > HTTP history context menu), Capturing toggled OFF, then two more requests proxied (GET /seed/json, GET /seed/plain, both 200). Panel shows the empty state while the card's Task log proves both requests arrived during the capture-off window. The arrival-time gate holds: uncaptured traffic never becomes a crawl item, and the cleared record stays cleared. |

All 6 shots PASS. The two notes on shot 2 are declared follow-ups (items C and D in the PR body), not failures.

## Observation beyond the shot list

The crawl card's Task log records uncaptured proxied requests too (arrival logging, not capture). Consistent with the arrival-time capture semantics; worth knowing when item D designs the real crawl log lines.

## Environment notes

- qa.sh's ImageMagick `import` has no X11 delegate on this box; shots were taken via xwd | xwdtopnm | pnmtopng.
- The default QA port 6566 is held by the platform's own saned.socket on this box; this run used 16566, so the status bar reads 16566 in every shot.
- Screenshots are 1356x847 captures of the 1440x900 window (xwd crops); click coordinates used a 1.062 scale.
