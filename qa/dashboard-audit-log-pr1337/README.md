# UAT evidence: #1337 (Dashboard Audit log, #1324 item E)

Part of #1337. Part of #1324.

- Head driven: 24694cb6da1014adc639d8b19c66df5981f78741 (built and driven locally at this exact head)
- Driver: parity-lane UAT box (Xvfb :97 + openbox), local origin fixture (qa/uat/fixtures/local_origin.py) on port 17666
- Date: 2026-12-10
- Docs reference (per the PR body, docs-only not live-Burp): PortSwigger audit-log page

## Shot-by-shot audit

| # | Shot | Claim | Result |
|---|------|-------|--------|
| 1 | 01-audit-log-live-rows.png | Live audit rows land with Source "Live audit" | PASS. Fresh project, 7 seeded proxied responses: two rows (#1 Unencrypted communications / Low/Certain, #2 Frameable response /seed/html Information/Firm), Source "Live audit", Action "Found issue", newest first. All nine documented columns (#, Time, Source, Action, Issue type, Host, Path, Severity, Confidence). |
| 2 | 02-audit-log-queued-task-scoping.png + 02b-audit-log-live-card-after-queued.png | A queued Crawl-and-audit task's rows land on its own card, not the live card | PASS. Queued task "3. Crawl and audit of http://127.0.0.1:17666/seed/html" (Finished, 5 issues): its card's Audit log shows rows #6-#7 (XPath injection /seed/echo High/Tentative) with Source = the task's name. The live card (02b) shows only its own rows #1-#5. Note: the queued crawl's passive findings (Unencrypted #3, Robots.txt file #4, Frameable #5) are owned by the live audit (Source "Live audit") - the log mirrors the existing IssueOwners attribution (#1105), where a queued task's passive findings on crawled items belong to the live audit and only its active findings are task-owned. Consistent scoping; no leak in either direction. |
| 3 | 03-manual-issue-not-logged.png | A manually recorded issue is NOT an audit-log row | PASS. "Record an issue" > "Create an issue" on a history row ("UAT manual issue", Information/Certain) joined the issue list (badge grey 3, toast "Issue created: UAT manual issue"); the Audit log still shows exactly rows #1-#5. |
| 4 | 04-event-log-unchanged.png | The Event log sub-tab is unchanged | PASS. Same event stream as before the PR (timestamped scan.* / Proxied lines, newest first). The old shared renderer for sub 5 (Scanner-filtered event list) is replaced by the audit table; sub 3 keeps showing all events, as before. |
| 5 | 05-audit-log-empty-after-reopen.png | A reopened project starts with an empty Audit log | PASS. Restarted the app on the saved project from the #1329 drive (2 restored issues visible on the Issues sub-tab); the Audit log shows "Nothing logged yet." Session-only persistence, as declared in the PR body (divergence filed with #1324). |

All 5 shots PASS.

## Environment notes

- Shots via xwd | xwdtopnm | pnmtopng (qa.sh's ImageMagick `import` lacks an X11 delegate on this box); 1356x847 captures of the 1440x900 window.
- Proxy on 16566 (the platform holds 6566 on this box), so the status bar reads 16566.
