# UAT evidence: F-29 A+B manual issues (PR #1338, r2)

Driven build: head 4c96254d5c88c0523c2e982cd36fdc20d3253fd3 (r2).
Environment: Xvfb + openbox, debug build `cargo +1.100.0 build`, proxy on
127.0.0.1:16566, local origin fixture `qa/uat/fixtures/local_origin.py` on
17666, 7 history rows seeded via `qa/uat/seed_local_history.sh`, fresh data
dir. Manual issues "Alpha login" (on /seed/json row), "Beta logout" (on
/seed/missing row) created first as Add-dialog fixtures.

| Shot | Shows | Result |
| --- | --- | --- |
| 01-multi-select-menu.png | 3 history rows ctrl-selected; context menu header "3 items selected"; Record an issue submenu with "Create an issue" / "Add to manually created issue" | PASS |
| 02-create-count.png | Create dialog: "3 requests and responses will be attached to the issue as evidence."; path prefilled from the row the menu was opened on (/seed/html?case=html) | PASS |
| 03-issue-evidence.png | Created "Multi evidence issue" detail: Advisory plus Request 1/Response 1 through Request 3/Response 3 tabs, one pair per selected row, in table order | PASS |
| 04-add-search.png | Add dialog (opened on 2 selected rows): search "alpha" filters the manual-issue list to only "Alpha login" | PASS |
| 05-add-appended.png | After Add: "Added to the issue" toast (r2 full-count variant: 2 of 2 messages attached); "Alpha login" detail now shows Request/Response 1 (original) plus pairs 2 and 3 appended from the 2 selected rows | PASS |

r2 deltas also exercised live: the Add dialog's selection-drop-on-filter is
covered by the lane's new unit tests; the Added toast counted 2/2 (full
message shown, no partial variant). Noted non-blocking: adding only
duplicate evidence closes the dialog with no toast (silent no-op).
