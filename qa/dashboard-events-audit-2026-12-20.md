# Audit: Dashboard cards, task metrics and the event log (2026-12-20)

Scope: `app/src/ui/target.rs` (dashboard, dashboard_summary), `app/src/dash_view.rs`, `app/engine/src/tasks.rs`, `app/core/src/rest_api.rs` (scan status), `app/engine/src/net/event_log.rs`, `app/engine/src/net/shared.rs` (log, event), `app/support/src/diagnostics.rs`, `app/engine/src/net/tool_log.rs`.
Method: code reading, plus one crawl-and-audit task run on a desktop instance and read through the REST tools (`scan_status`, `project_info`, `logger_rows`, `issues_list`). The desktop window itself was not looked at.
Basis per row: **Seen** = observed in that run. **Code** = read in the source, not exercised. **Guess** = cause not confirmed.

## Task cards and metrics
| # | Finding | Basis |
|---|---|---|
| 1 | A crawl-and-audit task never reports progress through the task record: after it finished, `scan_status` gave `done: 0, total: null`. `t.done` is only advanced in the audit-selected-items loop of `tasks.rs`. The card falls back to the run's counters and prints "Crawling and auditing: request N of M". | Seen, Code |
| 2 | The same finished task reported `issues_found: 0` while the project held 27 issues raised during it. Either the issues were not attributed to the task (`issues_owned_by`) or the count is not refreshed for this task kind. On the Dashboard they would then show under the live audit card, not the task. | Seen; cause Guess |
| 3 | `errors: 33` on that task with no way to see which requests failed or why (timeouts, resets, 429). Only a count is kept (`run.errors`). | Seen |
| 4 | With the new per-page crawl counters, the card text says "request N of M" while the numbers are pages during the crawl phase and requests during the audit. The label needs a phase ("Crawling: page N of M"). | Code |
| 5 | Summary > Task progress for the fixed cards builds "Requests" as `msgs + done`: proxied messages plus audit items done. Two different units are added. | Code |
| 6 | Card numbers are computed (`t.id + 2`, Active scan `next_task + 2`), so the Active scan card's number changes when a task is queued. | Code |
| 7 | `dashboard()` clones the full issue list and the task list every frame (`issues.lock().clone()`, `tasks.lock().clone()`). Cost grows with the project. | Code |
| 8 | The REST scan list and the Dashboard read different things for the same task (task record vs run counters), so they can disagree while a task runs. | Code |
| 9 | No phase is exposed anywhere (static crawl, browser crawl, content discovery, audit). A task is "Running" for all of them. | Code, Seen |

## Event log
| # | Finding | Basis |
|---|---|---|
| 10 | Until this session a browser crawl emitted nothing between its start and "Browser crawl finished". Per-page events were added (`crawl.browser.page`). | Seen |
| 11 | The log keeps 500 rows for the whole project (`EVENT_LOG_MAX`), shared by every task. A long crawl (one row per page) or a noisy tool can push out another task's errors. Per-task or per-type retention is missing. | Code |
| 12 | Plain `Shared::log` lines get their type and source from substrings (`classify_type`, `classify_source`): any line containing "fail", "error", "invalid", "cannot" is an Error, and "crawl", "scan", "task " make it a Scanner row. A line such as "0 requests failed" or a host name containing "error" is misfiled. Callers should pass type and source. | Code |
| 13 | Warn is mapped to Error (`type_of_level`), so a skipped optional step looks the same as a failure. Burp has no warning type, but a filter cannot separate them here. | Code |
| 14 | Every event is stored twice (the row and the older text line in `Shared::events`) and each one wakes the UI. | Code |
| 15 | Timestamps are whole seconds. Events from one burst cannot be ordered except by row number. | Code |
| 16 | A Scanner-sourced event with no task is attributed to "the current task" when a scan is busy. With tasks running side by side (#1428) that can be the wrong task. | Code; effect Guess |
| 17 | Diagnostics fields are static labels, counts and flags only, by policy. That is right for traffic safety, but it means no event can say which start URL or page it is about. A crawl needs separate live state for that (issue #1665). | Code |
| 18 | Whether event rows are saved with the project was not checked. | Not checked |

## Logger and history
| # | Finding | Basis |
|---|---|---|
| 19 | `logger_rows` returned 0 rows after a scan that sent hundreds of requests. Tool exchanges sit in `ui_events.tool_exchanges`, described as kept "while nothing collects them"; a desktop window collects them into its own Logger, leaving the API nothing to read. | Seen; cause from Code |
| 20 | Scanner and crawler requests are not in HTTP history (issue #1666). | Seen |
| 21 | Requests made by the crawl browser itself are only known as crawl items after the crawl; they are in neither the Logger nor history while it runs. | Seen, Code |

## Issues opened
- #1665 crawl: no live view of the crawl browser.
- #1666 history: list scanner and crawler requests in HTTP history.

## Suggested order
1. Rows 1, 2, 4, 9: one task progress model with a phase, fed by crawl and audit, read by both the card and the REST API.
2. Row 19: one Logger store read by the tab and the API.
3. Rows 11, 12, 13: typed log calls and per-task retention.
4. Row 3: keep the last failed requests per task.
