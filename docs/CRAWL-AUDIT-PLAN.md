# Auditing while the crawl runs: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:executing-plans to carry out this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A scan reports its first findings early, and ends sooner, because the audit no longer waits for the whole crawl.

**Architecture:** First the crawl's own waiting goes: the signed-out and the signed-in pass run side by side. Then the audit becomes a run that takes items in several batches, which it nearly is today (links found late are audited as a second batch). Last, the first batches start while the crawl goes on, with only those items that cannot disturb it.

**Tech stack:** Rust, `cargo nextest`, the NodeGoat scan in Actions (`nodegoat.yml`).

**Spec:** issue #2259, comment of 2026-12-27, point 1.

## What was measured

The NodeGoat scan of 2026-12-29 in Actions (run 52414475070), 381 s of scan time:

| Part | Time | Share |
|---|---|---|
| Crawl | 123 s | 32% |
| Content discovery and parameter guessing | 5 s | 1% |
| Audit | 208 s | 55% |
| Stored input | 45 s | 12% |

- The first finding, passive ones included, came 129 s after the start.
- The crawl is two passes, one after the other: signed out for 77 s (9 s of it the browser's start), then signed in for 45 s. Each loads one page at a time, about 2 s a page.

### After Task 2 (2026-12-29)

Three scans before and three after, on the same code but for Task 2, in Actions; medians:

| | Before | After |
|---|---|---|
| Crawl | 114 s | 78 s |
| Audit | 131 s | 107 s |
| Stored input | 45 s | 46 s |
| Whole scan | 294 s | 235 s |
| First finding | 121 s | 84 s |

- The crawl gained 36 s. The shorter audit is not explained by Task 2: before, it took 116 to 145 s, after, 104 to 114 s.
- All 41 kinds of issue are in all six scans, and so are 48 issues of high or medium severity. Four informational ones, on addresses guessed from scripts, are missing in one scan after.
- The signed-in crawl now ends after 56 s and the signed-out one after 78 s. The crawl's length is that of the signed-out one.

### After #2385 (2026-12-29)

The browser crawl no longer loads a page a second time, nor waits for handlers a page does not have. Medians of the three scans after Task 2 and of three with #2385:

| | Before | After |
|---|---|---|
| Crawl | 78 s | 40 s |
| Audit | 107 s | 116 s |
| Stored input | 46 s | 46 s |
| Whole scan | 235 s | 208 s |
| First finding | 84 s | 47 s |

- The same 58 pages were loaded, and all 41 kinds of issue are in all six scans. The four informational issues that one scan before had missed are in all three after.
- Of the 46 s for stored input, 41 are the DOM stage: 26 pages, four at a time, 5.5 to 6 s each. A page was to be watched for 2.5 s, but each of its 25 steps of 0.1 s took 0.2 s, and a page that was done was watched to the end.

### After #2387 (2026-12-29)

The DOM checks leave a page when it is done. Medians of the three scans with #2385 and of three with #2387:

| | Before | After |
|---|---|---|
| Crawl | 40 s | 40 s |
| Audit | 116 s | 100 s |
| Stored input | 46 s | 21 s |
| Whole scan | 208 s | 171 s |
| First finding | 47 s | 47 s |

All 41 kinds of issue are in all six scans. No stored value reaches a sink in NodeGoat, so for that stage the tests with a live browser show that nothing is lost, not these scans.

From before Task 2 until here the scan went from 294 to 171 s and the first finding from 121 to 47 s. Task 4 stays on hold: there is less crawl left to overlap with than when it was planned.

The numbers below are those the plan was made with.

So the gain has a limit: running the passes side by side saves at most 45 s (12%), and all of this plan together at most 123 s (32%). A site with more to attack per page gains less.

## Global constraints

- A full scan reports the same issues as before. NodeGoat's required flaws are all found, and a kind of issue found in all three runs before a change is found in all three after it. Counts differ from run to run (252 to 270 issues in five runs), so counts alone prove nothing.
- One PR for each task, to the parity branch. Compile, clippy and tests run in Actions.
- A setting decides whether the audit starts early. It is off until Task 5 has shown the gain.
- Stop, pause, the time limit and the request pool hold for both sides at once.
- `scripts/arch-gate.py` passes, and no count in its baseline goes up.

## Review focus

- The audit stores a payload that holds a link, and the crawl meets it: the crawl does not follow it (Task 4).
- A time-based check runs while the browser loads pages: the browser's requests wait for the probe, and no delay is reported that the crawl caused (Task 4).
- The scan is stopped, or its time ends, between two batches: every item crawled and not audited is still reported with its passive checks (Task 3).
- The signed-in pass logs in while the signed-out pass is still running: no request of the signed-out pass carries the session (Task 2).
- A page of a later batch repeats pages of an earlier one: it counts as a copy across batches, so no more than three are attacked in all (Task 3).

## Files

| File | After this plan |
|---|---|
| `app/engine/src/scan/audit_run.rs` (new) | `AuditRun`: what the batches of one scan share, and the loop over the queue. Moved out of `scan/engine.rs` |
| `app/engine/src/scan/early_items.rs` (new) | Which items may be audited while the crawl runs |
| `app/engine/src/scan/audit_queue.rs` | Takes items while it is in use |
| `app/engine/src/scan/engine.rs` | `crawl_run` hands each pass's items on when the pass ends |
| `app/engine/src/crawl_login.rs` | The session belongs to a crawl pass, not only to the task |
| `scripts/practice/nodegoat-verdict.py` | Prints the phases and the time to the first findings |

---

### Task 1: Say how long the first finding takes

**Files:** modify `app/engine/src/net/check_stats.rs`, `app/engine/src/scan/passive_merge.rs`, `scripts/practice/nodegoat-verdict.py`.

**Interfaces:** produces `pub fn found(shared: &Shared, active: bool)` in `check_stats`, called where issues are added; the report gets `first_passive_millis: Option<u64>` and `first_active_millis: Option<u64>`, counted from the start of the scan's first phase.

- [ ] **Step 1:** Write `the_first_finding_of_each_kind_is_timed`: two calls of `found(&shared, true)` keep the time of the first; `first_passive_millis` stays `None`.
- [ ] **Step 2:** Add the two times, and call `found` for passive issues and for issues of an active check.
- [ ] **Step 3:** The NodeGoat summary prints the phases, both times, and the kinds of issue found, one per line and sorted, so that two runs can be compared with `diff`.
- [ ] **Step 4:** Run `nodegoat.yml` three times on this branch. Put the six times and the kinds found in all three runs into this file, under "What was measured". Commit.

### Task 2: The signed-out and the signed-in crawl side by side

**Files:** modify `app/engine/src/crawl_login.rs`, `app/engine/src/scan/engine.rs` (`visitor_crawl`, `crawl_run`), `app/engine/src/crawl_browser.rs`; tests in `app/check_tests/src/visitor_crawl_tests.rs`.

**Interfaces:** produces `TaskRun::visitor()` in `scan_state`: a child run without the task's session, which the threads that work for it carry as they carry any run. Everything in `crawl_login` that reads or writes the session or the browser's stored one obeys it. It takes the place of `snapshot` and `restore` in `visitor_crawl`, which set the session aside for the whole task.

- [ ] **Step 1:** Write `the_two_passes_do_not_share_a_session`: a site that answers `/` with other links when a session cookie comes with it, and logs every request with its cookie. Scan it with a supplied cookie. Assert that both sets of links were crawled, that requests of both passes overlap in time, and that no address only the signed-out page names was asked for with the cookie before the signed-in pass could know it.
- [ ] **Step 2:** Run it in Actions. Expected: FAIL, the passes do not overlap.
- [ ] **Step 3:** Add `TaskRun::visitor` and ask for the session's task in one place (`session_of`).
- [ ] **Step 4:** Start `visitor_crawl` on a thread of its own and join it before `with_visitor`. With a recorded login the login comes first, then both passes; signing up (`self_register`) stays before both.
- [ ] **Step 5:** Run NodeGoat three times. Expected: the crawl takes about 80 s instead of 123 s, and the kinds of issue are the same. If the crawl gains less than 20 s, find out what it waits for before going on. Commit.

### Task 3: An audit of several batches

**Files:** create `app/engine/src/scan/audit_run.rs`; modify `scan/engine.rs` (`audit_items`, `AuditState`), `scan/audit_queue.rs`, `scan/folder_copies.rs`.

**Interfaces:** produces

```rust
pub(super) struct AuditRun { /* AuditState, the queue, copies seen so far, steps, outcomes */ }

impl AuditRun {
    pub(super) fn new(shared: &Arc<Shared>, collect_gen: u64, listed: bool) -> Self;
    /// Plan `items` and put them into the queue. May be called while `work` runs.
    pub(super) fn add(&self, items: Vec<HistEntry>);
    /// No more items will come.
    pub(super) fn close(&self);
    /// Audit until the run is closed and nothing waits. False when it was cut short.
    pub(super) fn work(&self) -> bool;
}
```

No change of behaviour: `crawl_run` calls `add` once with everything, then `close` and `work`; the late links are a second run of `add` on the same state, as today.

- [ ] **Step 1:** Write, against `AuditQueue` and the planning functions: `copies_are_counted_across_batches` (three copies in one batch, one in the next: the fourth is not attacked) and `a_better_item_added_later_is_taken_first`.
- [ ] **Step 2:** Move the body of `audit_items` into `AuditRun`. What looks at all items at once keeps what it saw for the next batch: `audit_order` its copies and GraphQL addresses, `folder_copies` its folders, `SessionWatch` the pages it tried (it looks for a page to watch in each batch until it has one).
- [ ] **Step 3:** Items that need the steps before them, the follow-up pass and the stored input stage stay at the end, after `close`.
- [ ] **Step 4:** Write `a_scan_cut_short_reports_what_waits`: add two batches, stop during the first; the items of both are in the site map with their passive issues.
- [ ] **Step 5:** Run the scanner tests, and NodeGoat once. Expected: as before. Commit.

### Task 4: Start with the items that cannot disturb the crawl

**Files:** create `app/engine/src/scan/early_items.rs`; modify `scan/engine.rs` (`crawl_run`), `scan_config.rs`, `crawl_confine.rs`, `net/late_links.rs`; tests in `app/check_tests/src/early_audit_tests.rs`.

**Interfaces:** consumes `AuditRun`. Produces `pub(super) fn may_start(shared: &Shared, e: &HistEntry) -> bool` and the setting `audit_while_crawling: bool`, default `false`.

An item may start early when all of this holds; every other one waits for the end of the crawl:

- its method is GET or HEAD;
- it came from the signed-out pass, or the scan has no session at all: an attack cannot end the crawl's session then;
- no form led to it (`form_paths::forms_before` is empty) and it hands out no one-time token;
- its address names nothing costly or final (`page_path::COSTLY`, and the crawl's logout filter).

- [ ] **Step 1:** Write `only_quiet_items_start_early`: one item for each line above that fails only that line, and one that passes all.
- [ ] **Step 2:** `crawl_run` starts `AuditRun::work` on a thread when the setting is on, and gives it the early items of each pass when that pass ends: signed out, signed in, discovery, parameters. All others follow in one `add` after the crawl, then `close`.
- [ ] **Step 3:** The browser's requests take the host's timing gate like any ordinary request of the scan. Today they only take a place in the pool (`Confine::exchange`). Write `a_page_load_waits_for_a_timed_probe` first, after `an_ordinary_request_waits_while_a_timed_probe_is_in_flight`.
- [ ] **Step 4:** The crawl does not follow an address that holds text of an attack. `late_links` tells these already: make its test a function both use. Write `the_crawl_does_not_follow_what_the_audit_stored`: `GET /search?q=` stores what it is given, and `/recent` lists it as links.
- [ ] **Step 5:** Write `the_first_finding_comes_before_the_crawl_ends`: a site with one page that reflects a value, and twenty slow ones. With the setting on, the cross-site scripting issue is there before the last page was asked for; with it off, it is not. Both find the same issues.
- [ ] **Step 6:** Commit.

### Task 5: Measure and decide

- [ ] **Step 1:** Run NodeGoat three times with the setting off and three times with it on. Compare the time to the first active finding, the whole time, and the kinds of issue.
- [ ] **Step 2:** Turn it on by default when the first active finding comes at least 30 s sooner **and** no kind of issue is lost. If one is lost, find out why before anything else. If the gain is smaller, the setting stays off and Tasks 1 to 3 stay.
- [ ] **Step 3:** Write the numbers into this file and the release note.

## Notes from the work

- **Task 4 waits.** It starts with the items of the signed-out pass when that pass ends, and that is now the end of the crawl: nothing is left to run beside. First the pages within a pass: the browser loads one at a time, about 2 s each, mostly waiting for the network to be quiet. Several at once shorten the crawl itself, for every scan and without attacking a site that is still being crawled. Task 4 is looked at again after that, page by page instead of pass by pass.
- Task 3 is done in two parts. What planning has seen (`Planned`: copies, GraphQL addresses, folders) now lasts over the batches of a scan, and the queue takes items while it is in use. That helps links found late already. The new loop (`AuditRun`) follows when Task 2 has been measured.

## Not in this plan

- Items of a signed-in crawl during that crawl. An attack can end the session, change what the crawl is shown or use up a step of it. It needs a second session of the same user, which not every site allows.
- Several browser pages at once within one pass. It may gain more than Task 4: a page takes about 2 s, most of it waiting for the network to be quiet. Worth its own measurement after Task 2.
