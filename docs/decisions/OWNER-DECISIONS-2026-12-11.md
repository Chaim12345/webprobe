# Owner decisions, 2026-12-11

The owner delegated the open decisions of this round ("decide everything on your own"). The policy is the one in `OWNER-DECISIONS-2026-12-09.md`:
- Match Burp where a difference changes what a user can do, what a tool produces, compatibility, or muscle memory.
- Keep WebProbe extras that are additive and cheap.
- Keep WebProbe's own presentation.
- Never copy Burp code, images, branding or marketing text.

| ID | Question | Decision | State |
|---|---|---|---|
| #1313 | Burp 2026.11.3 opens a reopened project on Dashboard and starts with task execution paused; WebProbe restored the saved tab and never started paused | **Match Burp** | Done on `claude/nifty-franklin-6x5ln0` |
| #1318 | Add HTTP/3 to Repeater's protocol control, which in Burp offers HTTP/1 and HTTP/2 only | **Keep as a WebProbe extra** (additive, cheap) | Done on `claude/nifty-franklin-6x5ln0` |
| #1318 | Scanning gRPC messages | **Build it, as its own slice** | Built as a WebProbe extra check (`grpc_checks.rs`); see below |
| #1301 | Stored DOM-based variants | **Stay off** (reaffirms 2026-11-28) | No change |
| #1301 | DOM issue severities ("canary severities") | **Keep Burp's knowledge-base severities** | No change: every DOM family already cites its KB id and severity |
| #1306 | Burp 2026.11's new Academy tab | **Not copied** | No change |

## #1313: project start and restart

Evidence: `qa/burp-captures-2026-12-10/restart-2026.11.3/`.

**Desktop**
- A reopened project opens on Dashboard. The saved tab is still written to the project file, for older builds, but it is not restored. A QA launch hook (`WEBPROBE_TAB`) still wins.
- The app starts with task execution paused. Every project it opens comes up paused, covering both the live audit and the scan tasks. A paused task stays paused after Resume; a running one runs.
- `--unpause-spider-and-scanner` starts unpaused. This follows Burp's documentation of the flag (`docs/specs/R-15-cli-rest.research.md`), even though the 2026.11.3 desktop build kept the pause with it. A scripted run (`WEBPROBE_TAB` or `WEBPROBE_NO_START_SCREEN`) is not paused.
- The Dashboard's Resume button now resumes the scan tasks too, not only the live audit.
- A project saved while paused keeps its live audit switched on.

**Headless**
- `webprobe-headless proxy` opening an existing project starts paused unless `--unpause-spider-and-scanner` is given, as Burp documents the flag.
- `webprobe-headless scan` never starts paused: it is an explicit scan run.

## #1318: HTTP/3 in Repeater

**How a request is sent**
- The Inspector's Protocol control offers HTTP/1, HTTP/2 and HTTP/3. HTTP/3 writes `HTTP/3` in the request line.
- Such a request goes over QUIC only:
  - to the origin's Alt-Svc endpoint when one is known;
  - otherwise to the same host and port over UDP.
- This holds whatever the project's HTTP/3 switch says. A failure is the send's error, never a silent fall back to TCP.

**Where it is refused**
- Through an upstream proxy.
- To a plain-HTTP target.
- In a send group: group sends synchronise on TCP connections, and the group dialog says "There are HTTP/3 tabs in this group".

A cross-domain redirect keeps HTTP/3.

## #1318: gRPC scanning

gRPC history and Repeater replay work. Scanning does not, because the scanner builds and edits requests as text, and a protobuf body is binary: its length varints are not valid UTF-8. Scanning protobuf string fields needs two things:
1. A byte-faithful request path through the scanner.
2. A protobuf insertion point type that re-encodes the field length and the gRPC frame length.

This was built as its own slice: `app/engine/src/scan_checks/grpc_checks.rs` (`GrpcSqlInjection`) edits protobuf string fields at the byte level, re-encoding the field and gRPC frame lengths, and reports SQL injection. Burp has no gRPC insertion points, so it is a WebProbe extra check: it sends nothing unless "WebProbe extra checks" is on (`--extra-checks` for `webprobe-headless scan`), and a default scan sends no gRPC probes, as with Burp. An end-to-end scan through the scan engine against a TLS + HTTP/2 gRPC server is tested (`a_grpc_request_is_scanned_end_to_end_against_a_grpc_server`): field 1 is reported high/Firm, the safe field 2 is not, and nothing is sent with extra checks off. Still open: other injection classes in gRPC fields, and GraphQL-over-WebSocket and HTTP/3 scanning.

## #1301: DOM analysis

- **Stored DOM variants stay off.** The 2026-11-28 decision in `docs/specs/R-13-dom-coverage-matrix.md` stands. Detecting them means writing a token to the application under test. A future opt-in must work from the desktop app, `webprobe-headless proxy` and `webprobe-headless scan`.
  - **Update (roadmap review R-7):** the opt-in now exists and stays off by default. Scan configuration "Report stored DOM-based variants" (desktop, Audit > JavaScript analysis), `--stored-dom` on `webprobe-headless proxy` and `scan`, saved in the project's scan settings as `stored_dom`. On, each DOM probe first sends the audited page's GET with a random `__proto__[token]=token` query in the audited session; a later page that embeds the token reports the "(stored DOM-based)" variant. The two lab tests that were ignored now run (`dom_xss_stored_variant_against_a_live_lab` checks both off and on).
- **Severities.** Each DOM family's severity is the one in Burp's knowledge base, and the check's documentation names the KB id (`app/engine/src/scan_checks/dom.rs`). Nothing changes.

## #1306: Academy tab

The Web Security Academy tab is a PortSwigger service (sign-in to their site), so it is not copied, for the same reason as #1036. With this, F-12's acceptance is met except for Collaborator (#610).

## #1446 part 2: request-line probe (`Expect: notright` / `Tzansfer-Encoding: x`)

Not ported for now. The 2026.11 and 2026.11.3 release notes list no new scan check, Burp's own strings are encrypted in the jar, and the saved capture shows only the requests, not which check sends them or what it reports. Porting it from a guess would invent an issue Burp may not raise. It is picked up again when a Burp 2026.11.3 capture against a server that answers `Expect: notright` with 417 (or `Transfer-Encoding: x` with 501) shows the issue Burp reports.

## #1303: Burp's built-in scan configurations

Burp Community's jar (build 47134, an older build: its browser is Chromium 146) ships the same `resources/BuiltInConfigs/`. The real 2026.11.3 jar (build 55239) was checked later; see "Burp 2026.11.3 jar" below. All 29 load in WebProbe from that jar (`builtins_load_from_the_local_burp_install` with `WEBPROBE_BURP_APP_JAR`). Applying each through `webprobe-headless --config-file` works, and lists the Burp keys WebProbe does not apply.

## #610 / #1308: Collaborator

Verified against a real interactsh-server 1.4.1 on loopback (`qa/collab-interactsh-2026-12-11/`). That run found and fixed WebProbe's payload-id alphabet. Burp's private-server `interactionRetention` maps to interactsh's `-eviction`; `docs/COLLABORATOR-PRIVATE-SERVER.md` is the deploy doc. Public deployment with real DNS delegation is left for whoever owns a domain for it.

Scan-configuration keys still not applied (the one list; each key appears once in this file's "not applied" sense, and the sections below say what was applied later):
- `crawler.crawl_optimization.dom_idle_threshold`, `network_idle_threshold`, `await_navigation_timeout`: Burp's documentation gives no units or defaults, so they are not guessed at.
- `scanner.javascript_analysis.request_missing_dependencies` and `fetch_out_of_scope_resources`: WebProbe's DOM probe fetches only same-origin resources on purpose (an egress blockade), so these stay off.
- `crawler.live_passive_crawl.custom_scope` in advanced mode, or with exclusions: a live task's URL scope holds include prefixes only.

Applied since this list was first written: `crawl_strategy` (section "Crawl strategy"), `maintain_session` (section "Maintain session"), `maximum_crawl_and_audit_time` and the two fixed-behaviour keys (section "Maximum crawl and audit time"), and the live-crawl `scope_type` (section "Live passive crawl scope").

## #609 / #763: baseline re-scan

Re-run on BurpSy demo-target (`qa/baseline-2026-12-11`): 648 audit items
(Burp 637, WebProbe before 3,198), 93 vulnerable rows found (Burp 78), every
Burp row covered once the retire.js repository is available. One false
positive Burp's run could not show: DOM data manipulation through
`element.textContent` on `/dm/safe/domdata`. Decision: keep it. The sink is on
Burp's published sink list for that issue, the severity is Information, and
dropping it would also drop the true positives through the same sink.

RV-5 re-run (`qa/baseline-2026-12-12`, 2026-12-12): a new reflected XSS on
`/safe/frag/img/inert`. The page reflects the parameter into
`<template><img src=...>` in a `text/plain` response without
`X-Content-Type-Options: nosniff`. Decision: keep it. Burp 2026.7.3 reported
the same issue on that path on 2026-12-07.

Changed on 2026-12-26: reflected or stored markup in a response with a stated
type that is no markup (`text/plain`, JSON) is Information, with or without
`nosniff`. Browsers guess a type only when none is stated, and never turn
`text/plain` into HTML. Burp rates these High; on the demo target
that was 43 of its 55 reflected cross-site scripting findings.

## Project connection timeouts and the scan/crawl overrides

Settings > Network > Connections > Timeouts is now a project setting, as in
Burp: normal, open-ended responses, connect, and the two domain name
resolution lifetimes. They are entered in seconds and stored in ms under
Burp's key names (`connections.timeouts`), and zero or blank means never.
They work from the desktop Settings, a project file, `--config-file` for
both `proxy` and `scan`, and the desktop's project options import/export.

Burp's two DNS values are cache lifetimes, not lookup timeouts: a successful
lookup is reused for the first, a failed one for the second. WebProbe used
the 300 s value as a lookup timeout before; it now caches lookups that way,
and a single lookup is still bounded at 300 s.

`scanner.audit_project_option_overrides` and
`crawler.crawl_project_option_overrides` (seconds, -1 = the project's) are
applied to a scan's and a crawl's own sends, worker threads included. One
project per process, as in Burp: the project values are process-wide.

## Scanner and crawler error handling

`scanner.error_handling` and `crawler.error_handling` are applied, with
Burp's defaults, from a scan configuration, the project's scanner settings
and `--config-file`. They are written back under Burp's key names.

- Audit: an audit check failed when more than half of its own requests got
  no response (a timeout, a refused connection, or a connection dropped
  before any byte). Burp's exact rule is not published; this is the
  approximation. After the set number of failed checks in a row the rest of
  that insertion point is skipped. After the set number of skipped points in
  a row the audit item fails and its remaining points are not audited.
- Failed audit items get the configured follow-up passes once the others
  are done. A pass re-runs the whole item's active audit, not only the
  requests that failed.
- A scan task pauses after the configured count, or percentage, of failed
  audit items, and logs why. Follow-up passes never pause it.
- Crawl: a page that got no response counts as timed out. The task pauses
  after the configured count or percentage. Timed-out pages are fetched
  again in the follow-up passes; when one answers, the links on it are
  fetched once each.
- A crawl or audit run with no task (the REST API's direct scans, headless
  `scan` without a queue) is not paused; skipping and follow-up passes still
  apply.

The desktop scan configuration editor (Settings > Scanner and the
configuration library) now has these settings, and the task timeout
overrides.

## Frequently occurring insertion points

`scanner.frequently_occurring_insertion_points` is applied, every type on by
default as in Burp ("Audit coverage - maximum" turns them all off). Burp's
docs say only that it finds points "that occur frequently but do not
generate any issues", audits them more lightly, and goes back to a full
audit when the light one shows server-side processing. They give no
threshold and no description of the light audit, so WebProbe chose:

- Same point means the same task, origin, insertion point type, name and
  base value. A value inside another value goes by the point that carries
  it.
- A point is frequent after 3 full audits in the task that raised no issue;
  the value of a query or body parameter after 20 (#2183: `id=1` belongs to
  its page, and three pages that ignore it hid a flaw on the fourth).
  A full audit that raised an issue does not count, and does not stop the
  shortcut either: one flawed page used to switch it off for `User-Agent` on
  every other page, a quarter of the requests of a large scan. The light
  audit still finds a page that answers differently.
- The light audit is one request with a marker and characters that upset SQL,
  shell, template and markup parsers (`'"\`<${{%\`) appended to the value. A reflected marker, a different status, or a different body counts
  as processing, and the point gets its full audit. A page that changes by
  itself (the base request is sent again to see) counts only when its length
  moves by more than 10% and 64 bytes.

## Audit optimization switches

`scanner.audit_optimization`'s `follow_redirections`,
`consolidate_passive_issues` and `skip_ineffective_checks` are applied (all
on by default, as in Burp), and shown in the desktop editor.

- Follow redirections: the checks that follow redirects (stored input) follow
  up to 5 same-origin ones; off, they follow none.
- Consolidate: the existing merge of a passive issue found at 10 locations
  into one at their common path; off, every location stays its own issue.
- Skip ineffective checks: Burp's one documented example is ported. File
  path traversal is not tried on a base value holding a character a file
  name does not hold. Burp doesn't list the characters; WebProbe uses
  `<>"|?*` and control characters. Burp's other skips are not published and
  are not guessed at.

## Live passive crawl settings

A live passive crawl task now carries Burp's `crawler.live_passive_crawl`
settings (defaults from LivePassiveCrawlDefaults.json: the item itself, and
links in suite scope or on the same domain; not other domains). The "New
live task" wizard's Scan configuration step sets them, or takes them from a
library configuration that has them ("Add requested item to site map", "Add
all links to site map"). They are saved with the task in the project, so
`webprobe-headless proxy` runs them too. Links to other origins are now
added when "same domain" or "all URLs" allows it; before, only same-origin
links were.

## Perl, Ruby and Python code injection selections

"Audit checks - critical issues only" listed Perl, Ruby and Python code
injection as types WebProbe has no check for. The time-based code injection
check does report them, naming the language it proved, but only its main
type ("Unidentified code injection") was registered. They are now registered
as its other types. A selection that wants any of them runs the check, and
none is listed as not applied.

## Per-issue detection methods

`selected_issues[].detection_methods` is applied for the checks that are one
detection method of an issue type: OS command injection (Burp Collaborator,
Time delays), SQL injection (Error messages, Boolean conditions, Time
delays), PHP code injection (String echo) and the time-based code injection
check (Time delays). A check runs only for the issue types its method is on
for. The code injection check drops a finding in a language whose time
method is off. "Audit checks - all except time-based detection methods" now
applies in full. A method turned off for a type with no check of its own
(the database-specific SQL methods, Burp Infiltrator) is listed as not
applied. Methods are kept when the configuration is written back. The
desktop editor does not show them yet.

## Dynamic JavaScript analysis

`use_dynamic_analysis` and `max_dynamic_time_per_item` are applied (Burp's
defaults: on, 30 s), and shown in the desktop editor. Off, or 0 seconds, the
DOM checks do not run the page in Chromium. WebProbe watches a running page
for 2.5 s; a shorter per-item time cuts that watch.

## Modifying parameter locations

`scanner.modifying_parameter_locations` (Burp's six moves: URL, body and
cookie parameters each sent in one of the other two places) is applied.
Each parameter and move gives a base request of its own, with that one
parameter moved and its own baseline, and only the moved parameter is
audited in it. Only form (urlencoded) bodies give or take parameters; a GET
that gains a body becomes a POST with a form Content-Type, as Burp's moved
requests are. A parameter already present under its name in the target
place is not moved there. All six are off by default, as in Burp, and they
appear in the scan configuration editor.

Decision: Collaborator payloads are not allocated for the moved requests,
so out-of-band checks run only on the original locations. Burp's
allocation for them is not documented; extending it would double the
Collaborator traffic per item for a rarely used option.

## Live passive crawl form submissions

`crawler.live_passive_crawl.add_form_submissions` is applied. Off by
default, as in Burp. When on, each GET form on a response adds its
submission (the action, with the fields' values from the page as the query)
to the site map, under the same domain and scope filter as links. A form's
bare action, including a POST form's, is already added as a link. The task
still sends nothing: a POST submission is not made up from a passive view.
The checkbox is in the live task's crawl settings.

## Maximum crawl and audit time, and keys WebProbe always matches

`scanner.audit_optimization.maximum_crawl_and_audit_time` (minutes, 0 = no
limit, Burp's default) is applied. A crawl and audit, an audit of selected
items or a crawl run starts a timer. When it runs out the task stops as if it
was told to, the item being audited included, as in Burp (logged as
`scan.time_limit`; until #2408 that item was audited to its end). The time the
task is paused does not count. What the audit stored is still looked for, for a
tenth of the limit and at least a minute. The limit belongs to the run only. The editor
has the field under Audit optimization; Burp's "Lightweight" and "CICD
Optimized" built-ins set it.

Two keys have no setting because WebProbe always behaves one way; a config
holding that value needs nothing applied, and any other value is reported:
- `crawler.crawl_optimization.crawl_using_provided_logins_only`: true.
  WebProbe crawls with the provided logins only and never registers an
  account (Burp's `false` allows self-registration, which writes to the
  target).
- `scanner.issues_reported.store_issues_within_queue_items`: false (Burp's
  desktop default; `true` is the Enterprise agent's). Issues are kept in the
  project's issue list.

`scanner.audit_optimization.maintain_session` is applied since; see below.

## Live passive crawl scope

`crawler.live_passive_crawl.scope_type` and `custom_scope` are applied when
a library configuration is picked in a new live task's crawl settings:
"suite" sets the task's URL scope to suite scope, and "custom" in simple
mode sets it to the enabled include prefixes. Advanced mode and exclusions
have no place in a live task's URL scope, so a configuration with them is
reported, and the scope is left as chosen. Burp's "Add requested item to
site map" built-in is now applied in full.

## Maintain session

`scanner.audit_optimization.maintain_session` (Burp's default on) is
applied for scans with an application login. Burp's documentation says it
keeps the audit in session by replaying the crawl's navigation path,
checking responses during the audit and rolling back to the last
checkpoint when the session drops (Auditing; Audit settings). WebProbe's
form of it:
- each crawled item is audited with the run's current session cookies;
- after an item's audit its request is sent once more, and when the answer
  is a login page (a password form, or a 401) the session was lost: the scan
  logs in again with the given credentials and audits that item once more;
- an item that is itself a login page is not checked.

This costs one request per item, as Burp says the setting adds requests.
Off, items are audited with the cookies they were crawled with and a lost
session is not noticed. Without a login nothing changes. Not modelled:
replaying multi-step navigation paths or single-use CSRF tokens; the
"checkpoint" is the login itself.

Sources: https://portswigger.net/burp/documentation/scanner/auditing,
https://portswigger.net/burp/documentation/scanner/scan-configurations/audit-settings

## Crawl strategy

`crawler.crawl_optimization.crawl_strategy` is applied for "fastest",
"faster" and "normal" (Burp's default). Burp's documentation describes
Fastest as for static sites: it does not follow links that need a click,
and (2022.2.3 release notes) it turns off automated session handling and
state recovery. In WebProbe, Fastest crawls statically with no
browser-driven crawl (the browser crawl is what clicks and fills forms) and
turns off session upkeep (`maintain_session`). Faster and Normal crawl as
WebProbe's default does. More complete and Most complete, which Burp aims
at volatile or overloaded URLs, are applied since: the crawl files a page
under its path and parameters with their values (not the parameter names
only), so each page of an overloaded URL such as `index.php?action=...` is
fetched and its links followed. The location limit still caps the crawl,
and the audit still treats a path and parameter names as one location. The
two do the same in WebProbe; Burp's further differences between them
(state handling) are not documented. The editor has a strategy drop-down.

Sources: https://portswigger.net/burp/documentation/scanner/scan-configurations/crawl-settings,
https://portswigger.net/burp/releases/professional-community-2022-2-3


## Request smuggling: on by default, no extra opt-in flag (#1300)

Decision: HTTP request smuggling (CL.TE, TE.CL, H2.TE, timeout detection)
stays in the default active audit, as in Burp, where it is part of the
default audit checks. No separate opt-in flag is added: a user who does
not want it turns the check off like any other, in the scan
configuration's issue-type selection (`disabled_checks`). The probes are
the timeout probes only; the intrusive follow-ups that poison another
user's request remain unbuilt (Burp's severity and confidence for them are not known).

Evidence: loopback front-end/back-end pairs for both directions
(`a_front_end_and_back_end_pair_is_found_and_consistent_ones_are_not`,
`a_te_cl_front_end_and_back_end_pair_is_found_and_a_consistent_one_is_not`
in `app/engine/src/scan/timing/smuggling_tests.rs`). Not measured: the
false-positive rate on real lab applications, which needs the lab
containers of #609.

## One request pool across scan tasks (roadmap review R-6)

Decision: the Scanner's "maximum concurrent requests" (default 10, Burp's
default resource pool) caps every scan and crawl request in flight at
once, across all tasks, as Burp's default resource pool is shared by the
tasks that use it. Before, the limit applied per audit item, so eight
concurrent tasks could put about eight times Burp's load on a target. The
pool sits in the scanner's send path (`scan_send::exchange_one_with`)
and, since the second review, in `resource_pool::pooled_exchange`, which
the crawler's fetches, crawl logins, fetched scripts, a marked audit's base
request and BCheck test sends use; HTTP/2 smuggling probes take a place
too. It does not cover a browser-driven crawl's own page loads (Chromium
or Lightpanda fetch those themselves). It holds for the desktop app, `webprobe-headless proxy` and
`webprobe-headless scan` alike; a changed limit applies to requests not
yet started, and a stopped scan never waits for a place. Burp's named,
per-task resource pools are not modelled: every task uses the one pool.

Evidence: `scan_send::pool_tests::scan_sends_from_many_tasks_share_one_pool`
(eight senders, limit 2, a slow server sees at most 2 open at once).

### The default pool's delay and automatic back-off (R-6, second half)

Decision: the default pool now has Burp's other settings, in the key
names and defaults of a live Burp export
(`project_options.resource_pools.default_resource_pool`):
"Maximum concurrent requests" on or off, a delay between requests (fixed,
or with random variation), and automatic back-off after 429, 503 or listed
status codes. They are read from `--config-file` in both binaries, from a
desktop or Montoya options import, written by both exports, saved with the
project (`scanner.resource_pool`, absent when it is Burp's default) and set
in Settings › Tasks › Resource pool. `--scan-concurrency` still wins over a
config file's limit.

Inferred, not measured against Burp (no Burp run here):
- **Random variation:** each delay is between half and one and a half times
  the set value.
- **Throttle length:** each matching answer holds the pool's next start
  back by 1 second, and the delay never grows. Burp's documentation calls
  the setting "automatic throttling" and says only that it "adds a short
  delay between requests" (Tasks settings and the Intruder resource pool
  page); it gives no length, growth, cap or Retry-After handling. A first
  version doubled the delay on each matching answer up to 32 seconds; the
  RV-5 BurpSy run showed that one deliberately rate-limited page
  (`/wsip/safe/ratelimit`) then slowed the whole scan to about one request
  every 30 seconds, which the documentation's "short delay" does not
  describe, so it was replaced.
- **What waits:** a request held back by a delay or back-off does not hold
  a place in the pool while it waits.

- **What is slowed** (2026-12-26): a page whose limit is its own waits
  alone, one request a second, while fewer than one in five of the other
  answers of its host in the last 30 seconds are throttled. From there on
  the whole pool waits, as Burp describes. Four pages with a limit had held
  a scan of the demo target at one request a second for 13 of its 30
  minutes. After 10 throttled answers in a row the page's answers count as
  failed requests, so `scanner.error_handling` leaves out the rest of the
  item; one ordinary answer ends that. The wait for a page comes before the
  host's timing gate, or the timed probes would wait for it too.

Not modelled: named custom pools. A config's `custom_resource_pools` is
kept and exported again unchanged, but every task uses the default pool,
and a non-empty list is reported as not applied.

Correction after the second Fable review: the first version of this
entry said every scan and crawl request passes through the pool; the
crawler and five other senders still sent directly. They now go through
`pooled_exchange`, and `crawl::tests::a_crawl_shares_the_resource_pool_with_audits`
(a crawl and six audit sends at limit 2: at most 2 open) and
`a_crawl_honours_the_pools_delay_and_back_off` cover it; both fail with
the crawl's direct send put back.

Second correction, after the third Fable review: HTTP/2 smuggling probes
and client-side desync pairs took a place in the pool but their answers
did not feed automatic throttling, and they did not check for a stop after
waiting; a Bambda active check's test run sent outside the pool. All three
are fixed; `scan::checks::time_checks::pool_tests::a_429_to_a_desync_pair_throttles_the_next_scan_request`
fails with the pair's answers not observed.

Evidence: `resource_pool::tests` (Burp's exported defaults round-trip
byte for byte; every key round-trips; bad values are named and leave the
setting unchanged; throttling adds a short fixed delay that never grows);
`scan_send::pool_tests::the_pools_delay_spaces_the_requests`,
`a_429_holds_the_next_request_back`, `a_pool_without_a_limit_lets_every_send_go`;
`webprobe-headless` `a_config_files_resource_pool_is_applied`.

## Intruder "Scan defined insertion points" (roadmap review R-12)

Intruder > Scan defined insertion points > Do passive scan / Do active scan
now queue a Dashboard task. The `§` markers become byte ranges, and the audit
plan keeps only the insertion points whose span overlaps a marked range; this
is the same path as Montoya's `addRequest(request, ranges)`. The request is
sent once first for its baseline response (both modes). A request with no
markers, or an odd number of them, is refused with a message.

Difference from Burp: Burp treats each marked range as a custom insertion
point. WebProbe attacks the parsed insertion points (parameters, headers,
cookies, path segments) that overlap a mark, so a mark that covers part of a
parameter value attacks the whole value. Not compared against Burp's requests.

## Intruder menu: the other disabled items (roadmap review R-12)

- **Copy attack config > With / Without payload positions:** opens a new
  Intruder tab with this tab's attack type, payloads, processing rules and
  settings; "With" also copies the target and the marked request. (The old
  comment said WebProbe had one Intruder tab; it has had several since #663.)
- **Open saved attack:** a submenu of the attacks the Dashboard keeps;
  clicking one opens its results window. Attacks kept only in memory are
  listed too, marked "(in memory)". Inference: Burp's list is the attacks
  saved in the project; not compared with a Burp build.
- **Configure predefined payload lists / Close attack results preferences:**
  both open Settings > Tools > Intruder. That page gains "Predefined payload
  lists", a directory of the user's own `.pay` files whose lists appear in
  "Add from list" after Burp's (a name Burp already has is not repeated).
  The directory is saved with the Intruder settings (project and attack
  config), not as a user-level setting as in Burp.

## Python (Jython) extensions (roadmap review R-13, Q-PY-RUBY)

Built as decided on 2026-12-09. Extensions settings gain Burp's "Python
environment": the Jython standalone JAR location and an optional modules
folder (saved per user; `WEBPROBE_JYTHON_JAR` is used when no JAR is set, for
batch runs). A `.py` added as a Java/Python extension, or given to
`webprobe-headless --extension`, runs in the sidecar JVM: the bridge loads the
user's Jython JAR, runs the file with its folder and the modules folder on
`sys.path`, instantiates `BurpExtender` and hands it to the legacy
`burp.IBurpExtender` shim. Without a JAR the load fails with a message naming
the setting. WebProbe does not bundle or download Jython (superseded
2026-12-21, below). The legacy `burp.*`
interfaces must be on the class path, as for legacy Java extensions (a Burp
JAR as the Montoya JAR, or one in the Java library folder).

**2026-12-21, owner decision in chat:** BApp Store Install for a Python BApp
downloads Jython when none is set: jython-standalone 2.7.4 from
Maven Central, checked against the SHA-1 Maven publishes beside it, kept in
the BApp store folder and saved as the Jython JAR setting. A JAR the user set
(or `WEBPROBE_JYTHON_JAR`) is used as it is. Adding a `.py` by hand still
needs the setting. Each step is written to the event log.

Tested with jython-standalone 2.7.4: a Python proxy listener edits and drops
requests and imports a module from the modules folder. Not tested: Autorize
or another real Python BApp.

Ruby (2026-12-25, UG-19): a `.rb` extension loads the same way from the
user's complete JRuby JAR ("Ruby environment", or `WEBPROBE_JRUBY_JAR`).
WebProbe does not download JRuby: a Ruby BApp says where to set the JAR.
Tried with jruby-complete 10.1.3.1: a proxy listener with a file beside it.
Not tried: a real Ruby BApp.

## API-only scan from a definition (roadmap review R-16, second half)

WebProbe had no API-definition scan input. Burp's New scan > API-only scan
takes OpenAPI, SOAP WSDL and Postman collections. Now:

- `app/engine/src/api_defs.rs` turns an OpenAPI 3.x or Swagger 2.0 document
  (JSON or YAML), a Postman collection v2.x, or a WSDL 1.1 SOAP service into one
  request per operation. Values come from the definition's examples and
  defaults, else a sample by type. An optional base URL replaces the
  definition's server.
- Desktop: New scan > Scan type "API-only scan" (definition file and base
  URL); the baselines are fetched in the background and the operations are
  queued as one audit task. Headless: `webprobe-headless scan
  --api-definition FILE [--api-base URL]`, beside `--request`.
- YAML definitions are read too (added after the review): merge keys are
  applied, integer keys such as response codes become strings, and tags are
  dropped. A YAML document gives the same requests as its JSON twin
  (`an_openapi_document_in_yaml_reads_as_its_json_twin`).
- Not handled, each said in the error or the module docs: OpenAPI `allOf`/`oneOf` beyond the first
  branch, WSDL 2.0, Postman scripts and auth helpers; Postman multipart bodies
  are sent URL-encoded. Burp's own API scan request shapes were not compared.
- The recorded-login half of R-16 is still open (needs Burp's recorder output).

## `.burp` project files (roadmap review G-6)

- **Keep the `.burp` name** for new WebProbe projects: existing projects,
  scripts and habits use it, and renaming would split users' files across two
  extensions.
- **Opening a real Burp project** (binary: a NUL byte in its first 4 KiB) now
  fails with a message that says what it is and how to bring the data across,
  instead of a UTF-8 or header error.
- **The way across** is Burp's own Save items XML: Project > Import Burp items
  (XML) adds the items (request, response, comment) to Proxy history, and
  `webprobe-headless scan --burp-items FILE` audits them. Burp's binary
  project format is not read; Burp still cannot open a WebProbe file.

## Vulnerable-JS check without a Burp jar (review G-4)

- **Decision:** WebProbe does not ship a retire.js repository; it reads Burp's from burpsuite.jar when there is one, else retire.js's own `jsrepository-v4.json`, downloaded in one step to `~/.config/webprobe/RetireJS/jsrepository.json` (or named by `WEBPROBE_RETIREJS`). Shipping a copy would go stale; the file changes weekly.
- **Start-up note:** `webprobe-headless scan` prints `note: …` naming the missing file and the download step when the check is on and has no repository, so an empty result is not mistaken for a clean one. The desktop app already shows the same note beside the check in the scan configuration.
- **Version text:** for `jquery-1.8.1.min.js` the reported version is `1.8.1.min`, because the `§§version§§` placeholder is Burp's own pattern (`[0-9][0-9.a-z_\\-]+`, greedy). The version comparison still flags it. Kept as Burp's behaviour; not verified against Burp's output for that file name.
- **Checked:** on an empty `HOME`, a headless scan of a page loading `jquery-1.8.1.min.js` reported no issue and printed the note; after the one `curl` it reported "Vulnerable JavaScript dependency". The engine test `real_repository_loads_when_given` now also asserts the jQuery rows when `WEBPROBE_RETIREJS` is set.

## Burp 2026.11.3 jar: Montoya API and built-in configurations (review RV-10)

`burpsuite_desktop_v2026.11.3.jar` (build 55239, Chromium 158) was downloaded from PortSwigger's release page with `product=desktop` and matches the SHA-256 published there (`2284d733…c1caec2`). The "community" download used before served build 47134 (Chromium 146), which is older than 2026.7.

- **Montoya API:** the jar's `burp/api/montoya` has the same 282 classes as `montoya-api-2026.7` (the newest on Maven Central), and `javap` gives identical signatures for every public class. There is no API difference to port; WebProbe's Montoya corpus already targets 2026.7.
- **Built-in configurations:** 4 of 29 differ from build 47134.
  - "Audit checks - BChecks only", "critical issues only" and "extensions only" now set `scan_only_selected_issues: true` and list only the types they run, instead of listing every type with an `enabled` flag.
  - "Audit checks - all except time-based detection methods" lists 9 types without that key, and every other type stays on. WebProbe used to treat every unlisted type as off, so this config turned off almost every check (in both builds). Fixed: unlisted types are off only under `scan_only_selected_issues`; otherwise they follow the scan-type switches. WebProbe writes the key back when it saves a configuration, and a selection made in its own UI sets it.
  - "Audit coverage - maximum" adds `misc_insertion_point_options.create_insertion_points_for_all_array_elements: true` (Burp's default: false). Burp does not document it; WebProbe reads it as lifting its existing limit of five points per JSON array, which is the only per-array limit WebProbe has. It is applied in scans, saved with the project, and offered in the desktop scan configuration.
- `builtins_load_from_the_local_burp_install` now also applies both selection shapes; it passes against the 2026.11.3 jar.


## Backup-file probes per audited path (review RV-20)

- **Decision:** the backup-file check keeps running once per host and path, as Burp's per-URL check (burp.Zbdu) does. Another query string on the same path sends nothing more. Paths that share a file name in another directory, or a directory with another file, are different URLs, so they get their own probes, as in Burp.
- **Catch-all servers:** BurpSy's demo-target answers every unknown path with the same 200 page, so each of the 52 names also got Burp's control (the same mutation of a random name): about 94 requests per item there, against Burp's 184 per item for its whole audit. WebProbe now fetches one random name in the directory the first time a candidate answers below 400. A candidate that cannot be told from that page gets no control of its own, since it could not have been reported. The order is WebProbe's, not traced in Burp.
- **Counts, pinned by `backup_file_requests_per_path_are_pinned`:** 52 requests for a `.php` file on a server that answers 404; 53 on one that answers every name with one page. `a_backup_copy_on_a_catch_all_server_is_found` keeps a real copy on such a server found, and on BurpSy the vulnerable backup row is still found and its safe twin is not.

## The eight payload and signature misses on BurpSy (review RV-22)

- **Decision:** no new default payloads or error signatures for the eight rows marked payload or signature in `qa/baseline-2026-12-12/investigated.md`. Burp 2026.7.3 missed all eight on the same target on 2026-12-07. Adding them would make WebProbe's default scan send requests Burp does not, and report issues Burp does not.
- **The rows:**
  - PostgreSQL `invalid input syntax for type integer` (`/ij/vehicles`): not in Burp's decoded error-signature list (`SQL_ERRORS`).
  - Both quote probes failing (`/ij/jobs`): Burp's error check needs the balanced quote to come back clean.
  - Entity-decoded, backslash-decoded, overlong-UTF-8 and invalid-UTF-8 XSS (`/ij/xss/decode/*`), and the null-byte image-name bypass (`/nullbyte/img`, `/nullbyte/gallery`): each needs an encoded or split payload that Burp's reflected XSS check did not send there.
- **Not checked:** whether Burp 2026.11.3 finds any of them. A Burp 2026.11.3 run on these eight URLs would settle it; if it finds one, the payload it sent is the one to port.
- **If wanted beyond Burp:** they fit WebProbe's extra checks (off by default, `--extra-checks`), like the gRPC check.

## WebProbe runs without a Burp install (owner decision 2026-12-21)

The owner asked that WebProbe stop loading anything from a local Burp copy
and carry what it needs itself. Done so far:

- **Scan configuration library:** the read-only built-in entries are
  WebProbe's own (`engine/src/scan_library_builtin.rs`): crawl strategies,
  crawl time limits, audit check sets, coverage, accuracy and error-handling
  presets, each setting only keys WebProbe applies. Burp's 29 files are no
  longer read from the install.
- **Montoya API and legacy extender API:** fetched once from Maven Central
  (montoya-api 2026.7, burp-extender-api 2.3, the same SHA-256 pins as CI)
  into `<data dir>/maven/` the first time an extension, Bambda or script
  rule needs them (`support/src/maven.rs`). The lookup no longer searches
  Burp install directories. `WEBPROBE_BURP_JAR` still wins when set.
- PortSwigger's own data files (issue texts, wordlists, the JWT secret list)
  are not committed to this public repository; WebProbe's built-in short
  lists stay the fallback until WebProbe-written or openly licensed
  replacements are added.

## Java is fetched on first use (owner decision 2026-12-22)

Extensions, Bambdas and script rules run in a JVM, and so far the user had to
install a JDK. WebProbe can now download one (#1753, ledger NX-2).

- **What:** Eclipse Temurin JDK 21 (a JDK, not a JRE, because Bambdas and
  script rules need javac), about 200 MB, one pinned build each for Linux,
  macOS and Windows on x64 and aarch64 (`app/support/src/jdk_pins.rs`: version,
  size and SHA-256).
- **From where:** Adoptium's releases on GitHub
  (`github.com/adoptium/temurin21-binaries`), with the system curl over HTTPS.
  A file of another size or SHA-256 is refused. It is unpacked with the system
  tar into `<data dir>/jdk/<version>/`.
- **When:** only on a yes: the button "Download Java" under Extensions >
  Extensions settings, or `WEBPROBE_FETCH_JAVA=1` for headless runs and tests.
  A configured or installed JDK (`WEBPROBE_JAVA`, `JAVA_HOME`, `java` on
  `PATH`) always wins over the downloaded one.
- **Licence:** Temurin is GPLv2 with the Classpath exception. WebProbe
  downloads it from Adoptium on the user's machine and does not redistribute
  it.
