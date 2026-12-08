# WebProbe user stories (UAR 2026-11-30)

Baseline: branch `parity/2026-11-17`. Persona: **a security tester who knows
Burp Suite** and sits down at WebProbe expecting the same job done in the same
number of clicks. Secondary persona: **a first-time user** who has never used an
intercepting proxy.

Stories are grouped by the job to be done, not by code module. Each has
verifiable acceptance criteria; a criterion that the live app fails is listed in
`QA-REPORT.md` with its defect id.

Legend: 🟢 verified live · 🟡 verified partially · ⚪ not exercised (see report).

---

## A. Shell, navigation and feedback

### US-001 — Find any tool from anywhere 🟢
**As a** tester, **I want** every tool one click away, **so that** I do not
hunt through menus while a request is waiting.

**Acceptance criteria**
- [x] The tab row shows 13 tools in Burp's order: Dashboard, Target, Proxy, Intruder, Repeater, Collaborator, Sequencer, Decoder, Comparer, Logger, Organizer, Extensions, Discover.
- [x] The active tab is visually marked (orange underline) and exposed as `toggled` to assistive tech.
- [x] `View` menu lists every tool alphabetically and switches to it.
- [x] `Ctrl+K` opens a command palette that filters as you type and runs the highlighted destination with Enter.

### US-002 — Know the app is alive and what it is doing 🟢
**As a** tester, **I want** a status line that shows the listener, intercept
state and memory, **so that** I can tell whether traffic is flowing.

**Acceptance criteria**
- [x] Status bar shows `Proxy 127.0.0.1:6566 · intercept off` (or `on`).
- [x] Status bar shows a memory readout that updates.
- [x] `Event log` and `All issues` links open the docked event log / Scanner.
- [x] Toasts confirm long actions (project copy, listener restart, extension install).

### US-003 — Get feedback when an action fails 🟢
**As a** tester, **I want** an error I can read and retry, **so that** a failed
send does not look like a hang.

**Acceptance criteria**
- [x] Failed requests show an error toast or inline error with the reason.
- [x] Errors never block the UI thread; the window stays responsive.
- [x] A `Cancel` control exists for long operations (scan, attack, repeater send).

### US-004 — Use the app without a mouse 🟡
**As a** keyboard-driven tester, **I want** documented hotkeys that work,
**so that** I can intercept and forward without leaving the keyboard.

**Acceptance criteria**
- [x] `Ctrl+R` sends the current request to Repeater; `Ctrl+I` to Intruder.
- [x] `Ctrl+F` forwards an intercepted message; `Ctrl+T` toggles interception.
- [x] Hotkeys are listed in Settings > Hotkeys and in Help > Keyboard shortcuts.
- [x] A duplicate binding is refused with an explanation.
- [ ] Every control is reachable by Tab with a visible focus ring. (⚪ not exercised systematically)

### US-005 — Understand an empty screen ⚪
**As a** first-time user, **I want** each empty tool to tell me the next step,
**so that** I am not staring at a blank pane.

**Acceptance criteria**
- [x] Proxy > Intercept: "Intercept is off" + Learn more + Open browser.
- [x] Intruder: "To get started, send a request to Intruder from anywhere in WebProbe."
- [x] Target > Site map: "Site map URL view is empty" + Learn more + Open browser.
- [x] HTTP history distinguishes no captured traffic (with an Open browser action) from filters with zero matches (with a Show all history action).
- [ ] Decoder shows a hint in its empty input pane. ⚪ **Failed — pane is blank.**

### US-006 — Switch theme and density 🟢
**As a** tester, **I want** dark/light/high-contrast and compact/comfortable
layouts, **so that** the tool fits my screen and eyes.

**Acceptance criteria**
- [x] Settings > Appearance offers dark, light, high contrast.
- [x] Density offers compact and comfortable.
- [x] Font size can be changed and applies immediately.
- [x] The choice persists in the project file and survives a restart.

---

## B. Projects

### US-007 — Start without ceremony 🟢
**As a** tester, **I want** a temporary project in one click, **so that** I can
test a target immediately.

**Acceptance criteria**
- [x] `Project > New temporary project` opens a working session with no file prompt.
- [x] The start screen offers temporary project / new on disk / open existing.
- [x] Choosing a fixed tab or a temporary project suppresses the start screen (scripted runs).

### US-008 — Keep my work 🟢
**As a** tester, **I want** my tabs, history and settings saved, **so that** I
can resume tomorrow.

**Acceptance criteria**
- [x] Project autosaves; `WEBPROBE_NO_AUTOSAVE` disables it for scripted runs.
- [x] `Project > Save copy` writes `<name>-copy.<ext>` next to the project and confirms with a toast.
- [x] Reopening a project restores history, Repeater tabs and appearance.
- [x] New project-file fields are `#[serde(default)]` so older files still load.

### US-009 — Recover from a crash 🟡
**As a** tester, **I want** to be offered recovery of unsaved work, **so that**
a crash costs me minutes, not a day.

**Acceptance criteria**
- [x] A recovery prompt appears when an unclean shutdown is detected.
- [ ] Recovery restores history and tabs. (⚪ not exercised: requires killing the app mid-session)

---

## C. Proxy interception

### US-010 — Intercept and edit a request 🟢
**As a** tester, **I want** to hold a request, edit it and forward it, **so
that** I can test server-side validation.

**Acceptance criteria**
- [x] Intercept toggles on/off from the button or `Ctrl+T`.
- [x] Held requests appear in a table; Forward and Drop act on the selection.
- [x] `Forward all` / `Drop all` release everything at once.
- [x] With interception off, Forward and Drop are visibly disabled.

### US-011 — Intercept responses 🟡
**As a** tester, **I want** to hold responses too, **so that** I can test
client-side handling of modified data.

**Acceptance criteria**
- [ ] A response-interception rule can be enabled in Settings > Proxy.
- [ ] Held responses appear with the same editor. (⚪ not exercised)

### US-012 — Change traffic on the fly 🟡
**As a** tester, **I want** match-and-replace rules, **so that** every request
carries my header without manual editing.

**Acceptance criteria**
- [x] Proxy > Match and replace has a rules table with Add/Remove.
- [ ] A rule rewrites a matching request/response. (⚪ not exercised end to end)

### US-013 — Point a browser at WebProbe 🟡
**As a** tester, **I want** the app to launch a preconfigured browser, **so
that** I do not configure a proxy by hand.

**Acceptance criteria**
- [x] `Open browser` exists on the Intercept screen and in the top bar.
- [ ] The launched browser sends traffic through the listener and the CA is trusted. (⚪ environment has no browser)

---

## D. HTTP history analysis

### US-014 — See what went through 🟢
**As a** tester, **I want** a sortable, filterable history, **so that** I can
find the interesting request among hundreds.

**Acceptance criteria**
- [x] Columns: # Host Method URL Params Edited Status code Length MIME type Extension Title Notes TLS IP Cookies Time Listener port.
- [x] Clicking a header sorts; clicking again reverses. (D-02 fixed: the column chooser no longer sits on top of the cells. A third "unsorted" state is still not offered - Burp has one, WebProbe toggles asc/desc.)
- [x] A text filter plus method/status/MIME filters narrow the list.
- [x] The `N of M` counter is visible and turns orange when filtered.
- [x] Binary/image/CSS rows are hidden by default with a summary filter line.

### US-015 — Read a request and response side by side 🟢
**As a** tester, **I want** Pretty/Raw/Hex/Render views with search, **so that**
I can inspect payloads quickly.

**Acceptance criteria**
- [x] Request has Pretty, Raw, Hex; Response adds Render.
- [x] Line numbers are shown; header lines are tinted.
- [x] Find box reports `N highlights` and Next/Previous move between matches.
- [x] `wrap` and `\n` toggles change the view.
- [x] The Inspector panel lists request attributes, body parameters, request headers and response headers with counts.

### US-016 — Send a request onwards 🟢
**As a** tester, **I want** to push a history item into Repeater or Intruder,
**so that** I can iterate on it.

**Acceptance criteria**
- [x] Toolbar `Send to Repeater` and `Send to Intruder` act on the selected row.
- [x] `Ctrl+R` / `Ctrl+I` do the same from the keyboard.
- [x] The target tool opens with the request pre-filled.
- [x] The right-click context menu offers Send to Repeater / Intruder / Comparer / Decoder / Organizer, copy URL, copy as curl, scan, show in browser.

### US-017 — Annotate findings 🟡
**As a** tester, **I want** highlights and notes per row, **so that** I can mark
what matters.

**Acceptance criteria**
- [x] Notes column exists and accepts text.
- [ ] Right-click > Highlight colour marks the row. (⚪ not exercised)

### US-018 — Clear noise 🟢
**As a** tester, **I want** to clear history, **so that** a fresh test starts
clean.

**Acceptance criteria**
- [x] `Clear history` removes rows and resets the counter.
- [x] Clearing does not stop the listener.

---

## E. Repeater

### US-019 — Iterate on one request 🟢
**As a** tester, **I want** to edit and resend a request repeatedly, **so that**
I can probe one endpoint.

**Acceptance criteria**
- [x] Repeater tabs are numbered, with `+` to add and `×` to close.
- [x] `Send` issues the request and shows length, time and protocol.
- [x] The result line names the response status (Burp: `HTTP/1.1 501 ...`). D-05 fixed: `Done  HTTP/1.0 200 OK | 296 bytes | 1 millis | HTTP/1.1`.
- [x] `Cancel` aborts an in-flight request.
- [x] The response has Pretty/Raw/Hex/Render and a find bar.

### US-020 — Follow redirects deliberately 🟡
**As a** tester, **I want** to control redirect following, **so that** I can
see each hop.

**Acceptance criteria**
- [x] `Follow redirections` is in the Repeater menu and the toolbar.
- [ ] Following a 302 shows the chain and allows stepping back. (⚪ not exercised)

### US-021 — Group related tabs 🟡
**As a** tester, **I want** tab groups, **so that** a multi-step exploit stays
organised.

**Acceptance criteria**
- [ ] Create / rename / close a tab group. (⚪ not exercised; `WEBPROBE_SEED_REP_GROUP=1` exists to seed one)

---

## F. Intruder

### US-022 — Turn a request into an attack 🟢
**As a** tester, **I want** to mark insertion points and pick an attack type,
**so that** I can fuzz a parameter.

**Acceptance criteria**
- [x] Positions editor marks payload positions with `§`, with Add / Clear / Auto.
- [x] Attack types: Sniper, Battering ram, Pitchfork, Cluster bomb.
- [x] The request count updates as positions are marked.

### US-023 — Supply payloads 🟡
**As a** tester, **I want** payload sets and processing rules, **so that** the
attack sends the values I need.

**Acceptance criteria**
- [x] Payload sets with Paste / Load / Remove / Clear / Add and a count.
- [ ] Payload processing rules (prefix, suffix, hash, encode). (⚪ not exercised)
- [ ] Predefined payload lists. (⚪ not exercised)

### US-024 — Run and watch an attack 🟢
**As a** tester, **I want** a live results table, **so that** I can spot the
outlier response.

**Acceptance criteria**
- [x] Start attack runs requests through the resource pool.
- [x] Results show Request #, Payload, Status, Length, Time.
- [x] Pause/Resume and Stop work; results can be saved.

### US-025 — Act on a result 🟡
**As a** tester, **I want** to send an interesting result onward, **so that** I
can confirm a finding.

**Acceptance criteria**
- [x] Right-click a result: Send to Repeater / Intruder / Comparer.
- [ ] Scan, show response in browser, record issue, CSRF PoC. (⚪ not exercised)

---

## G. Scanning, issues and the dashboard

### US-026 — Run a scan and read the issues 🟢
**As a** tester, **I want** passive and active checks with severity and
confidence, **so that** I can triage findings.

**Acceptance criteria**
- [x] `New scan` and `New live task` exist on the Dashboard.
- [x] Issues appear in Scanner and Target > Issues with severity/confidence.
- [x] Selecting an issue shows the advisory, request and response.
- [x] Issues can be exported in a report.

### US-027 — Watch long-running work 🟢
**As a** tester, **I want** task progress and counters, **so that** I know a
crawl or audit is progressing.

**Acceptance criteria**
- [x] Dashboard task cards show state, capture toggle and issue counters.
- [x] Task detail has Summary, Audit items, Issues, Event log, Logger, Audit log.
- [x] A paused banner with Resume appears when tasks are paused.

### US-028 — Scope the engagement 🟢
**As a** tester, **I want** include/exclude rules, **so that** scanning and
filtering stay on target.

**Acceptance criteria**
- [x] Target > Scope has a `+ scope rule` control and a rules table.
- [x] Rules apply to the history "in scope" filter and to the scanner.
- [ ] Advanced scope control with protocol/host/port/file columns. (⚪ not exercised)

### US-029 — Browse the site map 🟢
**As a** tester, **I want** a URL tree of everything seen, **so that** I can
navigate the target's structure.

**Acceptance criteria**
- [x] URL view shows domains, directories and files; expanding a node lists contents.
- [x] Crawl paths view exists.
- [x] Filters: host/path, in-scope only, hide unrequested.

---

## H. Decoder, Comparer, Sequencer

### US-030 — Decode and encode data 🟡
**As a** tester, **I want** a transform chain, **so that** I can peel encodings
layer by layer.

**Acceptance criteria**
- [x] Text/Hex input toggle.
- [x] `Decode as`, `Encode as`, `Hash` dropdowns, `Smart decode`.
- [ ] Each transform adds a new pane, chain editable and clearable. (⚪ not exercised)

### US-031 — Compare two payloads 🟡
**As a** tester, **I want** a word/byte diff, **so that** I can see what changed
between two responses.

**Acceptance criteria**
- [x] Two item tables with Paste / Load / Remove / Clear.
- [ ] `Words` / `Bytes` compare modes produce a synchronized diff. (⚪ not exercised)

### US-032 — Judge token randomness 🟡
**As a** tester, **I want** entropy analysis of session tokens, **so that** I
can tell whether they are predictable.

**Acceptance criteria**
- [x] Live capture and Manual load tabs.
- [x] Manual load accepts tokens; `Analyze now` becomes available.
- [ ] Analysis reports effective entropy and reliability with charts. (⚪ not exercised)

---

## I. Organizer and Logger

### US-033 — Keep findings organised 🟡
**As a** tester, **I want** collections of requests with notes, **so that** I can
build a report outline.

**Acceptance criteria**
- [x] Organizer has New / Export and a Contents pane.
- [ ] Create a collection, add a request, add notes. (⚪ not exercised)

### US-034 — See every tool's traffic in one place 🟡
**As a** tester, **I want** a Logger that captures everything, **so that** I can
reconstruct what happened.

**Acceptance criteria**
- [x] Logger has a logging on/off toggle, a filter, Export and an entries table.
- [ ] Entries include tool/source and can be annotated. (⚪ not exercised)

---

## J. Collaborator

### US-035 — Detect out-of-band interactions 🟡
**As a** tester, **I want** payloads that report back, **so that** I can find
blind SSRF/XXE.

**Acceptance criteria**
- [x] Collaborator has a Get started flow and payload generation.
- [ ] The generated payload stays visible on the tab. **Fails: D-07.** It is copied and toasted, never displayed.
- [ ] Generated payloads resolve and interactions appear in the results table. (⚪ needs the collaborator listener + DNS)

---

## K. Extensions

### US-036 — Load an extension 🟡
**As a** tester, **I want** to install a JAR and see its output, **so that** I
can extend the tool.

**Acceptance criteria**
- [x] Extensions > Installed has Add / Remove / Up / Down and Details/Output/Errors panes.
- [x] BApp Store tab lists installable entries with `Install`.
- [ ] Installing `app/sidecar/demo-ext/demo-ext.jar` shows it Loaded with hooks. (⚪ not exercised; needs Java sidecar)

---

## L. Settings

### US-037 — Change a setting and see it apply 🟢
**As a** tester, **I want** settings grouped by tool with search, **so that** I
can find the knob I need.

**Acceptance criteria**
- [x] Settings has a search box, All/User/Project scope pills and a category tree.
- [x] Categories: Proxy, Intruder, Repeater, Sequencer, Comparer, Scope, Collaborator, Tasks, Sessions, Connections, Appearance, Hotkeys, Project file, Extensions, Configuration library.
- [x] Each page is labelled User setting or Project setting.
- [x] `Restore defaults` exists per page.

### US-038 — Manage listeners 🟢
**As a** tester, **I want** to add, edit and remove listeners, **so that** I can
bind the port my target expects.

**Acceptance criteria**
- [x] Proxy page shows a listeners table with Running, Interface, Invisible, Redirect, Certificate, TLS protocols.
- [x] `Add`, `Edit`, `Remove` and `Restart listener` are present.
- [x] An invalid bind/port is refused with a message.

### US-039 — Export the CA certificate 🟢
**As a** tester, **I want** the CA in PEM and DER, **so that** I can trust it in
a browser.

**Acceptance criteria**
- [x] `Export certificate (PEM)` and `(DER)` buttons exist.
- [x] Regenerating the CA requires confirmation.
- [ ] Importing an existing CA/key works. (⚪ not exercised)

### US-040 — Rebind a hotkey 🟡
**As a** tester, **I want** to capture a new chord, **so that** it does not clash
with my OS.

**Acceptance criteria**
- [x] Clicking a binding captures the next chord; Escape cancels.
- [x] A duplicate is refused with a message.
- [ ] The new binding works immediately in the tools. (⚪ not exercised end to end)

---

## M. Discover, help and onboarding

### US-041 — Get set up as a new user 🟢
**As a** first-time user, **I want** a Discover page with the CA and listener
steps, **so that** I can start intercepting.

**Acceptance criteria**
- [x] Discover offers Send sample traffic, Copy CA certificate, Export CA certificate, Install the CA (docs), Proxy listener (docs).
- [x] Links open documentation.
- [x] A first-run checklist reflects live state (CA exported, traffic seen, scope set).

### US-042 — Find help 🟢
**As a** stuck user, **I want** Help entries that work, **so that** I can
self-serve.

**Acceptance criteria**
- [x] Help menu: Getting started, Keyboard shortcuts, Diagnostics, Health check, License.
- [x] Unsupported Burp items are shown disabled rather than hidden.
- [x] Diagnostics produces a report the user can copy.
