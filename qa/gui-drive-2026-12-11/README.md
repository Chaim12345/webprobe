# Desktop GUI drive, 2026-12-11 (review item RV-2)

The desktop app (`cargo build --bin webprobe --features mcp`) was driven under
Xvfb through egui's inspection protocol with rerun's `egui-mcp` 0.4.0 and the
small stdio client in `mcp_client.py`. Software GL (`LIBGL_ALWAYS_SOFTWARE=1`),
a fresh `HOME`, `--disable-extensions`, proxy port 18181. The local target was
`python3 -m http.server` serving a page that loads `/js/jquery-1.8.1.min.js`.

One line per setting or control: set / persisted / took effect.

| Setting or control | Set | Persisted | Took effect | Shot |
|---|---|---|---|---|
| `--project-file=PATH` (equals form) | yes | yes, file created 0600 on exit | yes, title "WebProbe - p1" | 02 |
| `--project-file` naming a file that does not exist yet | yes | yes | yes, created as Burp does (was: app exited) | 02 |
| Start-up pause (#1313) | default | n/a | yes, Dashboard shown, task execution paused | 02 |
| Repeater protocol HTTP/3 to a plain-HTTP target | yes | n/a | yes, refused: "HTTP/3 needs HTTPS: the target is plain HTTP" | 07 |
| Repeater protocol HTTP/1 | yes | n/a | yes, 200 | 08 |
| Project menu "Import Burp items (XML)" | present | n/a | menu item opens importer | 09 |
| Intruder menu items enabled (review G-6) | n/a | n/a | yes, none greyed out | 10 |
| Intruder custom payload lists folder | yes | yes, value kept across restart | yes, "Add from list" offers `drive-list`, 2 payloads loaded | 13, 18 |
| "Scan defined insertion points" | n/a | n/a | offers passive and active | 19 |
| "Do active scan" while paused, then Resume | yes | n/a | task queued while paused; ran after Resume, 3 issues | 21 |
| API-only scan from an OpenAPI file | yes | n/a | 1 operation queued, `/items?id=` probed | 24 |
| Task "Requests" counter | n/a | yes | yes, shows 444 (was 1 before the fix) | 27 |
| Task-scoped Logger sub-tab | n/a | n/a | yes, only that task's rows (was: all rows) | 28 |
| Finished task after reopening the project | n/a | yes, with its counts | yes, not re-run (was: dropped) | 29 |

Bugs found by this drive and fixed in the same PR: the `--flag=value` form was
ignored by both binaries; a missing project file made the app exit; the task
Requests counter counted 1; the task Logger showed every tool's rows; finished
and cancelled tasks were dropped on save.

Minor, not fixed: "Configure predefined payload lists" opens Settings › Intruder
but does not scroll to the section.

Not driven: the stored-DOM checkbox, Python environment settings, connection
timeouts, the Burp items import window's contents.

## Second drive: Settings › Tasks, Python environment, live passive crawl

Same harness, proxy port 18182, project `p.burp`, target `python3 -m
http.server 18093` serving `form.html` (a GET form to `/search` with field
`q=shoes`). Each value was set in the GUI, the app was stopped with SIGTERM,
the project file and `~/.config/webprobe/extension-settings.json` were read,
and the app was started again on the same project. Shots are in `shots-b/`.

| Setting or control | Set | Persisted | Took effect | Shot |
|---|---|---|---|---|
| Crawl strategy "Most complete" | yes | yes, in `p.burp`, reloaded | not measured (crawl strategy is not applied, see decisions doc) | 07, 23 |
| Create insertion points for all array elements | yes | yes, reloaded | unit test `all_array_elements_gives_points_past_the_fifth` | 09, 24 |
| Follow redirections: off | yes | yes, reloaded | not measured in this drive | 09, 24 |
| Maintain session: off | yes | yes, reloaded | n/a (WebProbe never refreshes sessions; decisions doc) | 09, 24 |
| Move URL parameter to body | yes | yes, reloaded | yes: the GUI audit of `/search?q=shoes` sent 79 `POST /search`. The headless control on the same URL sent 94 with the setting on and 15 with it off | 09, 27 |
| Frequently occurring insertion points: HTTP headers off | yes | yes, reloaded | not measured in this drive | 09, 24 |
| Audit: failed checks in a row = 5 | yes | yes, reloaded | not measured (target never failed) | 11, 25 |
| Audit connect timeout override 120 s | yes | yes, reloaded | not measured | 11, 25 |
| Report stored DOM-based variants | yes | yes, reloaded | not measured (no DOM sink on the target) | 11, 25 |
| Python environment: Jython jar and modules folder | yes | yes, in `extension-settings.json` (user file, not project) | not measured (no Python extension loaded) | 14 |
| New live task: live passive crawl, Proxy and Repeater, custom scope `http://127.0.0.1:18093/`, ignore duplicates, add GET form submissions | yes | yes, the task and every option are in `p.burp` and on the Dashboard after restart | yes: proxying `form.html` added `/search?q=shoes` to the site map | 17, 18, 21, 22 |

The restart opened on Dashboard with task execution paused (#1313), and
"Resume" started the queued audit.

Not driven in this pass: the team audit panel; the "took effect" half of the
rows marked "not measured", which have engine tests or decisions-doc entries
instead.
