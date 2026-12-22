---
name: webprobe
description: Drive WebProbe (the Rust Burp-style suite at /root/Documents/Craft Anything/burpsuite) as a tool from an agent - headless scans and crawls, the tool catalog over CLI, REST API or MCP, signed-in scans with a session cookie, SQLite projects, and driving a desktop window a person is watching. Use when a task says WebProbe, webprobe-headless, webprobe-mcp, "scan with webprobe", "crawl with webprobe", or asks to automate the WebProbe desktop app.
---

# WebProbe for agents

Binaries (debug build): `/root/.cache/cargo-target/debug/webprobe-headless`, `webprobe` (desktop), `webprobe-mcp`.
Build from `app/` with `source ../scripts/fast-build-env.sh; cargo build --locked --bin webprobe-headless -j 4`. A cold build takes about 10 minutes. Never wrap a long run in `timeout`: the report and project are written only at the end.

## Pick the interface
| Need | Use |
|---|---|
| One scan, a report file | `webprobe-headless scan URL... --crawl --report out.html --project out.wpdb` |
| Many small steps on one session | `webprobe-headless api --port N --key-env VAR`, then `tool NAME ... --api http://127.0.0.1:N --key-env VAR` |
| A person wants to watch | start the desktop app with the REST API on (below), then the same `tool ... --api` calls |
| An MCP client | `webprobe-headless mcp` (own session) or `webprobe-headless mcp --api URL --key-env VAR` (a running instance) |

## MCP client and Code Mode
Register once (own session, or attached to a running instance):
```
claude mcp add webprobe -- /root/.cache/cargo-target/debug/webprobe-headless mcp
claude mcp add webprobe-live -e WP_API_KEY=KEY -- /root/.cache/cargo-target/debug/webprobe-headless mcp --api http://127.0.0.1:6611 --key-env WP_API_KEY
```
The server speaks MCP 2024-11-05, 2025-03-26 and 2025-06-18. Every tool has a plain object schema (typed signatures in Code Mode), annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint` = sends traffic), and returns its JSON answer as `structuredContent` beside the text, so a script gets an object, not a string. A failed call has `isError: true` and throws in a script. `prompts/list` has four workflows.

## Tool catalog
- `tools --names`: one line per tool. `tools --describe NAME`: one tool's parameters. Do not print the whole catalog.
- `tool NAME '{json}' --content`: prints only the tool's answer as JSON and exits 1 when the call failed.
- Arguments with a secret go in a file or stdin, never on the command line: `tool cookie_jar_set @args.json --content`, or `... tool NAME - < args.json`.

## Usual order
1. `scope_add_urls {urls:[BASE]}`, then `scope_add_urls {urls:[paths not to touch], include:false}`.
2. Signed-in target: `cookie_jar_set {host, set_cookie:"name=value; Path=/; Secure"}` (API), or `scan --session-cookie-env VAR` (headless; VAR holds `name=value`).
3. `scan_start {name, urls:[...]}` (crawl and audit) or `crawl_start`.
4. Poll `scan_status {id}` until `state` is Finished.
5. `issues_list`, `issue_read`. Then `project_save {path:"x.wpdb"}` and `report_write {path:"x.html"}`.

## Desktop app with the REST API
Write a user options file (mode 600) and start the app on the WSLg display:
```
{"user_options":{"misc":{"api":{"address":"","enabled":true,"insecure_mode":false,"keys":["KEY"],"listen_mode":"loopback_only","port":6611}}}}
DISPLAY=:0 WAYLAND_DISPLAY=wayland-0 WEBPROBE_PORT=6610 webprobe --data-dir DIR --user-config-file opts.json --project-file DIR/name.wpdb
```
Use ports other than 6566/6567 (another QA instance may hold them). A project name ending in `.wpdb` is stored as SQLite and saves only changed history rows.

## Crawl engines
`--crawl-engine auto|chromium|obscura`. Auto uses Obscura only when the binary in `~/.local/opt/obscura` lists `--ignore-certificate-errors`; build it with `third_party/obscura/build.sh`.

## What to know before trusting the output
- The browser crawl does not carry the session cookie: a single-page app behind SSO is crawled signed out. The scanner's own requests do carry it.
- The browser crawl clicks controls and submits forms. Exclude write routes from scope first.
- A crawl-and-audit task's `done`, `total` and `issues_found` in `scan_status` are not reliable; count `issues_list` instead.
- `logger_rows` is empty while a desktop window is open. Scanner requests are not in HTTP history.
- Progress during a browser crawl is in the event log as `crawl.browser.page` rows.
- Scanner traffic does not pass through an external proxy unless `--user-config-file` sets an upstream proxy. Routing a scan through a recording proxy fills its database quickly.
- `subdomains` and `recon DOMAIN` send the domain to Cert Spotter and crt.sh. Do not run them for a client target without permission.
- The repository is public. Keep client names, hosts and data out of issues and commits.
