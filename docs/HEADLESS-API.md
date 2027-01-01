# Driving WebProbe without the window

Everything below works with no desktop UI: a script, a CI job or an AI
agent can start WebProbe, send traffic through it, scan, read the results
and write a report. There is one tool catalog, and four ways to reach it.
The same tools, with the same names and arguments, are behind all four.

| Way in | Start it | Use it for |
|---|---|---|
| REST API | `webprobe-headless api --port 8090 --key-env WEBPROBE_API_KEY --proxy-port 8080` | A long-lived instance that clients call over HTTP. |
| MCP server | `webprobe-headless mcp` or `webprobe-mcp` | An MCP client (an AI agent host) that speaks JSON-RPC on standard input and output. |
| CLI | `webprobe-headless tool NAME '{"arg": 1}' --api http://127.0.0.1:8090 --key-env WEBPROBE_API_KEY` | Shell scripts. Without `--api` the tool runs in a session that lasts for the one call. |
| SDK | Python: `app/sdk/python/webprobe.py`. Rust: the `webprobe-sdk` crate (`app/sdk`). | Programs. Both are thin clients of the REST API. |

`webprobe-headless proxy` and `webprobe-headless scan` remain the one-shot
commands for a plain proxy run or a CI scan (`docs/HEADLESS-CI.md`).
`webprobe-headless discover URL` runs content discovery on its own; see
"Content discovery" below.

## REST API

The API listens on 127.0.0.1. The key is the first path segment, as in
Burp's REST API; a request without it gets 403. Give the key with
`--key-env NAME` so it is not on the command line. `--insecure` serves
without a key, on loopback only.

| Method and path | What it does |
|---|---|
| `GET /KEY/v0.1/tools` | The tool catalog: name, description and JSON Schema parameters of each tool. |
| `POST /KEY/v0.1/tools/call` | Call one tool. Body: `{"tool": NAME, "args": {...}, "origins": [URL, ...]}`. |
| `POST /KEY/v0.1/scan`, `GET /KEY/v0.1/scan/{task_id}` | Burp's scan endpoints; see [Scans](#scans). |
| `GET /KEY/v0.1/dashboard/data` | The dashboard snapshot. |
| `GET /KEY/v0.1/knowledge_base/issue_definitions` | The issue definitions. |
| `GET /KEY/v0.1/openapi.json` | This API as an OpenAPI 3 document (`webprobe-headless openapi` prints it). |

### Scans

`POST /KEY/v0.1/scan` crawls from the given URLs and audits what it finds. The
scan is a task: it is listed on the Dashboard, and several run side by side.

```json
{
  "urls": ["https://shop.example/app/"],
  "name": "nightly",
  "scope": {
    "include": [{"rule": "https://shop.example/app/"}],
    "exclude": [{"rule": "https://shop.example/app/admin"}]
  },
  "scan_configurations": [
    {"type": "NamedConfiguration", "name": "Crawl strategy - fastest"}
  ],
  "application_logins": [{"username": "USER", "password": "PASSWORD"}],
  "resource_pool": "Slow",
  "protocol_option": "specified"
}
```

Only `urls` is required. Without a `scope` the crawl stays on the origin of
each URL. A `CustomConfiguration` carries an exported configuration as text in
`config`. What WebProbe does not support is answered with 400 and the reason,
and no scan starts: `scan_callback`, a scope of the type `AdvancedScope`, a
recorded login, more than one login, and any unknown field.

`GET /KEY/v0.1/scan/{task_id}` answers `scan_status` (`initializing`,
`crawling`, `auditing`, `paused`, `succeeded` or `failed`), `scan_metrics` and
`issue_events`. To read only what is new, add `?after=ID` with the `id` of the
last event you have; `issue_events=N` limits how many are answered.

### Tool calls

A tool call answers `{"ok", "tool", "content", "sends", "history"}`.
`content` is the tool's result as text, JSON for most tools. `ok` is false
when the tool reports an error.

Two things to know:

- **Origins bound the sending and reading tools.** `send_one`,
  `repeater_send`, `intruder_attack`, `exchange_read`, `history_list`,
  `history_search` and `scanner_passive` only touch hosts inside the
  `origins` of the call, and with no origins they touch nothing. This is
  the guard rail the built-in agent runs under. `scan_start` and
  `crawl_start` go by the project's Target scope when one is set, and the
  call's `origins` can narrow it but not widen it. `history_rows` and
  `history_read` are not bounded by it: they read what was captured and
  send nothing.
- **`history_search` is the Locator's engine.** `q` alone is a
  case-insensitive substring over Proxy history requests and responses,
  at most `limit` rows (default 20). Optional: `regex`, `case_sensitive`,
  `negative_match` (rows that do not match), `in_request_headers`,
  `in_request_body`, `in_response_headers`, `in_response_body` (all true
  by default) and `tools`, a list from `proxy`, `repeater`, `organizer`,
  `scanner`, `websockets`, `sitemap` (default `["proxy"]`). `kind` says what to find:
  `text` (default), `comments` or `scripts` (an empty `q` lists them all),
  `references` (`q` is an address) or `parameters` (`q` is in a name, a value
  or `name=value`); `below` keeps the search at or below an address, such as
  `https://host/path`, `host` or `/path`. Each hit carries `tool`, `id`,
  `method`, `host`, `port`, `path`, `url`, `status`, `length`, `item`,
  `location` and `excerpt`; the answer also says how many items were
  `searched` and whether it was `truncated` at the limit. An invalid
  regular expression, address, kind or tool name is an error.
  With `kind` `comments` or `scripts`, `whole` gives `findings` instead of
  `hits`: each text once and uncut (`text`), the addresses it is at (`urls`),
  and `whole`, which is false when the rest of a long text could not be read
  any more. `limit` counts the hits before the same texts are put together.
  `max_bytes` (default 262144) bounds each text; `bytes` is its full size
  and `truncated` says that the bound cut it.
- **History rows have a source.** HTTP history holds the proxied exchanges
  and, while "Add scanner and crawler requests to HTTP history" is on (see
  below), the requests the Scanner and its crawl sent. `history_rows` gives
  each row's `source` (`proxy`, `scanner` or `crawler`), a `history_search`
  hit from HTTP history carries it too (null for a hit from another tool),
  and `history_list` ends a row that is not the proxy's with it, as
  `[scanner]`. All three take an optional `source` argument that keeps one
  source's rows; without it every row is listed. An unknown source name is
  an error.
- **A target on a port other than 80 or 443 needs `scope_add_urls`.** The
  sending tools reach such a port only through a scope rule that names it,
  and a plain-text rule from `scope_add` does not. It turns advanced scope
  control on and copies the simple rules to advanced ones; it refuses when
  an exclude rule can't be copied. A send that is refused (for example
  `ScopeRejected`) has `ok` false and says why in `content`.
- **Calls with the same `task` share one exploration graph.** What
  `record_fact`, `report_finding`, `add_intent`, `add_hint`, `set_goals` and
  `set_constraints` write is there for the next call until WebProbe ends or
  `project_open` opens another project. Without `task` it is task 0's.
- **A running call can be stopped.** `scan_status` without an id lists the
  running calls under `calls`, and `scan_cancel` takes the number as `call`.
  Over the REST API a call also stops when its client closes the connection.

What a key may do can be limited, and paused, in the desktop app (Settings >
REST API > Connected agents); see `docs/release-notes/connected-agents.md`.
`webprobe-headless api` keeps to the same settings, as they were when it
started. A refused tool call is answered with status 200, `"ok": false` and the
reason in `content`; another route with status 403.

## MCP

`webprobe-headless mcp` (or the `webprobe-mcp` binary) serves the catalog
over MCP's stdio transport: `initialize`, `tools/list`, `tools/call`. A
call may carry `_origins` (a list of URLs) and `_project` in its arguments;
they are taken out before the tool sees them. Each origin has to be a URL, or
the call is refused; a scan or crawl the call starts follows links under its
origins only. A client configuration:

```json
{"mcpServers": {"webprobe": {"command": "webprobe-mcp"}}}
```

The MCP server holds its own session for as long as the client keeps it
running: start the proxy with `proxy_start`, open a project with
`project_open`.

## Python SDK

```python
import os
from webprobe import WebProbe

wp = WebProbe("http://127.0.0.1:8090", key=os.environ["WEBPROBE_API_KEY"],
              origins=["http://target.example:8000/"])
wp.scope_add_urls(urls=["http://target.example:8000/"])
task = wp.scan_start(urls=["http://target.example:8000/"])
wp.wait_for_task(task["task_id"])
for issue in wp.issues_list()["issues"]:
    print(issue["severity"], issue["name"], issue["host"] + issue["path"])
wp.report_write(path="/tmp/report.html")
```

Every tool is a method that takes its parameters as keyword arguments and
returns the decoded result; a tool error raises `WebProbeError`. The file
is one module with no dependencies, and `python3 webprobe.py TOOL [JSON]`
is a small command line over it.

## Burp projects

Start the proxy from a project Burp wrote, record traffic, and write a new
`.burp` that Burp opens and continues from:

```
webprobe-headless proxy --burp-project base.burp --export-burp continued.burp --seconds 600
```

* `--burp-project FILE` imports the file at start: Proxy history, site map,
  Repeater tabs, issues, Organizer items and target scope. The file is only
  read. With `--project NEW.wpdb` the session is also saved as a WebProbe
  project; an existing `--project` file is refused.
* `--export-burp OUT` writes, when the run ends, a copy of the base with what
  is new added: Proxy history and its site map entries, changed notes and
  highlights of imported items, Repeater tabs, issues and Organizer items.
  `OUT` must not exist. With nothing imported, `OUT` is a new Burp project
  with everything in it. `--burp-base BASE` names another base, such as an
  earlier `OUT`, which then gets only what is new since.
* `scan --burp-project FILE` instead audits the file's history items.
* The same two steps are the tools `burp_project_import` (`path`, `into`:
  `new` or `current`) and `burp_project_export` (`out`, `base`).

The report names what was left out and why. Layout and limits:
`docs/specs/BURP-PROJECT-FORMAT.md`.

## Who may call what

The catalog is for a client that holds the API key or owns the process.
The built-in AI agent is given the tools of its role and no others: a
model that names a tool it was not offered is refused, so a task cannot
rebind the proxy, replace the settings or write files.

`project_save`, `project_open` and `report_write` read and write files as
the WebProbe process. Do not expose the API beyond loopback without a key.

## Extensions

`extension_list` and `extension_unload` always work. `extension_load` starts
code from a path the caller names, so it is refused unless the process was
started with `--allow-extension-load` (`api`, `mcp`, `tool`, `webprobe-mcp`).
It waits `timeout_seconds` (60 by default) for the extension to start. The first
Java extension in a data directory can take longer, by ten minutes at most:
WebProbe compiles its bridge first, and downloads a JDK if
`WEBPROBE_FETCH_JAVA=1` allows it. Give the call a timeout that allows for that.

## Content discovery

Burp's Target > Engagement tools > Discover content, on one engine shared by
the desktop dialog, `webprobe-headless discover` and the `discover_content`
tool (`webprobe_core::discovery`, which a Rust program can also call
directly: `run_to_end(shared, origin, config, on_found)`).

```sh
webprobe-headless discover https://target.test/app/ --threads 50 --json
```

It brute-forces the start URL's directory with word lists, compares every
answer with the soft-404 baseline of random names in the same directory,
and reports what differs, one line per hit (`STATUS LENGTH URL`, or JSON
lines with `--json`). Every queued directory is walked at once, level by
level. Requests go through WebProbe's own upstream stack, so upstream
proxies, TLS settings, client certificates (`--client-cert`) and
`--config-file` settings apply.

Every command that sends requests takes the whole of a `--config-file` and a
`--user-config-file`: upstream and SOCKS proxies, target scope and
"drop out-of-scope requests", hostname overrides, timeouts, platform
authentication, TLS negotiation, client certificates, HTTP/2 and keep-alive.
What a file does not name stays as the project has it, and an option of the
command itself wins over the file. `ports` connects directly, so it refuses
to run when an upstream proxy is set for its host.

| Option | Default | Meaning |
|---|---|---|
| `--wordlist FILE` (repeatable) | Burp's short lists if found, else SecLists raft-medium (bundled) | Names tried as files and directories. |
| `--dir-wordlist FILE` | the `--wordlist` words | Directory names only. |
| `--extensions LIST` | php,asp,aspx,jsp,html,txt,js,json,bak | Added to every file name; `--extensions ""` for none. |
| `--threads N` | 50 | Requests at once, up to 512. |
| `--depth N`, `--no-recurse` | 16, recursion on | How deep directories are walked. |
| `--max-requests N` | 0 (no cap) | Stop after N requests. |
| `--rate-limit N` | 0 (none) | At most N requests per second across all threads (agent tool: `rate_limit`). |
| `--time-limit S` | 0 (none) | Stop after S seconds (agent tool: `time_limit_seconds`). |
| `--one-request-per-word` | off | feroxbuster's pattern: try `word` only, finding directories from redirects to `word/` and from links. Halves the requests. |
| `--no-extract-links` | links followed | Links in results (href, src, action, same-host URLs, robots.txt rules) are tried under the start directory. |
| `--head` | off | Probe with HEAD, falling back to GET on 405, 501 or no answer; hits are fetched again with GET for evidence. |
| `--match-status`, `--hide-status`, `--hide-length` | none | ffuf/feroxbuster-style filters; a hidden directory is still walked. |
| `--files-only`, `--dirs-only`, `--no-variants`, `--no-numbers` | both, variants and numbers on | What is tried; variants are `.bak`, `.old`, `~` and so on for each file found, and numbers are the 10 above and 10 below the number in a found file's name (`img09.png` gives `img08.png` and `img10.png`). |
| `--extensions-except LIST`, `--no-observed-extensions` | png,jpg,jpeg,gif,svg,ico,bmp,css,woff,woff2,ttf,eot,map; observed extensions on | Extensions the run learns from its results are tried with every name, except those in the list; `--extensions-except ""` to leave none out and try every one. |
| `--no-learn-names` | names learned | A name found in one folder is tried in the others, folders walked before included, as the run goes (at most 200 names and 20 extensions a run). |
| `--no-observed-names` | on | Names of an opened site map, and the folders it knows under the start directory, are used. `discover` has no site map, so this changes nothing there. |

On the BurpSy lab (`raft-medium-directories`, 50 threads, depth 4, no
extensions), `--one-request-per-word` found the same 21 entries as the
default in 4.8 s with 119,937 requests. feroxbuster 2.14.0 took 6.8 to 7.6
s on the same run. It also reported `/admin`, which returns the same page as
any random name.

## Hidden parameter discovery

`webprobe-headless params URL` (or `params --request FILE [--https]`), the
`discover_params` agent tool and the desktop's menu item
**Engagement tools > Guess parameters** (on the site map, and on a request in
Proxy history or Repeater, where the location and word list are chosen) look for parameters a page reads but
does not advertise, in the manner of x8 and Burp's Param Miner:

1. Names come from the page itself first: form field names and ids, query
   keys in its links, JSON keys. Then, in the desktop and agent tool, names
   already seen on the host in captured traffic. Then the bundled SecLists
   list of 6,453 parameter names, or a list of 64 common headers for
   `--location header`, or common cookie names and then the 6,453 for
   `--location cookie`. `--list NAME` takes a built-in payload list
   instead, and `--wordlist FILE` a file.

   The agent tool (`word_list`, `word_file`, `record_issues`) and the
   desktop dialog record each name found as an Information issue with its
   request and response.
2. Names are sent in batches (128 per request, 32 for headers), each with
   a unique value. A batch whose response differs from the baseline (status,
   or word or line count beyond the noise between two identical requests) is
   split in halves until the names that change it are left. A lone name is
   confirmed once more before it is reported.
3. A name whose value comes back anywhere in the response, headers
   included, is reported as reflected. A batch where most values come back
   is an echo of the whole request and is not reported.
4. Every request, baselines included, carries a fresh `wpcb` query
   parameter as a cache buster (`--no-cache-buster` turns it off).

| Option | Default | Meaning |
|---|---|---|
| `--location query\|body\|json\|header` | query | Where names go. |
| `--wordlist FILE` | bundled list | Names to guess (repeatable). |
| `--batch N` | 128 (32 for headers) | Names per request. |
| `--threads N` | 8 | Batches at once, up to 64. |
| `--max-requests N` | 0 (no cap) | Stop after N requests. |
| `--json` | off | One JSON object per name. |

On the BurpSy demo target each page costs 53 requests and finds its
parameter when the name is in the list (`q`, `msg` reflected in a header,
`doc`, `host`, `tpl`).

## Port scanning

`webprobe-headless ports HOST|URL`, the `scan_ports` agent tool and the
desktop's site-map item **Engagement tools > Scan ports** connect to many TCP
ports at once (RustScan / naabu style), then identify each open one:
- a banner the service sends first (SSH, SMTP, FTP, POP3, IMAP, MySQL, Redis)
- an HTTP request (status line and `Server` header)
- an HTTPS request through the engine's TLS stack, with its TLS settings
  and client certificates

Web ports come back as URLs (`--urls` prints only those) that `discover`,
`params` and `scan` take. Connects go straight to the host, not through an
upstream proxy. The agent tool only tries ports whose `http://` or
`https://` origin is in scope.

| Option | Default | Meaning |
|---|---|---|
| `--ports LIST` | `top` (about 200 common ports) | `80,443,8000-8100`, `top`, `top100` or `all`. |
| `--concurrency N` | 256 | Connects at once, up to 2,048. |
| `--timeout-ms N` | 1000 | Connect timeout. |
| `--no-identify` | identify on | Report open ports only. |
| `--json`, `--urls` | text | One JSON object per open port, or only the web URLs. |

All 65,535 ports of 127.0.0.1 took 3.2 s at `--concurrency 1024
--timeout-ms 300`, with 45 open ports identified.

## Virtual-host discovery

`webprobe-headless vhosts URL [--domain DOMAIN]`, the `discover_vhosts`
agent tool and the desktop's site-map item **Engagement tools > Discover
virtual hosts** work like `gobuster vhost`: every request goes to the URL's
server with `Host: word.domain`. A name whose answer differs from that of
two made-up names is reported, with its status, length and any redirect
target. If the two made-up names got the same page, only that exact page
counts as unknown; otherwise their difference sets how much noise is
allowed. The requested name is removed from each body before comparing, so
a page that prints its host name does not count. The domain defaults to the
URL host's (`www.shop.example` gives `shop.example`), and an IP address
needs `--domain`.

| Option | Default | Meaning |
|---|---|---|
| `--domain DOMAIN` | the URL host's | Names are tried as `word.DOMAIN`. |
| `--wordlist FILE` | SecLists' 5,000 most common subdomains | Names to try (repeatable). |
| `--threads N` | 32 | Requests at once, up to 256. |
| `--max-requests N` | 0 (no cap) | Stop after N requests. |
| `--hide-status LIST` | none | Never report these statuses. |
| `--json` | off | One JSON object per host. |

## Technology fingerprinting

`webprobe-headless tech URL...`, the `identify_technologies` agent tool and
the desktop's site-map item **Engagement tools > Identify technologies** name
the servers, languages, frameworks, CMSs, JavaScript libraries, CDNs, load
balancers and WAFs a site uses, in the manner of Wappalyzer and whatweb.
Evidence comes from:
- response headers
- cookie names
- the generator meta tag
- script URLs
- page text

Versions are reported where they show, the newest across pages. The rule set
(about 120 rules) is WebProbe's own. The desktop and the agent tool (given
`origin`) read captured responses and send nothing. The command line and the
agent tool (given `urls`) fetch each page once.

## Clickbandit

`webprobe-headless clickbandit` prints the click recorder of WebProbe >
WebProbe Clickbandit: a script to run in the console of the page under test,
which records clicks and saves a clickjacking proof of concept as one HTML
file. The command and the window give the same script, and send nothing.

```sh
webprobe-headless clickbandit > recorder.js
webprobe-headless clickbandit --sandbox --allow allow-forms,allow-scripts --out recorder.js
webprobe-headless clickbandit --allow-clicks        # the page acts on recorded clicks
webprobe-headless clickbandit --check response.txt  # can this saved response be framed?
```

`--check` reads a response as it came off the wire and says whether
`X-Frame-Options` or a `frame-ancestors` policy stops other sites from framing
the page. It ends with 0 when the page can be framed and with 2 when not.

## CSRF PoC

`webprobe-headless csrf-poc --request FILE` prints the page that makes a
browser send a saved request again, as Engagement tools > Generate CSRF PoC
does. It sends nothing: the page is text for the tester to open or host.

```sh
webprobe-headless csrf-poc --request change.txt > poc.html
webprobe-headless csrf-poc --request change.txt --https --technique script
webprobe-headless csrf-poc --request change.txt --no-auto-submit --json
```

The techniques are `automatic` (the default), `urlencoded`, `multipart`,
`plaintext` and `script`. `automatic` uses the form that sends the body
exactly, and the script where no form can. The script is a fetch with
credentials `include` that sends the bytes of the body as they are. GET, HEAD and POST go without a pre-flight, with the type of the request
where a form has it and `text/plain` otherwise. Any other method needs a server
that lets other sites send it.

What the page cannot reproduce is one line on the error output each, and a
comment above the form in the page: a header or a method that needs a
pre-flight, a Content-Type a form cannot send, a body the technique cannot send
exactly, a method a form cannot send, and cookies that some browsers leave out
of a script's request. With `--json` the page, the technique it uses,
the auto-submit setting and the warnings are one JSON object.

`--no-auto-submit` leaves the page with a button instead of submitting it as
soon as it opens. A multipart request keeps its file fields: the page's script
fills them in from the bytes of the request.

## Simulate manual testing

`webprobe-headless simulate --project FILE` is Engagement tools > Simulate
manual testing for a saved project: requests that look like a tester trying
things by hand. Each is a recorded request of the project with the value of
one parameter replaced by a common test input, sent one at a time at
irregular intervals. No answer is read.

Without `--send` it prints the hosts it would send to and what it leaves out,
and sends nothing.

```sh
webprobe-headless simulate --project shop.wpproj                  # the plan only
webprobe-headless simulate --project shop.wpproj --scope-urls scope.txt --send
webprobe-headless simulate --project shop.wpproj --below https://shop.test/cart/ \
    --max-requests 20 --min-gap 5 --max-gap 60 --send
```

The limits are the same as in the app, and the command cannot switch them
off:

- Only requests the scope includes: the project's scope, with the rules of
  `--scope-urls` and `--scope-exclude-urls` added. An empty scope includes
  nothing.
- Only recorded requests. One without a parameter is left out.
- GET, HEAD and OPTIONS, unless `--other-methods` is given.
- The inputs are a fixed list of harmless ones; `--json` lists them.
- At most 500 requests (`--max-requests`, 50 by default), at least a second
  apart (`--min-gap`, `--max-gap`, in seconds).

Ctrl-C stops it. It ends with 1 when there is nothing to send or the target
stops answering.

## ASP.NET ViewState

The message editor's **ViewState** tab, `webprobe-headless viewstate` and the
agent tools `viewstate_decode` and `viewstate_edit` read `__VIEWSTATE` and
`__EVENTVALIDATION` as a tree of values, say how the value is protected,
change values and write the result back. All three use the same code and send
nothing.

```sh
# The tree, each value with its path, and how the value is protected.
webprobe-headless viewstate '/wEPDwUKLTEyMzQ1Njc4OWRk'
# The field of a saved request or response.
webprobe-headless viewstate --message post.txt
# Change a value and sign the result; prints the new value, or with
# --message the whole message with the value in place.
WP_KEY=0001... webprobe-headless viewstate --message post.txt \
    --set 0.0=admin --validation-key-env WP_KEY
```

| Option | Default | Meaning |
|---|---|---|
| `--message FILE` | none | Read the field from a raw request or response. Without it the one argument is the value itself. |
| `--field NAME` | `__VIEWSTATE` | `__VIEWSTATE` or `__EVENTVALIDATION`, when the message has both. |
| `--set PATH=TEXT` | none | Give the value at PATH new text. May be repeated. |
| `--kind PATH=KIND` | its own | Give the value at PATH a new kind: null, string, int, bool, int16, byte, char, double, single, datetime or binary (hex). A null needs one. |
| `--validation-key-env NAME` | none | The environment variable holding `machineKey validationKey` (hex). `--validation-key HEX` takes it on the command line, where other users of the machine can see it. |
| `--algorithm NAME` | by the MAC's length | SHA1, HMACSHA256, HMACSHA384, HMACSHA512 or MD5. |
| `--generator HEX` | the message's `__VIEWSTATEGENERATOR` | The page's generator. |
| `--user-key TEXT` | none | The page's `ViewStateUserKey`. |
| `--mac keep\|remove\|sign` | sign with a key, else keep | What follows the data in the new value. |
| `--json` | off | The answer as JSON, as the agent tools give it. |

What is read: the binary format of `ObjectStateFormatter` (ASP.NET 2.0 and
later; `LosFormatter` writes the same) and the text format of ASP.NET 1.x. A
value that is Base64 of neither is reported as encrypted or probably
encrypted and is not changed.

The MAC is the one ASP.NET makes for state it does not encrypt
(`MachineKeySection.HashData`): an HMAC over the data, the generator's four
bytes and the user key, or for `validation="MD5"` a plain MD5. A key written
with `IsolateApps` or `IsolateByAppId` in the configuration is not the key
used: the derived key has to be given.

Limits: nesting to 256 levels, 16 MiB, 500,000 values; more is refused, not
read in part. Not covered: decrypting, the purpose-derived keys of ASP.NET
4.5 (which always encrypts), state split over several fields
(`__VIEWSTATEFIELDCOUNT`), and working out a missing generator from the
page's path.

## BApps from a file

A `.bapp` can be added from a file as well as from the BApp Store: drop it on
**Extensions > Installed**, name it in the **Add** dialog there, or give it to a
run with `--extension FILE.bapp` or to the `extension_load` tool. Dropping a
`.jar`, a script or an `extension.toml` works too; a drop only fills in the Add
dialog. (Under Wayland the window may not get dropped files; use Add.)

- **Signed by PortSwigger:** the check is the one for the store. The desktop app
  installs it like one from the store, in the place of the installed version,
  and asks first when that is newer, when PortSwigger has withdrawn the BApp, or
  when a Python BApp needs Jython to be downloaded.
- **Not signed, or not by PortSwigger:** the desktop app says so and asks. When
  you accept, the BApp gets a folder of its own (`bapp-files` in the data
  folder), never takes the place of one from the store, and is not updated.
  Remove deletes the folder.
- **In a run there is nobody to ask:** `--extension` and `extension_load` refuse
  such a file, and the run ends with code 6. `--allow-unsigned-bapps` loads it
  all the same. Before, any `.bapp` was loaded. A run loads a copy in `bapp-runs`
  in the data folder, which a later run deletes. When the store's list on this
  machine says that a BApp was withdrawn, the event log has a line on it.
- **This is no barrier against a file you do not trust.** It goes by the name
  `.bapp`: a `.jar`, and the same bundle under another name, is loaded as
  before, without a question.
- **What a signature means:** PortSwigger signed the contents of the files. File
  names are not covered by it.
- **Refused in any case:** a file over 256 MB, one that unpacks to more than
  512 MB, one with a file name that leads out of its folder, and a damaged one.

The details of an installed BApp show its name, version, author, signature and
description, as its bundle has them; `extension_list` has them under `bapp`.

## Known vulnerabilities of software versions

`webprobe-headless cve-list`, the desktop's **Settings > Tasks > Known
vulnerabilities (CVE List)** and the `known_vulnerabilities` agent tool look up
the versions that sites name (`Server: nginx/1.25.3`) in the CVE List, on this
machine. Nothing about a target is sent anywhere.

```sh
webprobe-headless cve-list update                  # download the list and index it
webprobe-headless cve-list update --exploited      # CISA's list of the CVEs that are exploited
webprobe-headless cve-list import FILE             # either of them from a file, without a network
webprobe-headless cve-list status [--json]
webprobe-headless cve-list lookup Nginx 1.25.3 [--json]
webprobe-headless cve-list licence
```

- **The download starts only when you ask.** `update` and the desktop's button
  fetch the daily archive of `github.com/CVEProject/cvelistV5` with `curl`
  (about 700 MB, HTTPS only, the certificate checked; yesterday's when today's
  is not out yet). No scan, no start of WebProbe and no agent does. For a
  machine without a network, download
  `<day>_all_CVEs_at_midnight.zip.zip` elsewhere and `import` it; the zip in it
  works too.
- **The archive is not kept.** It is read while it arrives, and an index of the
  products below stays in the data folder (`cve-list/index.json`, under 1 MB).
  An update that fails, is cut off or is stopped leaves the old index.
- **Exploited CVEs** are optional and a second list: CISA's Known Exploited
  Vulnerabilities (one JSON file of about 2 MB, fetched by `update --exploited`
  or the desktop's second button, or read with `import`). A CVE on it is marked
  in every answer and in the issue, and comes first. It adds nothing alone,
  since it has no versions. A CVE that is not on it may be exploited too.
- **Products:** Nginx, Apache HTTP Server, OpenResty, Gunicorn, Jetty, Apache
  Tomcat, Werkzeug, Squid, PHP, Next.js, Phusion Passenger, WordPress, Drupal,
  Joomla, Ghost, Hugo, Gatsby and Jenkins. A site of Drupal, Ghost or Joomla
  shows only a part of its version or none, so for these three only
  `cve-list lookup` with the version you know gives an answer. JavaScript
  libraries in pages are looked up by the Retire.js check.
- **Where it shows:** `tech` and `identify_technologies` (`known_vulnerabilities`
  in JSON), the desktop's "Identify technologies", and, with the WebProbe extra
  checks on (`scan --extra-checks`), one issue for each host, product and
  version: "Software version with known vulnerabilities (WebProbe)".

The answers are kept apart:

| `state` | Meaning |
|---|---|
| `looked_up` | `cves` has the CVEs whose records name this version as affected. Empty means that no record does, not that there is no vulnerability: `records_without_a_product` is how many records name no product and were not looked at. `cve_list_date` is the day of the data. `exploited` has those of `cves` on CISA's list, each with the day it was added, and `exploited_list_date` the date of that list; both are `null` when it is not on this machine. |
| `no_data` | The list is not on this machine. |
| `not_looked_up` | The product is not one of those above. This says nothing about vulnerabilities. |
| `no_version` | The site does not show the version. |
| `version_too_vague` | Too few numbers to compare (`Apache/2.4`), or a pre-release. |

**What a finding is worth.** It is Tentative: only the version was read, nothing
was tested. Debian, Ubuntu, Red Hat and others correct faults without changing
the version shown, so a listed CVE may be fixed; the issue says so, and names
the distribution when the response does. 

**What is missing.** A third of the records (144,548 of 453,801 on 2026-12-25),
among them most from before 2017, have "n/a" for the product and say only
in prose what they are about: CVE-2013-2028 of nginx and CVE-2012-1823 of PHP
are two. They are not looked at, so an old version has more known
vulnerabilities than are listed. The number stands beside every empty answer.
Entries that name the product, but the versions in words that are not
understood, are counted for each product by `status`.

The data is the CVE List, Copyright © 1999-2026, The MITRE Corporation, used
under the CVE Terms of Use (`cve-list licence`). CISA's list is CC0 1.0; CISA does
not endorse WebProbe.

## IIS short names

`webprobe-headless shortnames URL`, the `iis_short_names` agent tool and the
desktop's site-map item **Engagement tools > List IIS short names** find out
whether a server gives away the 8.3 short names of a folder (`WEBCON~1.BAK`
for `web.config.bak`), and list them. This is the IIS tilde enumeration of the
BApp of that name.

How it works: IIS answers a path with a wildcard and a tilde one way when a
short name matches it and another way when none does. Detection tries GET,
OPTIONS, HEAD and TRACE with eight URL endings until `*~1*` is answered
differently from a made-up name, twice over; a difference in the status is
preferred to one in the page. Listing then asks for one more character at a
time. A short name gives the first six characters of the real name and three
of its extension.

```sh
webprobe-headless shortnames https://target.example/app/
webprobe-headless shortnames https://target.example/ --max-requests 3000 --delay 50 --json
```

| Option | Default | Meaning |
|---|---|---|
| `--max-requests N` | 10000 | Stop after N requests; 0 for no cap. A name costs about 250. |
| `--threads N` | 8 | Requests at once, up to 32. |
| `--delay MS` | 0 | Wait between the starts of two requests, whatever the threads. |
| `--rare-chars` | off | Also try `$()&!#%'@^`{}` in names. |
| `--max-names N` | 500 | Stop after N names; 0 for no limit. |
| `--scope-urls FILE`, `--scope-exclude-urls FILE` | none | The scope, as for `scan`. |
| `--json` | off | One JSON object: `vulnerable`, `detection`, `names`, `requests_sent`, `requests_failed`, `stopped`. |

The scope is asked about every request just before it is sent, so a rule added
or removed during a run counts from the next request on, and a request that is
out of scope ends the run. The desktop asks the Target scope and has Pause,
Resume and Stop; the agent tool asks its task's scope and ends with the task.
A server that starts giving answers that are neither of the two from the start
ends the run after 20 of them.

Not covered: names that only have a number above 1 left (the file with `~1`
was deleted), and the long names behind the short ones, which have to be
guessed. It has been tried against servers written for its tests, not against
a real IIS.

## Sensitive data rules

A project keeps a list of regular expressions for sensitive data, in the manner
of the Sensitive Discoverer BApp. The list is run over the recorded history on
demand and over new traffic as it is recorded. What a rule finds is listed,
recorded as an issue named `Sensitive data: <rule>`, and hidden in reports.

- **Desktop:** site map > Engagement tools > **Find sensitive data**. The window
  has the finds (hidden in the middle until "Show the finds in full") and the
  rule list, with import and export.
- **Command line:** `--sensitive-rules FILE` on `proxy` and `scan` runs the
  file's rules over the traffic of that run; `webprobe-headless sensitive
  --project FILE` reads the history of a saved project.
- **Agent tools:** `sensitive_rules_get`, `sensitive_rules_set`,
  `sensitive_scan`.

```sh
# The traffic of a scan, with a report that hides what the rules find.
webprobe-headless scan https://target.example/ --sensitive-rules rules.txt --report out.html
# A saved project's history; finds with their middle hidden.
webprobe-headless sensitive --project engagement.wpproj
webprobe-headless sensitive --project engagement.wpproj --rules rules.txt --reveal --json
# The rules in force (the built-in list when none is given).
webprobe-headless sensitive --list-rules
```

A rule has a name, a pattern, the parts of an exchange it reads (request URL,
request headers, request body, response headers, response body; the two of the
response by default), a severity for its issue (info by default) and "hide in
reports" (on by default). The find is the pattern's first group when it has
one, else the whole match. A project starts with the built-in list, the
secret patterns of the JavaScript recon; the list is the project's own from
the first change and is saved with it.

A rule file is one of:

- lines of `name<TAB>pattern` (`#` starts a comment);
- a JSON list of rules: `[{"name": ..., "pattern": ..., "enabled": true,
  "severity": "high", "mask_in_reports": true, "sections": {"request_body":
  true}}]`;
- the BApp's JSON list, `[{"description": ..., "regex": ...}]`. Its `sections`
  are not ours and are refused, not guessed.

**What is read.** Proxy traffic, what a crawl fetched, and other tools'
requests. The requests of an audit are not read: they are the scanner's own
payloads, hundreds to a page. A compressed or chunked body is read decoded.
The same value on many pages of a host is one issue, at the first page it
was seen on; the list has a row for each page.

**In reports.** HTML, XML, SARIF and JUnit reports and the scan comparison
(`--diff-report`) hide every find of a rule with "hide in reports" on: in the
issue texts, the URL, and the requests and responses, also in the evidence of
other checks' issues. A find becomes as many asterisks as it was long. The
issue's own text never holds the find.

- Hiding starts once a project uses the tool: it has a list of its own,
  follows new traffic, or has run the rules. A project that never did gets its
  reports as before.
- Whoever writes a report is told how many places were hidden: on standard
  error, in the report window's status line, and in the answer of
  `report_write`.
- Hiding is stricter than searching. All of a message is masked, not its first
  2 MiB; every rule is run on every part of a message, whatever parts it reads
  when it searches; a find that opens a PEM block hides the whole block; and
  the head of a compressed response is masked whatever its body holds.
- The `issue:` lines a headless run prints and the project file are not
  reports: they hold the traffic as it was.

**Patterns that cost too much.** A pattern longer than 4,096 characters, or
larger than 1 MiB once compiled, is refused with the reason and the list is
left as it was. The regular expression engine does not backtrack, so a search
takes time in proportion to the text, and at most 2 MiB of each part of a
message are read. A rule that still takes more than a second on one message
is left out of the rest of the run, and the run says so. Checking a list,
running it over the history and following new traffic all happen on worker
threads, not on the one that draws the window.

Limits: 500 rules, 20 finds of one rule in one message, 20,000 finds listed.

## JavaScript recon

`webprobe-headless jsrecon URL...`, the `js_recon` agent tool and the
desktop's site-map item **Engagement tools > Find endpoints and secrets**
pull out of scripts, pages and JSON:
- **Endpoints**, as LinkFinder and jsluice find them: quoted full URLs,
  absolute and relative paths, and relative paths with a script or data
  extension.
- **Secrets**, as gitleaks finds them: AWS, Google, GitHub, GitLab, Slack,
  Stripe, Twilio, SendGrid, Mailgun, npm, OpenAI and Anthropic keys, private
  key blocks, JWTs, credentials in URLs and hard-coded passwords or API keys.

Images, styles, MIME types and placeholders are left out. Secrets are shown
masked (first and last four characters). The desktop and the agent tool
(given `origin`) read captured responses and send nothing. Given URLs, the
command line and the agent tool also fetch the scripts each page loads, up
to 200 responses (`--no-scripts` turns that off).

## Keyword fuzzing

`webprobe-headless fuzz` and the `fuzz` agent tool work like ffuf. Every
`FUZZ` in the URL, headers (`-H`) or body (`-d`) is replaced by each word
(percent-encoded in the request line), or every `FUZZ` in a saved request
(`--request FILE [--https]`). Requests go out in parallel and answers are
kept or dropped with ffuf's flags:
- `--mc` keeps only these statuses (default: all but 404)
- `--fc`, `--fs`, `--fw`, `--fl` drop by status, size, words or lines
- `--mr`, `--fr` keep or drop by regular expression

`--ac` (on by default in the agent tool) auto-calibrates: four nonsense
words go out first, and a size, or else a word count, that they share is
filtered as a soft 404. Other flags: `-t` threads (40), `--rate` requests per
second, `--max-requests`, `--json`. The desktop covers the same ground in
Intruder.

## When a server refuses the requests

`discover`, `params`, `vhosts` and `fuzz` do not take a server that starts
to refuse for a list of results:
- An answer with status 429 or 503 is waited out (`Retry-After` in seconds,
  else 1, 2, 4 and 8 seconds) and asked for again. All threads wait.
- Before an answer counts, a request whose answer is known goes out again.
  When that answer has changed for good, the run stops.
- The run also stops when the server keeps refusing, asks for a wait of more
  than a minute, or answers none of the first ten requests.

The last line gives the reason and the number of requests without an answer
(`stopped` and `requests_failed` in the agent tools). When no request was
answered at all, the command ends with exit code 1. A status named in
`--mc` (`match_status`) is always taken for an answer. `fuzz` checks only
hits whose status differs from that of a nonsense word, which it sends first.

## High-rate attacks

`webprobe-headless fast`, the `fast_send_*` agent tools and the desktop's
**Intruder > High-rate attack ...** send one request with many payloads over a
few connections that stay open. `FUZZ` (or two section signs, as in Intruder)
marks the place in the URL, headers, body or a `--request` file.

- `--connections N` (5, at most 20) connections side by side
- `--pipeline N` (1, at most 20) requests written on a connection before its
  answers are read; over HTTP/2, streams opened together
- `--gate N` (off, at most 30) holds back the end of N requests and releases
  them together: the last byte of each over HTTP/1, on a connection of its own,
  or the last DATA frame of each stream over HTTP/2, in one write. With
  `--repeat N` that is a race on one request:
  `fast --request redeem.txt --gate 20 --repeat 20`
- `--learn N` (3) answers show what the usual one looks like, and later ones
  that differ are marked; `--only-different` lists only those. With a word
  list and GET, HEAD or OPTIONS these are extra requests with nonsense words
- `--rate N` (20, at most 500) requests a second and `--max-requests N` (1,000,
  at most 50,000) in all. Neither can be switched off, one run goes at a time,
  and a gate or pipeline may not be larger than the rate

Every request is checked against the scope as it goes: the named target, or the
project's scope with `--project FILE`. The tools need the target both in the
Target scope and in the call's origins. Requests go out as written: the cookie
jar, session handling rules and extensions are not applied. A request without an
answer is never sent again. A payload or script that would make two requests of
one (a line break in the headers, a chunked body) is refused.

`--script FILE.wat` (or `--example word-list|race|follow-up`) lets a WebAssembly
text module queue the requests and react to each answer. It runs in the
extension sandbox with no file or network access, 16 MiB of memory and half a
second for each callback, under the same limits. The three examples, with
comments, are in `app/wasmext/examples/attacks`; the functions a script can
import are listed at the top of `app/wasmext/src/attack.rs`.

A run started by `fast_send_start` goes on after the call, so use the tools
with a process that stays (`api`, `mcp` or the desktop app).

## 401/403 bypass testing

`webprobe-headless bypass URL [-H 'Name: value'] [--write-methods]`, the `bypass_forbidden`
agent tool and the desktop's site-map item **Engagement tools > Try 403
bypasses** work like Burp's 403 Bypasser extension and byp4xx. A forbidden
URL is asked for again in about 40 variants:
- path spellings: `/.`, `//`, `/%2e/`, `..;/`, `;/`, `%20`, `%09`, `%23`,
  `.json`, `/*`, `%2f` and upper case
- override headers: `X-Original-URL`, `X-Rewrite-URL`, client-IP headers
  set to 127.0.0.1, `X-Forwarded-Host: localhost`, `Referer`
- other methods, and `X-HTTP-Method-Override` on POST. `PUT` and `PATCH`
  carry an empty body, which can empty the resource, so they are sent only
  with `--write-methods` (`write_methods` for the agent tool)

A variant counts as a bypass when its answer is a 2xx (not HEAD or OPTIONS)
that differs from the original answer and from the answer to a made-up path.
`X-Original-URL` and `X-Rewrite-URL` are sent with a request for `/`, so
their answer must also differ from the home page. A `TRACE` that sends the
request back does not count.

## Request smuggling probe

`webprobe-headless smuggling URL` (or `smuggling --request FILE [--https]`),
the `smuggling_probe` agent tool and the desktop's menu item
**Engagement tools > Smuggling probe** (on a request in Proxy history,
Repeater or the site map's Contents) run the scanner's request smuggling and
desync checks, and no others, on one request. Each technique gets a row with
its verdict, the longest wait and every request and response it sent:

1. CL.TE and TE.CL, each with seven ways to write the Transfer-Encoding
   header.
2. H2.TE (two ways) and H2.CL, over HTTPS to a server that speaks HTTP/2.
   H2.CL declares a `content-length` one byte longer than the body it sends.
   A front end that copies the header into an HTTP/1.1 request makes the back
   end wait for the missing byte. The hang must repeat four times out of four
   while the full request is answered, and then the short body with its true
   length must be answered too.
3. CL.0 and client-side desync, on a request without a body.

**Other users of a shared server can be affected.** The techniques in 1 and 2
carry no second request, but each hang holds a back-end connection until it
times out. H2.CL never sends more than it declares, so it leaves nothing on
that connection. The TE.CL attack ends in one extra byte, which would spoil
the next request on a server that is open to CL.TE instead; CL.TE is
therefore always tried first and a finding ends the run of techniques. The
checks in 3 put a second request in a body and follow it at once with
the request meant to receive its answer. Behind a front end that shares
back-end connections, another user's request can come between the two.
They are therefore left out unless asked for: `--follow-ups`
(`follow_ups: true`, or the checkbox in the window). Once a technique in 1 or 2 is found, the rest of them and CL.0 are
not sent.

The probe keeps to Target scope, the scan resource pool and the scan
configuration's list of checks that are off (`request-smuggling-timeout` and
`client-side-desync`, `--disable-check` on the command line), and records
issues as a scan does. A server that answers its ordinary requests more slowly
than the 9 s wait gets no verdict. On most hosts the client-side desync pause
makes the run take about a minute. `--json` prints one object per row.

**A scan leaves all of these out by default**, since other people may be using
the target. Turn them on where the rules of the test allow it: `scan
--desync-checks`, `settings_set` with `desync_checks`, or "Request smuggling
and desync checks" in the scan configuration. The project saves the setting.
The probe, which you start on one request, does not need it. In a scan, H2.CL
needs the WebProbe extra checks (`--extra-checks`) as well, because Burp's
scan does not send it.

## Subdomain enumeration

`webprobe-headless subdomains DOMAIN`, the `enumerate_subdomains` agent tool
and the desktop's site-map item **Engagement tools > Find subdomains** work
like subfinder plus httpx:
1. Names come from certificate-transparency logs: Cert Spotter (paged) and
   crt.sh. Names from `--wordlist` are added.
2. Each name is resolved.
3. Resolving names are asked for `/` over HTTPS, then HTTP, for status and
   page title. A name outside the Target scope is not asked: it is listed
   as "not probed: out of scope" (`out_of_scope` in the JSON).

**The domain is sent to Cert Spotter and crt.sh.** Nothing else goes to a
third party; the probes go to the subdomains themselves. Options:
- `--alive` lists only names that serve HTTP
- `--no-probe` and `--no-resolve` skip steps 3 and 2
- `--threads N` (default 32)
- `--json`

The scope is the project's in the desktop and the last `--config-file`'s
`target.scope` on the command line. The agent tool goes by the call's
`origins` and the project's exclude rules, and refuses an out-of-scope
domain.

## Recon pipeline

`webprobe-headless recon DOMAIN|URL`, the `recon` agent tool and the
desktop's site-map item **Engagement tools > Recon this site** chain the
recon tools the way a subfinder | httpx | wappalyzer | linkfinder |
feroxbuster pipeline does:
1. For a domain, subdomains come from certificate-transparency logs and are
   resolved and probed, as in `subdomains`. `--no-subdomains` probes only
   the domain itself. A URL skips this step.
2. Each live site (up to `--max-hosts`, default 50; 8 at once, `--threads`)
   has its page fetched. Technologies are fingerprinted from the page and
   its same-site scripts, and the page and up to 20 scripts are read for
   endpoints and masked secrets.
3. With `--discover`, each site gets a quick content pass: the 700
   commonest directory names and 300 commonest file names from the bundled
   lists, two levels deep, capped at `--discover-max-requests` (default
   2000; 0 means no cap). The desktop item always runs this pass.

**A domain is sent to Cert Spotter and crt.sh**, as in `subdomains`; a URL
sends nothing to a third party. The scope is asked
as in `subdomains`, before every request to a site or a script. Stop also
ends the content pass. `--json` prints the whole report.

## Content discovery inside a scan

The crawl setting **Discover content before crawling** (WebProbe; not in
Burp, so off by default) runs a quick content pass, the same one `recon
--discover` uses (up to 4,000 requests per origin), on each start URL's
origin after the start URLs are crawled. Each hit the crawl has not
covered yet is crawled statically, and what that finds is audited with
the rest. Pages that nothing links to, such as an unlinked `/admin/`, then
get audited too. Where to set it:
- desktop: the scan configuration editor, under the crawl options
- `webprobe-headless scan --discover-content`
- the agent's `settings_set` tool, with `discover_content`

It is saved in the project as `crawl_discover_content`.

**Parse API definitions** (on by default) makes the crawl look for an OpenAPI or
Swagger definition on each site, and request and audit the operations of one it
finds. PUT, PATCH and DELETE operations are sent only with
[`--write-methods`](#requests-that-change-data); otherwise the log names them. Where
to set it: the same crawl options, `settings_set` with `api_definitions`, or
`crawler.customization.parse_api_definitions` in a Burp scan configuration. It
is saved in the project as `crawl_api_definitions` when it is off.

The crawl goes on from the pages those operations return: it follows their links
and submits each of their forms once, filled in. It also does this for forms on
pages its browser did not open, so a crawl without a browser submits forms too.

### Requests that change data

By default a scan sends no PUT, PATCH or DELETE request of its own. Turn them on
for a target whose data may be lost: `scan --write-methods`, `settings_set` with
`write_methods`, or "Send PUT, PATCH and DELETE requests" in the scan
configuration. The project saves the setting as `write_methods`. A scan then

- sends the PUT, PATCH and DELETE operations of an API definition it finds, the
  DELETE ones last, and audits them, which repeats each one with many payloads;
- runs the check for "HTTP PUT method is enabled", which uploads a small text
  file and does not remove it. Burp's scan runs this check by default.

Requests you choose yourself keep their method without the setting: an item you
scan, `--request FILE` and `--api-definition FILE`.

A second WebProbe crawl setting, **Guess hidden parameters before
auditing** (off by default), runs the `params` engine on each distinct
successful GET page the crawl found: up to 50 pages, and up to 400
requests per page, with the bundled 6,453 names. For a page where names
are found, the page is fetched again with those names added (value `1`),
and that request is audited as an item of its own, so the hidden
parameters get insertion points. Where to set it:
- desktop: the same crawl options
- `webprobe-headless scan --discover-params`
- `settings_set` with `discover_params`

It is saved in the project as `crawl_discover_params`.

A third WebProbe crawl setting, **Extended link discovery** (off by
default), makes the static crawl follow more than href, src and action
links, as Katana, gospider and hakrawler do:
- `srcset`, `data-src`, `data-href`, `data-url`, `data-action`,
  `data-endpoint`, `data-api`, `poster` and `<object data>` attributes;
- framework and legacy URL attributes: AngularJS `ng-href`/`ng-src`,
  Angular `routerlink`, SVG `xlink:href`, `background`, `lowsrc`,
  `longdesc`, `cite`, `ping`, `manifest`, `codebase` and `archive`;
- paths and URLs left in HTML comments (`<!-- moved: /old/search.php -->`);
- client-side routes from single-page-app router tables (Angular and Vue
  `{ path: 'users/list' }`, React Router `<Route path="/users">`); routes
  with parameters or wildcards are skipped;
- endpoints quoted in script files and inline scripts (`fetch('/api/…')`);
- `sourceMappingURL` comments;
- URL strings in JSON answers;
- well-known files, once per origin: security.txt, humans.txt, OpenID and
  OAuth metadata, `openapi.json`, `swagger.json`, `/v2/api-docs`,
  `/v3/api-docs`, `/api-docs`, `manifest.json`, `crossdomain.xml` and
  `clientaccesspolicy.xml`. Each is kept only when its Content-Type is
  right, so a catch-all page does not add them all.

The crawl's browser reaches the target through a proxy of WebProbe's own. Its
requests share the task's resource pool and use the upstream proxy, hostname
overrides, client certificates and platform authentication of the project. The
cookie jar, session handling rules and extensions do not change them. A
cleartext WebSocket (`ws://`) is passed on outside the pool, and an Obscura
build without `--ignore-certificate-errors` gets a plain tunnel for HTTPS, so
the pool, certificates and authentication do not apply to that.

In the browser crawl (Chromium, Obscura or Lightpanda), each page also gets
crawlergo-style event triggering. The events that inline `on*` handlers
listen for are fired (mouseover, focus, change, keyup and so on; never
click or submit, which the click and form passes cover). Every visible
field gets focus, input, keyup, change and blur, with `webprobe` typed
into empty ones. URLs the page hands to `window.open`,
`history.pushState`/`replaceState` or `location.assign`/`replace` are
recorded and queued instead of followed, and the requests the handlers send
are captured. The page is then reloaded, so the form and click passes start
clean. The browser crawl also reads the responses it receives (scripts
included) the way the static extended crawl does, and loads what they name.
So a route found only in a router table is opened in the browser, where its
view sends its own requests, and those are audited. Page timers are fast-forwarded,
as crawlergo does: `setTimeout` waits at most 50 ms and `setInterval`
repeats at most every 200 ms. So a request a page delays by seconds is sent
while the crawl is still watching. Engines that cannot inject a script
before the page's own keep real timers.

Where to set it:
- desktop: the crawl options
- `webprobe-headless scan --extended-crawl`
- `settings_set` with `extended_crawl`

It is saved in the project as `crawl_extended_links`.

## Leaving checks out

`webprobe-headless scan --list-checks` prints every check id with its scope
and issue name. `--disable-check ID` (repeatable, or comma-separated; the
`active.`/`passive.` prefix may be left off) leaves a check out of the run.
The agent's `settings_set` takes the same ids as `disabled_checks`, which
replaces the list (`[]` leaves none out). In the desktop app, use the
check list in the scan configuration.

With `--desync-checks`, Burp's client-side desync check
(`client-side-desync`) holds one connection on most hosts for its 62 s pause,
so no scan finishes in less than about a minute. For a quick or CI scan,
`--disable-check client-side-desync` takes the time back. On 5 BurpSy URLs
the scan went from 66 s to 0.6 s, with the same issues.

## Time-based probes beside other requests

A time-based probe (SQL, OS command or code injection by delay) is sent
twice when it may have found something. The first time it goes beside the
host's other scan requests. Most answers are not late, and that is the end of
it. When the answer is late, or does not come, or is a 429, 502, 503 or 504,
the original request is sent with the host to itself, to compare with, then
the probe again, and so are the control and attack pairs that confirm a
finding: load can then neither hide nor fake a delay. A target that works on
one request at a time is first given time to finish the probes whose answers
were given up. The time of an answer is counted from when the request got its
place in the resource pool.

Burp sends nothing else to a host while any timed probe waits, the first one
included. The number of requests in flight stays within the resource pool's
limit, but a scan reaches that limit more of the time than before.

To let the confirming probes go beside other requests as well, set:
- desktop: scan configuration, "Time-based probes beside other requests"
- `webprobe-headless scan --parallel-timing`
- `settings_set` with `parallel_timing`

It is saved in the project as `parallel_timing`. On 40 BurpSy URLs with
extra checks, the scan took 48 s instead of 113 s, with the same 101 issues. (That
was measured when the first probe still had the host to itself.)
Leave it off for a slow, loaded or fragile target, where concurrent load
can hide or fake a delay.

### What shares a connection with a timed probe

Scanner and Intruder requests to one HTTP/2 server share a connection, apart
from the one Proxy and Repeater use. By default a timed probe that confirms a
finding is the only Scanner request to its host, so it has that connection to
itself. Two
settings a person chooses can put other streams beside it, and a server
that is slow to serve them can then delay the probe's answer:
- "Time-based probes beside other requests": the host's other scan requests
  are streams on the same connection.
- An Intruder attack on the same host while the scan runs: its requests are
  streams on the same connection.

If a time-based issue looks doubtful on such a run, repeat the check with
the setting off and no attack running.

## TLS protocol versions (extra check)

With extra checks on (`--extra-checks`, `settings_set extra_checks`, or the
desktop scanner setting), each HTTPS host is also probed for TLS 1.0 and
TLS 1.1, deprecated by RFC 8996. The probe sends a ClientHello offering only
the version under test and reads the version of the ServerHello, so no
handshake is completed. It goes through the configured upstream proxy, as
the certificate check does. A host that accepts either version is reported
as "Deprecated TLS protocol version supported" (Low, Certain). Its id is
`active.tls-deprecated-protocol`. Burp does not have this check.

## Wider passive rules (extra checks)

With extra checks on, three passive checks also report cases Burp's rule
reads otherwise (hidden without extra checks, so a default scan matches
Burp):

- "Content type is not specified" for a `Content-Type` header with an
  empty value on a response with a body.
- "Multiple content types specified" for one `Content-Type` value that
  lists several media types separated by commas.
- "Session token in URL" for a `sid` query parameter whose value looks
  like a token (8 or more letters, digits, `-`, `_` or `.`, with both
  letters and digits).
- "Content security policy: allows form hijacking" for a policy with no
  `form-action` directive whose `default-src` would otherwise cover it.
  Burp's rule lets `default-src` stand in, but `form-action` does not fall
  back to `default-src` (CSP Level 3), so forms may still post anywhere.

## Client-side template injection in the browser (extra check)

With `--extra-checks` (or Settings > Scanner > "WebProbe extra checks"),
the browser navigation that DOM analysis already makes carries a template
marker, `{{A*B}}X{{!wp}}Y` with random operands and tokens. One copy goes in
the URL fragment, and a second, different one is appended to each existing
query value. After the page has run its scripts, WebProbe reads the
rendered text:

- The product A*B means an expression engine (AngularJS-style) evaluated
  the marker. This is reported as "Client-side template injection" (High,
  Firm).
- `XY` side by side means a logic-less engine (Mustache, Handlebars) removed
  the `{{!wp}}` comment. This is reported Tentative, since a sanitizer that
  strips whole `{{...}}` spans would look the same.

Either sign counts only when the server's response to that navigation does
not already contain it. A query marker in a page with an AngularJS `ng-app`
scope is left to Burp's own check (`burp.Zrmh`), which covers input the
server echoes there, so the two checks never report the same page. The
check id is `active.dom-template-injection`. It adds no request and no
navigation, and without extra checks the URL is the same as Burp's.

## gRPC fields as insertion points (extra checks)

Burp has no gRPC insertion points. With `--extra-checks`, WebProbe audits a
gRPC request (`application/grpc` or `application/grpc+...`, one
uncompressed message) through a JSON view of its protobuf message, so
every point check runs against its fields. Each field is a JSON member
named by its field number (`"1"`; `"1~2"` for a repeated field's second
value):
- text becomes a string;
- a nested message becomes an object;
- a varint becomes a number;
- other wire types become tagged objects (`{"$fixed32": n}`,
  `{"$fixed64": n}`, `{"$hex": "..."}`).

Every probe is encoded back into protobuf, framed and sent as gRPC with
the original content type, so the server only sees gRPC. The checks read
the reply as text: `grpc-status`, the decoded `grpc-message` trailer and
the reply's messages decoded without a schema. A payload in a numeric
field turns that field into a string, as a JSON insertion point does.

Issues found this way show the JSON view as their request; the
`Content-Type` names the view
(`application/x-webprobe-grpc-view+json; grpc=<original type>`).
Without `--extra-checks`, gRPC requests are audited as they are, as Burp
does. gRPC-Web, compressed messages and streams of several messages are
not viewed.

## In-band server-side request forgery (extra check)

Burp finds SSRF out of band, through a Collaborator ("Out-of-band resource
load"). With extra checks on, WebProbe also looks for it in band, with no
Collaborator. A parameter that carries a URL, or whose name says it does
(`url`, `src`, `link`, `image`, `callback` and so on), is set to a URL of the
target itself:
- first under the target's own host name;
- then under loopback spellings that slip past filters refusing only
  `127.0.0.1` and `localhost`: `0.0.0.0`, `127.1`, `[::1]` and `2130706433`.

The page pointed at is the target's `/robots.txt`, or else its home page.
When the original URL's path ends in a file extension (`logo.png`), a
made-up path with the same extension (`/qhzkxwbtla.png`) is tried first.
This catches fetchers that take only image URLs on targets that answer any
path with a page of their own. If a line of it that the original response lacked comes back (also inside a
JSON string), the same URL is sent once more with a host name that does not
exist. Without the line in that answer, the issue is reported as "Server-side
request forgery (in-band)" (High, Firm). With it, the site shows the page for
any value it does not know. The id is `active.ssrf-in-band`.

Limits:
- A fetcher that shows the target's home page when a fetch fails is found only
  when the target has a `/robots.txt`.
- A fetcher that accepts only certain paths is found only when the target
  answers a made-up path with that extension with a 2xx page.
- A fetcher that returns nothing of what it fetched (blind SSRF) still needs
  the Collaborator check.

## API scans with a Postman-style workspace

`webprobe-headless scan --api-definition FILE` is Burp's API-only scan. Each
operation of an OpenAPI or Swagger document (JSON or YAML), a Postman
collection (v2.0 or v2.1), a SOAP WSDL, or a file of `curl` commands
becomes a request. For `curl`, one request is made per command, and
backslash line continuations are understood. The options read are `-X`,
`-H`, `-d` and its `--data-*` forms, `--json`, `-F`, `-u`, `-b`, `-A`,
`-e`, `-G` and `-I`; others are ignored. Each request is
sent for its baseline and audited. The desktop app has the same scan:
Dashboard > New scan > API-only scan. Agents have it as the `api_scan_start`
tool, and `api_operations` lists the operations without sending anything.

A request is what the definition says: paths keep a trailing slash, server
variables take their defaults, a `servers` list on a path or an operation
counts there, and a body has the content type the definition names (JSON,
form, multipart, XML or text). Any other type is sent with an empty body when
the definition has no example of it, and a note says so. A Postman request
whose URL can't be read is left out with a note. When none of the operations
gets an answer, the command ends with exit code 1.

Around the definition, a workspace sets up what a tester would set up in
Postman:

- **Variables.** `{{name}}` anywhere in a request (URL, headers, body, auth)
  is replaced when the request is sent. Postman's dynamic variables also
  work: `{{$guid}}`, `{{$randomUUID}}`, `{{$timestamp}}`,
  `{{$isoTimestamp}}`, `{{$randomInt}}`, `{{$randomEmail}}`. A name no
  variable answers is left as it is and listed in the log.
- **Auth.** Bearer token, Basic, an API key in a header or the query
  string, cookies, or a JWT signed for each request, with a JSON payload
  whose variables are resolved first, so `"iat": {{$timestamp}}` is fresh
  each time. HS256, HS384 and HS512 take a shared secret; RS256, RS384,
  RS512, PS256, PS384, PS512, ES256 and ES384 take a PEM private key
  (PKCS#8, or PKCS#1 for RSA) in `secret`; ES512 and EdDSA take a P-521
  or Ed25519 private key as PEM or JWK. It is applied to every
  request. Its values may use variables. A
  collection's own auth, and a folder's or request's, is used when the
  workspace sets none. A request's `noauth` is kept.
  From an OAuth 2.0 auth the token Postman saved is sent. A request with an
  auth type that isn't supported (Digest, AWS, Hawk, NTLM, OAuth 1.0) is
  sent with the workspace's auth, and the log says so.
- **Bulk parameters.** `name=value` or `name:value` lines. Each sets that
  parameter wherever it appears: the query string, a form body, or a JSON
  body at any depth. A line starting with `//` or `#` is off.
- **Bulk headers.** `Name: value` lines, added to every request.
- **Pre-request and post-response scripts**, in JavaScript with Postman's
  `pm` API. The collection's scripts run first, then the workspace's, then
  the folders', then the request's own, in definition order. Each is a
  program of its own. A variable a script sets reaches every request after
  it, so a login's post-response script can hand its token on. Beside the
  language itself, a script has:
  - `pm.environment`, `pm.variables`, `pm.collectionVariables`,
    `pm.globals` and `pm.iterationData`: `.get`, `.set`, `.unset`,
    `.has`, `.replaceIn` and `.toObject`. They are one set of variables,
    whichever name is used. An object is stored as JSON;
  - the old `postman.setEnvironmentVariable` family, `responseBody`,
    `responseCode`, `responseHeaders` and `tests["name"] = passed`;
  - `pm.response`: `.json()`, `.text()`, `.code`, `.status`,
    `.responseSize`, `.responseTime` (in milliseconds) and `.headers` (`.get`, `.has`, `.all`);
  - `pm.request`: `.method`, `.url` (the path and query, with
    `.getHost()`, `.getPath()` and `.getQueryString()`), `.body` (text,
    also as `.body.raw`) and `.headers` (`.add`, `.upsert`, `.remove`,
    `.get`, `.has`). Only the headers can be changed, and only before the
    request is sent;
  - `pm.crypto.hash(algorithm, text[, encoding])` and
    `.hmac(algorithm, key, text[, encoding])` with md5 (hash only), sha1,
    sha256, sha384 or sha512, as hex, base64 or base64url;
    `pm.crypto.encode` and `.decode(text, encoding)`;
    `pm.jwt.sign(claims, secret[, algorithm])` and `.decode(token)`;
    `pm.uuid()`;
  - the hashes, HMACs and encodings of `CryptoJS` (not its ciphers), also as
    `require("crypto-js")`; `btoa`, `atob`, `crypto.randomUUID()`;
  - `pm.sendRequest(url or request[, callback])`, which also returns a
    promise. The request (`url`, `method`, `header`, a `raw` or
    `urlencoded` body) is sent when the script's own code has run, and a
    script can send 50;
  - `pm.info` (`.requestName`, `.requestId`, `.eventName`,
    `.iteration`, `.iterationCount`). In a collection run also
    `pm.execution.setNextRequest(name or id)`, with `null` to end the
    iteration, and `pm.execution.skipRequest()` before the request is sent.
    An API scan sends every request in order and says so if a script asks
    for something else;
  - `console.log` and its kin: the lines go to the log, and into the results
    of a collection run.

  A script cannot reach a file, a timer or a module, nor the network but
  through `pm.sendRequest`. A collection's scripts may be a stranger's and
  can read every variable, so where they may send is limited: with a target
  scope in the project, the scope decides; without one, only the hosts the
  collection's own requests use, and those given with `--script-host HOST`
  (`script_hosts` in the workspace and in the `collection_run` tool, Script
  hosts in the Runner). Anything else is not sent; the callback gets an
  error and the log names the host.

  A script is stopped after 5 seconds (`collection run --script-timeout
  SECONDS` sets another limit), not counting the requests it waits for, or
  when it needs more than 64 MiB of memory. It can read a response body of up
  to 10 MiB. An error nothing in the script catches ends it there. The log
  says why and at which line, and what the script had done by then stands.
  In a collection run it is a failed test, `pre-request script` or
  `post-response script`, so the run ends with exit code 5. The request of a
  pre-request script that failed is still sent, as in Postman; `--bail` ends
  the run after it.

  **Send in the desktop's API tab** runs the same scripts in the same order
  (collection, folders, request) while "Run scripts on Send" is on, and the
  response view lists their tests, console lines and variables. What they
  set goes to the active environment; with none it is kept in memory for
  that collection until WebProbe closes. A script that changes where the
  request or its token request goes is refused unless the project's scope
  allows it or, with no scope, a request of the collection already goes to
  that host and port or the host is under Script hosts. Such a variable is
  not kept either. `api_request_send`, the agent tool that sends one request,
  runs no scripts.
- **Tests.** `pm.test("name", function () { ... })` runs, an `async`
  function or one that takes `done` included, and its result goes to the log
  as `PASS`, `FAIL` (with the message) or `NOT RUN` (it uses something
  Postman has and WebProbe does not, such as `pm.cookies`, which the message
  names). A summary line follows the results. The assertions are:
  - `pm.expect(x[, message])` with chai's chain words, `.not`, `.nested`,
    `.any` and `.all`, then `.eql`/`.equal` (both compare what is inside
    arrays and objects), `.include`/`.contain`, `.above`, `.below`,
    `.least`, `.most`, `.within`, `.closeTo`, `.oneOf`, `.property`,
    `.keys`, `.members`, `.a`/`.an`, `.instanceof`, `.lengthOf`,
    `.match`, `.string`, `.satisfy`, `.throw`, `.true`, `.false`,
    `.null`, `.undefined`, `.exist`, `.ok`, `.finite`, `.NaN` and
    `.empty`;
  - `pm.response.to.have.status(200 | "OK")`, `.header(name[, value])`,
    `.body(text)`, `.jsonBody([path[, value]])`, and
    `pm.response.to.be.ok`, `.success`, `.error`, `.clientError`,
    `.serverError`, `.notFound`, `.unauthorized`, `.forbidden` and
    `.json`.

  With `--api-fail-on-test`, the run ends with exit code 5 when a test
  failed. It is checked after the reports are written, and before
  `--fail-on`. `collection run` always exits with 5 then, or with 8 when it
  also ended at its limit of 10000 requests.
  `api_scan_start` returns the results under `tests`.
  `--junit FILE` writes the results as a second test suite,
  `webprobe-api-tests`, one case per test (failed tests fail, tests that
  did not run are skipped), after the `webprobe` suite of issues.

  A run that exited 0 with an older version can now exit 5, although neither
  the collection nor the server changed. An error inside a test, such as
  `pm.response.json()` on an HTML page, used to count as `NOT RUN`, and a
  post-response script that broke off was only a note in the log. Both hid
  checks that never took place. They now count as failed, as they do in
  Postman; a script that broke off is listed as the test
  `post-response script`.
- **Operations left out**, by name.

| Option | What it does |
| --- | --- |
| `--api-workspace FILE` | The workspace as JSON (below). The desktop app saves the same file. |
| `--api-env FILE` | A Postman environment export, or a JSON object of names to values. Repeatable. |
| `--api-var NAME=VALUE` | One variable. Repeatable. |
| `--api-var-env NAME=ENVVAR` | One variable read from an environment variable, so a secret stays off the command line. |
| `--script-host HOST` | A host scripts may send to beside the operations' own, when the project has no scope. Repeatable. |
| `--api-list` | Print the operations' names (`off` after a left-out one) and exit. |
| `--api-fail-on-test` | Exit with code 5 when a `pm.test` failed. |

Later options win: the workspace, then each `--api-env`, then each
`--api-var` and `--api-var-env`. All of them win over a Postman
collection's own variables.

```json
{
  "variables": [{"name": "user", "value": "alice", "enabled": true}],
  "auth": {"type": "bearer", "token": "{{token}}"},
  "params": "page=1\nuser_id={{uid}}",
  "headers": "X-Tenant: acme",
  "pre_request_script": "pm.request.headers.add({key: 'X-Ts', value: Date.now() + ''})",
  "post_response_script": "",
  "disabled": ["DELETE /users/{id}"]
}
```

The other auth types are `{"type": "basic", "username": ..., "password":
...}`, `{"type": "api_key", "name": "X-Api-Key", "value": ..., "in_query":
false}` and `{"type": "jwt", "algorithm": "HS256", "secret": ..., "secret_base64":
false, "payload": "{...}", "prefix": "Bearer"}` (for RS/PS/ES algorithms
`secret` holds the PEM private key), `{"type": "cookie",
"cookies": "sid={{sid}}; lang=en"}` and `{"type": "none"}`. Secrets in a workspace file are stored in
plain text.

### Refreshing an expired credential

A token that expires while the audit runs is refreshed. The audit starts
from the requests the workspace sent, each carrying the credential its auth
gave then. While it runs:

- A scanner request that carries a credential this scan issued is sent
  with the current one. A request that carries none, or one the scan never
  issued (a check that removed or forged it), is left alone.
- A refused request (401, or the statuses in `on_status`) that carried the
  current credential runs the login operations again and is sent once
  more with the new credential. An endpoint that refuses the new
  credential too refuses for another reason, and is not refreshed for
  again. A login that gives the same credential back, or a refusal within
  a second of a refresh, does not log in again. An audit logs in at most
  200 times.
- With `every_secs`, the scan also logs in again, or re-signs a JWT, that
  often.

The login operations are those named in `operations`, or else those whose
own post-response script sets a variable the auth uses (`{{token}}` set by
`pm.environment.set("token", ...)`). A header credential (`Authorization`,
an API key header) and the cookies of a cookie auth are refreshed; an API
key in the query string is not.

```json
"session": {"operations": ["POST login"], "on_status": [401, 403], "every_secs": 0, "off": false}
```

## Saved API collections

The API client's collections and environments are part of the project, and
there are tools for them (no desktop screen yet). A `webprobe-headless tool`
call without `--api` lasts for that call only, so to keep a collection
between calls run `webprobe-headless api` (or `mcp`) and keep it with
`project_save`.

- `api_collection_import` reads a Postman collection (`"format":
  "postman"`) or an OpenAPI 3 or Swagger 2 document (`"openapi"`), from
  `text` or `path`. An OpenAPI import makes a folder per tag, writes
  `{id}` in a path as `:id`, starts each URL with `{{baseUrl}}` and
  writes auth with variables (`{{bearerToken}}`, `{{username}}`,
  `{{password}}`, or the API key scheme's name). Only the first security
  scheme of a requirement is used.
- `api_collections_list`, `api_collection_get` and `api_request_get` read
  them; `api_collection_export` writes Postman v2.1;
  `api_collection_delete` removes one.
- `api_environment_set` keeps variables. A `secret` one is shown masked
  and is not written to the project file; one with `"enabled": false` is
  kept but not used.
- `api_request_send` sends one request. The environment's variables win
  over the collection's, and a request without auth of its own uses its
  folder's or collection's. It goes out through the project's upstream proxy
  and TLS settings and is listed in the Logger as `API`; cookie jar and
  session handling rules do not apply to it, and scripts are not run. The
  call's `origins` must name the target, as for `repeater_send`. A request
  whose body needs a file from disk is refused.

- `api_collection_import` also reads `har`, `insomnia` (v4 or v5),
  `bruno` (a collection exported as one JSON file), `curl` command lines and
  `raw`, one HTTP request. Files a document names are not read. Its answer
  lists in `not_carried_over` what the document has and the collection has
  not, such as Bruno's and Insomnia's scripts, further environments and auth
  of an unsupported kind (such a request is sent with no credential). The
  desktop's event log and `collection run FILE` say the same.
- Auth: OAuth 2.0 (client credentials, password, refresh token), Digest,
  AWS Signature Version 4 and HMAC work from a send. Tokens are kept in
  memory, per environment, and a token request must be in the call's
  origins too. The authorization code grant needs a browser, so it is
  signed in from the desktop app only. A scan carries an OAuth 2.0 token
  in the recorded request; it does not sign or refresh AWS, HMAC or Digest
  requests again.
- `api_code_generate`, `api_collection_diff` and `api_stream_run` are
  described in the table below.
- The secrets typed into those auth kinds are left out of an export.

```sh
webprobe-headless tool api_request_send '{"collection": "ID", "request": "ID"}' \
  --origins https://api.test/ --api http://127.0.0.1:8080
```

## JSON Web Tokens

`jwt_decode`, `jwt_sign`, `jwt_attack`, `jwt_decrypt` and `jwt_encrypt` work on
a token given as `token`, or found in a `message` or in a history row
(`history_id`). They send nothing. A key is a `secret`, a `private_key` or
`public_key` (PEM or JWK, or a file with `_path`), or a stored key named by
`key_id`. `jwt_keys_edit` adds, generates, moves and removes keys in the
user's key store (`jwt-keys.json` in the settings folder, the same file the
desktop app uses); no tool returns key material. `docs/JWT-EDITOR.md` has the
algorithms and the attacks.

```sh
webprobe-headless tool jwt_keys_edit '{"action": "generate", "name": "lab", "type": "EC P-256"}'
webprobe-headless tool jwt_sign '{"token": "eyJ...", "claims": "{\"admin\":true}", "key_id": "lab"}'
webprobe-headless tool jwt_decrypt '{"token": "eyJ...", "secret": "password"}'
```

## Conversion tags

`tags_expand` converts the tags in a text and returns the result:
`<@base64-encode>`, a tag with arguments such as `<@hmac-sha256('key')>` or
`<@aes-encrypt('key','AES/CBC/PKCS5Padding','iv')>`, or one of the project's
own tags. `conversion_tags_edit` lists, defines and removes the project's own
tags; a tag is text built from other tags and never a program. Sends by
`repeater_send` and `intruder_attack` expand tags only with their switch on
(`settings_set`). Two more switches, `match_replace_expand_tags` and
`session_rules_expand_tags`, let the replacement of a match and replace rule
for requests and the value a session rule sets hold tags; in an options file
they are `misc.match_replace_expand_conversion_tags` and
`misc.session_rules_expand_conversion_tags`. `docs/CONVERSION-TAGS.md` has
the syntax and the tags.

```sh
webprobe-headless tool tags_expand '{"text": "sig=<@hmac-sha256(s3cret)>user=alice</@hmac-sha256>"}'
```

## GraphQL

`graphql_operations` and `graphql_build_request` read a schema from an
introspection answer or from a file in the schema definition language (SDL,
`schema.graphql`): a response already in history (`history_id`), the text
itself (`schema`) or a file of it (`path`), or the answer to an introspection
query sent to `url`, which the call's `origins` must name. Queries, mutations
and subscriptions are listed; a subscription is also built with the WebSocket
messages that start it and, as `websocket_send`, the arguments that make the
`websocket_send` tool open it (the protocol in the upgrade, then the two
messages) and collect its events for up to five seconds. `connection_init`
is the payload of the first message, where many servers take the token:
`{"Authorization": "Bearer ..."}` or whatever the server reads. In the desktop the
operations window has "Subscribe", which opens the subscription in a WebSocket
Repeater tab and keeps it open, and a field for the same payload, which is
not saved with the project. `graphql_build_request` with `"save": "scan"` queues
an active scan of the built requests; a request it returns can go to
`repeater_create`.

```sh
webprobe-headless tool graphql_operations '{"path": "schema.graphql"}'
```

`graphql_operations` also lists the cycles among the schema's types
(`User.posts > Post.author > User`), shortest first, at most 200 of at most
eight steps; `more_cycles` says that there are others. A query can follow a
cycle as deep as the server lets it: `graphql_build_request` with
`"cycle": {"index": 0, "rounds": 5}` builds that query for the cycle at that
place in the list. It starts at the field of the Query type that reaches the
cycle soonest, gives each argument that must be given a variable with a
placeholder value, and is nested 400 levels at most. It is returned, never
sent, and cannot be saved as a scan.

`graphql_operations` lists `points_of_interest` too: the types, fields and
arguments whose names point at credentials, tokens and keys, roles, personal
data, files, addresses the server may call, debug switches, or deletes, each
with its `kind` and `place` (`Mutation.resetPassword(token)`), 500 at most.
They are found by name only; a name proves nothing about what is behind it.

`graphql_build_request` with `alias_batch` builds one request that holds one
query or mutation many times under aliases, each with another value for one
argument: a list of passwords against a login in a single request, which a
rate limit that counts requests sees as one. The values travel as variables.
`limit` is the most copies, 10 unless given and 1,000 at most; values beyond
it are left out and counted in the answer. The request is returned and never
sent, and it cannot be saved as a scan.

```sh
webprobe-headless tool graphql_build_request '{"path": "schema.graphql", "url": "https://api.test/graphql",
  "operation": "login", "alias_batch": {"argument": "password", "values": ["123456", "letmein"]}}'
```

```sh
webprobe-headless tool graphql_operations '{"url": "https://api.test/graphql"}' \
  --origins https://api.test/
```

## API checks (extra checks)

With extra checks on, three API checks in the manner of Akto's OWASP API
Top 10 tests run on every audited request (one of them passively).

- **API authentication not enforced** (`active.api-auth-not-enforced`,
  Medium or Low):
  - It applies to a request that carries credentials in a header and no
    cookie. The headers are `Authorization`, or an API-key header such as
    `X-Api-Key`, `X-Auth-Token` or `X-Access-Token`.
  - The request is sent again without them. A successful answer that
    matches the original (same status, and the same JSON keys or a length
    within a tenth) is reported.
  - A made-up credential is also tried. When it gets another answer than
    the original, the server checks credentials only when they are given,
    and the issue is Medium and Firm. When it gets the same answer, nothing
    looks at the credentials: the check is missing, or the operation is
    meant to be public, and the issue is Low and Tentative. Only JSON and
    XML answers are named then, not pages and files. When it gets no
    answer, or 429 or 502 to 504, the issue is Medium and Tentative.
- **Sensitive fields in API response** (`passive.api-sensitive-fields`,
  Low, Firm, passive): a successful JSON response that fills in fields
  that should not leave the server, at any depth. Examples are
  `password`, `password_hash`, `client_secret`, `private_key`, `ssn`,
  `cardNumber`, `cvv` and `reset_token`. Masked values (`***`) do not
  count. The JSON paths are listed. This is Akto's "excessive data
  exposure" (OWASP API3).
- **Older API version still served** (`active.api-old-version`, Low,
  Firm):
  - It applies to a path with a version segment (`/api/v3/...`).
  - The three versions below the current one are tried. One that succeeds,
    while a made-up `v987` does not, is reported.
  - It runs once per host and path prefix.

## Connection reuse

On Linux a scan reuses its connections by default. Over a network that saves
most of the time: a small HTTPS target 30 ms away took 15 seconds instead of 36,
with the same issues. Timed probes and requests that a server may read
differently keep a connection of their own. When a server closes such
connections early, the request is sent once more on a new one; when that goes on,
or when the server serves few connections at a time, the scan goes back to a
connection for each request. On Windows and macOS it is off by default, because
some servers answer slowly there on a reused connection. Change it with:
- desktop: "Reuse connections" in the scan configuration
- `scan --no-connection-reuse`
- `settings_set` with `reuse_connections`; the project saves it under the same
  name when it is not the default

By default every Repeater and Intruder request opens its own connection, as
Burp's does (`http.http1.enable_keep_alive` is off). To reuse HTTP/1
connections in every tool, set it:
- desktop: Settings, Network, HTTP, "Use keep-alive for HTTP/1 if the server supports it"
- `webprobe-headless --keep-alive proxy|scan ...` (or the same key in a
  `--config-file`)
- `settings_set` with `keep_alive`

On a one-URL scan of a local target it cut 435 connections to 40, with the
same issues.

## Scanner and crawler requests in HTTP history

The requests the Scanner and its crawl send are listed in HTTP history as
well as in the Logger, each with its source (`scanner` or `crawler`; a
proxied exchange is `proxy`). The setting is on by default and is saved
with the project; a project saved before it existed opens with it on. To
change it:
- desktop: Settings, Proxy, Miscellaneous, "Add scanner and crawler requests to HTTP history"
- `webprobe-headless proxy|scan ... --scanner-history on|off` (without the
  option the opened project's setting applies; the setting the run used is
  saved with `--project`)
- `settings_set` with `scanner_history` (`settings_get` reports it)

What stays as it was: these rows are not crawled or audited again, no
passive check runs on them, they add nothing to the site map, reports or an
extension's proxy history, and the Logger lists each request once.
`webprobe-headless proxy` prints proxied exchanges only. The response of
such a row is kept as the tool received it (not unpacked). A scan sends far
more requests than browsing does, so history and the project file grow with
it; turn the setting off for a long scan whose requests you do not need to
keep.

## Not covered yet

`intruder_attack` runs all four attack types with up to 64 payloads a set,
given as literal lists or built by `payload_generators` (dates, ECB block shuffler, illegal Unicode, whole numbers, brute
forcer, character blocks, null payloads, list, case modification, custom
iterator, character substitution, username generator, character frobber,
bit flipper, copy other payload, and recursive grep with a `max_requests`
bound and one extract rule), with `payload_processing`
rules (prefix, suffix, match and replace, substring, case, hash, encode,
skip, unique) applied to every list made ahead. Runtime file payloads, the
rules that reach a Collaborator server or an extension, and concurrent
requests are not offered through it (requests go one at a time, with an
optional `delay_ms` between them).

## The tools

| Tool | What it does |
|---|---|
| `add_hint` | Record a strategic hint for the planner. |
| `add_intent` | Emit one exploration intent (a direction, not a finished test). Batch the highest-value directions in one call. |
| `api_code_generate` | A saved request as curl, Python, JavaScript, Go, Rust or PowerShell code, secrets left out. |
| `api_collection_delete` | Delete a saved API collection. |
| `api_collection_diff` | What a new copy of a definition adds, removes and changes in a saved collection. |
| `api_collection_export` | A saved collection as Postman v2.1, returned or written to a path. |
| `api_collection_get` | One collection's folders and requests, with ids and names. |
| `api_collection_import` | Import a Postman, OpenAPI/Swagger, HAR, Insomnia, Bruno, curl or raw HTTP document as a saved collection. |
| `api_collections_list` | The project's API collections and environments. |
| `api_environment_set` | Create or replace an environment's variables, and make it active. |
| `api_request_get` | One saved request and the variables in force, secrets masked. |
| `api_request_send` | Send one saved request to a host named in the call's origins. |
| `api_stream_run` | Open a saved WebSocket or server-sent events request, send its messages and list what comes back. |
| `authz_identities_set` | Replace the authorization matrix's identities (name, cookies, headers, headers to remove, login request and value rules) and the rule for what a refusal looks like. |
| `authz_live` | Switch live replay on or off, pause it or choose what it takes: each proxied request in scope and in the call's origins is tested as every identity as it arrives. |
| `authz_results` | The authorization matrix's verdicts, or one request and response of it, credentials hidden. |
| `authz_run` | Send history items or a scope branch again as every identity and with no credential, and compare. In scope only; GET, HEAD and OPTIONS unless state-changing methods are included. |
| `bcheck_import` | Add a BCheck script to the scanner. Returns Burp's load status and any errors. |
| `ca_certificate` | The proxy's CA certificate as PEM, for a client or browser to trust. |
| `collaborator_interactions` | The DNS, HTTP and SMTP interactions seen so far for the given payload ids. |
| `collaborator_payload` | A fresh Collaborator payload (a host name to plant in a request). Needs a Collaborator server configured; returns its id for collaborator_interactions. |
| `compare` | Compare two history exchanges in task scope by status, length and body. first_diff is an offset in the bodies; same_response also compares the headers. |
| `bypass_forbidden` | 401/403 bypass testing (403 Bypasser style): path tricks, override headers and methods on a forbidden URL. |
| `conversion_tags_edit` | List, define or remove the project's own conversion tags (a name, argument names and tag text); also lists the tags with arguments. |
| `cookie_jar_clear` | Remove every cookie from the jar. |
| `cookie_jar_list` | The session cookie jar: every cookie, and which tools update and use it. |
| `cookie_jar_set` | Store a cookie in the jar from a Set-Cookie header value, as if host had sent it. |
| `crawl_start` | Queue a crawl (site-map discovery, no auditing) from one or more URLs. A URL outside the project's Target scope, or outside the call's origins when it has any, is refused. Returns the task id. |
| `crawled_pages` | The pages a crawl loaded, newest first: address, title, how the crawl got there and the requests each made. `url` gives one page with all its requests and the steps to it; `dom` adds its DOM and `picture` its picture (JPEG, base64), which can show a signed-in session's data. Sends nothing. |
| `csrf_poc` | An HTML page that makes a browser send a request again (a CSRF proof of concept), as a form of the technique asked for or as a fetch script that sends the exact bytes, with what it cannot reproduce. Sends nothing. |
| `decode` | Run Decoder operations (comma-separated, e.g. base64-decode,url-decode) over input. |
| `discover_content` | Content discovery (Burp's Discover content, feroxbuster-style): brute-force files and directories under a URL with word lists, skip soft 404s, walk directories in parallel, follow links, and add hits to the site map. Runs to the end and returns the results. |
| `discover_params` | Hidden parameter discovery (x8 / Param Miner style) on a URL or a history item; returns each name with what changed. |
| `discover_vhosts` | Virtual-host discovery (gobuster vhost style): names under a domain whose answer differs from a made-up name's. |
| `encode` | Run Decoder encode operations (comma-separated, e.g. base64-encode,url-encode) over input. |
| `enumerate_subdomains` | Subdomains from certificate-transparency logs, resolved and probed (subfinder / httpx style). Sends the domain to Cert Spotter and crt.sh. |
| `exchange_read` | Read one proxy exchange by id (bounded, redacted). |
| `extension_list` | The loaded extensions: name, kind, source, whether enabled, and their last error lines. |
| `extension_load` | Load an extension and wait for it to start: a Montoya .jar or a .bapp (kind java), a WebProbe API executable's command line (kind process) or an extension.toml (kind wasm). Refused unless the process was started with --allow-extension-load; a .bapp that PortSwigger did not sign also needs --allow-unsigned-bapps. |
| `extension_unload` | Unload a loaded extension by name, for this run; its unloading handlers run first. It stays installed: its files are kept and the desktop app loads it again at the next start. |
| `fast_send_cancel` | Cancel the high-rate attack, or hold it and let it go on with `pause`. |
| `fast_send_results` | The high-rate attack's rows, or one row's request and response, credentials hidden. |
| `fast_send_start` | Send one request with many payloads over reused connections, pipelined, through a gate or from a sandboxed script. In scope only; at most 500 requests a second and 50,000 in all. |
| `fast_send_status` | How the high-rate attack stands: state, requests sent and answered, rate, limits and the script's log. |
| `findings_write` | Write one issue into WebProbe's Issues list, citing history exchange ids: for an agent those its task touched, over the API any in the call's origins. |
| `fuzz` | Keyword fuzzing (ffuf style) with matchers, filters and auto-calibration. |
| `get_worker_output` | The last result a worker wrote for one intent. |
| `graph_overview` | The whole task situation: goals and states, open/running/done intents, recent facts and findings. |
| `graphql_build_request` | Build a request with placeholder variables for one GraphQL operation or all of them; optionally save them as an API collection, add them to the site map or queue a scan of them. |
| `graphql_operations` | List a GraphQL schema's queries, mutations and subscriptions, from a history row, a document, a file (an introspection answer or SDL) or an introspection query sent to a URL in the call's origins. |
| `history_annotate` | Set or clear the comment and highlight of one proxy history item. |
| `history_list` | HTTP history rows in task scope, newest first, metadata only; each row ends with its source when that is not the proxy. source keeps one source's rows (proxy, scanner or crawler). |
| `history_read` | One proxy history item in full and unredacted: the request and the response as text, or as base64 with base64 true. max_bytes bounds each. |
| `history_rows` | HTTP history as JSON, newest first, whatever the call's origins: id, time, method, host, port, path, status, sizes, comment, highlight, source (proxy, scanner or crawler) and, for an item imported from a Burp project, burp_number: its number there. q keeps rows whose host or path contains it; source keeps one tool's rows. |
| `history_search` | Search request and response text across proxy history in task scope. source keeps the HTTP history rows of one source (proxy, scanner or crawler). |
| `known_vulnerabilities` | Look a product and version up in the CVE List kept on this machine; sends nothing and cannot download the list. Without arguments: the products covered and the age of the data. |
| `iis_short_names` | Find out whether a server gives away the 8.3 short names of a folder (IIS tilde enumeration), and list them. The scope is asked before each request. |
| `identify_technologies` | Technology fingerprinting (Wappalyzer style) from an origin's captured responses or fetched URLs. |
| `intercept_list` | Held intercept items: id, host, port, kind, method, URL and size. |
| `intercept_release` | Forward or drop held items. With id, one item (optionally with an edited message); without id, all held items. |
| `intercept_set` | Turn request/response interception on or off. |
| `intruder_attack` | Run a small Intruder attack against one template (sniper, battering ram, pitchfork or cluster bomb); each request counts against the send budget. |
| `issue_read` | One issue in full: detail, confidence, and the evidence requests and responses (each bounded). |
| `issue_set_false_positive` | Mark an issue as a false positive, or clear the mark. |
| `issues_list` | Issues currently in WebProbe's Issues list. |
| `js_recon` | Endpoints and masked secrets in an origin's captured scripts and pages, or in fetched URLs and their scripts. |
| `jwt_attack` | Forge a token in one step (none, embedded JWK, algorithm confusion, kid, zero signature, empty key, key URL) or try a word list as its HMAC secret. |
| `jwt_decode` | Find the JSON Web Tokens of a message, decode them and, with a key, say whether each signature verifies. |
| `jwt_decrypt` | Decrypt an encrypted token (JWE) with a private key, a shared key or a password. |
| `jwt_encrypt` | Make an encrypted token from plaintext or wrap a signed token in one. |
| `jwt_keys_edit` | Add, generate, move or remove a key of the user's JWT key store. |
| `jwt_keys_list` | The stored JWT keys by id, name, type and public half, and where each is kept. |
| `jwt_sign` | Edit a token's header and claims and sign it again with a secret or key, keep its signature or use alg none. |
| `list_assets` | Hosts seen in proxy history and their request counts. |
| `list_facts` | Facts recorded by workers, newest first. |
| `list_findings` | All confirmed findings in this task. |
| `logger_rows` | The Logger: every exchange of the proxy and the tools (Repeater, Intruder, Scanner, extensions, the API's own sends), oldest first. The desktop app and a window-less instance keep the same rows: the last 5000, the oldest without their messages past the Logger's memory limit. tool and host filter; with messages true each row carries its request and response text. |
| `logger_control` | Turn the Logger's capture on or off (`on`), remove its rows (`clear`), or set the filter expression (`expression`), highlight rules (`highlights`) and regex columns (`columns`). Returns the state. |
| `logger_export_set` | Switch the continuous export of new Logger rows to a CSV or JSON Lines file on or off (`on`, `path`, `bodies`). |
| `node_detail` | Full detail and evidence for one graph node. |
| `options_export` | The project settings WebProbe models, as Burp's project options JSON (proxy listener, HTTP, match and replace, scope, interception rules, response modification, sessions, timeouts, hostname resolution overrides, traffic logging files). paths narrows it, e.g. ["proxy.match_replace_rules"]. |
| `options_import` | Apply Burp project options JSON to this session. Only the keys present change. Returns the event-log lines the import wrote, which name every setting that was applied, skipped or not modelled. |
| `organizer_add` | Send a proxy history exchange to the Organizer. Returns the new item's id. |
| `organizer_list` | The Organizer's items: id, name, tool, status, note, host and message sizes. |
| `organizer_remove` | Delete an Organizer item. |
| `organizer_update` | Change an Organizer item's note or status (NEW, IN_PROGRESS, POSTPONED, DONE, IGNORED). |
| `project_info` | Project name, task id and counts of history, issues, repeaters and tasks. |
| `project_open` | Load a project file's history, issues, site map, websockets, Repeater tabs, Organizer, audit log and settings into this session. |
| `project_save` | Save the current history, issues, site map, websockets, Repeater tabs, Organizer and audit log to a project file. |
| `prove_goal` | Mark one goal met, citing the evidence node id. |
| `proxy_start` | Start the proxy listener on 127.0.0.1, or move a running one to another port. Port 0 asks the system for a free port. Returns the port it listens on. |
| `proxy_status` | Whether the proxy listener is running, its port, whether interception is on and how many items are held. |
| `recon` | Subdomains, live sites, technologies, endpoints, secrets and (optionally) content in one run. A domain is sent to Cert Spotter and crt.sh. |
| `record_fact` | Write one exploration fact back to the graph (summary + detail + confidence + evidence). |
| `request_convert_body` | Convert a request body between URL-encoded form, JSON and XML, XML attributes (`@name`) and namespaces included; refused with the reason when something would be lost. |
| `render_response` | A picture (PNG, base64) of one history item's response, drawn by a browser from the project alone; sends nothing. What the page loads is answered from the history where it was recorded and left out otherwise. HTML and SVG only; needs Chromium. `scripts` runs the page's scripts, still without a network, and is refused where the browser has no sandbox. |
| `repeater_create` | Create a Repeater tab with a raw request. Returns the tab id. |
| `repeater_delete` | Delete a Repeater tab by id. |
| `repeater_list` | Open Repeater tabs and their targets. |
| `repeater_send` | Send a raw request through the one-shot port under task scope, optionally from an existing Repeater tab. Records history. |
| `report_finding` | Record a confirmed vulnerability with reproducible evidence. |
| `report_write` | Write the Issues list as a report file: Burp's HTML report or XML issue export, SARIF 2.1.0, or JUnit XML. The format follows the file extension (.html, .xml, .sarif) unless format says otherwise; JUnit needs format "junit". |
| `scan_cancel` | Cancel a task and stop its work, or stop a tool call that is still running, such as discover_content or fuzz: give id or call. |
| `scan_pause` | Pause a queued or running task. |
| `scan_ports` | TCP port scan with service identification (RustScan style), limited to in-scope ports. |
| `scan_remove` | Remove a finished, cancelled or queued task from the list. |
| `scan_rename` | Give a task a new name; the project keeps it. |
| `scan_resume` | Resume a paused task. |
| `scan_start` | Queue an active scan. Pass history_ids to audit captured requests, or urls to fetch and crawl them first (audit_only audits just those URLs). A target outside the project's Target scope, or outside the call's origins when it has any, is refused. Returns the task id. |
| `scan_status` | One task's progress by id, or every task when no id is given, with the tool calls that are running now (calls: number, tool, task, seconds). |
| `crawl_live_status` | What the crawl browser is doing now: page address, title, last action, pages loaded and queued, requests seen. With `frame: true` also the newest picture of the page (`frame_base64`, JPEG). Asking for a picture makes a running crawl take them for the next few seconds, so the first call may return none: call again. Pictures need the Chromium engine (`engine` in the answer says which one runs); with the engine left on automatic, a crawl started within a few seconds of a `frame: true` call uses Chromium. Pictures are never stored in the project. |
| `scanner_passive` | Run the passive checks over one exchange; sends nothing. |
| `scope_add` | Add a simple Target scope rule. For a URL on a port other than 80 or 443, or while advanced scope control is on, use scope_add_urls: a simple rule does not count there, and the answer's note says so. |
| `scope_add_urls` | Add URLs to the Target scope as Burp's Scope tab does: one advanced rule per URL (that protocol, host and port, every file under that path), and advanced scope control turned on (the simple rules are copied to advanced ones then). Use this for a target on a non-default port: the sending tools only reach such a port through a rule that names it. |
| `scope_list` | The scope of this call: one rule for each of the origins it was given. target_scope_list shows the Target scope, which bounds the sending tools too. |
| `scope_remove` | Remove every scope rule whose pattern matches exactly. |
| `sensitive_rules_get` | The project's sensitive data rules and switches, and any rule that does not compile. |
| `sensitive_rules_set` | Replace the sensitive data rules or change the switches. A wrong or oversized pattern is refused and nothing changes. |
| `sensitive_scan` | Run the sensitive data rules over the recorded history, within the task's scope, and list the finds with their middle hidden. |
| `send_one` | Send one exact HTTP request to an in-scope host. Pass the request as "request" (plain text, preferred) or "request_b64" (base64). Every line must end with CRLF; a bare LF in the request line and headers is fixed for you, and the body is sent as written. |
| `sequencer_analyze` | Sequencer's analysis of a list of tokens. From 100 tokens on: effective entropy in bits at each significance level, a verdict on the randomness, its reliability, and the result of each character and bit test. For any number: unique tokens and statistics of the pooled characters, which describe the alphabet and not how hard a token is to guess. |
| `set_constraints` | Record an operation constraint (allow or deny). |
| `set_goals` | Add goals the task must reach. |
| `settings_get` | Current scan speed, accuracy, extra checks, concurrency, whether scanner and crawler requests are listed in HTTP history, proxy port and interception state. |
| `settings_set` | Set scan speed (0-2), accuracy (0-2), extra checks, concurrency, and whether scanner and crawler requests are listed in HTTP history (`scanner_history`). |
| `smuggling_probe` | Run only the request smuggling and desync checks on one request (URL, history item, Repeater tab or raw text); a row per technique with timing, verdict and messages. Other users of a shared server can be affected. |
| `sitemap` | Unique host and path entries seen in proxy history. |
| `tags_expand` | Expand conversion tags in a text and return the result, the project's own tags included. Sends nothing. |
| `target_scope_list` | The Target scope: the simple rules (scope_add, scope_remove), the advanced rules (scope_add_urls) and which of the two lists decides. |
| `task_engine` | Read the task execution engine's state, or pause or resume every scan task at once. |
| `tasks_list` | Scan, crawl and agent tasks with progress. |
| `viewstate_decode` | Read ASP.NET ViewState as a tree of values and say whether it is protected by a MAC or encrypted; with a validation key, whether the MAC verifies. |
| `viewstate_edit` | Change values of ASP.NET ViewState and write it back, with a new MAC when a validation key is given. |
| `websocket_list` | WebSocket history rows, newest first: id, socket, host, direction, opcode and size. |
| `websocket_read` | One WebSocket message by id (bounded). |
| `websocket_send` | Open a WebSocket to an in-scope origin (WebSocket Repeater), send text messages to the server, and collect what it sends back for a short wait. The upgrade and each message count against the send budget. |
