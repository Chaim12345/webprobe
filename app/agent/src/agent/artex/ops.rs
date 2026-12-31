//! Lifecycle and utility tools: scan/crawl tasks, interception, project
//! files, Decoder, Repeater tabs, scope and suite settings. They share the
//! same [`ToolCtx`] rails as the probe tools, so scope, budgets and
//! cancellation apply here too.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use webprobe_session::history::Which;

use crate::net::{HistRow, InterceptKind, RepTab, ScopeRule, made_tabs};
use crate::tasks::{self, TaskKind};

use super::model::{ToolCall, ToolSpec};
use super::tools::{ToolCtx, ToolOutcome};

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": properties, "required": required})
}

fn str_prop(description: &str) -> Value {
    json!({"type": "string", "description": description})
}

fn int_prop(description: &str) -> Value {
    json!({"type": "integer", "description": description})
}

fn bool_prop(description: &str) -> Value {
    json!({"type": "boolean", "description": description})
}

fn arr_prop(description: &str, item: &str) -> Value {
    json!({"type": "array", "items": {"type": item}, "description": description})
}

/// Every lifecycle and utility tool.
pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "scan_start",
            "Queue an active scan. Pass history_ids to audit captured requests, or urls to fetch and crawl them first (audit_only audits just those URLs). A target outside the project's Target scope, or outside the call's origins when it has any, is refused. Returns the task id.",
            schema(
                json!({
                    "urls": arr_prop("start URLs to crawl and audit", "string"),
                    "history_ids": arr_prop("history rows to audit", "integer"),
                    "audit_only": bool_prop("with urls, audit them without crawling (default false)"),
                    "name": str_prop("task name"),
                }),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "api_operations",
            "Read an API definition (OpenAPI/Swagger JSON or YAML, Postman collection, SOAP WSDL, or a file of curl commands) and list its operations, the variables in force (a Postman collection's own plus the workspace's) and any {{variable}} no value answers. Nothing is sent.",
            schema(api_props(), &[]),
        ).reads(),
        ToolSpec::new(
            "api_scan_start",
            "Burp's API-only scan with a Postman-style workspace: each enabled operation is sent in definition order (variables resolved, auth, bulk parameters and headers applied, pre-request and post-response scripts run, so a login's script can hand a token on), then all of them are queued as one audit task. Returns the task id and the run's log.",
            schema(api_props(), &[]),
        ).sends(),
        ToolSpec::new(
            "crawl_start",
            "Queue a crawl (site-map discovery, no auditing) from one or more URLs. A URL outside the project's Target scope, or outside the call's origins when it has any, is refused. Returns the task id.",
            schema(
                json!({
                    "urls": arr_prop("start URLs", "string"),
                    "name": str_prop("task name"),
                }),
                &["urls"],
            ),
        ).sends(),
        ToolSpec::new(
            "discover_content",
            "Content discovery (Burp's Discover content, feroxbuster-style): brute-force files and directories under a URL with word lists (Burp's, else SecLists raft-medium), skipping soft 404s, walking directories in parallel and following links, and add what it finds to the site map. Runs to the end and returns the results.",
            schema(
                json!({
                    "url": str_prop("start URL; discovery covers its directory, e.g. https://host/app/"),
                    "words": arr_prop("file and directory names to try (default: Burp's short lists or the built-in ones)", "string"),
                    "extensions": arr_prop("file extensions to try (default php, asp, aspx, jsp, html, txt, js, json, bak)", "string"),
                    "observed_extensions": bool_prop("also try the extensions the site map and the results of this run show, except those in extensions_except (default true)"),
                    "extensions_except": arr_prop("extensions to leave out of the observed ones (default png, jpg, jpeg, gif, svg, ico, bmp, css, woff, woff2, ttf, eot, map)", "string"),
                    "observed_names": bool_prop("try the names of the site map, and walk the folders it knows under the start directory (default true)"),
                    "learn_names": bool_prop("try the names of results in every folder as the run goes (default true)"),
                    "recurse": bool_prop("walk discovered directories (default true)"),
                    "max_depth": int_prop("directory depth limit (default 16)"),
                    "threads": int_prop("requests at once, 1-512 (default 50)"),
                    "max_requests": int_prop("request cap; 0 or absent means none (scan_cancel with the call's number still stops it)"),
                    "rate_limit": int_prop("most requests per second; 0 or absent means no limit"),
                    "time_limit_seconds": int_prop("stop after this many seconds; 0 means no limit (default 600, or none when max_requests is given)"),
                    "one_request_per_word": bool_prop("feroxbuster's pattern: try each word once, finding directories from redirects and links, instead of also trying word/ (default false)"),
                    "extract_links": bool_prop("follow links found in results (default true, as in feroxbuster)"),
                    "head_first": bool_prop("probe with HEAD, falling back to GET when refused (default false)"),
                    "match_status": arr_prop("report only these statuses", "integer"),
                    "hide_status": arr_prop("never report these statuses", "integer"),
                    "hide_lengths": arr_prop("never report these body lengths", "integer"),
                    "add_to_site_map": bool_prop("add results to the site map (default true)"),
                }),
                &["url"],
            ),
        ).sends(),
        ToolSpec::new(
            "discover_params",
            "Hidden parameter discovery (x8 / Param Miner style): add guessed names to a request in batches with unique values, split any batch that changes the response until the names that change it are left, and report reflected names. Returns each name with what changed.",
            schema(
                json!({
                    "url": str_prop("URL to test with a GET (give this or history_id)"),
                    "history_id": int_prop("proxy history row whose request is the base (give this or url)"),
                    "location": str_prop("where names go: query (default), body, json, header or cookie"),
                    "words": arr_prop("names to guess (default: SecLists' 6,453 parameter names, common headers for location header, common cookies then the parameter names for location cookie)", "string"),
                    "word_list": str_prop("a built-in payload list to guess from, by its menu name (instead of words)"),
                    "word_file": str_prop("a file with one name per line to guess from (instead of words); lines that do not look like names are left out"),
                    "record_issues": bool_prop("record each name found as an Information issue with its request and response (default true)"),
                    "batch": int_prop("names per request (default 128, 64 for cookies, 32 for headers)"),
                    "threads": int_prop("batches at once, 1-64 (default 8)"),
                    "max_requests": int_prop("request cap; 0 or absent means none"),
                    "cache_buster": bool_prop("add a fresh wpcb query parameter to every request so caches pass it through (default true)"),
                }),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "scan_ports",
            "TCP port scan (RustScan style): connect to many ports at once, then identify each open one (banner, HTTP, HTTPS). Web ports come back with URLs for discover_content or scan_start. Connects go straight to the host, not through an upstream proxy.",
            schema(
                json!({
                    "target": str_prop("host name, IP address or URL"),
                    "ports": str_prop("ports: 80,443,8000-8100, top (default, ~200 common ports), top100 or all"),
                    "concurrency": int_prop("connects at once, 1-2048 (default 256)"),
                    "timeout_ms": int_prop("connect timeout in milliseconds (default 1000)"),
                    "identify": bool_prop("identify open ports' services (default true)"),
                }),
                &["target"],
            ),
        ).sends(),
        ToolSpec::new(
            "discover_vhosts",
            "Virtual-host discovery (gobuster vhost / ffuf Host fuzzing): send requests to one server with Host: word.domain and report names whose answer differs from a made-up name's, finding sites with no public DNS record behind a shared address.",
            schema(
                json!({
                    "url": str_prop("the server to ask, e.g. https://203.0.113.7/ or https://www.example.com/"),
                    "domain": str_prop("domain to put names under (default: the URL host's domain; required for an IP address)"),
                    "words": arr_prop("names to try (default: SecLists' 5,000 most common subdomains)", "string"),
                    "threads": int_prop("requests at once, 1-256 (default 32)"),
                    "max_requests": int_prop("request cap; 0 or absent means none"),
                    "hide_status": arr_prop("never report these statuses", "integer"),
                }),
                &["url"],
            ),
        ).sends(),
        ToolSpec::new(
            "identify_technologies",
            "Technology fingerprinting (Wappalyzer style): servers, languages, frameworks, CMSs, JavaScript libraries, CDNs and WAFs, with versions where they show and, when the user downloaded the CVE List, the known vulnerabilities of that version. Reads the captured responses of an origin without sending anything, or fetches the given URLs.",
            schema(
                json!({
                    "origin": str_prop("scheme://host[:port] whose captured responses are read"),
                    "urls": arr_prop("URLs to fetch and read instead", "string"),
                }),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "js_recon",
            "JavaScript recon (LinkFinder / jsluice / gitleaks style): endpoints (paths, URLs, fetch and XHR targets) and secrets (cloud keys, tokens, private keys, hard-coded credentials, shown masked) in an origin's captured scripts and pages, without sending anything, or in fetched URLs and the scripts they load.",
            schema(
                json!({
                    "origin": str_prop("scheme://host[:port] whose captured responses are read"),
                    "urls": arr_prop("page or script URLs to fetch instead; pages' scripts are fetched too", "string"),
                }),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "fuzz",
            "Keyword fuzzing (ffuf style): every FUZZ in a URL, headers or body is replaced by each word, requests go out in parallel, and answers are kept by status, size, words, lines or regex; auto_calibrate drops answers shaped like nonsense words' (soft 404s).",
            schema(
                json!({
                    "url": str_prop("URL with FUZZ, e.g. https://host/FUZZ or https://host/api?id=FUZZ"),
                    "method": str_prop("HTTP method (default GET)"),
                    "headers": arr_prop("extra headers as 'Name: value'; may contain FUZZ", "string"),
                    "data": str_prop("request body; may contain FUZZ"),
                    "words": arr_prop("the words", "string"),
                    "threads": int_prop("requests at once, 1-512 (default 40)"),
                    "max_requests": int_prop("request cap; 0 or absent means none"),
                    "match_status": arr_prop("keep only these statuses (default: all but 404)", "integer"),
                    "filter_status": arr_prop("drop these statuses", "integer"),
                    "filter_size": arr_prop("drop these body sizes", "integer"),
                    "filter_words": arr_prop("drop these word counts", "integer"),
                    "match_regex": str_prop("keep only answers matching this regex"),
                    "filter_regex": str_prop("drop answers matching this regex"),
                    "auto_calibrate": bool_prop("drop soft-404 shapes found with nonsense words (default true)"),
                }),
                &["url", "words"],
            ),
        ).sends(),
        ToolSpec::new(
            "bypass_forbidden",
            "401/403 bypass testing (403 Bypasser / byp4xx style): ask for a forbidden URL again with path spellings (/%2e/, /., //, ..;/, ;/, case), override headers (X-Original-URL, X-Forwarded-For: 127.0.0.1, ...) and other methods, and report each variant that gets a different successful answer.",
            schema(
                json!({
                    "url": str_prop("the forbidden URL"),
                    "headers": arr_prop("headers every request carries, as 'Name: value' (a session cookie, say)", "string"),
                    "write_methods": bool_prop("also try PUT and PATCH with an empty body, which can empty the resource (default false)"),
                }),
                &["url"],
            ),
        ).sends(),
        super::smuggling::spec(),
        ToolSpec::new(
            "enumerate_subdomains",
            "Passive subdomain enumeration and live-host probing (subfinder / httpx style): names from certificate-transparency logs (Cert Spotter, crt.sh), resolved, and probed over HTTPS and HTTP for status and title. Sends the domain to those two services.",
            schema(
                json!({
                    "domain": str_prop("the domain, e.g. example.com"),
                    "words": arr_prop("extra names to try under the domain", "string"),
                    "probe": bool_prop("probe resolving names over HTTPS/HTTP (default true)"),
                }),
                &["domain"],
            ),
        ).sends(),
        ToolSpec::new(
            "recon",
            "One-shot recon of a domain or URL (subfinder | httpx | wappalyzer | linkfinder | feroxbuster pipeline): for a domain, certificate-transparency names are resolved and probed; each live, in-scope site is fingerprinted and its page and scripts read for endpoints and masked secrets, and with discover on its content is brute-forced. A domain is sent to Cert Spotter and crt.sh.",
            schema(
                json!({
                    "target": str_prop("a domain (example.com) or a URL (https://example.com/)"),
                    "subdomains": bool_prop("enumerate subdomains of a domain (default true)"),
                    "discover": bool_prop("brute-force content on each live site (default false)"),
                    "max_hosts": int_prop("most live sites to look at (default 50)"),
                    "discover_max_requests": int_prop("request cap per site for content discovery (default 2000)"),
                }),
                &["target"],
            ),
        ).sends(),
        ToolSpec::new(
            "scan_status",
            "One task's progress by id, or every task when no id is given, with the tool calls that are running now (calls: number, tool, task, seconds).",
            schema(json!({"id": int_prop("task id")}), &[]),
        ).reads(),
        ToolSpec::new(
            "crawl_live_status",
            "What the crawl browser is doing now: the page it is on, its title, the last action, pages loaded and queued, requests seen. With frame=true also the newest picture of the page (JPEG, base64); asking for one makes a running crawl take pictures for the next few seconds, so ask again to get it.",
            schema(
                json!({"frame": bool_prop("include the newest picture of the page (default false)")}),
                &[],
            ),
        ).reads(),
        ToolSpec::new(
            "scan_pause",
            "Pause a queued or running task.",
            schema(json!({"id": int_prop("task id")}), &["id"]),
        ).changes(),
        ToolSpec::new(
            "scan_resume",
            "Resume a paused task.",
            schema(json!({"id": int_prop("task id")}), &["id"]),
        ).sends(),
        ToolSpec::new(
            "scan_rename",
            "Give a task a new name; the project keeps it.",
            schema(
                json!({"id": int_prop("task id"), "name": str_prop("the new name")}),
                &["id", "name"],
            ),
        ).changes(),
        ToolSpec::new(
            "scan_cancel",
            "Cancel a task and stop its work, or stop a tool call that is still running, such as discover_content or fuzz: give id or call.",
            schema(
                json!({
                    "id": int_prop("task id"),
                    "call": int_prop("a running call's number, from scan_status"),
                }),
                &[],
            ),
        ).destroys(),
        ToolSpec::new(
            "scan_remove",
            "Remove a finished, cancelled or queued task from the list.",
            schema(json!({"id": int_prop("task id")}), &["id"]),
        ).destroys(),
        ToolSpec::new(
            "proxy_status",
            "Whether the proxy listener is running, its port, whether interception is on and how many items are held.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "intercept_set",
            "Turn request/response interception on or off.",
            schema(json!({"on": bool_prop("true to hold traffic")}), &["on"]),
        ).changes(),
        ToolSpec::new(
            "intercept_list",
            "Held intercept items: id, host, port, kind, method, URL and size.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "intercept_release",
            "Forward or drop held items. With id, one item (optionally with an edited message); without id, all held items.",
            schema(
                json!({
                    "id": int_prop("held item id; omit to release all"),
                    "drop": bool_prop("drop instead of forwarding"),
                    "edited": str_prop("replacement message bytes"),
                    "hold_response": bool_prop("with the id of a held request: hold its response too, whatever the response interception rules say"),
                }),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "project_save",
            "Save the current history, issues, site map, websockets, Repeater tabs, Organizer and audit log to a project file.",
            schema(json!({"path": str_prop("project file path")}), &["path"]),
        ).destroys(),
        ToolSpec::new(
            "project_open",
            "Load a project file's history, issues, site map, websockets, Repeater tabs, Organizer, audit log and settings into this session.",
            schema(json!({"path": str_prop("project file path")}), &["path"]),
        ).destroys(),
        ToolSpec::new(
            "burp_project_import",
            "Import a Burp Suite project file (.burp): history, site map, issues, WebSocket messages, Repeater tabs and Organizer items. into=current (default) adds them to this session; into=new replaces what the session has of these and takes the file's target scope. Running scans stop. Returns what was imported and what was not.",
            schema(
                json!({
                    "path": str_prop("Burp project file path"),
                    "into": str_prop("new or current, default current"),
                }),
                &["path"],
            ),
        ).destroys(),
        ToolSpec::new(
            "burp_project_export",
            "Write what this session has and a Burp project has not into a copy of that project: Proxy history with its site map entries, changed notes and highlights, Repeater tabs, issues and Organizer items. out must not exist; base defaults to the .burp the project was imported from. Without an import and a base, a new Burp project with everything is written. An earlier export can be the base: only what is new since is added.",
            schema(
                json!({
                    "out": str_prop("new .burp file to write"),
                    "base": str_prop("Burp project to copy, default the imported one"),
                }),
                &["out"],
            ),
        ).changes(),
        ToolSpec::new(
            "decode",
            "Run Decoder operations (comma-separated, e.g. base64-decode,url-decode) over input.",
            schema(
                json!({
                    "ops": str_prop("comma-separated operation names"),
                    "input": str_prop("input text"),
                }),
                &["ops", "input"],
            ),
        ).reads(),
        ToolSpec::new(
            "encode",
            "Run Decoder encode operations (comma-separated, e.g. base64-encode,url-encode) over input.",
            schema(
                json!({
                    "ops": str_prop("comma-separated operation names"),
                    "input": str_prop("input text"),
                }),
                &["ops", "input"],
            ),
        ).reads(),
        ToolSpec::new(
            "tags_expand",
            "Expand conversion tags such as <@base64-encode>text</@base64-encode> and return the result. A tag is a Decoder operation by its name, a tag with arguments such as <@hmac-sha256('key')>, <@aes-encrypt('key','AES/CBC/PKCS5Padding','iv')> or <@replace('a','b')> (conversion_tags_edit lists them), or one of the project's own tags. Tags nest. Sends nothing; Repeater and Intruder sends expand them only with their switch on (settings_set).",
            schema(
                json!({"text": str_prop("text or request holding tags")}),
                &["text"],
            ),
        ).reads(),
        ToolSpec::new(
            "conversion_tags_edit",
            "The project's own conversion tags: tags defined from other tags, saved with the project. list also names the tags with arguments. set defines or replaces a tag: body is tag text in which $input is the text between the tags and $name an argument, for example name sign, params [\"key\"], body <@base64-encode><@hmac-sha256($key,raw)>$input</@hmac-sha256></@base64-encode>. A tag is data and never a program.",
            schema(
                json!({
                    "action": str_prop("list, set or remove"),
                    "name": str_prop("set, remove: the tag's name"),
                    "params": {"type": "array", "items": {"type": "string"}, "description": "set: the names of its arguments"},
                    "body": str_prop("set: the tag text it stands for"),
                    "note": str_prop("set: what it is for"),
                }),
                &["action"],
            ),
        ).destroys(),
        ToolSpec::new(
            "repeater_create",
            "Create a Repeater tab with a raw request. Returns the tab id. When the history has an answer to exactly this request, the tab shows it (response_from_history is the item's id); otherwise the tab has no response until repeater_send sends it.",
            schema(
                json!({
                    "name": str_prop("tab name"),
                    "host": str_prop("target host"),
                    "port": int_prop("target port"),
                    "https": bool_prop("use TLS"),
                    "request": str_prop("raw request bytes"),
                }),
                &["host", "port", "request"],
            ),
        ).changes(),
        ToolSpec::new(
            "repeater_send",
            "Send a raw request through the one-shot port under task scope, optionally from an existing Repeater tab. Records history.",
            schema(
                json!({
                    "id": int_prop("Repeater tab id to send; host/port/request default to the tab"),
                    "host": str_prop("target host"),
                    "port": int_prop("target port"),
                    "https": bool_prop("use TLS"),
                    "request": str_prop("raw request bytes"),
                }),
                &[],
            ),
        ).sends(),
        ToolSpec::new(
            "request_convert_body",
            "Convert a request body between URL-encoded form, JSON and XML, with Content-Type and Content-Length set. An XML attribute is a member whose name starts with @ (written first), the text of an element with attributes is #text, and namespace prefixes and xmlns declarations are kept as written. Refused, with the reason, when something would be lost. Sends nothing; a Repeater tab given by id is updated.",
            schema(
                json!({
                    "to": str_prop("form, json or xml"),
                    "request": str_prop("raw request (give this, history_id or id)"),
                    "history_id": int_prop("proxy history row whose request to convert"),
                    "id": int_prop("Repeater tab whose request to convert in place"),
                }),
                &["to"],
            ),
        ).changes(),
        ToolSpec::new(
            "repeater_delete",
            "Delete a Repeater tab by id.",
            schema(json!({"id": int_prop("tab id")}), &["id"]),
        ).destroys(),
        ToolSpec::new(
            "scope_add",
            "Add a simple Target scope rule. For a URL on a port other than 80 or 443, or while advanced scope control is on, use scope_add_urls: a simple rule does not count there, and the answer's note says so.",
            schema(
                json!({
                    "pattern": str_prop("host, URL or regex"),
                    "include": bool_prop("include (true) or exclude (false)"),
                    "regex": bool_prop("pattern is a regular expression"),
                    "enabled": bool_prop("rule is enabled (default true)"),
                }),
                &["pattern"],
            ),
        ).changes(),
        ToolSpec::new(
            "scope_remove",
            "Remove every scope rule whose pattern matches exactly.",
            schema(json!({"pattern": str_prop("rule pattern")}), &["pattern"]),
        ).destroys(),
        ToolSpec::new(
            "session_rules_get",
            "The session handling rules in force, in the form session_rules_set takes. The secrets of signing and authentication rules are left out.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "session_rules_set",
            "Put session handling rules in force: a rule with the description of one that is there replaces it, others are added. Each rule is an object as in a settings file's sessions.session_handling_rules.rules: {description, enabled, tools_scope: [Target|Proxy|Scanner|Repeater|Intruder|Sequencer|Extensions], url_scope: all|suite|custom, include_in_scope, exclude_from_scope, actions: [...]}. To sign requests (AWS Signature Version 4, OAuth 1.0a, Hawk, Akamai EdgeGrid) use the action {type: sign_request, enabled: true, signing: {scheme: aws_sigv4, access_key, secret_key, session_token, region, service} | {scheme: oauth1, consumer_key, consumer_secret, token, token_secret, signature_method: HMAC-SHA1|HMAC-SHA256|RSA-SHA256|PLAINTEXT, private_key, realm, version, body_hash, in_query} | {scheme: hawk, id, key, algorithm: sha256|sha1, payload_hash, ext, app, dlg} | {scheme: edgegrid, client_token, client_secret, access_token, headers_to_sign: [names], max_body}}. The signature is made after every other rule, with a new time and nonce for each request. To log requests in use {type: authentication, enabled: true, label, authentication_type: ...} with: bearer {token_source: static, token} | bearer {token_source: fetched, token_request_url, token_request_method, token_request_headers: [{name, value}], token_request_body, token_extract_path: a JSON field or dotted path, an XPath, a header name or empty for the whole body, refresh_interval_seconds} | api_key {name, location: header|query, token_source and its keys as for bearer} | basic {username, password} | oauth2_client_credentials {token_url, client_id, client_secret, client_authentication: request_body|basic_auth_header, parameters: [{name: scope, value}], refresh_interval_seconds} | oauth2_password {the same and username, password} | oauth2_refresh_token {the same and refresh_token} | ws_security_username_token {username, password, password_digest, timestamp_required} | jwt {algorithm: HS256|HS384|HS512|RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384, secret, secret_base64_encoded, payload and jwt_headers: JSON objects as text, lifetime_seconds, destination: header|query, header_prefix, query_parameter_name} | asap {algorithm, private_key, key_id, issuer, subject, audience, additional_claims, expiry_seconds}; an OAuth 2.0 or fetched token is asked for once, kept and renewed. A secret left empty keeps the one the replaced rule has, when nothing else of its scope and settings changes. remove: descriptions of rules to take out.",
            schema(
                json!({
                    "rules": {"type": "array", "items": {"type": "object"}, "description": "rules to add or replace"},
                    "remove": arr_prop("descriptions of rules to remove", "string"),
                }),
                &[],
            ),
        ).changes(),
        ToolSpec::new(
            "settings_get",
            "Current scan speed, accuracy, extra checks, concurrency, whether scanner and crawler requests are listed in HTTP history, proxy port and interception state.",
            schema(json!({}), &[]),
        ).reads(),
        ToolSpec::new(
            "settings_set",
            "Set scan speed (0-2), accuracy (0-2), extra checks, concurrency, whether crawls discover content and guess hidden parameters first, extended link discovery, whether scanner and crawler requests are listed in HTTP history, and whether Repeater and Intruder expand conversion tags.",
            schema(
                json!({
                    "speed": int_prop("0 fast, 1 normal, 2 thorough"),
                    "accuracy": int_prop("0 minimise false negatives, 1 normal, 2 minimise false positives"),
                    "extra_checks": bool_prop("run WebProbe-only passive checks"),
                    "concurrency": int_prop("insertion points audited at once"),
                    "discover_content": bool_prop("brute-force common files and directories on each start URL's site before crawling (WebProbe; off by default)"),
                    "discover_params": bool_prop("guess hidden query parameters on crawled pages and audit the names found (WebProbe; off by default)"),
                    "extended_crawl": bool_prop("static crawl also follows srcset/data-* attributes, script endpoints, source maps, JSON URLs and well-known files (WebProbe; off by default)"),
                    "api_definitions": bool_prop("look for an OpenAPI or Swagger definition when crawling, and request and audit its operations; PUT, PATCH and DELETE need write_methods (on by default)"),
                    "parallel_timing": bool_prop("the time-based probes that confirm a finding also run beside the host's other scan requests instead of alone (WebProbe; off by default)"),
                    "desync_checks": bool_prop("scans look for request smuggling and desync; these checks can disturb other users of a shared server, so turn them on only where the rules of the test allow it (off by default)"),
                    "write_methods": bool_prop("scans send PUT, PATCH and DELETE requests of their own: the operations of an API definition they find, and the check that uploads a file; this can change or delete the target's data (off by default)"),
                    "keep_alive": bool_prop("reuse HTTP/1 connections in every tool (Burp's http.http1.enable_keep_alive; off by default)"),
                    "reuse_connections": bool_prop("scans reuse connections, also with keep_alive off (WebProbe; on by default on Linux)"),
                    "scanner_history": bool_prop("also list the Scanner's and its crawl's requests in HTTP history, each with its source (WebProbe; on by default)"),
                    "repeater_expand_tags": bool_prop("Repeater sends expand conversion tags (off by default)"),
                    "intruder_expand_tags": bool_prop("Intruder attacks expand conversion tags, after payload placement (off by default)"),
                    "match_replace_expand_tags": bool_prop("The replacements of the match and replace rules for requests expand conversion tags; a regex group is converted as text and the message is never read for tags (off by default)"),
                    "session_rules_expand_tags": bool_prop("The values session rules set (header, cookie, parameter) expand conversion tags, for every tool a rule is for; {name} and {request:body|method|path|header:Name|param:name} are filled in as text (off by default)"),
                    "disabled_checks": {"type": "array", "items": {"type": "string"}, "description": "check ids to leave out (replaces the list; [] leaves none out), e.g. active.csrf"},
                }),
                &[],
            ),
        ).changes(),
    ]
}

fn api_props() -> Value {
    json!({
        "definition": str_prop("the definition document itself"),
        "definition_path": str_prop("or a path to it on the machine running WebProbe"),
        "base_url": str_prop("replaces the definition's server URL, e.g. https://api.test/v1"),
        "workspace": {"type": "object", "description": "the API workspace, as webprobe-headless --api-workspace reads it: {variables: [{name, value, enabled}], auth: {type: none|bearer|basic|api_key|jwt|cookie, token | username, password | name, value, in_query | algorithm (HS256/384/512 with a shared secret, RS/PS256/384/512 or ES256/384 with a PEM private key in secret), secret, secret_base64, payload, prefix | cookies}, params: \"id=42\\n...\", headers: \"X-A: 1\\n...\", pre_request_script, post_response_script (JavaScript with Postman's pm API), script_hosts: [hosts those may send to beside the operations' own], disabled: [operation names], session: {operations: [names that log in again], on_status: [401], every_secs, off} (an expired credential is refreshed during the audit)}"},
        "name": str_prop("task name (api_scan_start)"),
    })
}

/// The definition and workspace a call names, loaded.
fn api_load(
    args: &Value,
) -> Result<
    (
        Vec<crate::api_workbench::Operation>,
        crate::api_workbench::ApiWorkspace,
    ),
    String,
> {
    let text = match (
        as_str(args.get("definition")),
        as_str(args.get("definition_path")),
    ) {
        (Some(t), _) => t.to_string(),
        (None, Some(path)) => {
            webprobe_support::util::read_text_file_capped(std::path::Path::new(path), 32 << 20)
                .map_err(|e| format!("could not read {path}: {e}"))?
        }
        (None, None) => return Err("give definition or definition_path".into()),
    };
    let ws: crate::api_workbench::ApiWorkspace = match args.get("workspace") {
        Some(v) if !v.is_null() => {
            serde_json::from_value(v.clone()).map_err(|e| format!("workspace: {e}"))?
        }
        _ => Default::default(),
    };
    crate::api_workbench::load_definition(&text, as_str(args.get("base_url")), &ws)
        .map_err(|e| e.to_string())
}

/// An operation's URL, for the scope check.
fn op_url(op: &crate::api_workbench::Operation) -> String {
    let p = webprobe_support::util::parse_http(&op.raw);
    let target = p.first.split_whitespace().nth(1).unwrap_or("/").to_string();
    let host = webprobe_support::util::get_header(&p.headers, "host").unwrap_or_default();
    format!(
        "{}://{host}{target}",
        if op.https { "https" } else { "http" }
    )
}

fn api_operations(_ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let (ops, ws) = match api_load(args) {
        Ok(r) => r,
        Err(e) => return ToolOutcome::err(e),
    };
    let vars = crate::api_workbench::Vars::from_workspace(&ws);
    let mut missing: Vec<String> = Vec::new();
    for op in &ops {
        for m in crate::api_workbench::unresolved(&String::from_utf8_lossy(&op.raw), &vars) {
            if !missing.contains(&m) {
                missing.push(m);
            }
        }
    }
    let rows: Vec<Value> = ops
        .iter()
        .map(|o| {
            json!({
                "name": o.name,
                "url": op_url(o),
                "enabled": !ws.disabled.contains(&o.name),
                "has_scripts": !o.pre_request_scripts.is_empty() || !o.post_response_scripts.is_empty(),
                "notes": o.notes,
            })
        })
        .collect();
    ToolOutcome::ok(
        json!({
            "operations": rows,
            "variables": ws.variables.iter().map(|v| &v.name).collect::<Vec<_>>(),
            "auth": ws.auth.kind(),
            "unresolved": missing,
        })
        .to_string(),
    )
}

fn api_scan_start(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let (ops, mut ws) = match api_load(args) {
        Ok(r) => r,
        Err(e) => return ToolOutcome::err(e),
    };
    // The scripts keep to hosts checked here: the scan, and its credential
    // refresh, go on after this call and its scope have ended.
    ws.only_script_hosts = true;
    let allowed = |host: &String| {
        ["https", "http"]
            .iter()
            .any(|s| ctx.scope.in_scope_or_unscoped(&format!("{s}://{host}/")))
    };
    if let Some(host) = ws.script_hosts.iter().find(|h| !allowed(h)) {
        return ToolOutcome::err(format!("the script host {host} is out of scope"));
    }
    if let Some(op) = crate::api_workbench::enabled(&ops, &ws)
        .find(|o| !ctx.scope.in_scope_or_unscoped(&op_url(o)))
    {
        return ToolOutcome::err(format!("{} ({}) is out of scope", op.name, op_url(op)));
    }
    let mut log = Vec::new();
    let cancelled = || ctx.cancel.load(std::sync::atomic::Ordering::Relaxed);
    let run =
        crate::api_workbench::run_operations(ctx.shared, &ops, &ws, &|| !cancelled(), &mut |l| {
            log.push(l)
        });
    if cancelled() {
        return ToolOutcome::err(format!(
            "cancelled after {} operation(s); no scan was started",
            run.entries.len()
        ));
    }
    let tests: Vec<String> = run
        .tests
        .iter()
        .map(crate::api_workbench::TestResult::line)
        .collect();
    let (passed, failed) = (run.passed(), run.failed());
    crate::api_workbench::session::install(ctx.shared, &ops, &ws, &run, &mut |l| log.push(l));
    let entries = run.entries;
    if entries.is_empty() {
        return ToolOutcome::err(format!("no operation could be sent: {}", log.join("; ")));
    }
    let name = as_str(args.get("name")).unwrap_or("api scan");
    let sent = entries.len();
    let id = tasks::enqueue(ctx.shared, name, TaskKind::Audit(entries));
    ToolOutcome::ok(
        json!({
            "task_id": id,
            "name": name,
            "operations_sent": sent,
            "tests": {"passed": passed, "failed": failed, "results": tests},
            "log": log,
        })
        .to_string(),
    )
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let args = &call.args;
    Some(match call.name.as_str() {
        "scan_start" => scan_start(ctx, args),
        "api_operations" => api_operations(ctx, args),
        "api_scan_start" => api_scan_start(ctx, args),
        "crawl_start" => crawl_start(ctx, args),
        "discover_content" => discover_content(ctx, args),
        "discover_params" => discover_params(ctx, args),
        "scan_ports" => scan_ports(ctx, args),
        "discover_vhosts" => discover_vhosts(ctx, args),
        "identify_technologies" => identify_technologies(ctx, args),
        "js_recon" => js_recon(ctx, args),
        "fuzz" => fuzz(ctx, args),
        "bypass_forbidden" => bypass_forbidden(ctx, args),
        super::smuggling::NAME => super::smuggling::run(ctx, args),
        "enumerate_subdomains" => enumerate_subdomains(ctx, args),
        "recon" => recon(ctx, args),
        "scan_status" => scan_status(ctx, args),
        "crawl_live_status" => crawl_live_status(ctx, args),
        "scan_pause" => task_control(ctx, args, "pause"),
        "scan_resume" => task_control(ctx, args, "resume"),
        "scan_cancel" => scan_cancel(ctx, args),
        "scan_remove" => task_control(ctx, args, "remove"),
        "scan_rename" => task_rename(ctx, args),
        "proxy_status" => proxy_status(ctx),
        "intercept_set" => intercept_set(ctx, args),
        "intercept_list" => intercept_list(ctx),
        "intercept_release" => intercept_release(ctx, args),
        "project_save" => project_save(ctx, args),
        "project_open" => project_open(ctx, args),
        "burp_project_import" => burp_project_import(ctx, args),
        "burp_project_export" => burp_project_export(ctx, args),
        "decode" | "encode" => decode(ctx, args),
        "tags_expand" => tags_expand(ctx, args),
        "conversion_tags_edit" => conversion_tags_edit(ctx, args),
        "repeater_create" => repeater_create(ctx, args),
        "repeater_send" => repeater_send(ctx, call),
        "repeater_delete" => repeater_delete(ctx, args),
        "request_convert_body" => request_convert_body(ctx, args),
        "scope_add" => scope_add(ctx, args),
        "scope_remove" => scope_remove(ctx, args),
        "session_rules_get" => session_rules_get(ctx),
        "session_rules_set" => session_rules_set(ctx, args),
        "settings_get" => settings_get(ctx),
        "settings_set" => settings_set(ctx, args),
        _ => return None,
    })
}

fn as_u64(value: Option<&Value>) -> Option<u64> {
    value.and_then(Value::as_u64)
}

fn as_str(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str)
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn id_list(value: Option<&Value>) -> Vec<u64> {
    value
        .and_then(Value::as_array)
        .map(|rows| rows.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default()
}

/// Why a scan or crawl may not start at `url` (#1841). The project's Target
/// scope decides where one is set, and the call's `origins` can narrow it. A
/// call that names no origins in a project with no scope is not limited, as
/// when a scan is started in the desktop app.
fn scan_refusal(ctx: &ToolCtx<'_>, url: &str) -> Option<String> {
    let project = ctx.shared.scope.lock();
    let refused = if project.excludes(url) {
        "the project's Target scope excludes it"
    } else if !project.in_scope_or_unscoped(url) {
        "it is not in the project's Target scope"
    } else if ctx.scope.has_includes() && !ctx.scope.in_scope(url) {
        "it is not under the call's origins"
    } else {
        return None;
    };
    Some(format!("{url} is out of scope: {refused}"))
}

/// Queue a scan that keeps to the call's origins after the call has ended,
/// and after the project was saved and opened again (#1885).
fn enqueue(ctx: &ToolCtx<'_>, name: &str, kind: TaskKind) -> u64 {
    let mut settings = tasks::TaskScanSettings::current(ctx.shared);
    settings.config.crawl.within = ctx.origins.to_vec();
    tasks::enqueue_with(ctx.shared, name, kind, settings)
}

fn scan_start(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let name = as_str(args.get("name")).unwrap_or("api scan");
    let history_ids = id_list(args.get("history_ids"));
    let urls = string_list(args.get("urls"));
    let kind = if !history_ids.is_empty() {
        let mut entries = Vec::with_capacity(history_ids.len());
        for id in history_ids {
            let Some(entry) = ctx.shared.history.get(id) else {
                return ToolOutcome::err(format!("history id {id} does not exist"));
            };
            let url = format!("{}{}", crate::net::history_host(&entry), entry.path);
            if let Some(why) = scan_refusal(ctx, &url) {
                return ToolOutcome::err(format!("history id {id}: {why}"));
            }
            entries.push(entry);
        }
        TaskKind::Audit(entries)
    } else if !urls.is_empty() {
        if let Some(why) = urls.iter().find_map(|url| scan_refusal(ctx, url)) {
            return ToolOutcome::err(why);
        }
        TaskKind::CrawlAudit {
            urls,
            audit_only: args
                .get("audit_only")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    } else {
        return ToolOutcome::err("scan_start needs history_ids or urls".into());
    };
    let kind_label = kind.label();
    let id = enqueue(ctx, name, kind);
    ToolOutcome::ok(json!({"task_id": id, "name": name, "kind": kind_label}).to_string())
}

fn crawl_start(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let urls = string_list(args.get("urls"));
    if urls.is_empty() {
        return ToolOutcome::err("crawl_start needs urls".into());
    }
    if let Some(why) = urls.iter().find_map(|url| scan_refusal(ctx, url)) {
        return ToolOutcome::err(why);
    }
    let name = as_str(args.get("name")).unwrap_or("api crawl");
    let id = enqueue(ctx, name, TaskKind::Crawl { urls });
    ToolOutcome::ok(json!({"task_id": id, "name": name, "kind": "crawl"}).to_string())
}

fn discover_content(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::discovery;
    let Some(url) = as_str(args.get("url")) else {
        return ToolOutcome::err("discover_content needs url".into());
    };
    if !ctx.scope.in_scope_or_unscoped(url) {
        return ToolOutcome::err(format!("{url} is out of scope"));
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return ToolOutcome::err(format!("not a URL: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let origin = format!("{scheme}://{authority}");
    let Some((https, host, port, _)) = discovery::parse_origin(&origin) else {
        return ToolOutcome::err(format!("not an origin: {origin}"));
    };
    let mut cfg = discovery::DiscoveryConfig::default();
    let path = path.split(['?', '#']).next().unwrap_or("/");
    cfg.start_dir = path[..=path.rfind('/').unwrap_or(0)].to_string();
    let words = string_list(args.get("words"));
    if words.is_empty() {
        let (files, dirs, _) = discovery::default_words();
        cfg.file_words = files;
        cfg.dir_words = dirs;
    } else {
        cfg.file_words = words.clone();
        cfg.dir_words = words;
    }
    let exts = string_list(args.get("extensions"));
    if !exts.is_empty() {
        cfg.extensions = exts;
    }
    let except = string_list(args.get("extensions_except"));
    if !except.is_empty() {
        cfg.extensions_except = except;
    }
    let flag = |k: &str, d: bool| args.get(k).and_then(Value::as_bool).unwrap_or(d);
    let num = |k: &str, d: u64| as_u64(args.get(k)).unwrap_or(d) as usize;
    let nums = |k: &str| id_list(args.get(k));
    cfg.recurse = flag("recurse", true);
    cfg.head_first = flag("head_first", false);
    cfg.max_depth = num("max_depth", 16).max(1);
    cfg.threads = num("threads", 50).clamp(1, discovery::MAX_THREADS);
    cfg.max_requests = num("max_requests", 0);
    cfg.rate_limit = num("rate_limit", 0).min(u32::MAX as usize) as u32;
    // The whole word list can take hours, and the caller may be gone by then.
    let default_limit = if cfg.max_requests == 0 { 600 } else { 0 };
    cfg.time_limit_secs = num("time_limit_seconds", default_limit) as u64;
    cfg.extract_links = flag("extract_links", true);
    cfg.slash_probe = !flag("one_request_per_word", false);
    cfg.test_observed_names = flag("observed_names", true);
    cfg.learn_names = flag("learn_names", true);
    cfg.test_observed_extensions = flag("observed_extensions", true);
    cfg.match_status = nums("match_status").into_iter().map(|n| n as u16).collect();
    cfg.hide_status = nums("hide_status").into_iter().map(|n| n as u16).collect();
    cfg.hide_lengths = nums("hide_lengths")
        .into_iter()
        .map(|n| n as usize)
        .collect();
    let start_dir = cfg.start_dir.clone();
    // The site map: its names, its extensions and its folders (#2459).
    if cfg.test_observed_names || cfg.test_observed_extensions {
        let obs = discovery::observed_on_site(ctx.shared, &origin, &start_dir);
        if cfg.test_observed_names {
            cfg.file_words.extend(obs.files);
            cfg.dir_words.extend(obs.dirs);
            cfg.known_dirs = obs.folders;
        }
        cfg.observed_extensions = obs.extensions;
    }
    let prog = discovery::start(
        cfg,
        authority.to_string(),
        discovery::sender_for(ctx.shared.clone(), https, host.clone(), port),
        discovery::not_excluded(ctx.shared.clone(), https, host.clone(), port, &start_dir),
    );
    while !prog.done.load(std::sync::atomic::Ordering::SeqCst) {
        if ctx.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            prog.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        std::thread::park_timeout(std::time::Duration::from_millis(50));
    }
    let found = prog.found.lock().clone();
    if flag("add_to_site_map", true) && !found.is_empty() {
        let items = discovery::site_map_items(ctx.shared, https, &host, port, &found);
        ctx.shared.add_crawl_items(items);
    }
    let rows: Vec<Value> = found
        .iter()
        .map(|f| {
            json!({"url": format!("{origin}{}", f.path), "status": f.status,
                "length": f.length, "directory": f.is_dir})
        })
        .collect();
    ToolOutcome::ok(
        json!({
            "results": rows,
            "requests_sent": prog.sent.load(std::sync::atomic::Ordering::SeqCst),
            "requests_failed": prog.failed.load(std::sync::atomic::Ordering::SeqCst),
            "stopped": *prog.error.lock(),
        })
        .to_string(),
    )
}

fn discover_params(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::param_discovery::{self as pd, ParamConfig, ParamLocation, WordList};
    let (origin, base) = if let Some(id) = as_u64(args.get("history_id")) {
        let Some(e) = ctx.shared.history.get(id) else {
            return ToolOutcome::err(format!("history id {id} does not exist"));
        };
        let scheme = if e.https { "https" } else { "http" };
        let default = if e.https { 443 } else { 80 };
        let origin = if e.port == default {
            format!("{scheme}://{}", e.host)
        } else {
            format!("{scheme}://{}:{}", e.host, e.port)
        };
        (origin, e.req_raw.to_vec())
    } else if let Some(url) = as_str(args.get("url")) {
        match pd::request_for_url(url) {
            Some(x) => x,
            None => return ToolOutcome::err(format!("not a URL: {url}")),
        }
    } else {
        return ToolOutcome::err("discover_params needs url or history_id".into());
    };
    let url = format!("{origin}{}", crate::param_issues::request_path(&base));
    if !ctx.scope.in_scope_or_unscoped(&url) {
        return ToolOutcome::err(format!("{url} is out of scope"));
    }
    let location = match as_str(args.get("location")) {
        None => ParamLocation::Query,
        Some(l) => match ParamLocation::parse(l) {
            Some(l) => l,
            None => return ToolOutcome::err(format!("unknown location {l}")),
        },
    };
    let host = crate::discovery::parse_origin(&origin)
        .map(|o| o.1)
        .unwrap_or_default();
    let mut words = string_list(args.get("words"));
    if words.is_empty() {
        let list = match (as_str(args.get("word_list")), as_str(args.get("word_file"))) {
            (Some(_), Some(_)) => {
                return ToolOutcome::err("give word_list or word_file, not both".into());
            }
            (Some(name), None) => WordList::BuiltIn(name.to_string()),
            (None, Some(path)) => WordList::File(path.into()),
            (None, None) => WordList::Default,
        };
        words = match list.words(location) {
            Ok(w) => w,
            Err(e) => return ToolOutcome::err(e.to_string()),
        };
        // What is in a file of the caller's choosing goes to the target, so
        // only lines shaped like names do.
        if matches!(list, WordList::File(_)) {
            words.retain(|w| pd::plausible_name(w));
        }
        // Names already seen on this host first, then the word list.
        words = pd::with_observed(ctx.shared, &host, location, words);
    }
    let num = |k: &str, d: u64| as_u64(args.get(k)).unwrap_or(d) as usize;
    let cfg = ParamConfig {
        location,
        words,
        batch: num("batch", 0),
        threads: num("threads", 8).clamp(1, 64),
        max_requests: num("max_requests", 0),
        cache_buster: args
            .get("cache_buster")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    };
    let record = args
        .get("record_issues")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match pd::run_on(ctx.shared.clone(), &origin, &base, &cfg, ctx.cancel) {
        Ok(done) => {
            let issues = if record {
                crate::param_issues::record(ctx.shared, &host, &base, &done.hits)
            } else {
                0
            };
            ToolOutcome::ok(
                json!({
                    "parameters": done.hits,
                    "requests_sent": done.sent,
                    "requests_failed": done.failed,
                    "stopped": done.stopped,
                    "issues_recorded": issues,
                })
                .to_string(),
            )
        }
        Err(e) => ToolOutcome::err(e.to_string()),
    }
}

fn request_convert_body(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::body_convert::{self as bc, BodyFormat};
    let Some(to) = as_str(args.get("to")).and_then(BodyFormat::parse) else {
        return ToolOutcome::err("request_convert_body needs to: form, json or xml".into());
    };
    let mut tab = None;
    let request = if let Some(raw) = as_str(args.get("request")) {
        raw.to_string()
    } else if let Some(id) = as_u64(args.get("history_id")) {
        let Some(e) = ctx.shared.history.get(id) else {
            return ToolOutcome::err(format!("history id {id} does not exist"));
        };
        match String::from_utf8(e.req_raw.to_vec()) {
            Ok(text) => text,
            Err(_) => return ToolOutcome::err("the request body is binary".into()),
        }
    } else if let Some(id) = as_u64(args.get("id")) {
        let tabs = ctx.shared.repeaters.lock();
        let Some(t) = tabs.iter().find(|t| t.id == id) else {
            return ToolOutcome::err(format!("repeater tab {id} does not exist"));
        };
        if webprobe_support::util::binary_body_of(t.request.as_bytes()).is_some() {
            return ToolOutcome::err("the request body is binary".into());
        }
        tab = Some(id);
        t.request.clone()
    } else {
        return ToolOutcome::err("request_convert_body needs request, history_id or id".into());
    };
    let converted = match bc::convert_request(&request, to) {
        Ok(c) => c,
        Err(e) => return ToolOutcome::err(e.to_string()),
    };
    if let Some(id) = tab
        && let Some(t) = ctx.shared.repeaters.lock().iter_mut().find(|t| t.id == id)
    {
        t.request = converted.clone();
    }
    ToolOutcome::ok(json!({"request": converted, "updated_tab": tab}).to_string())
}

fn scan_ports(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::port_scan::{self as ps, PortScanConfig};
    let Some(target) = as_str(args.get("target")) else {
        return ToolOutcome::err("scan_ports needs target".into());
    };
    let host = ps::host_of(target);
    let mut cfg = PortScanConfig::default();
    if let Some(spec) = as_str(args.get("ports")) {
        match ps::parse_ports(spec) {
            Ok(p) => cfg.ports = p,
            Err(e) => return ToolOutcome::err(e.0),
        }
    }
    // Only ports whose http:// or https:// origin is in scope are tried.
    let h = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    cfg.ports.retain(|p| {
        ["http", "https"]
            .iter()
            .any(|s| ctx.scope.in_scope_or_unscoped(&format!("{s}://{h}:{p}/")))
    });
    if cfg.ports.is_empty() {
        return ToolOutcome::err(format!("{host} is out of scope"));
    }
    if let Some(n) = as_u64(args.get("concurrency")) {
        cfg.concurrency = n.clamp(1, 2048) as usize;
    }
    if let Some(n) = as_u64(args.get("timeout_ms")) {
        cfg.connect_timeout = std::time::Duration::from_millis(n.max(50));
    }
    cfg.identify = args
        .get("identify")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    match ps::run_on(ctx.shared.clone(), target, &cfg, ctx.cancel) {
        Ok(done) => ToolOutcome::ok(
            json!({
                "host": done.host,
                "address": done.addr,
                "open": done.open,
                "ports_tried": done.tried,
                "stopped": done.stopped,
            })
            .to_string(),
        ),
        Err(e) => ToolOutcome::err(e.0),
    }
}

fn discover_vhosts(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::vhost_discovery::{self as vd, VhostConfig};
    let Some(url) = as_str(args.get("url")) else {
        return ToolOutcome::err("discover_vhosts needs url".into());
    };
    if !ctx.scope.in_scope_or_unscoped(url) {
        return ToolOutcome::err(format!("{url} is out of scope"));
    }
    let mut words = string_list(args.get("words"));
    if words.is_empty() {
        words = vd::default_vhost_words()
            .iter()
            .map(|s| s.to_string())
            .collect();
    }
    let cfg = VhostConfig {
        domain: as_str(args.get("domain")).unwrap_or("").to_string(),
        words,
        threads: as_u64(args.get("threads")).unwrap_or(32).clamp(1, 256) as usize,
        max_requests: as_u64(args.get("max_requests")).unwrap_or(0) as usize,
        hide_status: id_list(args.get("hide_status"))
            .into_iter()
            .map(|n| n as u16)
            .collect(),
    };
    match vd::run_on(ctx.shared.clone(), url, cfg, ctx.cancel) {
        Ok(done) => ToolOutcome::ok(
            json!({
                "hosts": done.found,
                "requests_sent": done.sent,
                "requests_failed": done.failed,
                "stopped": done.stopped,
            })
            .to_string(),
        ),
        Err(e) => ToolOutcome::err(e.0),
    }
}

fn identify_technologies(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::tech_detect as td;
    let urls = string_list(args.get("urls"));
    let found = if !urls.is_empty() {
        let mut pages = Vec::new();
        for url in &urls {
            if !ctx.scope.in_scope_or_unscoped(url) {
                return ToolOutcome::err(format!("{url} is out of scope"));
            }
            let Some((origin, req)) = crate::param_discovery::request_for_url(url) else {
                return ToolOutcome::err(format!("not a URL: {url}"));
            };
            let Some((https, host, port, _)) = crate::discovery::parse_origin(&origin) else {
                return ToolOutcome::err(format!("not a URL: {url}"));
            };
            if let Ok(resp) =
                crate::discovery::sender_for(ctx.shared.clone(), https, host, port)(&req)
            {
                pages.push((resp, url.clone()));
            }
        }
        td::detect_all(pages.iter().map(|(r, u)| (r.as_slice(), u.clone())))
    } else if let Some(origin) = as_str(args.get("origin")) {
        let origin = origin.trim_end_matches('/');
        td::from_history(&rows_of(ctx, origin), origin, ctx.cancel)
    } else {
        return ToolOutcome::err("identify_technologies needs origin or urls".into());
    };
    let index = crate::cve_list::installed().ok();
    let found: Vec<Value> = found
        .iter()
        .map(|t| t.with_known(index.as_deref()))
        .collect();
    ToolOutcome::ok(json!({ "technologies": found }).to_string())
}

/// The recorded exchanges with `origin` (`scheme://host[:port]`).
fn rows_of(ctx: &ToolCtx<'_>, origin: &str) -> Vec<HistRow> {
    let history = &ctx.shared.history;
    history.select(Which::All, |e| crate::net::history_host_is(e, origin))
}

fn js_recon(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::js_recon as jr;
    let urls = string_list(args.get("urls"));
    let recon = if !urls.is_empty() {
        let mut c = jr::Collector::default();
        let mut seen = std::collections::BTreeSet::new();
        let mut queue = urls.clone();
        while let Some(url) = queue.pop() {
            if seen.len() >= 200 || !seen.insert(url.clone()) {
                continue;
            }
            if !ctx.scope.in_scope_or_unscoped(&url) {
                if urls.contains(&url) {
                    return ToolOutcome::err(format!("{url} is out of scope"));
                }
                continue;
            }
            let Some((origin, req)) = crate::param_discovery::request_for_url(&url) else {
                continue;
            };
            let Some((https, host, port, _)) = crate::discovery::parse_origin(&origin) else {
                continue;
            };
            let Ok(resp) =
                crate::discovery::sender_for(ctx.shared.clone(), https, host, port)(&req)
            else {
                continue;
            };
            c.add(&resp, &url);
            if urls.contains(&url) {
                queue.extend(jr::script_urls(&resp, &url));
            }
        }
        c.finish()
    } else if let Some(origin) = as_str(args.get("origin")) {
        let origin = origin.trim_end_matches('/');
        jr::from_history(&rows_of(ctx, origin), origin, ctx.cancel)
    } else {
        return ToolOutcome::err("js_recon needs origin or urls".into());
    };
    ToolOutcome::ok(serde_json::to_string(&recon).unwrap_or_default())
}

fn fuzz(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::fuzz::{self as fz, Filters, FuzzConfig};
    let Some(url) = as_str(args.get("url")) else {
        return ToolOutcome::err("fuzz needs url".into());
    };
    if !ctx
        .scope
        .in_scope_or_unscoped(&url.replace(fz::KEYWORD, "x"))
    {
        return ToolOutcome::err(format!("{url} is out of scope"));
    }
    let words = string_list(args.get("words"));
    if words.is_empty() {
        return ToolOutcome::err("fuzz needs words".into());
    }
    let headers = string_list(args.get("headers"));
    let (origin, template) = match fz::template_from(
        url,
        as_str(args.get("method")).unwrap_or("GET"),
        &headers,
        as_str(args.get("data")),
    ) {
        Ok(t) => t,
        Err(e) => return ToolOutcome::err(e.0),
    };
    let ids = |k: &str| id_list(args.get(k));
    let cfg = FuzzConfig {
        words,
        threads: as_u64(args.get("threads")).unwrap_or(40).clamp(1, 512) as usize,
        rate_limit: 0,
        max_requests: as_u64(args.get("max_requests")).unwrap_or(0) as usize,
        auto_calibrate: args
            .get("auto_calibrate")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        filters: Filters {
            match_status: ids("match_status").into_iter().map(|n| n as u16).collect(),
            filter_status: ids("filter_status").into_iter().map(|n| n as u16).collect(),
            filter_size: ids("filter_size").into_iter().map(|n| n as usize).collect(),
            filter_words: ids("filter_words")
                .into_iter()
                .map(|n| n as usize)
                .collect(),
            filter_lines: Vec::new(),
            match_regex: as_str(args.get("match_regex")).map(str::to_string),
            filter_regex: as_str(args.get("filter_regex")).map(str::to_string),
        },
    };
    match fz::run_on(ctx.shared.clone(), &origin, &template, &cfg, ctx.cancel) {
        Ok(done) => ToolOutcome::ok(
            json!({
                "results": done.hits,
                "requests_sent": done.sent,
                "requests_failed": done.failed,
                "calibration": done.calibrated,
                "stopped": done.stopped,
            })
            .to_string(),
        ),
        Err(e) => ToolOutcome::err(e.0),
    }
}

fn bypass_forbidden(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::forbidden_bypass as fb;
    let Some(url) = as_str(args.get("url")) else {
        return ToolOutcome::err("bypass_forbidden needs url".into());
    };
    if !ctx.scope.in_scope_or_unscoped(url) {
        return ToolOutcome::err(format!("{url} is out of scope"));
    }
    let extra: Vec<(String, String)> = string_list(args.get("headers"))
        .iter()
        .filter_map(|h| {
            h.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    let write_methods = args
        .get("write_methods")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match fb::run_on(ctx.shared.clone(), url, &extra, write_methods, ctx.cancel) {
        Ok(done) => ToolOutcome::ok(
            json!({
                "baseline_status": done.baseline_status,
                "bypasses": done.found,
                "requests_sent": done.sent,
            })
            .to_string(),
        ),
        Err(e) => ToolOutcome::err(e.0),
    }
}

fn enumerate_subdomains(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::subdomains::{self as sd, SubdomainConfig};
    let Some(domain) = as_str(args.get("domain")) else {
        return ToolOutcome::err("enumerate_subdomains needs domain".into());
    };
    if !ctx
        .scope
        .in_scope_or_unscoped(&format!("https://{domain}/"))
        && !ctx.scope.in_scope_or_unscoped(&format!("http://{domain}/"))
    {
        return ToolOutcome::err(format!("{domain} is out of scope"));
    }
    let cfg = SubdomainConfig {
        extra: string_list(args.get("words")),
        probe: args.get("probe").and_then(Value::as_bool).unwrap_or(true),
        ..Default::default()
    };
    let (scope, shared) = (&ctx.scope, ctx.shared);
    let in_scope = |u: &str| scope.admits_found(u) && !shared.scope.lock().excludes(u);
    match sd::run_on(shared.clone(), domain, &cfg, &in_scope, ctx.cancel) {
        Ok(done) => ToolOutcome::ok(
            json!({"domain": done.domain, "subdomains": done.found, "sources": done.sources})
                .to_string(),
        ),
        Err(e) => ToolOutcome::err(e.0),
    }
}

fn recon(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::recon::{self as rc, ReconConfig};
    let Some(target) = as_str(args.get("target")) else {
        return ToolOutcome::err("recon needs target".into());
    };
    let probe = if target.contains("://") {
        target.to_string()
    } else {
        format!("https://{target}/")
    };
    if !ctx.scope.in_scope_or_unscoped(&probe)
        && !ctx
            .scope
            .in_scope_or_unscoped(&probe.replacen("https://", "http://", 1))
    {
        return ToolOutcome::err(format!("{target} is out of scope"));
    }
    let d = ReconConfig::default();
    let num = |k: &str, dflt: usize| {
        args.get(k)
            .and_then(Value::as_u64)
            .map_or(dflt, |v| v as usize)
    };
    let cfg = ReconConfig {
        subdomains: args
            .get("subdomains")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        discover: args
            .get("discover")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        max_hosts: num("max_hosts", d.max_hosts).clamp(1, 500),
        discover_max_requests: num("discover_max_requests", d.discover_max_requests),
        ..d
    };
    let (scope, shared) = (&ctx.scope, ctx.shared);
    let in_scope = |u: &str| scope.admits_found(u) && !shared.scope.lock().excludes(u);
    match rc::run_on(shared.clone(), target, &cfg, &in_scope, ctx.cancel) {
        Ok(r) => ToolOutcome::ok(serde_json::to_string(&r).unwrap_or_default()),
        Err(e) => ToolOutcome::err(e.0),
    }
}

fn task_json(task: &webprobe_support::tasks::ScanTask) -> Value {
    json!({
        "id": task.id,
        "name": task.name,
        "kind": task.kind.label(),
        "state": task.state.label(),
        "done": task.done,
        "total": task.total,
        "issues_found": task.issues_found,
        "errors": task.errors,
        "config_name": task.config_name,
        "created": task.created,
        "finished": task.finished,
    })
}

fn scan_status(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let tasks = ctx.shared.tasks.lock();
    if let Some(id) = as_u64(args.get("id")) {
        match tasks.iter().find(|task| task.id == id) {
            Some(task) => ToolOutcome::ok(task_json(task).to_string()),
            None => ToolOutcome::err(format!("task {id} does not exist")),
        }
    } else {
        let rows: Vec<Value> = tasks.iter().map(task_json).collect();
        let calls = super::calls::running(ctx.shared, "scan_status");
        ToolOutcome::ok(json!({"total": rows.len(), "tasks": rows, "calls": calls}).to_string())
    }
}

/// The crawl browser's live state (#1665).
fn crawl_live_status(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let with_frame = args.get("frame").and_then(Value::as_bool).unwrap_or(false);
    if with_frame {
        crate::crawl_live::watch(ctx.shared.as_ref());
    }
    let snap = crate::crawl_live::snapshot(ctx.shared.as_ref());
    let mut out = json!({
        "running": snap.running,
        "engine": snap.engine,
        "url": snap.url,
        "title": snap.title,
        "action": snap.action,
        "pages": snap.pages,
        "queued": snap.queued,
        "requests": snap.requests,
        "elapsed_secs": snap.elapsed_secs,
        "page_age_secs": snap.page_age_secs,
        "frame_seq": snap.frame_seq,
        "has_frame": snap.frame.is_some(),
    });
    if with_frame && let Some(frame) = &snap.frame {
        out["frame_mime"] = json!("image/jpeg");
        out["frame_base64"] = json!(webprobe_support::util::b64_encode(frame));
    }
    ToolOutcome::ok(out.to_string())
}

/// Cancel a task by `id` or a running catalog call by `call`.
fn scan_cancel(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(call) = as_u64(args.get("call")) else {
        return task_control(ctx, args, "cancel");
    };
    match super::calls::cancel(ctx.shared, call) {
        Some(tool) => {
            ToolOutcome::ok(json!({"call": call, "tool": tool, "action": "cancel"}).to_string())
        }
        None => ToolOutcome::err(format!("no call {call} is running")),
    }
}

fn task_control(ctx: &mut ToolCtx<'_>, args: &Value, action: &str) -> ToolOutcome {
    let Some(id) = as_u64(args.get("id")) else {
        return ToolOutcome::err(format!("scan_{action} needs an integer id"));
    };
    if !ctx.shared.tasks.lock().iter().any(|task| task.id == id) {
        return ToolOutcome::err(format!("task {id} does not exist"));
    }
    match action {
        "pause" => tasks::pause(ctx.shared.as_ref(), id),
        "resume" => tasks::resume(ctx.shared.as_ref(), id),
        "cancel" => tasks::cancel(ctx.shared.as_ref(), id),
        "remove" => tasks::remove(ctx.shared.as_ref(), id),
        _ => unreachable!(),
    }
    let state = ctx
        .shared
        .tasks
        .lock()
        .iter()
        .find(|task| task.id == id)
        .map(|task| task.state.label().to_string())
        .unwrap_or_else(|| "removed".into());
    ToolOutcome::ok(json!({"id": id, "action": action, "state": state}).to_string())
}

fn task_rename(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(id) = as_u64(args.get("id")) else {
        return ToolOutcome::err("scan_rename needs an integer id".into());
    };
    let Some(name) = as_str(args.get("name")) else {
        return ToolOutcome::err("scan_rename needs a name".into());
    };
    if !tasks::rename(ctx.shared.as_ref(), id, name) {
        return ToolOutcome::err(format!("task {id} does not exist, or the name is blank"));
    }
    ToolOutcome::ok(json!({"id": id, "name": name.trim()}).to_string())
}

fn proxy_status(ctx: &mut ToolCtx<'_>) -> ToolOutcome {
    ToolOutcome::ok(
        json!({
            "running": ctx.shared.listen.running.load(Ordering::SeqCst),
            "port": ctx.shared.listen.proxy_port.load(Ordering::SeqCst),
            "intercept": ctx.shared.intercept.on.load(Ordering::SeqCst),
            "queued": ctx.shared.intercept.queue.lock().len(),
        })
        .to_string(),
    )
}

fn intercept_set(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(on) = args.get("on").and_then(Value::as_bool) else {
        return ToolOutcome::err("intercept_set needs a boolean on".into());
    };
    let queued = crate::net::set_intercept(ctx.shared.as_ref(), on);
    ToolOutcome::ok(json!({"on": on, "queued": queued}).to_string())
}

fn intercept_list(ctx: &mut ToolCtx<'_>) -> ToolOutcome {
    let queue = ctx.shared.intercept.queue.lock();
    let rows: Vec<Value> = queue
        .iter()
        .map(|item| {
            let kind = match item.kind {
                InterceptKind::Request { .. } => "request",
                InterceptKind::Response { .. } => "response",
                InterceptKind::WebSocket { .. } => "websocket",
            };
            // A held response names its request; a request's own bytes do.
            let (method, url) = match item.kind {
                InterceptKind::Request { https } => {
                    let parts = webprobe_support::util::parse_http(&item.bytes);
                    let service =
                        webprobe_support::ext::HttpService::new(&item.host, item.port, https);
                    let path = crate::net::path_of(&parts);
                    (parts.method.clone(), service.origin() + &path)
                }
                _ => (item.method.clone(), item.url.clone()),
            };
            json!({
                "id": item.id,
                "host": item.host,
                "port": item.port,
                "kind": kind,
                "method": method,
                "url": url,
                "ts": item.ts,
                "bytes": item.bytes.len(),
            })
        })
        .collect();
    ToolOutcome::ok(json!({"total": rows.len(), "items": rows}).to_string())
}

fn intercept_release(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let drop = args.get("drop").and_then(Value::as_bool).unwrap_or(false);
    let edited = as_str(args.get("edited")).map(str::to_string);
    match as_u64(args.get("id")) {
        Some(id) => {
            let hold_response = args.get("hold_response").and_then(Value::as_bool);
            if hold_response == Some(true)
                && !crate::net::hold_response_to(ctx.shared.as_ref(), id, true)
            {
                return ToolOutcome::err(format!("intercept item {id} is not a held request"));
            }
            let released = crate::net::intercept_release(ctx.shared.as_ref(), id, drop, edited);
            if released {
                ToolOutcome::ok(json!({"id": id, "released": 1, "dropped": drop}).to_string())
            } else {
                ToolOutcome::err(format!("intercept item {id} is not held"))
            }
        }
        None => {
            let released = crate::net::intercept_release_all(ctx.shared.as_ref(), drop);
            ToolOutcome::ok(json!({"released": released, "dropped": drop}).to_string())
        }
    }
}

fn project_save(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(path) = as_str(args.get("path")) else {
        return ToolOutcome::err("project_save needs a path".into());
    };
    use crate::project::recovery_log;
    let shared: &crate::net::Shared = ctx.shared;
    let file = std::path::Path::new(path);
    let id = crate::ext_calls::project_id(shared);
    // A project another WebProbe has open is not saved over: say so before
    // the recovery log is told that a save begins.
    if let Err(e) = crate::project::hold::check_save(file) {
        return ToolOutcome::err(format!("project_save: {e}"));
    }
    let mark = recovery_log::mark(shared, file);
    // The id tells a load which recovery log is this project's.
    let data = crate::project::ProjectData {
        project_id: id.clone(),
        ..crate::project::capture_engine(shared)
    };
    if let Some(mark) = &mark {
        mark.written().wait();
    }
    match crate::project::save(file, &data) {
        Ok(()) => {
            match mark {
                Some(mark) => mark.saved(),
                None => recovery_log::saved_unlogged(shared, file, &id),
            }
            ToolOutcome::ok(json!({"saved": path}).to_string())
        }
        Err(e) => ToolOutcome::err(format!("project_save: {e}")),
    }
}

fn project_open(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(path) = as_str(args.get("path")) else {
        return ToolOutcome::err("project_open needs a path".into());
    };
    match crate::project::open(std::path::Path::new(path)) {
        Ok(data) => {
            // #1482: the outgoing project's scans report nothing into this
            // one, as in the desktop app.
            if !crate::tasks::fence_for_project_switch(
                ctx.shared.as_ref(),
                std::time::Duration::from_secs(3),
            ) {
                ctx.shared
                    .log("Project switch: a scan was still stopping when the project was replaced");
            }
            crate::ext_host::with_host(ctx.shared.as_ref(), |h| h.project_opened());
            // The desktop app's session stays the project its log is for.
            if crate::project::recovery_log::project(ctx.shared.as_ref()).is_none() {
                crate::ext_calls::open_project_identity(
                    ctx.shared.as_ref(),
                    path,
                    Some(&data.project_id),
                );
            }
            let _ = crate::project::apply_engine_settings(ctx.shared.as_ref(), &data);
            crate::project::apply_engine_content(ctx.shared.as_ref(), &data);
            super::calls::forget_graphs(ctx.shared);
            let mut opened = json!({
                "opened": path,
                "history": ctx.shared.history.len(),
                "issues": ctx.shared.issues.lock().len(),
                "repeaters": data.repeaters.len(),
                "organizer": data.organizer.len(),
            });
            if crate::project::hold::is_refused(std::path::Path::new(path)) {
                opened["note"] = "Another WebProbe has this project open: project_save to this path is refused. Save to another path.".into();
            }
            ToolOutcome::ok(opened.to_string())
        }
        Err(e) => ToolOutcome::err(format!("project_open: {e}")),
    }
}

fn burp_project_import(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(path) = as_str(args.get("path")) else {
        return ToolOutcome::err("burp_project_import needs a path".into());
    };
    let into_new = match as_str(args.get("into")) {
        None | Some("current") => false,
        Some("new") => true,
        Some(_) => return ToolOutcome::err("burp_project_import: into is new or current".into()),
    };
    let (imported, mut summary) =
        match crate::burp_project::import_burp_project(std::path::Path::new(path)) {
            Ok(read) => read,
            Err(e) => return ToolOutcome::err(format!("burp_project_import: {e}")),
        };
    // As for project_open: the outgoing lists' scans report nothing into
    // the ones that replace them.
    if !crate::tasks::fence_for_project_switch(
        ctx.shared.as_ref(),
        std::time::Duration::from_secs(3),
    ) {
        ctx.shared
            .log("Burp import: a scan was still stopping when the session was replaced");
    }
    if into_new {
        crate::burp_project::replace_session(ctx.shared.as_ref(), &imported);
    } else {
        crate::burp_project::add_to_session(ctx.shared.as_ref(), imported, &mut summary);
    }
    ctx.shared.wake();
    ToolOutcome::ok(
        json!({"imported": path, "summary": summary, "lines": summary.lines()}).to_string(),
    )
}

fn burp_project_export(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(out) = as_str(args.get("out")) else {
        return ToolOutcome::err("burp_project_export needs out".into());
    };
    let base = as_str(args.get("base")).map(std::path::Path::new);
    match crate::burp_project::export_session(ctx.shared.as_ref(), base, std::path::Path::new(out))
    {
        Ok(report) => {
            ToolOutcome::ok(json!({"report": report, "lines": report.lines()}).to_string())
        }
        Err(e) => ToolOutcome::err(format!("burp_project_export: {e}")),
    }
}

fn decode(_ct: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(spec) = as_str(args.get("ops")) else {
        return ToolOutcome::err("decode needs ops".into());
    };
    let Some(input) = as_str(args.get("input")) else {
        return ToolOutcome::err("decode needs input".into());
    };
    let mut ops = Vec::new();
    for name in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match webprobe_codec::decoder_ops::parse_op(name) {
            Some(op) => ops.push(op),
            None => return ToolOutcome::err(format!("unknown operation '{name}'")),
        }
    }
    if ops.is_empty() {
        return ToolOutcome::err("decode needs at least one operation".into());
    }
    match webprobe_codec::decoder_ops::pipeline(input, &ops) {
        Ok(result) => ToolOutcome::ok(json!({"result": result}).to_string()),
        Err(e) => ToolOutcome::err(e),
    }
}

fn conversion_tags_edit(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::conversion_tags::{self as tags, CustomTag};
    let mut settings = crate::tool_settings::get(ctx.shared);
    let name = as_str(args.get("name")).unwrap_or_default().trim();
    let at = settings
        .custom_tags
        .iter()
        .position(|t| t.name.eq_ignore_ascii_case(name));
    match as_str(args.get("action")) {
        Some("list") => {
            let library = tags::library(ctx.shared);
            let own: Vec<Value> = settings
                .custom_tags
                .iter()
                .map(|t| {
                    let mut row = serde_json::to_value(t).unwrap_or_default();
                    row["use"] = tags::wrap_custom(t, "text").into();
                    if let Some(problem) = library.problem(&t.name) {
                        row["cannot_be_used"] = problem.into();
                    }
                    row
                })
                .collect();
            let built_in: Vec<Value> = tags::built_in()
                .map(|(name, example, about)| {
                    json!({"use": tags::wrap_named(name, example, "text"), "gives": about})
                })
                .collect();
            ToolOutcome::ok(json!({"tags": own, "tags_with_arguments": built_in}).to_string())
        }
        Some("set") => {
            let tag = CustomTag {
                name: name.to_string(),
                params: string_list(args.get("params")),
                body: as_str(args.get("body")).unwrap_or_default().to_string(),
                note: as_str(args.get("note")).unwrap_or_default().to_string(),
            };
            let mut all = settings.custom_tags.clone();
            match at {
                Some(i) => all[i] = tag,
                None => all.push(tag),
            }
            // Nothing is saved that cannot be used.
            if let Some(problem) = tags::Library::new(&all).problem(name) {
                return ToolOutcome::err(format!("<@{name}> cannot be defined: {problem}"));
            }
            if name.is_empty() {
                return ToolOutcome::err("conversion_tags_edit set needs a name".into());
            }
            settings.custom_tags = all;
            crate::tool_settings::set(ctx.shared, settings);
            ToolOutcome::ok(json!({"defined": name}).to_string())
        }
        Some("remove") => match at {
            Some(i) => {
                settings.custom_tags.remove(i);
                crate::tool_settings::set(ctx.shared, settings);
                ToolOutcome::ok(json!({"removed": name}).to_string())
            }
            None => ToolOutcome::err(format!("no tag is named {name}")),
        },
        _ => ToolOutcome::err("action is list, set or remove".into()),
    }
}

fn tags_expand(ctx: &ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(text) = as_str(args.get("text")) else {
        return ToolOutcome::err("tags_expand needs text".into());
    };
    let library = crate::conversion_tags::library(ctx.shared);
    match crate::conversion_tags::expand_with(text.as_bytes(), &library) {
        Ok(out) => ToolOutcome::ok(
            match std::str::from_utf8(&out) {
                Ok(result) => json!({"result": result}),
                // A decode can give bytes that are not text.
                Err(_) => json!({"result_base64": webprobe_support::util::b64_encode(&out)}),
            }
            .to_string(),
        ),
        Err(e) => ToolOutcome::err(e.to_string()),
    }
}

fn repeater_create(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(host) = as_str(args.get("host")) else {
        return ToolOutcome::err("repeater_create needs a host".into());
    };
    let Some(port) = as_u64(args.get("port")).and_then(|p| u16::try_from(p).ok()) else {
        return ToolOutcome::err("repeater_create needs a port 1-65535".into());
    };
    let Some(request) = as_str(args.get("request")) else {
        return ToolOutcome::err("repeater_create needs a request".into());
    };
    let name = as_str(args.get("name"))
        .map(str::to_string)
        .unwrap_or_else(|| format!("{host}:{port}"));
    let id = ctx.shared.rep.new_tab_id();
    let mut tab = RepTab {
        id,
        name: name.clone(),
        host: host.to_string(),
        port,
        https: args.get("https").and_then(Value::as_bool).unwrap_or(false),
        request: request.to_string(),
        response: None,
        result_line: String::new(),
        history: Vec::new(),
        hist_pos: 0,
        response_sources: Vec::new(),
        ws: None,
    };
    let answer = made_tabs::answer_in_history(ctx.shared, &tab);
    let answered_by = answer.as_ref().map(|(item, _)| *item);
    if let Some((item, response)) = answer {
        tab.response = Some(response);
        tab.result_line = made_tabs::answered_by(item);
    }
    ctx.shared.repeaters.lock().push(tab);
    ToolOutcome::ok(
        json!({"id": id, "name": name, "response_from_history": answered_by}).to_string(),
    )
}

fn repeater_send(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> ToolOutcome {
    let args = &call.args;
    let (tab_id, https, host, port, request) = match as_u64(args.get("id")) {
        Some(id) => {
            let tabs = ctx.shared.repeaters.lock();
            let Some(tab) = tabs.iter().find(|tab| tab.id == id) else {
                return ToolOutcome::err(format!("repeater tab {id} does not exist"));
            };
            (
                Some(id),
                args.get("https")
                    .and_then(Value::as_bool)
                    .unwrap_or(tab.https),
                as_str(args.get("host"))
                    .map(str::to_string)
                    .unwrap_or_else(|| tab.host.clone()),
                as_u64(args.get("port"))
                    .and_then(|p| u16::try_from(p).ok())
                    .unwrap_or(tab.port),
                as_str(args.get("request"))
                    .map(str::to_string)
                    .unwrap_or_else(|| tab.request.clone()),
            )
        }
        None => {
            let Some(host) = as_str(args.get("host")).map(str::to_string) else {
                return ToolOutcome::err("repeater_send needs a tab id or a host".into());
            };
            let Some(port) = as_u64(args.get("port")).and_then(|p| u16::try_from(p).ok()) else {
                return ToolOutcome::err("repeater_send needs a port 1-65535".into());
            };
            let Some(request) = as_str(args.get("request")).map(str::to_string) else {
                return ToolOutcome::err("repeater_send needs a request".into());
            };
            (
                None,
                args.get("https").and_then(Value::as_bool).unwrap_or(false),
                host,
                port,
                request,
            )
        }
    };
    // Conversion tags, when Repeater's switch is on. The tab keeps them;
    // what goes out and is recorded is the expanded request.
    let expanded = if crate::conversion_tags::switched_on(
        ctx.shared,
        crate::conversion_tags::TagTool::Repeater,
    ) {
        // Plain text gets its CRLF line endings first, as send_one would.
        let wire = if request.contains("\r\n\r\n") {
            request.clone().into_bytes()
        } else {
            crate::agent::tools::send::normalize_request(&request)
        };
        match crate::conversion_tags::traffic::prepare_tab(ctx.shared, tab_id, &wire, true) {
            Ok(expanded) => expanded,
            Err(e) => return ToolOutcome::err(e.to_string()),
        }
    } else {
        None
    };
    let send_args = json!({
        "https": https,
        "host": host,
        "port": port,
        "request_b64": webprobe_support::util::b64_encode(
            expanded.as_deref().unwrap_or(request.as_bytes()),
        ),
    });
    let send_ctx = super::tools::send_context(ctx);
    let outcome = super::tools::from_wp(
        crate::agent::tools::send::send_one(ctx.shared.as_ref(), &send_ctx, &send_args, &call.id),
        true,
    );
    if expanded.is_some() {
        crate::conversion_tags::mark_history(ctx.shared, &outcome.history);
    }
    // The tab shows the request with its own answer. One that was refused
    // changes nothing.
    if let Some(id) = tab_id
        && let Some(sent) = outcome.history.first()
    {
        let entry = ctx.shared.history.get(*sent);
        let mut tabs = ctx.shared.repeaters.lock();
        if let Some(tab) = tabs.iter_mut().find(|tab| tab.id == id) {
            (tab.https, tab.host, tab.port) = (https, host, port);
            tab.request = request;
            tab.response = entry.and_then(|e| e.resp_raw.as_ref().map(|r| r.to_vec().into()));
            tab.result_line = format!("history #{sent}");
        }
    }
    ToolOutcome {
        content: json!({
            "ok": !outcome.is_error,
            "history_id": outcome.history.first(),
            "sends": outcome.sends,
            "detail": outcome.content,
            "conversion_tags_expanded": expanded.is_some(),
        })
        .to_string(),
        ..outcome
    }
}

fn repeater_delete(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(id) = as_u64(args.get("id")) else {
        return ToolOutcome::err("repeater_delete needs an id".into());
    };
    let mut tabs = ctx.shared.repeaters.lock();
    let before = tabs.len();
    tabs.retain(|tab| tab.id != id);
    if tabs.len() == before {
        ToolOutcome::err(format!("repeater tab {id} does not exist"))
    } else {
        ToolOutcome::ok(json!({"deleted": id}).to_string())
    }
}

fn scope_add(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(pattern) = as_str(args.get("pattern")) else {
        return ToolOutcome::err("scope_add needs a pattern".into());
    };
    let rule = ScopeRule {
        enabled: args.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        include: args.get("include").and_then(Value::as_bool).unwrap_or(true),
        pattern: pattern.to_string(),
        is_regex: args.get("regex").and_then(Value::as_bool).unwrap_or(false),
    };
    let mut scope = ctx.shared.scope.lock();
    scope.push(rule);
    let note = if scope.advanced_mode() {
        Some("advanced scope control is on, so simple rules do not count: use scope_add_urls")
    } else if names_other_port(pattern) {
        Some(
            "a simple rule does not let the sending tools reach a port other than 80 and 443: use scope_add_urls for this URL",
        )
    } else {
        None
    };
    let mut out = json!({"added": pattern});
    if let Some(note) = note {
        out["note"] = note.into();
    }
    ToolOutcome::ok(out.to_string())
}

/// A URL with a port that is not its scheme's own.
fn names_other_port(url: &str) -> bool {
    crate::net::AdvancedScopeRule::from_url(url, true)
        .is_some_and(|rule| rule.port != "^80$" && rule.port != "^443$")
}

fn scope_remove(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    let Some(pattern) = as_str(args.get("pattern")) else {
        return ToolOutcome::err("scope_remove needs a pattern".into());
    };
    let mut scope = ctx.shared.scope.lock();
    let before = scope.len();
    scope.retain(|rule| rule.pattern != pattern);
    let removed = before - scope.len();
    ToolOutcome::ok(json!({"removed": removed, "pattern": pattern}).to_string())
}

/// The rules as a settings file has them; signing secrets are not in it.
fn session_rules_get(ctx: &mut ToolCtx<'_>) -> ToolOutcome {
    let rules = ctx.shared.session.rules.lock().clone();
    let mut options = json!({});
    let left_out = crate::burp_config::session_rules::add_session_rules(&mut options, &[], &rules);
    let listed = options
        .pointer("/sessions/session_handling_rules/rules")
        .cloned()
        .unwrap_or_else(|| json!([]));
    ToolOutcome::ok(json!({"rules": listed, "notes": left_out}).to_string())
}

fn session_rules_set(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    use crate::burp_config::session_rules::{put_session_rules, read_session_rules};
    let remove: Vec<&str> = (args.get("remove").and_then(Value::as_array))
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let rules = args.get("rules").cloned().unwrap_or_else(|| json!([]));
    let Some(given) = rules.as_array().map(Vec::len) else {
        return ToolOutcome::err("session_rules_set: rules is a list of rule objects".into());
    };
    // Read first: nothing is removed for a call whose rules cannot be read.
    let file = json!({"sessions": {"session_handling_rules": {"rules": rules}}});
    let mut notes = Vec::new();
    let (read, count) =
        read_session_rules(&file, ctx.shared.as_ref(), &mut notes).unwrap_or_default();
    if given > 0 && count == 0 {
        return ToolOutcome::err(format!(
            "session_rules_set: none of the rules could be read, nothing was changed: {}",
            notes.join("; ")
        ));
    }
    // A token request leaves by itself: it is held to the call's hosts, as
    // the sending tools are.
    let elsewhere = read.iter().find(|rule| {
        let source = rule.auth.as_ref().and_then(|a| a.method.token_source());
        !ctx.origins.is_empty() && source.is_some_and(|s| !ctx.scope.in_scope(s.url()))
    });
    if let Some(rule) = elsewhere {
        return ToolOutcome::err(format!(
            "session_rules_set: the token URL of {:?} is not one of the hosts this call may reach; nothing was changed",
            rule.name
        ));
    }
    let (removed, in_force) = {
        let mut live = ctx.shared.session.rules.lock();
        // A rule that is both removed and given is replaced, and keeps
        // what a replaced rule keeps.
        let replaced: Vec<&str> = read.iter().map(|r| r.name.as_str()).collect();
        let before = live.len();
        live.retain(|rule| {
            !remove.contains(&rule.name.as_str()) || replaced.contains(&rule.name.as_str())
        });
        let removed = before - live.len();
        put_session_rules(&mut live, read, &mut notes);
        (removed, live.len())
    };
    ctx.shared.wake();
    ToolOutcome::ok(
        json!({
            "rules_read": count,
            "removed": removed,
            "rules_in_force": in_force,
            "notes": notes,
        })
        .to_string(),
    )
}

fn settings_get(ctx: &mut ToolCtx<'_>) -> ToolOutcome {
    let tools = crate::tool_settings::get(ctx.shared.as_ref());
    ToolOutcome::ok(
        json!({
            "repeater_expand_tags": tools.repeater_expand_tags,
            "intruder_expand_tags": tools.intruder_expand_tags,
            "match_replace_expand_tags": tools.match_replace_expand_tags,
            "session_rules_expand_tags": tools.session_rules_expand_tags,
            "speed": ctx.shared.scan_cfg.speed.load(Ordering::SeqCst),
            "accuracy": ctx.shared.scan_cfg.accuracy.load(Ordering::SeqCst),
            "extra_checks": ctx.shared.scan_cfg.extra_checks.load(Ordering::SeqCst),
            "concurrency": ctx.shared.scan_cfg.concurrency(),
            "discover_content": crate::scan_config::shared_config(ctx.shared).lock().crawl.discover_content,
            "discover_params": crate::scan_config::shared_config(ctx.shared).lock().crawl.discover_params,
            "extended_crawl": crate::scan_config::shared_config(ctx.shared).lock().crawl.extended_links,
            "api_definitions": crate::scan_config::shared_config(ctx.shared).lock().crawl.api_definitions,
            "keep_alive": crate::scan_config::keep_alive(ctx.shared),
            "reuse_connections": crate::scan_config::shared_config(ctx.shared).lock().reuse_connections,
            "scanner_history": crate::net::incoming_request_edits(ctx.shared).tool_requests_in_history,
            "parallel_timing": crate::scan_config::shared_config(ctx.shared).lock().parallel_timing,
            "desync_checks": crate::scan_config::shared_config(ctx.shared).lock().desync_checks,
            "write_methods": crate::scan_config::shared_config(ctx.shared).lock().write_methods,
            "disabled_checks": crate::scan_config::shared_config(ctx.shared).lock().disabled_checks.iter().cloned().collect::<Vec<_>>(),
            "proxy_port": ctx.shared.listen.proxy_port.load(Ordering::SeqCst),
            "proxy_running": ctx.shared.listen.running.load(Ordering::SeqCst),
            "intercept": ctx.shared.intercept.on.load(Ordering::SeqCst),
        })
        .to_string(),
    )
}

fn settings_set(ctx: &mut ToolCtx<'_>, args: &Value) -> ToolOutcome {
    if let Some(speed) = as_u64(args.get("speed")) {
        ctx.shared
            .scan_cfg
            .speed
            .store(speed.min(2) as u8, Ordering::SeqCst);
    }
    if let Some(accuracy) = as_u64(args.get("accuracy")) {
        ctx.shared
            .scan_cfg
            .accuracy
            .store(accuracy.min(2) as u8, Ordering::SeqCst);
    }
    {
        let mut tools = crate::tool_settings::get(ctx.shared.as_ref());
        let switch = |key: &str| args.get(key).and_then(Value::as_bool);
        let before = tools.clone();
        for (key, slot) in [
            ("repeater_expand_tags", &mut tools.repeater_expand_tags),
            ("intruder_expand_tags", &mut tools.intruder_expand_tags),
            (
                "match_replace_expand_tags",
                &mut tools.match_replace_expand_tags,
            ),
            (
                "session_rules_expand_tags",
                &mut tools.session_rules_expand_tags,
            ),
        ] {
            *slot = switch(key).unwrap_or(*slot);
        }
        if tools != before {
            crate::tool_settings::set(ctx.shared.as_ref(), tools);
        }
    }
    if let Some(on) = args.get("scanner_history").and_then(Value::as_bool) {
        let mut edits = crate::net::incoming_request_edits(ctx.shared);
        edits.tool_requests_in_history = on;
        crate::net::set_incoming_request_edits(ctx.shared, edits);
    }
    if let Some(on) = args.get("discover_content").and_then(Value::as_bool) {
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .crawl
            .discover_content = on;
    }
    if let Some(on) = args.get("discover_params").and_then(Value::as_bool) {
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .crawl
            .discover_params = on;
    }
    if let Some(on) = args.get("extended_crawl").and_then(Value::as_bool) {
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .crawl
            .extended_links = on;
    }
    if let Some(on) = args.get("api_definitions").and_then(Value::as_bool) {
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .crawl
            .api_definitions = on;
    }
    if let Some(list) = args.get("disabled_checks").and_then(Value::as_array) {
        let known = crate::scan::check_catalogue();
        let mut ids = std::collections::BTreeSet::new();
        for name in list.iter().filter_map(Value::as_str) {
            let Some(id) = known
                .iter()
                .map(|(id, _, _)| *id)
                .find(|id| *id == name || id.split_once('.').is_some_and(|(_, bare)| bare == name))
            else {
                return ToolOutcome::err(format!("unknown check {name:?}"));
            };
            ids.insert(id.to_string());
        }
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .disabled_checks = ids;
    }
    if let Some(on) = args.get("parallel_timing").and_then(Value::as_bool) {
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .parallel_timing = on;
    }
    if let Some(on) = args.get("desync_checks").and_then(Value::as_bool) {
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .desync_checks = on;
    }
    if let Some(on) = args.get("write_methods").and_then(Value::as_bool) {
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .write_methods = on;
    }
    if let Some(on) = args.get("reuse_connections").and_then(Value::as_bool) {
        crate::scan_config::shared_config(ctx.shared)
            .lock()
            .reuse_connections = on;
    }
    if let Some(on) = args.get("keep_alive").and_then(Value::as_bool) {
        crate::scan_config::set_keep_alive(ctx.shared, on);
    }
    if let Some(extra) = args.get("extra_checks").and_then(Value::as_bool) {
        ctx.shared
            .scan_cfg
            .extra_checks
            .store(extra, Ordering::SeqCst);
    }
    if let Some(concurrency) = as_u64(args.get("concurrency")) {
        ctx.shared
            .scan_cfg
            .concurrency
            .store(concurrency.max(1) as usize, Ordering::SeqCst);
    }
    settings_get(ctx)
}
