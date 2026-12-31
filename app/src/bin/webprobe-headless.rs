//! WebProbe without a window: the same engine as the desktop app, driven
//! from the command line.
//!
//!     webprobe-headless proxy [--port N] [--project FILE] [--burp-project FILE] [--export-burp OUT] [--seconds N]
//!                             [--bambda-filter FILE] [--bambda-column FILE]
//!                             [--bambda-check FILE]
//!         --bambda-check (proxy and scan) runs a Bambda passive scan check:
//!         Java that returns an AuditResult for one exchange. What it raises
//!         is reported as "Bambda generated issue".
//!         Run the intercepting proxy (with the live passive scan) and print
//!         one line per exchange. With --project, the history and issues are
//!         saved to FILE when it stops (after N seconds, or on Ctrl+C /
//!         end of standard input). --bambda-filter keeps only the exchanges
//!         a Bambda VIEW_FILTER script returns true for; --bambda-column
//!         appends the value of a CUSTOM_COLUMN script as a last field
//!         (R-16). A script that fails to compile or throws prints its
//!         error to stderr and the run continues unfiltered.
//!
//!         --project FILE (proxy and scan): when FILE exists it is opened
//!         first, as Burp's --project-file does. Its settings apply (scope,
//!         match and replace, session rules, upstream proxies, scanner
//!         settings) and the run adds to its history, issues, Repeater
//!         tabs and Organizer; what only the desktop app keeps there
//!         (WebSocket tabs, tab groups) is saved back untouched. `--scan-concurrency`, `--speed` and `--config-file`
//!         apply to this run and are not written back into the project,
//!         and neither is a client certificate used for the run.
//!         While another WebProbe has FILE open, a command that saves to it
//!         (proxy, scan, collection run, authz) stops at the start with
//!         status 1. One that only reads a project goes on: fast --project,
//!         scan --baseline, and api --project, where the project_save tool
//!         is refused.
//!
//!         --client-cert HOST=CERT.pem[,KEY.pem] or HOST=FILE.p12[,PASSWORD]
//!         (proxy and scan, repeatable): the client TLS certificate for hosts
//!         matching HOST (a name or *.example.com). Without KEY the key is
//!         read from CERT. A .p12 or .pfx file needs its password, which may
//!         be blank.
//!
//!         --scope-urls FILE, --scope-exclude-urls FILE (proxy and scan,
//!         repeatable): add a rule to Target > Scope's "Include in scope" or
//!         "Exclude from scope" table for each URL in FILE, one per line
//!         (blank lines and # comments skipped), as the Scope tab's Load
//!         does (#953). Advanced scope control is then on for the run.
//!
//!         --scanner-history on|off (proxy and scan): whether the requests
//!         the Scanner and its crawl send are also listed in HTTP history,
//!         each with its source ("scanner" or "crawler"). Without the
//!         option the opened project's setting applies; it is on in a new
//!         project. The setting in force is saved with --project. In proxy
//!         mode only proxied exchanges are printed either way.
//!
//!         --export-ca DIR (proxy and scan): write the CA certificate as
//!         webprobe-ca.pem and webprobe-ca.der into DIR before the run, as
//!         Discover and Proxy settings do (#1038).
//!
//!         --authz-live (proxy): replay each proxied request in scope as every
//!         identity and with no credential as it arrives, and print one
//!         "authz:" line with the verdicts to stderr (see authz below). The
//!         identities are those of the project or of --identities FILE.json;
//!         --live-filter EXPRESSION says which requests it takes (without:
//!         all but scripts, style sheets, fonts and pictures), --refused-if
//!         what a refusal looks like. Both are saved with --project, as the
//!         results are. Only GET, HEAD and OPTIONS are replayed unless
//!         --include-state-changing is given. At the end the run waits up to
//!         30 seconds for the requests that are left.
//!
//!     webprobe-headless decode OP[,OP...] [--input TEXT | --file PATH]
//!         The Decoder without a window: run the named operations in order
//!         over the input (standard input when neither --input nor --file is
//!         given) and print the result. The input is used exactly as given,
//!         so `echo text | ... decode sha256` hashes "text\n". OP is
//!         `url-encode`, `url-decode`, `html-encode`, `html-decode`,
//!         `base64-encode`, `base64-decode`, `ascii-hex-encode`,
//!         `ascii-hex-decode`, `hex-encode`, `hex-decode`, `octal-encode`,
//!         `octal-decode`, `binary-encode`, `binary-decode`, `gzip-encode`,
//!         `gzip-decode`, `rot13`, `md5`, `sha1`, `sha256`, `sha512`,
//!         `smart-decode`, or `hash:LABEL` for an entry of Burp's Hash menu
//!         (`hash:SHA-384`). `decode --list` prints every name. A step that
//!         fails exits 1 and names the step; nothing is printed to stdout.
//!
//!     webprobe-headless scan [URL...] [--request FILE]... [--https] [--session-cookie-env NAME] [--api-definition FILE]... [--api-base URL] [--api-workspace FILE] [--api-env FILE]... [--api-var NAME=VALUE]... [--api-var-env NAME=ENVVAR]... [--script-host HOST]... [--api-list] [--api-fail-on-test] [--api-collection NAME|FILE]... [--api-folder F] [--api-environment E] [--burp-items FILE]... [--burp-project FILE]... [--export-burp OUT [--burp-base BASE]] [--crawl] [--collaborator SERVER] [--collaborator-from-project] [--collaborator-token-env NAME | --collaborator-token-file PATH] [--collaborator-wait SECONDS] [--bambda-check FILE] [--extension PATH]... [--allow-unsigned-bapps] [--installed-extensions] [--disable-extensions] [--extension-timeout SECONDS] [--speed fast|normal|thorough] [--extra-checks] [--disable-check ID[,ID...]]... [--list-checks] [--parallel-timing] [--desync-checks] [--write-methods] [--no-self-register] [--no-login-failures] [--no-submit-forms] [--other-hosts] [--user-agent TEXT] [--no-connection-reuse] [--discover-content] [--discover-params] [--extended-crawl] [--crawl-engine auto|chromium|obscura|lightpanda] [--scan-concurrency N]
//!                           [--report FILE.html|FILE.xml|FILE.sarif] [--junit FILE] [--check-stats FILE.json] [--fail-on high|medium|low|info] [--baseline PROJECT] [--diff-report FILE.html] [--project FILE]
//!         Audit the given URLs (crawl first with --crawl) and print each
//!         issue this run found as one JSON object per line. Issues already
//!         stored in an opened project are not printed. `--https` sends
//!         every `--request` file over TLS. --report also writes Burp's
//!         HTML report or XML issue export, by the file's extension.
//!         --junit FILE writes the run's issues as JUnit XML: an issue at
//!         or above the --fail-on severity (High when --fail-on is absent)
//!         fails its test case; a false positive is skipped. API scan
//!         pm.test results follow as a second suite, webprobe-api-tests.
//!         --fail-on
//!         high|medium|low|info exits 4 when the run found an issue at or
//!         above that severity (0 clean, 1 error, 2 usage); the check runs
//!         last, after the project and report files are written. A run
//!         (`proxy` too) that ends without an extension it was to load
//!         exits 6: it did not load, or stopped and the one restart did not
//!         bring it back. A scan none of whose targets gave a response
//!         exits 7; one that did not is named on standard error.
//!         --baseline PROJECT compares the run's issues with an earlier
//!         project's by the engine's merge key: the summary prints new /
//!         still open / resolved counts, --diff-report writes that
//!         comparison as HTML, and --fail-on then counts only NEW issues,
//!         so CI fails on newly introduced risk, not known findings.
//!         `--collaborator-from-project` (also in proxy mode) uses the
//!         Collaborator server saved in the --project file. Only use it
//!         with a project file you trust: a project can name any server,
//!         and payload hits then go to it. The token for such a server
//!         comes from `--collaborator-token-env NAME` or
//!         `--collaborator-token-file PATH`, never from the command line.
//!
//!     webprobe-headless authz --project FILE [--identities FILE.json]
//!                           (--items ID[,ID...] | --scope URL) [--include-state-changing]
//!                           [--refused-if EXPRESSION] [--max-requests N] [--json]
//!                           [--export FILE.csv|FILE.html]...
//!         The authorization matrix: send each request again as every
//!         identity of FILE.json (`[{"name", "cookies", "headers", "remove",
//!         "login" | "login_item", "keep_login", "login_env", "expired_if",
//!         "rules", "remove_params", "replace", "refused_if"}]`, highest privilege
//!         first; a login request and rules let an identity sign itself in and
//!         take its values from the answers, a rule `{"name": "id", "from":
//!         "fixed", "expr": "7", "into": "parameter"}` sets a parameter,
//!         and `login_env` names a variable holding the login when the
//!         project does not keep it) and with no credential, print one verdict
//!         per cell and save the results in the project. Only in-scope
//!         requests are sent, and only GET, HEAD and OPTIONS unless
//!         --include-state-changing is given. --refused-if says what a
//!         refusal looks like, for an application that refuses with status
//!         200: 'response.body contains "access denied"' (the Logger's
//!         expressions). It is saved in the project; "" takes it away.
//!         --export writes the whole matrix of the project, without messages
//!         and credentials; given without --items, --scope and --collection
//!         it sends nothing.
//!
//!     webprobe-headless collection run (FILE | --project FILE --collection NAME)
//!                           [--folder F] [--env E] [--data FILE] [--iterations N]
//!                           [--delay MS] [--junit OUT] [--json OUT] [--bail]
//!                           [--script-timeout SECONDS] [--script-host HOST]...
//!         Run a saved collection, or a Postman or OpenAPI FILE, in order,
//!         with its scripts. --env names a project environment or a Postman
//!         environment file; --data is CSV (a header line names the
//!         variables) or a JSON array of objects, of 10000 rows at most: a
//!         longer file, or more --iterations, is refused. Each script may
//!         run for 5 seconds unless --script-timeout says otherwise. What a
//!         script sends (pm.sendRequest) goes to the project's scope, or
//!         without one to the collection's own hosts and each --script-host;
//!         the rest is refused and reported. Exits 5 when a test
//!         failed or a request got no response, 1 on an error, and 8 when
//!         the run reached its limit of 10000 requests and left some out.
//!
//!     webprobe-headless fast (-u URL [-X METHOD] [-H 'Name: value']... [-d DATA] | --request FILE [--https])
//!                           [-w FILE]... [--repeat N] [--gate N] [--connections N] [--pipeline N]
//!                           [--rate N] [--max-requests N] [--learn N] [--only-different]
//!                           [--script FILE.wat | --example word-list|race|follow-up]
//!                           [--no-url-encode] [--http2] [--timeout SECONDS] [--project FILE] [--json]
//!         The high-rate attack: each word in place of FUZZ (or between two
//!         section signs), over a few reused connections. --pipeline writes
//!         several requests before reading; --gate holds back the end of N
//!         requests and releases them together, --repeat sends each word N
//!         times. --script queues the requests from a sandboxed WebAssembly
//!         text module instead. At most 500 requests a second (default 20)
//!         and 50,000 in all (default 1,000), whatever is asked. Only the
//!         named target is in scope, or with --project the project's scope.
//!
//!     webprobe-headless api [--port N] [--key KEY | --key-env NAME] [--insecure]
//!                           [--proxy-port N] [--project FILE]
//!         Serve the REST API on 127.0.0.1 with no window: the tool catalog
//!         (`GET /KEY/v0.1/tools`, `POST /KEY/v0.1/tools/call`), scans, the
//!         dashboard snapshot and the OpenAPI document. --proxy-port also
//!         starts the proxy listener and --project opens a project first;
//!         a client can do both later with the `proxy_start` and
//!         `project_open` tools. --key-env reads the key from the
//!         environment, so it is not on the command line.
//!
//!     webprobe-headless tools [--names | --describe NAME] | tool NAME [JSON | @FILE | -] [--content]
//!                             [--api URL [--key KEY | --key-env NAME]]
//!         List the tool catalog, or call one tool with JSON arguments.
//!         With --api the call goes to a running `api` (or desktop) instance
//!         and works on its history, issues and settings; without it the
//!         tool runs in a session that lasts for the one call.
//!
//!     webprobe-headless openapi [--server URL]
//!         Print the REST API's OpenAPI 3 document.
//!
//!     webprobe-headless mcp [--api URL [--key KEY | --key-env NAME]]
//!         Serve the same tool catalog as a Model Context Protocol server
//!         on standard input and output (`webprobe-mcp` is the same server).
//!         With --api the tools run in that running instance (an `api`
//!         process or the desktop app), so an agent drives what a person
//!         is watching. The server also gives an agent instructions on
//!         initialize, tool annotations (read only, destructive, sends
//!         traffic), parsed answers and workflow prompts.
//!
//! --logger-export FILE (proxy, scan and api): append each new Logger row
//! to FILE, CSV or JSON Lines by its extension (.csv, .jsonl, .ndjson), as
//! it arrives. --logger-export-bodies adds the request and response messages
//! in base64.
//!
//! Burp's command line flags (R-15), accepted before or after the
//! subcommand: --config-file FILE (project options JSON, repeatable,
//! last wins), --user-config-file FILE (user options JSON, repeatable),
//! --project-file FILE (alias of --project), --unpause-spider-and-scanner
//! (`proxy` opening an existing project starts with task execution paused,
//! as Burp does, unless it is given; `scan` never starts paused),
//! --data-dir DIR, --diagnostics, --version, --help. WebProbe adds
//! --keep-alive: Burp's `http.http1.enable_keep_alive` project option
//! (reuse HTTP/1 connections) without writing a config file.
//!
//! Only point it at hosts you are authorised to test.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use webprobe_core::bambda::{Cell, Kind, Program, Verdict};
use webprobe_core::decoder_ops;
use webprobe_core::history::Which;
use webprobe_core::logger_export;
use webprobe_core::project::recovery_log;
use webprobe_core::{burp_config, net, project, rest_api, scan, scan_config, scan_library};
use webprobe_report::report;

/// What is written to standard output. The reader of a pipe may leave before
/// the end (`| head`, `| grep -q`), at which the standard macro panics.
macro_rules! println {
    ($($what:tt)*) => { crate::print_line(format_args!($($what)*)) };
}

/// Its reader may leave as well (`2>&1 | head`).
macro_rules! eprintln {
    ($($what:tt)*) => { crate::note_line(format_args!($($what)*)) };
}

/// Whether the command has more to do than to print: a project or a report to
/// write, or clients to serve. It then goes on when nobody reads its output.
static GOES_ON: AtomicBool = AtomicBool::new(false);
/// The output could not be written, for a reason other than that.
static NOT_PRINTED: AtomicBool = AtomicBool::new(false);

fn goes_on_unread(command: &str, args: &[String]) -> bool {
    matches!(command, "scan" | "proxy" | "collection" | "authz" | "api")
        || args.iter().any(|a| a == "--project")
}

fn print_line(line: std::fmt::Arguments) {
    let Err(e) = writeln!(std::io::stdout(), "{line}") else {
        return;
    };
    let unread = e.kind() == std::io::ErrorKind::BrokenPipe;
    if !unread && !NOT_PRINTED.swap(true, Ordering::SeqCst) {
        eprintln!("could not write the output: {e}");
    }
    if !GOES_ON.load(Ordering::SeqCst) {
        std::process::exit(i32::from(!unread));
    }
}

fn note_line(line: std::fmt::Arguments) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

const USAGE: &str = "usage:\n  webprobe-headless decode OP[,OP...] [--input TEXT | --file PATH] | decode --list\n  webprobe-headless [--config-file FILE]... [--user-config-file FILE]... [--unpause-spider-and-scanner] [--keep-alive] [--data-dir DIR] [--diagnostics] proxy [--port N] [--project FILE | --project-file FILE] [--export-burp OUT [--burp-base BASE]] [--seconds N] [--daemon] [--collaborator SERVER] [--collaborator-from-project] [--collaborator-token-env NAME | --collaborator-token-file PATH] [--bambda-filter FILE] [--bambda-column FILE] [--bambda-check FILE] [--burp-project FILE] [--extension PATH]... [--allow-unsigned-bapps] [--installed-extensions] [--disable-extensions] [--extension-timeout SECONDS] [--static-js] [--static-js-seconds N] [--stored-dom] [--reset-mailbox URL] [--scan-concurrency N] [--scanner-history on|off] [--client-cert HOST=CERT.pem[,KEY.pem]|HOST=FILE.p12[,PASSWORD]]... [--export-ca DIR] [--scope-urls FILE]... [--scope-exclude-urls FILE]... [--sensitive-rules FILE] [--logger-export FILE.csv|FILE.jsonl [--logger-export-bodies]] [--authz-live [--identities FILE.json] [--live-filter EXPRESSION] [--refused-if EXPRESSION] [--include-state-changing]]\n  webprobe-headless [--config-file FILE]... [--user-config-file FILE]... [--keep-alive] scan [URL...] [--request FILE]... [--https] [--session-cookie-env NAME] [--api-definition FILE]... [--api-base URL] [--api-workspace FILE] [--api-env FILE]... [--api-var NAME=VALUE]... [--api-var-env NAME=ENVVAR]... [--script-host HOST]... [--api-list] [--api-fail-on-test] [--api-collection NAME|FILE]... [--api-folder F] [--api-environment E] [--burp-items FILE]... [--burp-project FILE]... [--export-burp OUT [--burp-base BASE]] [--static-js] [--static-js-seconds N] [--stored-dom] [--reset-mailbox URL] [--crawl] [--collaborator SERVER] [--collaborator-from-project] [--collaborator-token-env NAME | --collaborator-token-file PATH] [--collaborator-wait SECONDS] [--bambda-check FILE] [--extension PATH]... [--allow-unsigned-bapps] [--installed-extensions] [--disable-extensions] [--extension-timeout SECONDS] [--speed fast|normal|thorough] [--extra-checks] [--disable-check ID[,ID...]]... [--list-checks] [--parallel-timing] [--desync-checks] [--write-methods] [--no-self-register] [--no-login-failures] [--no-submit-forms] [--other-hosts] [--user-agent TEXT] [--no-connection-reuse] [--discover-content] [--discover-params] [--extended-crawl] [--crawl-engine auto|chromium|obscura|lightpanda] [--scan-concurrency N] [--scanner-history on|off] [--client-cert HOST=CERT.pem[,KEY.pem]|HOST=FILE.p12[,PASSWORD]]... [--export-ca DIR] [--scope-urls FILE]... [--scope-exclude-urls FILE]... [--sensitive-rules FILE] [--report FILE.html|FILE.xml|FILE.sarif] [--junit FILE] [--check-stats FILE.json] [--fail-on high|medium|low|info] [--baseline PROJECT] [--diff-report FILE.html] [--project FILE] [--logger-export FILE.csv|FILE.jsonl [--logger-export-bodies]]\n  webprobe-headless [--config-file FILE]... discover URL [--wordlist FILE]... [--dir-wordlist FILE]... [--extensions LIST] [--threads N] [--depth N] [--no-recurse] [--files-only | --dirs-only] [--no-variants] [--no-numbers] [--no-observed-names] [--no-observed-extensions] [--extensions-except LIST] [--no-learn-names] [--max-requests N (0 = none, the default)] [--rate-limit N/s] [--time-limit SECONDS] [--head] [--no-extract-links] [--one-request-per-word] [--match-status LIST] [--hide-status LIST] [--hide-length LIST] [--json] [--client-cert ...]... [--export-ca DIR]\n  webprobe-headless [--config-file FILE]... params (URL | --request FILE [--https]) [--location query|body|json|header|cookie] [--list NAME] [--wordlist FILE]... [--batch N] [--threads N] [--max-requests N] [--no-cache-buster] [--json] [--client-cert ...]...\n  webprobe-headless [--config-file FILE]... ports HOST|URL [--ports LIST|top|top100|all] [--concurrency N] [--timeout-ms N] [--no-identify] [--json | --urls] [--client-cert ...]...\n  webprobe-headless [--config-file FILE]... vhosts URL [--domain DOMAIN] [--wordlist FILE]... [--threads N] [--max-requests N] [--hide-status LIST] [--json] [--client-cert ...]...\n  webprobe-headless [--config-file FILE]... tech URL... [--json] [--client-cert ...]...\n  webprobe-headless viewstate (VALUE | --message FILE [--field NAME]) [--set PATH=TEXT]... [--kind PATH=KIND]... [--validation-key-env NAME | --validation-key HEX] [--algorithm NAME] [--generator HEX] [--user-key TEXT] [--mac keep|remove|sign] [--json]   (sends nothing)\n  webprobe-headless clickbandit [--allow-clicks] [--sandbox] [--allow FLAG[,FLAG...]] [--out FILE] | clickbandit --check RESPONSE-FILE   (the click recorder to run in the browser's console, or whether a saved response can be framed; sends nothing)\n  webprobe-headless csrf-poc --request FILE [--https] [--technique NAME] [--no-auto-submit] [--json]   (the page that makes a browser send the request again, as a form or a script; sends nothing)\n  webprobe-headless [--config-file FILE]... shortnames URL [--threads N] [--max-requests N (0 = none)] [--delay MS] [--rare-chars] [--max-names N] [--scope-urls FILE]... [--scope-exclude-urls FILE]... [--json] [--client-cert ...]...   (IIS 8.3 short names of the URL's folder)\n  webprobe-headless [--config-file FILE]... load (URL | --request FILE [--https]) --scope-urls FILE... [--scope-exclude-urls FILE]... [--rate N] [--start-rate N] [--step-rate N] [--step SECONDS] [--in-flight N] [--max-requests N] [--max-time SECONDS] [--answer-limit SECONDS] [--stop-slower TIMES] [--stop-failed PERCENT] [--stop-in-a-row N] [--include-state-changing] [--json] [--client-cert ...]...   (load probe: the request rate at which the target starts to slow down; it needs a scope, goes up to 20 requests a second and 1000 in all unless told otherwise, and stops at the first sign of strain)\n  webprobe-headless [--config-file FILE]... simulate --project FILE [--below URL] [--scope-urls FILE]... [--scope-exclude-urls FILE]... [--other-methods] [--max-requests N] [--min-gap SECONDS] [--max-gap SECONDS] [--send] [--json] [--client-cert ...]...   (simulate manual testing: test inputs in the parameters of the project's recorded requests in scope; it says what it would send, and sends only with --send)\n  webprobe-headless cve-list update [--exploited] | import FILE | status [--json] | lookup PRODUCT VERSION [--json] | licence   (known vulnerabilities of software versions; only update uses the network, for the CVE List itself, or with --exploited for CISA's list of exploited CVEs)\n  webprobe-headless sensitive --project FILE [--rules FILE] [--reveal] [--json] | sensitive [--project FILE] [--rules FILE] --list-rules [--json]   (sensitive data rules over a saved history; sends nothing)\n  webprobe-headless [--config-file FILE]... jsrecon URL... [--no-scripts] [--json] [--client-cert ...]...\n  webprobe-headless [--config-file FILE]... fuzz (-u URL | --request FILE [--https]) -w FILE... [-X METHOD] [-H 'Name: value']... [-d DATA] [-t N] [--rate N] [--max-requests N] [--mc LIST] [--fc LIST] [--fs LIST] [--fw LIST] [--fl LIST] [--mr REGEX] [--fr REGEX] [--ac] [--json]   (FUZZ marks the spots)\n  webprobe-headless [--config-file FILE]... fast (-u URL [-X METHOD] [-H 'Name: value']... [-d DATA] | --request FILE [--https]) [-w FILE]... [--repeat N] [--gate N] [--connections N] [--pipeline N] [--rate N] [--max-requests N] [--learn N] [--only-different] [--script FILE.wat | --example word-list|race|follow-up] [--no-url-encode] [--http2] [--timeout SECONDS] [--project FILE] [--json] [--client-cert ...]...   (FUZZ marks the spots; at most 500 requests a second)\n  webprobe-headless [--config-file FILE]... bypass URL [-H 'Name: value']... [--json] [--client-cert ...]...\n  webprobe-headless [--config-file FILE]... smuggling (URL | --request FILE [--https]) [--follow-ups] [--disable-check ID[,ID...]]... [--json] [--client-cert ...]...   (malformed requests: other users of a shared server can be affected)\n  webprobe-headless [--config-file FILE]... subdomains DOMAIN [--wordlist FILE]... [--threads N] [--no-probe] [--no-resolve] [--alive] [--json]   (sends DOMAIN to Cert Spotter and crt.sh)\n  webprobe-headless [--config-file FILE]... recon DOMAIN|URL [--no-subdomains] [--discover] [--max-hosts N] [--discover-max-requests N] [--threads N] [--json] [--client-cert ...]...   (a domain is sent to Cert Spotter and crt.sh)\n  webprobe-headless [--config-file FILE]... authz --project FILE [--identities FILE.json] (--items ID[,ID...] | --scope URL | --collection NAME [--folder F] [--env E] [--identity-env NAME]... [--identity-presets FILE.json]) [--include-state-changing] [--refused-if EXPRESSION] [--max-requests N] [--json] [--export FILE.csv|FILE.html]... [--client-cert ...]...\n  webprobe-headless [--config-file FILE]... collection run (FILE | --project FILE --collection NAME) [--folder F] [--env E] [--data FILE] [--iterations N] [--delay MS] [--junit OUT] [--json OUT] [--bail] [--script-timeout SECONDS] [--script-host HOST]... [--api-var NAME=VALUE]... [--api-var-env NAME=ENVVAR]... [--scope-urls FILE]... [--client-cert ...]...\n  webprobe-headless tools [--names | --describe NAME] [--api URL [--key KEY | --key-env NAME]]\n  webprobe-headless tool NAME [JSON | @FILE | -] [--content] [--origins URL]... [--project NAME] [--api URL [--key KEY | --key-env NAME]]\n  webprobe-headless api [--port N] [--key KEY | --key-env NAME] [--insecure] [--proxy-port N] [--project FILE] [--allow-extension-load] [--allow-unsigned-bapps] [--logger-export FILE.csv|FILE.jsonl [--logger-export-bodies]]\n  webprobe-headless openapi [--server URL]\n  webprobe-headless mcp [--api URL [--key KEY | --key-env NAME]] [--allow-extension-load] [--allow-unsigned-bapps]\n  webprobe-headless --version | --help";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2)
}

/// The usage text after a line saying what was wrong with the command line.
fn usage_because(problem: &str) -> ! {
    eprintln!("webprobe-headless: {problem}");
    usage()
}

/// What to say about arguments left over after every known option was
/// taken: the first one is unknown, or (for `scan`) there is no URL.
fn leftover_problem(args: &[String], wants_urls: bool) -> Option<String> {
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        return Some(format!("unknown option '{flag}'"));
    }
    match (wants_urls, args.first()) {
        (true, None) => Some("no URL to scan".into()),
        (false, Some(extra)) => Some(format!("unexpected argument '{extra}'")),
        _ => None,
    }
}

/// `scan`'s leftover arguments are URLs, beside or instead of `--request`,
/// `--api-definition` and `--burp-items` inputs: only an unknown option, or
/// no URL when there is no other input, is a problem.
fn scan_leftover_problem(args: &[String], no_other_input: bool) -> Option<String> {
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        return Some(format!("unknown option '{flag}'"));
    }
    (no_other_input && args.is_empty()).then(|| "no URL to scan".into())
}

/// The commands that take the options of a `--config-file`.
const CONFIG_FILE_COMMANDS: [&str; 18] = [
    "proxy",
    "scan",
    "discover",
    "params",
    "authz",
    "collection",
    "ports",
    "vhosts",
    "tech",
    "shortnames",
    "load",
    "jsrecon",
    "fuzz",
    "fast",
    "bypass",
    "smuggling",
    "subdomains",
    "recon",
];

/// Burp puts its flags before the command word; accept that order too by
/// rotating the command to the front.
fn burp_command_first(args: &mut Vec<String>) {
    // The flags of `take_burp_flags`, then the command.
    let mut at = 0;
    while let Some(a) = args.get(at) {
        at += match a.as_str() {
            "--config-file" | "--user-config-file" => 2,
            "--unpause-spider-and-scanner" | "--keep-alive" => 1,
            _ => break,
        };
    }
    if (args.get(at)).is_some_and(|a| CONFIG_FILE_COMMANDS.contains(&a.as_str())) {
        args[..=at].rotate_right(1);
        return;
    }
    if !matches!(
        args.first().map(String::as_str),
        Some("proxy" | "scan" | "decode" | "--version" | "--help")
    ) {
        // Only a bare positional can be the command word: skip the values
        // of flags that take one, so `--config-file proxy` stays a file.
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if matches!(
                a.as_str(),
                "--config-file" | "--user-config-file" | "--data-dir"
            ) {
                i += 2;
                continue;
            }
            if a == "proxy" || a == "scan" {
                let cmd = args.remove(i);
                args.insert(0, cmd);
                return;
            }
            i += 1;
        }
    }
}

/// Burp's command line flags (R-15), collected from anywhere in the
/// argument list. Repeatable flags keep their order (last wins on apply).
#[derive(Default, Debug, PartialEq)]
struct BurpFlags {
    config_files: Vec<String>,
    user_config_files: Vec<String>,
    unpause_spider_and_scanner: bool,
    /// `--keep-alive`: Burp's `http.http1.enable_keep_alive` project
    /// option without a config file. Applied after the config files.
    keep_alive: bool,
}

fn take_burp_flags(args: &mut Vec<String>) -> BurpFlags {
    let mut flags = BurpFlags::default();
    while let Some(f) = take_opt(args, "--config-file") {
        flags.config_files.push(f);
    }
    while let Some(f) = take_opt(args, "--user-config-file") {
        flags.user_config_files.push(f);
    }
    flags.unpause_spider_and_scanner = take_flag(args, "--unpause-spider-and-scanner");
    flags.keep_alive = take_flag(args, "--keep-alive");
    flags
}

/// What the `--config-file` and `--user-config-file` options hold. A field
/// is None when no file named that setting: the project's own value stays.
/// Of several files, the last one that names a setting wins.
#[derive(Default)]
struct RunConfig {
    listener: burp_config::ProxyListener,
    http: burp_config::NamedHttpOptions,
    api: burp_config::ApiConfig,
    scan_configs: Vec<scan_library::LibraryConfig>,
    client_certs: Vec<net::ClientCertRule>,
    /// `target.scope`.
    scope: Option<net::ScopeRules>,
    /// `connections.out_of_scope_requests` (#831).
    out_of_scope: Option<net::OutOfScopeRequests>,
    timeouts: Option<webprobe_core::dns::Timeouts>,
    /// `proxy.ssl_pass_through` hosts.
    tls_pass_through: Option<Vec<String>>,
    /// `dns.hostname_resolution` overrides.
    hostnames: Option<Vec<webprobe_core::dns::HostnameOverride>>,
    /// `misc.logging` files.
    logging: Option<webprobe_core::traffic_log::TrafficLogging>,
    /// `http.redirections` types.
    redirections: Option<net::Redirections>,
    /// `connections.platform_authentication`.
    platform_auth: Option<net::platform_auth::PlatformAuth>,
    /// `ssl.negotiation`.
    tls_negotiation: Option<webprobe_core::tls::TlsNegotiation>,
}

/// Read and merge the config JSONs. The scan-configuration keys go through
/// R-11's model (`scan_library`): each --config-file is one library entry,
/// overlaid in order (Burp: last wins per key). Notes name files and
/// sections only; API keys are never logged (pinned by burp_config tests).
/// Also the client TLS certificates of
/// `project_options.ssl.client_certificates`, resolved from their files in
/// file order; a file that cannot be used notes itself and is skipped.
fn load_burp_configs(flags: &BurpFlags) -> RunConfig {
    let mut config = RunConfig::default();
    let read = |path: &str| -> String {
        std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("cannot read {path}: {e}");
            std::process::exit(1);
        })
    };
    for f in &flags.config_files {
        let text = read(f);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| {
            eprintln!("{f}: not a JSON object: {e}");
            std::process::exit(1);
        });
        let mut notes = Vec::new();
        burp_config::apply_project_options(
            &json,
            &mut config.listener,
            &mut burp_config::HttpOptions::default(),
            &mut notes,
        );
        config.http.read(&json);
        if let Some(s) = burp_config::scope_from_options(&json, &mut notes) {
            config.scope = Some(s);
        } else if burp_config::names_scope(&json) {
            // Without it the run would request more than the file allows.
            eprintln!("{f}: the scope cannot be read: {}", notes.join("; "));
            std::process::exit(1);
        }
        if let Some(o) = burp_config::out_of_scope_from_options(&json, &mut notes) {
            config.out_of_scope = Some(o);
        }
        if let Some(t) = burp_config::timeouts_from_options(&json, &mut notes) {
            config.timeouts = Some(t);
        }
        if let Some(hosts) = burp_config::tls_pass_through_from_options(&json, &mut notes) {
            config.tls_pass_through = Some(hosts);
        }
        if let Some(rows) = burp_config::hostname_resolution_from_options(&json, &mut notes) {
            config.hostnames = Some(rows);
        }
        if let Some(l) = burp_config::traffic_logging_from_options(&json, &mut notes) {
            config.logging = Some(l);
        }
        if let Some(r) = burp_config::redirections_from_options(&json, &mut notes) {
            config.redirections = Some(r);
        }
        if let Some(a) = burp_config::platform_auth_from_options(&json, &mut notes) {
            config.platform_auth = Some(a);
        }
        let current = config.tls_negotiation.clone().unwrap_or_default();
        if let Some(n) = burp_config::tls_negotiation_from_options(&json, &current, &mut notes) {
            config.tls_negotiation = Some(n);
        }
        for n in notes {
            eprintln!("{f}: {n}");
        }
        for cf in burp_config::client_cert_files(&json) {
            for host in &cf.hosts {
                match net::ClientCertRule::from_files(
                    host,
                    &cf.certificate_file,
                    &cf.private_key_file,
                    &cf.password,
                ) {
                    Ok(rule) => config.client_certs.push(rule),
                    Err(e) => {
                        eprintln!("{f}: client certificate for {host} not imported: {e}");
                    }
                }
            }
        }
        match scan_library::parse_config(f, text.as_bytes(), false) {
            Ok(mut c) => {
                // The proxy listener is applied above; keep it out of the
                // scan-configuration overlay so not_applied stays honest.
                c.tree.as_object_mut().map(|m| m.remove("proxy"));
                config.scan_configs.push(c);
            }
            Err(e) => eprintln!("{f}: {e}"),
        }
    }
    for f in &flags.user_config_files {
        let json: serde_json::Value = serde_json::from_str(&read(f)).unwrap_or_else(|e| {
            eprintln!("{f}: not a JSON object: {e}");
            std::process::exit(1);
        });
        let mut notes = Vec::new();
        burp_config::apply_user_options(&json, &mut config.api, &mut notes);
        for n in notes {
            eprintln!("{f}: {n}");
        }
    }
    config
}

/// The options files that can be read as JSON, with their names.
/// [`load_burp_configs`] has already ended the run for one that cannot.
fn options_files(files: &[String]) -> impl Iterator<Item = (&String, serde_json::Value)> {
    files.iter().filter_map(|f| {
        let text = std::fs::read_to_string(f).ok()?;
        Some((f, serde_json::from_str(&text).ok()?))
    })
}

/// Put the command line's options files in force on `shared`, over the
/// project it opened: every setting of [`RunConfig`] but the proxy's
/// listener and the REST API, which only `proxy` runs. `client_certs` come
/// from `--client-cert`; `project_certs` is how the project's own ones loaded.
///
/// Every command that sends requests comes through here (#1869), so a file
/// that names an upstream proxy or a scope holds for all of them. The
/// command's own options are applied after it: they win.
fn apply_run_config(
    shared: &Arc<net::Shared>,
    flags: &BurpFlags,
    config: RunConfig,
    client_certs: Vec<net::ClientCertRule>,
    project_certs: Option<&project::ClientCertLoad>,
) {
    // Upstream and SOCKS proxies from --user-config-file, over the project's.
    for (f, json) in options_files(&flags.user_config_files) {
        let mut notes = Vec::new();
        burp_config::apply_user_connections(&json, shared, &mut notes);
        for n in notes {
            eprintln!("{f}: {n}");
        }
    }
    // A project options file's own upstream and SOCKS proxies (its
    // `use_user_options` false) win over the user options, as in Burp.
    let mut connections = false;
    for (f, json) in options_files(&flags.config_files) {
        let mut notes = Vec::new();
        if burp_config::apply_project_connections(&json, shared, &mut notes) {
            connections = true;
            eprintln!("{f}: applied the project's upstream proxy settings");
        }
        for n in notes {
            eprintln!("{f}: {n}");
        }
    }
    // --config-file's certificates sit between the project's and the
    // --client-cert ones: the later, explicit source wins, so splicing the
    // command line last leaves it first.
    add_config_certs(shared, config.client_certs);
    add_client_certs(shared, client_certs);
    print_client_cert_notes(shared, project_certs);
    webprobe_core::scan_config::apply_named_http_options(shared, &config.http);
    apply_config_message_options(shared, flags);
    // A --config-file's target.scope replaces the project's scope.
    if let Some(scope) = config.scope {
        *shared.scope.lock() = scope;
    }
    if let Some(oos) = config.out_of_scope {
        net::set_out_of_scope_requests(shared, oos);
    }
    if let Some(t) = config.timeouts {
        webprobe_core::dns::set_project_timeouts(t);
    }
    if let Some(rows) = config.hostnames {
        webprobe_core::dns::set_hostname_overrides(rows);
    }
    if let Some(logging) = config.logging {
        webprobe_core::traffic_log::set(shared, logging);
    }
    if let Some(r) = config.redirections {
        net::set_redirections(shared, r);
    }
    if let Some(a) = config.platform_auth {
        net::platform_auth::set(shared, a);
    }
    if let Some(n) = config.tls_negotiation
        && let Err(e) = net::set_tls_negotiation(shared, n)
    {
        // Asked to narrow TLS and unable to: do not run wider than asked.
        eprintln!("--config-file: ssl.negotiation: {e}");
        std::process::exit(1);
    }
    if let Some(hosts) = config.tls_pass_through {
        *shared.egress.tls_bypass.lock() = hosts;
    }
    apply_scan_configs(shared, &config.scan_configs, connections);
}

/// [`apply_run_config`] for the commands that run one tool.
fn configure(
    shared: &Arc<net::Shared>,
    flags: &BurpFlags,
    client_certs: Vec<net::ClientCertRule>,
    project_certs: Option<&project::ClientCertLoad>,
) {
    apply_run_config(
        shared,
        flags,
        load_burp_configs(flags),
        client_certs,
        project_certs,
    );
}

/// A `--config-file`'s message handling, for the proxy and for a scan:
/// response modification, the miscellaneous switches, the interception
/// and match and replace rules, streaming responses, session macros and
/// the cookie jar's tools.
fn apply_config_message_options(shared: &net::Shared, flags: &BurpFlags) {
    for (f, json) in options_files(&flags.config_files) {
        let mut notes = Vec::new();
        burp_config::apply_network_options(&json, shared, &mut notes);
        let applied = burp_config::apply_proxy_message_options(&json, shared, &mut notes);
        if !applied.is_empty() {
            eprintln!("{f}: applied {}", applied.join(", "));
        }
        for n in notes {
            eprintln!("{f}: {n}");
        }
    }
    if flags.keep_alive {
        webprobe_core::scan_config::set_keep_alive(shared, true);
    }
}

/// Overlay the loaded scan configurations on the shared scan settings
/// (Burp applies --config-file before the run starts) and note the keys
/// WebProbe does not apply.
fn apply_scan_configs(
    shared: &net::Shared,
    configs: &[scan_library::LibraryConfig],
    connections: bool,
) {
    if configs.is_empty() {
        return;
    }
    let refs: Vec<&scan_library::LibraryConfig> = configs.iter().collect();
    // What load_burp_configs and the message-handling pass applied is
    // not listed as left out.
    let applied = scan_library::config_file_applied(connections, true, false);
    for line in scan_library::not_applied_config_file(&refs, &applied) {
        eprintln!("not applied by WebProbe: {line}");
    }
    for c in configs {
        let mut notes = Vec::new();
        webprobe_core::resource_pool::apply_to(shared, &c.tree, &mut notes);
        for n in notes {
            eprintln!("{}: {n}", c.name);
        }
    }
    let slot = scan_config::shared_config(shared);
    let base = slot.lock().clone();
    let applied = scan_library::apply(
        &refs,
        &base,
        shared.scan_cfg.speed.load(Ordering::SeqCst),
        shared.scan_cfg.accuracy.load(Ordering::SeqCst),
    );
    *slot.lock() = applied.config;
    shared.scan_cfg.speed.store(applied.speed, Ordering::SeqCst);
    shared
        .scan_cfg
        .accuracy
        .store(applied.accuracy, Ordering::SeqCst);
}

/// Value of `--name V` in `args`, removing both.
/// `--scan-concurrency N`: insertion points an active scan audits at once
/// (1..=999; absent: 10, Burp's default).
fn take_scan_concurrency(args: &mut Vec<String>) -> Option<usize> {
    let value = take_opt(args, "--scan-concurrency")?;
    match value.parse::<usize>() {
        Ok(n) if (1..=net::MAX_SCAN_CONCURRENCY).contains(&n) => Some(n),
        _ => usage_because("--scan-concurrency takes a number from 1 to 999"),
    }
}

/// `--scanner-history on|off` (#1666): whether the Scanner's and its crawl's
/// requests are also listed in HTTP history for this run. Absent, the
/// opened project's setting applies (on for a new one).
fn take_scanner_history(args: &mut Vec<String>) -> Option<bool> {
    match take_opt(args, "--scanner-history")?.as_str() {
        "on" => Some(true),
        "off" => Some(false),
        _ => usage_because("--scanner-history takes on or off"),
    }
}

/// Put `--scanner-history` in force, over the project's setting.
fn apply_scanner_history(shared: &net::Shared, choice: Option<bool>) {
    if let Some(on) = choice {
        let mut edits = net::incoming_request_edits(shared);
        edits.tool_requests_in_history = on;
        net::set_incoming_request_edits(shared, edits);
    }
}

/// #964: the extensions a run asks for, and how long to wait for them.
struct ExtensionArgs {
    request: webprobe_core::ext_store::HeadlessExtensions,
    timeout: Duration,
}

const EXTENSION_TIMEOUT_DEFAULT: u64 = 60;

/// `--extension PATH` (repeatable), `--installed-extensions`,
/// `--disable-extensions` (wins over both) and `--extension-timeout SECONDS`.
/// `env` reads the environment: WEBPROBE_EXT_JAR counts as one more
/// `--extension`, and WEBPROBE_NO_EXTENSIONS (the opt-out the desktop app
/// honours) is the same as `--disable-extensions`.
fn take_extension_args(
    args: &mut Vec<String>,
    env: impl Fn(&str) -> Option<String>,
) -> ExtensionArgs {
    let mut jars = Vec::new();
    while let Some(path) = take_opt(args, "--extension") {
        jars.push(path);
    }
    jars.extend(env("WEBPROBE_EXT_JAR").filter(|j| !j.trim().is_empty()));
    let installed = take_flag(args, "--installed-extensions");
    let disabled =
        take_flag(args, "--disable-extensions") || env("WEBPROBE_NO_EXTENSIONS").is_some();
    let seconds = take_opt(args, "--extension-timeout").map_or(EXTENSION_TIMEOUT_DEFAULT, |v| {
        match v.parse::<u64>() {
            Ok(n) if (1..=3600).contains(&n) => n,
            _ => usage_because("--extension-timeout takes a number of seconds from 1 to 3600"),
        }
    });
    ExtensionArgs {
        request: webprobe_core::ext_store::HeadlessExtensions {
            jars,
            installed,
            disabled,
        },
        timeout: Duration::from_secs(seconds),
    }
}

/// Load the requested extensions before any traffic: restore the opened
/// project's saved extension data first, print the egress note, wait, and exit
/// 6 with every reason if one did not load. A run that asked for checks it did
/// not get must not scan without them. Call this after the run's settings
/// (scope, upstream, certificates) are in place, so an extension's own
/// start-up requests see them.
fn load_extensions_or_exit(
    shared: &Arc<net::Shared>,
    ext: &ExtensionArgs,
    project: Option<&project::ProjectData>,
) {
    use webprobe_core::ext_store;
    if !ext.request.is_requested() {
        return;
    }
    // The installed list is read once: the note and the load name the same
    // extensions, and one that cannot be read stops the run.
    let plan = ext.request.prepare().unwrap_or_else(|e| {
        eprintln!("webprobe-headless: cannot read the installed extensions: {e}");
        std::process::exit(EXIT_WITHOUT_EXTENSION)
    });
    if let Some(data) = project {
        webprobe_core::ext_host::with_host(shared, |h| h.restore_data(data.extension_data.clone()));
    }
    let failed = |failures: Vec<String>| -> ! {
        for failure in failures {
            eprintln!("webprobe-headless: extension failed to load: {failure}");
        }
        std::process::exit(EXIT_WITHOUT_EXTENSION)
    };
    // The files given for this run come first in the plan; the installed ones
    // after them were asked about when they were added.
    let given = &plan[..ext.request.jars.len().min(plan.len())];
    webprobe_core::bapp_file::check_for_run(shared, given).unwrap_or_else(|e| failed(e));
    if let Some(note) = ext_store::egress_note(&plan) {
        eprintln!("{}", note.trim_end());
    }
    match ext_store::load_headless(shared, &plan, ext.timeout) {
        Ok(names) => eprintln!("extensions loaded: {}", names.join(", ")),
        Err(failures) => failed(failures),
    }
}

/// The exit code of a run that was to have an extension and is without it:
/// its result is incomplete. docs/HEADLESS-CI.md lists the codes.
const EXIT_WITHOUT_EXTENSION: i32 = 6;

/// The exit code of a collection run that ended before its last request, but
/// for `--bail`: its result is incomplete. docs/HEADLESS-CI.md lists the codes.
const EXIT_ENDED_EARLY: i32 = 8;

/// The end of a run names the extensions that stopped in it: what they would
/// have found or changed meanwhile is not in the result.
fn report_stopped_extensions(shared: &net::Shared) {
    for text in webprobe_core::ext_calls::stopped_extensions(shared) {
        eprintln!("during the run: {text}");
    }
}

/// The last thing a run does: end the process with `code` when that is not 0,
/// or with a code of its own when the run is without an extension it was to
/// have. That one goes first: the other codes say that the run completed.
fn end_run(shared: &net::Shared, code: i32) {
    let missing = webprobe_core::ext_store::missing(shared);
    for name in &missing {
        eprintln!(
            "webprobe-headless: the run ended without the extension {name}: its result is incomplete"
        );
    }
    let code = if missing.is_empty() {
        code
    } else {
        // The others save what they have.
        webprobe_core::ext_store::unload_all(shared);
        EXIT_WITHOUT_EXTENSION
    };
    if code != 0 {
        std::process::exit(code);
    }
}

fn take_opt(args: &mut Vec<String>, name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    if i + 1 >= args.len() {
        usage_because(&format!("option '{name}' needs a value"));
    }
    let v = args.remove(i + 1);
    args.remove(i);
    Some(v)
}

/// S-04: `--static-js` and `--static-js-seconds N` (Burp's
/// `use_static_analysis` and `max_static_time_per_item`). Each is applied
/// only when given, so a `--config-file` that sets them still counts.
struct StaticJsOptions {
    on: bool,
    seconds: Option<u64>,
    /// `--stored-dom`: the stored DOM-based variants (roadmap review R-7).
    stored_dom: bool,
    /// `--reset-mailbox URL`: the password reset flow checks' test mailbox.
    reset_mailbox: Option<String>,
}

impl StaticJsOptions {
    fn apply(&self, shared: &net::Shared) {
        let slot = webprobe_core::scan_config::shared_config(shared);
        let mut config = slot.lock();
        if self.on {
            config.static_js = true;
        }
        if let Some(seconds) = self.seconds {
            config.static_js_seconds = seconds;
        }
        if self.stored_dom {
            config.stored_dom = true;
        }
        if let Some(m) = &self.reset_mailbox {
            config.reset_mailbox = m.clone();
        }
    }
}

fn take_static_js(args: &mut Vec<String>) -> StaticJsOptions {
    let on = take_flag(args, "--static-js");
    let seconds = take_opt(args, "--static-js-seconds").map(|v| match v.parse::<u64>() {
        Ok(n) if n <= webprobe_core::scan_config::MAX_STATIC_JS_SECONDS => n,
        _ => usage_because(&format!(
            "option '--static-js-seconds' needs a whole number from 0 to {}, got '{v}'",
            webprobe_core::scan_config::MAX_STATIC_JS_SECONDS
        )),
    });
    let stored_dom = take_flag(args, "--stored-dom");
    let reset_mailbox = take_opt(args, "--reset-mailbox");
    if let Some(m) = &reset_mailbox
        && !(m.starts_with("http://") || m.starts_with("https://"))
    {
        usage_because(&format!(
            "option '--reset-mailbox' needs an http:// or https:// URL, got '{m}'"
        ));
    }
    StaticJsOptions {
        on,
        seconds,
        stored_dom,
        reset_mailbox,
    }
}

/// The API workbench set up from the command line: `--api-workspace FILE`
/// (JSON), then each `--api-env FILE` (a Postman environment or a JSON
/// object), then each `--api-var NAME=VALUE` and `--api-var-env
/// NAME=ENVVAR` (the value read from that environment variable, so a token
/// stays off the command line). Later ones win.
fn api_workspace_from_args(
    args: &mut Vec<String>,
    env: impl Fn(&str) -> Option<String>,
) -> Result<webprobe_core::api_workbench::ApiWorkspace, String> {
    use webprobe_core::api_workbench::{ApiVar, ApiWorkspace, environment_vars};
    let mut ws = match take_opt(args, "--api-workspace") {
        Some(path) => {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("could not read {path}: {e}"))?;
            serde_json::from_str::<ApiWorkspace>(&text).map_err(|e| format!("{path}: {e}"))?
        }
        None => ApiWorkspace::default(),
    };
    let set = |ws: &mut ApiWorkspace, v: ApiVar| {
        ws.variables.retain(|o| o.name != v.name);
        ws.variables.push(v);
    };
    while let Some(path) = take_opt(args, "--api-env") {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("could not read {path}: {e}"))?;
        for v in environment_vars(&text).map_err(|e| format!("{path}: {e}"))? {
            set(&mut ws, v);
        }
    }
    while let Some(pair) = take_opt(args, "--api-var") {
        let (name, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("--api-var {pair}: expected NAME=VALUE"))?;
        set(
            &mut ws,
            ApiVar {
                name: name.to_string(),
                value: value.to_string(),
                enabled: true,
            },
        );
    }
    while let Some(host) = take_opt(args, "--script-host") {
        ws.script_hosts.push(host);
    }
    while let Some(pair) = take_opt(args, "--api-var-env") {
        let (name, var) = pair
            .split_once('=')
            .ok_or_else(|| format!("--api-var-env {pair}: expected NAME=ENVVAR"))?;
        let value = env(var).ok_or_else(|| format!("--api-var-env: {var} is not set"))?;
        set(
            &mut ws,
            ApiVar {
                name: name.to_string(),
                value,
                enabled: true,
            },
        );
    }
    Ok(ws)
}

/// The operations of each `--api-definition` file, with the file they came
/// from and the workbench they run with (the file's own Postman variables,
/// auth and scripts under the command line's). A file that cannot be read
/// or parsed ends the run with the reason.
fn api_definition_requests(
    files: &[String],
    base: Option<&str>,
    ws: &webprobe_core::api_workbench::ApiWorkspace,
) -> Vec<(
    String,
    Vec<webprobe_core::api_workbench::Operation>,
    webprobe_core::api_workbench::ApiWorkspace,
)> {
    let mut out = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("could not read {path}: {e}");
            std::process::exit(1);
        });
        match webprobe_core::api_workbench::load_definition(&text, base, ws) {
            Ok((ops, merged)) => {
                let on = webprobe_core::api_workbench::enabled(&ops, &merged).count();
                eprintln!(
                    "{}",
                    webprobe_core::util::plurals(format!(
                        "{path}: {on} of {} operation(s) to audit",
                        ops.len()
                    ))
                );
                for op in &ops {
                    for note in &op.notes {
                        eprintln!("{path}: {}: {note}", op.name);
                    }
                }
                out.push((path.clone(), ops, merged));
            }
            Err(e) => {
                eprintln!("{path}: {e}");
                std::process::exit(1);
            }
        }
    }
    out
}

/// The variables given on the command line (`--api-env`, `--api-var`,
/// `--api-var-env`) with the names whose value came from an environment
/// variable, which exports hide.
fn collection_variables_from_args(
    args: &mut Vec<String>,
) -> (webprobe_core::api_workbench::ApiWorkspace, HashSet<String>) {
    let secret = args
        .windows(2)
        .filter(|w| w[0] == "--api-var-env")
        .filter_map(|w| w[1].split_once('=').map(|(name, _)| name.to_string()))
        .collect();
    let ws = api_workspace_from_args(args, |k| std::env::var(k).ok())
        .unwrap_or_else(|why| usage_because(&why));
    (ws, secret)
}

/// What part of which collection the command line names: `what` is a
/// collection of the project (id or name) or a Postman or OpenAPI file, and
/// `environment` a project environment or a Postman environment file. The
/// command line's variables go over the environment's.
fn collection_source(
    shared: &net::Shared,
    what: &str,
    folder: Option<&str>,
    environment: Option<&str>,
    given: &webprobe_core::api_workbench::ApiWorkspace,
    secret: &HashSet<String>,
) -> Result<webprobe_core::collection_security::Source, String> {
    use webprobe_core::api_client::{self, EnvVariable, Environment};
    let section = api_client::current(shared);
    let collection = match api_client::find_collection(&section, what) {
        Ok(c) => c.clone(),
        Err(missing) => {
            if !std::path::Path::new(what).is_file() {
                return Err(missing.to_string());
            }
            let text =
                webprobe_core::util::read_text_file_capped(std::path::Path::new(what), 32 << 20)
                    .map_err(|e| format!("could not read {what}: {e}"))?;
            match api_client::detect_format(&text) {
                api_client::ImportFormat::Postman | api_client::ImportFormat::OpenApi => {
                    api_client::import_postman(&text).or_else(|postman| {
                        api_client::import_openapi(&text)
                            .map_err(|openapi| format!("{what}: {postman}; {openapi}"))
                    })
                }
                format => {
                    api_client::import_collection(&text, format).map_err(|e| format!("{what}: {e}"))
                }
            }
            .map(|c| {
                for note in &c.import_notes {
                    eprintln!("{what}: {note}");
                }
                // Given ids, as a saved collection's requests have.
                let mut own = api_client::ProjectApiClient::default();
                api_client::add_collection(&mut own, c);
                own.collections.remove(0)
            })?
        }
    };
    let mut env = match environment {
        Some(path) if std::path::Path::new(path).is_file() => {
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("could not read {path}: {e}"))?;
            let variables = webprobe_core::api_workbench::environment_vars(&text)
                .map_err(|e| format!("{path}: {e}"))?
                .into_iter()
                .filter(|v| v.enabled)
                .map(|v| EnvVariable {
                    enabled: true,
                    name: v.name,
                    value: v.value,
                    secret: false,
                })
                .collect();
            Some(Environment {
                name: path.to_string(),
                variables,
                ..Environment::default()
            })
        }
        other => api_client::pick_environment(&section, other).map_err(|e| e.to_string())?,
    };
    if !given.variables.is_empty() {
        let env = env.get_or_insert_with(|| Environment {
            name: "command line".into(),
            ..Environment::default()
        });
        for v in given.variables.iter().filter(|v| v.enabled) {
            env.variables.retain(|o| o.name != v.name);
            env.variables.push(EnvVariable {
                enabled: true,
                name: v.name.clone(),
                value: v.value.clone(),
                secret: secret.contains(&v.name),
            });
        }
    }
    Ok(webprobe_core::collection_security::Source {
        collection,
        environment: env,
        folder: folder.map(str::to_string),
        script_hosts: given.script_hosts.clone(),
    })
}

/// `collection run`: the collection runner with no window.
fn collection_cmd(mut args: Vec<String>) {
    use webprobe_core::api_client::{self, Job, RunOptions};
    let flags = take_burp_flags(&mut args);
    fn fail(why: String) -> ! {
        eprintln!("webprobe-headless: collection run: {why}");
        std::process::exit(1)
    }
    if args.first().map(String::as_str) != Some("run") {
        usage_because("the collection command is: collection run");
    }
    args.remove(0);
    let project_file = take_project_file(&mut args);
    let name = take_opt(&mut args, "--collection");
    let folder = take_opt(&mut args, "--folder");
    let environment = take_opt(&mut args, "--env");
    let data_file = take_opt(&mut args, "--data");
    let whole = |flag: &str, v: String| -> u64 {
        v.parse()
            .unwrap_or_else(|_| usage_because(&format!("{flag} takes a number, not '{v}'")))
    };
    let iterations = take_opt(&mut args, "--iterations").map_or(0, |v| whole("--iterations", v));
    let delay = take_opt(&mut args, "--delay").map_or(0, |v| whole("--delay", v));
    let script_time = take_opt(&mut args, "--script-timeout")
        .map(|v| Duration::from_secs(whole("--script-timeout", v).clamp(1, 3600)));
    let junit = take_opt(&mut args, "--junit");
    let json_out = take_opt(&mut args, "--json");
    let bail = take_flag(&mut args, "--bail");
    let (given, secret) = collection_variables_from_args(&mut args);
    let certs = take_client_certs(&mut args);
    let scope_lists = take_scope_lists(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    let what = match (name, args.as_slice()) {
        (Some(name), []) => name,
        (None, [file]) => file.clone(),
        _ => usage_because("collection run takes a FILE, or --project FILE --collection NAME"),
    };
    let data = data_file.map(|path| {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| fail(format!("cannot read {path}: {e}")));
        api_client::parse_data(&text).unwrap_or_else(|e| fail(format!("{path}: {e}")))
    });
    if let Some(path) = &project_file
        && !std::path::Path::new(path).exists()
    {
        fail(format!("{path} does not exist"));
    }
    let shared = net::Shared::new();
    let mut loaded_certs = None;
    let opened = open_project_with(&shared, project_file.as_deref(), true, &mut loaded_certs);
    configure(&shared, &flags, certs, loaded_certs.as_ref());
    apply_scope_lists(&shared, &scope_lists);
    let source = collection_source(
        &shared,
        &what,
        folder.as_deref(),
        environment.as_deref(),
        &given,
        &secret,
    )
    .unwrap_or_else(|why| fail(why));
    let job = Job {
        collection: source.collection,
        environment: source.environment,
        folder: source.folder,
        options: RunOptions {
            iterations: usize::try_from(iterations).unwrap_or(usize::MAX),
            delay: Duration::from_millis(delay),
            bail,
            data: data.unwrap_or_default(),
            script_time,
            script_hosts: source.script_hosts,
        },
        allowed_files: Default::default(),
    };
    let report = api_client::run_collection(
        &shared,
        &job,
        &|p| api_client::scope_refusal(&shared, p),
        &|| false,
    )
    .unwrap_or_else(|e| fail(e.to_string()));
    for row in &report.rows {
        let outcome = match (&row.error, &row.skipped) {
            (Some(why), _) => report.masked(why),
            (None, Some(why)) => format!("not sent: {why}"),
            (None, None) => format!("{} {} ms", row.status, row.time_ms),
        };
        println!(
            "[{}] {}  {} {}  {outcome}  passed={} failed={}",
            row.iteration,
            row.name,
            row.method,
            report.masked(&row.url),
            row.passed(),
            row.failed_tests()
        );
        for test in &row.tests {
            if let webprobe_core::api_workbench::TestOutcome::Failed(why) = &test.outcome {
                println!(
                    "  FAIL {}: {}",
                    report.masked(&test.name),
                    report.masked(why)
                );
            }
        }
        for note in &row.notes {
            eprintln!("{}: {}", row.name, report.masked(note));
        }
        for line in &row.console {
            eprintln!("{}: console: {}", row.name, report.masked(line));
        }
    }
    let write = |path: &str, text: String| {
        if let Err(e) = std::fs::write(path, text) {
            fail(format!("could not write {path}: {e}"));
        }
    };
    if let Some(path) = &junit {
        write(path, report.to_junit());
    }
    if let Some(path) = &json_out {
        let text = serde_json::to_string_pretty(&report.to_json()).unwrap_or_default();
        write(path, text);
    }
    if let Some(path) = &project_file
        && let Err(e) = save_project(&shared, path, opened)
    {
        fail(e);
    }
    let t = report.totals();
    eprintln!(
        "{}",
        webprobe_core::util::plurals(format!(
            "{} request(s), {} without a response, {} not sent; tests: {} passed, {} failed, {} not run",
            t.requests, t.errors, t.skipped, t.passed, t.failed, t.not_run
        ))
    );
    if let Some(why) = &report.stopped {
        eprintln!("webprobe-headless: collection run: {why}");
    }
    // Before the code for a failed test, which says that the run completed.
    if report.ended_early().is_some() {
        std::process::exit(EXIT_ENDED_EARLY);
    }
    if report.failed() {
        std::process::exit(5);
    }
    if report.nothing_sent() {
        fail("nothing was sent".into());
    }
}

/// Consume both project aliases in their original order, including repeats.
fn take_project_file(args: &mut Vec<String>) -> Option<String> {
    let mut selected = None;
    while let Some(index) = args
        .iter()
        .position(|a| matches!(a.as_str(), "--project" | "--project-file"))
    {
        if index + 1 >= args.len() {
            usage();
        }
        selected = Some(args.remove(index + 1));
        args.remove(index);
    }
    selected
}

fn take_flag(args: &mut Vec<String>, name: &str) -> bool {
    match args.iter().position(|a| a == name) {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    }
}

/// Issues `scan` prints. Ids already stored in the opened project are left
/// out, so a saved project does not dump its history into the scan log.
/// With no opened project every issue is from this run.
fn issues_found_this_run<'a>(
    issues: &'a [scan::ScanIssue],
    opened: Option<&project::ProjectData>,
) -> Vec<&'a scan::ScanIssue> {
    let stored: HashSet<u64> = opened
        .map(|data| data.issues.iter().map(|issue| issue.id).collect())
        .unwrap_or_default();
    issues
        .iter()
        .filter(|issue| !stored.contains(&issue.id))
        .collect()
}

fn issue_json(i: &scan::ScanIssue) -> String {
    serde_json::json!({
        "name": i.name,
        "severity": i.sev,
        "confidence": i.confidence,
        "host": i.host,
        "path": i.path,
        "type_id": i.type_id,
        "detail": i.detail,
        "evidence": i.evidence.len(),
    })
    .to_string()
}

/// `--export-burp OUT [--burp-base BASE]`: after the run, write its history
/// into a copy of a Burp project. The base is the one named, else the file the
/// opened project was imported from, else none: a new Burp project.
fn take_burp_export(args: &mut Vec<String>) -> (Option<String>, Option<String>) {
    let out = take_opt(args, "--export-burp");
    let base = take_opt(args, "--burp-base");
    (out, base)
}

/// Write the run's results to the Burp project `out`. `saved` is the project
/// file, which was written first and now also remembers what `out` holds, so
/// that a later export onto it does not repeat this one.
fn export_burp(
    shared: &net::Shared,
    opened: Option<project::ProjectData>,
    base: Option<&str>,
    out: &str,
    saved: Option<&str>,
) {
    match webprobe_core::burp_project::export_opened(
        shared,
        opened.as_ref(),
        base.map(std::path::Path::new),
        std::path::Path::new(out),
    ) {
        Ok(report) => {
            for line in report.lines() {
                eprintln!("{line}");
            }
        }
        Err(e) => {
            eprintln!("could not export {out}: {e}");
            std::process::exit(1);
        }
    }
    if let Some(path) = saved
        && let Err(e) = save_project(shared, path, opened)
    {
        eprintln!("could not record the export in {path}: {e}");
        std::process::exit(1);
    }
}

fn save_project(
    shared: &net::Shared,
    path: &str,
    opened: Option<project::ProjectData>,
) -> Result<(), String> {
    // AR-02: everything the engine holds, not only history and issues. An
    // opened project keeps the rest of what it had (settings, tab groups).
    let data = project::capture_engine_over(shared, opened.unwrap_or_default());
    project::save(std::path::Path::new(path), &data).map_err(String::from)?;
    recovery_log::finish(shared);
    // #886 item 4: the desktop's warning for a file that holds keys.
    if project::snapshot_holds_client_keys(&data) {
        eprintln!(
            "{path} holds client certificate private keys as cleartext. Do not share it or attach it to a report."
        );
    }
    Ok(())
}

/// `--logger-export FILE` and `--logger-export-bodies` (NX-15). An extension
/// the export cannot write is a usage error, before anything runs.
fn take_logger_export(args: &mut Vec<String>) -> Option<(String, bool)> {
    let path = take_opt(args, "--logger-export");
    let bodies = take_flag(args, "--logger-export-bodies");
    if let Some(path) = &path
        && let Err(e) = logger_export::ExportFormat::from_path(path)
    {
        usage_because(&format!("--logger-export {e}"));
    }
    if path.is_none() && bodies {
        usage_because("--logger-export-bodies needs --logger-export");
    }
    path.map(|p| (p, bodies))
}

/// Start the export; a file that cannot be opened ends the run before
/// anything is sent.
fn start_logger_export(shared: &Arc<net::Shared>, export: Option<&(String, bool)>) {
    if let Some((path, bodies)) = export
        && let Err(e) = logger_export::start(shared, path, *bodies)
    {
        eprintln!("--logger-export: {e}");
        std::process::exit(1);
    }
}

/// Write what is left, close the file and say what became of it.
fn finish_logger_export(shared: &net::Shared) {
    logger_export::stop(shared);
    let status = logger_export::status(shared);
    if let Some(why) = &status.error {
        eprintln!("--logger-export: {why}");
    } else if !status.path.is_empty() {
        eprintln!(
            "{}",
            webprobe_core::util::plurals(format!(
                "exported {} Logger row(s) to {}",
                status.written, status.path
            ))
        );
    }
}

/// `--client-cert HOST=CERT.pem[,KEY.pem]` or `HOST=FILE.p12[,PASSWORD]`
/// (repeatable): the client TLS certificate presented to hosts matching
/// HOST. A .p12 or .pfx file needs its password, which may be blank. A file
/// that cannot be used ends the run before anything is sent.
fn take_client_certs(args: &mut Vec<String>) -> Vec<net::ClientCertRule> {
    let mut rules = Vec::new();
    while let Some(spec) = take_opt(args, "--client-cert") {
        match net::ClientCertRule::from_option(&spec) {
            Ok(rule) => rules.push(rule),
            Err(e) => {
                eprintln!("--client-cert {spec}: {e}");
                std::process::exit(1);
            }
        }
    }
    rules
}

/// `--scope-urls FILE` and `--scope-exclude-urls FILE` (#953), each
/// repeatable: the URL lists for the Scope tab's two tables.
#[derive(Default)]
struct ScopeLists {
    include: Vec<String>,
    exclude: Vec<String>,
}

fn take_scope_lists(args: &mut Vec<String>) -> ScopeLists {
    let mut lists = ScopeLists::default();
    while let Some(path) = take_opt(args, "--scope-urls") {
        lists.include.push(path);
    }
    while let Some(path) = take_opt(args, "--scope-exclude-urls") {
        lists.exclude.push(path);
    }
    lists
}

/// Add each list's rules to the scope, as the Scope tab's Load does, and
/// turn advanced scope control on, since those tables are what decide.
/// A file that cannot be read ends the run.
fn apply_scope_lists(shared: &net::Shared, lists: &ScopeLists) {
    let files = lists
        .include
        .iter()
        .map(|p| (p, true))
        .chain(lists.exclude.iter().map(|p| (p, false)));
    let mut any = false;
    for (path, include) in files {
        any = true;
        let option = if include {
            "--scope-urls"
        } else {
            "--scope-exclude-urls"
        };
        let text = net::read_url_list(std::path::Path::new(path)).unwrap_or_else(|e| {
            eprintln!("{option} {path}: {e}");
            std::process::exit(1);
        });
        let out = shared.scope.lock().import_url_list(&text, include);
        eprintln!(
            "{}",
            webprobe_core::util::plurals(format!(
                "scope: {path}: added {} {} rule(s), {} already there, {} line(s) not URLs",
                out.added,
                if include { "include" } else { "exclude" },
                out.present,
                out.bad
            ))
        );
    }
    if any {
        let mut scope = shared.scope.lock();
        if !scope.advanced_mode() {
            *scope = net::ScopeRules::with_advanced(
                scope.rules().to_vec(),
                scope.advanced_rules().to_vec(),
                true,
            );
            eprintln!("scope: advanced scope control is on for this run");
        }
    }
}

/// `--export-ca DIR` (#1038): write the CA certificate as PEM and DER into
/// DIR, as Discover and Proxy settings do, and say where. A folder that
/// cannot be written ends the run.
fn export_ca(shared: &net::Shared, dir: &str) {
    use webprobe_core::ca_export::{DER_NAME, PEM_NAME, write_ca};
    for (name, bytes) in [
        (PEM_NAME, shared.mitm.ca_pem().as_bytes().to_vec()),
        (DER_NAME, shared.mitm.ca_der().to_vec()),
    ] {
        match write_ca(dir, name, &bytes) {
            Ok(path) => eprintln!("CA certificate written to {}", path.display()),
            Err(e) => {
                eprintln!("--export-ca {dir}: {e}");
                std::process::exit(1);
            }
        }
    }
}

/// Command-line certificates go before the project's: the first match wins.
fn add_client_certs(shared: &net::Shared, rules: Vec<net::ClientCertRule>) {
    if !rules.is_empty() {
        shared.egress.client_certs.lock().splice(0..0, rules);
    }
}

/// --config-file's certificates go in front of the project's, merged the
/// way the desktop merges them: a project entry with the same host and
/// certificate is dropped, and each drop is printed (#698 l, #886 item 4).
fn add_config_certs(shared: &net::Shared, config: Vec<net::ClientCertRule>) {
    if config.is_empty() {
        return;
    }
    let (merged, notes) = {
        let certs = shared.egress.client_certs.lock();
        net::ClientCertRule::merge_config_rules(&config, &certs)
    };
    *shared.egress.client_certs.lock() = merged;
    for note in notes {
        eprintln!("{note}");
    }
}

/// --project names a file that exists: open it, as Burp's --project-file
/// does. Its settings and what it recorded go into the engine, and the run
/// adds to it. A file that cannot be read as a project ends the run, so it
/// is never overwritten.
#[cfg(test)]
fn open_project(shared: &Arc<net::Shared>, path: Option<&str>) -> Option<project::ProjectData> {
    let mut certs = None;
    let data = open_project_with(shared, path, true, &mut certs);
    print_client_cert_notes(shared, certs.as_ref());
    data
}

/// The client-certificate notes for the rules in effect (#698 a, i;
/// #886 item 6): printed once the config-file and command-line rules are in,
/// so a project entry they replaced gets no note about its key.
fn print_client_cert_notes(shared: &net::Shared, load: Option<&project::ClientCertLoad>) {
    let Some(load) = load else {
        return;
    };
    let rules = shared.egress.client_certs.lock().clone();
    for note in project::notes_for_effective_client_certs(load, &rules) {
        eprintln!("{note}");
    }
}

/// What a Burp file given as --project-file is told.
fn burp_given_as_project(path: &str) -> String {
    format!(
        "{path} is a Burp project, not a WebProbe one: start from it with proxy --burp-project {path} (scan --burp-project audits its items)"
    )
}

/// `proxy --burp-project FILE`: start the session from a Burp project, as the
/// burp_project_import tool does with into=new. The result is what a --project
/// save keeps beside what the session holds.
fn start_from_burp(
    shared: &net::Shared,
    path: &str,
) -> Result<project::ProjectData, webprobe_core::burp_project::BurpProjectError> {
    let (data, summary) =
        webprobe_core::burp_project::import_burp_project(std::path::Path::new(path))?;
    webprobe_core::burp_project::replace_session(shared, &data);
    for line in summary.lines() {
        eprintln!("{path}: {line}");
    }
    Ok(data)
}

/// Whether there is a project at `path`: its file, or the recovery log of a
/// run that was killed before it saved one.
fn project_exists(path: &str) -> bool {
    let file = std::path::Path::new(path);
    file.exists() || recovery_log::exists(file)
}

/// End the run: it would save to a project it is not allowed to save to, and
/// what it did would be lost. Nothing was sent so far.
fn project_is_held(path: &str) -> ! {
    eprintln!(
        "webprobe-headless: {path} is open in another WebProbe, and this run would save to it. Close the other one, or name another file with --project"
    );
    std::process::exit(1)
}

/// [`open_project`] that hands back the client-certificate load in `certs`
/// instead of printing its notes. A run that `saves` to the project ends here
/// when another WebProbe has it open; one that only reads it goes on.
fn open_project_with(
    shared: &Arc<net::Shared>,
    path: Option<&str>,
    saves: bool,
    certs: &mut Option<project::ClientCertLoad>,
) -> Option<project::ProjectData> {
    let path = path?;
    let file = std::path::Path::new(path);
    // Before the file is read, which takes long for a large one.
    if saves && project::hold::check_save(file).is_err() {
        project_is_held(path);
    }
    // #1771: what the run records before it saves outlives a crash.
    let keep_log = |known: recovery_log::Known| {
        match recovery_log::start(shared, file, known) {
            Ok(()) => {}
            // Opened by another one since it was looked at above.
            Err(recovery_log::RecoveryError::InUse(_)) if saves => project_is_held(path),
            Err(recovery_log::RecoveryError::InUse(_)) => eprintln!(
                "{path} is open in another WebProbe: it is read as last saved, and this run does not save to it"
            ),
            Err(e) => eprintln!("{e}"),
        }
    };
    if !project_exists(path) {
        // #642: a new project at this path gets its own id.
        webprobe_core::ext_calls::open_project_identity(shared, path, None);
        keep_log(recovery_log::Known::default());
        return None;
    }
    if webprobe_core::burp_project::is_burp_file(file) {
        eprintln!("{}", burp_given_as_project(path));
        std::process::exit(1);
    }
    match project::open(file) {
        Ok(data) => {
            // The port is --port, a headless proxy never holds a message,
            // and unfinished tasks stay in the file: listeners, interception
            // and those tasks are not restored.
            // #698 a, i: the desktop shows the certificate notes on open; a
            // headless run prints them, from the same one read of the key
            // files, once the rules in effect are known.
            *certs = Some(project::apply_engine_settings(shared, &data));
            project::apply_engine_content(shared, &data);
            // #642: the project's saved id (an older file: its path's id).
            webprobe_core::ext_calls::open_project_identity(shared, path, Some(&data.project_id));
            // #698 g: a project written by a newer build says so on load.
            if let Some(warning) = project::version_floor_warning(&data) {
                eprintln!("{warning}");
            }
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "opened {path}: {} exchange(s), {} issue(s)",
                    data.history.len(),
                    data.issues.len()
                ))
            );
            if let Some(text) = recovery_log::notice(&data) {
                eprintln!("{path}: {text}");
            }
            keep_log(recovery_log::Known::of(&data));
            Some(data)
        }
        Err(e) => {
            eprintln!("could not open {path}: {e}");
            std::process::exit(1);
        }
    }
}

/// R-16: the Bambda filter and custom column of headless proxy mode. Rows are
/// evaluated in bounded chunks; a script that fails to compile or throws is
/// reported and the run continues, so a broken script never stops the proxy.
struct BambdaPrint {
    filter: Option<(Program, String)>,
    column: Option<(Program, String)>,
}

/// Deadline of one row: the same bound the desktop tables use.
const BAMBDA_ROW: Duration = Duration::from_secs(10);

/// Compile deadline: a cold JVM + javac start can exceed the row bound
/// (same 60 s budget as the desktop preview/tables/scan checks).
const BAMBDA_COMPILE: Duration = Duration::from_secs(60);

/// The recorded exchanges a report on `issues` looks them up in.
fn report_rows(shared: &net::Shared, issues: &[scan::ScanIssue]) -> Vec<net::HistRow> {
    let mut rows = report::rows_named_by(issues, &shared.crawl.items, Which::All);
    rows.extend(report::rows_named_by(
        issues,
        &shared.history,
        Which::Proxied,
    ));
    rows
}

/// S-03: run a passive-check Bambda over `rows` and report what it raises
/// as "Bambda generated issue". A failed run is reported and skipped; it
/// never stops the proxy or the scan.
fn bambda_check(
    shared: &net::Shared,
    check: &(Program, String),
    rows: &[impl std::borrow::Borrow<net::HistEntry>],
) {
    if rows.is_empty() {
        return;
    }
    let (program, name) = check;
    match webprobe_core::bambda_scan::run_passive(
        program,
        rows.iter().map(|e| e.borrow()),
        BAMBDA_ROW,
    ) {
        Ok(report) => {
            if report.row_errors > 0 || report.skipped > 0 {
                eprintln!(
                    "{}",
                    webprobe_core::util::plurals(format!(
                        "bambda check {name}: {} exchange(s) threw or returned no AuditResult, {} too large to check",
                        report.row_errors, report.skipped
                    ))
                );
            }
            scan::add_passive_issues(shared, report.issues);
        }
        Err(e) => eprintln!("bambda check {name} failed: {e}"),
    }
}

fn cell_text(cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Text(text)) => text.clone(),
        Some(Cell::Failed(error)) => format!("Error: {error}"),
        None => String::new(),
    }
}

impl BambdaPrint {
    fn new(filter: Option<&str>, column: Option<&str>) -> Self {
        Self {
            filter: Self::load(filter, Kind::Filter),
            column: Self::load(column, Kind::Column),
        }
    }

    fn load(path: Option<&str>, kind: Kind) -> Option<(Program, String)> {
        let path = path?;
        let name = std::path::Path::new(path)
            .file_name()
            .map_or_else(|| path.to_string(), |n| n.to_string_lossy().into_owned());
        let source = match std::fs::read_to_string(path) {
            Ok(source) => source,
            Err(e) => {
                eprintln!("bambda: cannot read {path}: {e}");
                return None;
            }
        };
        let tools = webprobe_core::jdk::java_fetching()
            .map_err(|e| e.to_string())
            .and_then(|java| {
                let api = webprobe_core::paths::montoya_jar().map_err(|e| e.to_string())?;
                Ok((java, api))
            });
        let (java, api) = match tools {
            Ok(tools) => tools,
            Err(e) => {
                eprintln!("bambda: {path} needs a JDK 17+ and the Montoya API jar: {e}");
                return None;
            }
        };
        match Program::compile(&java, &api, kind, &source, BAMBDA_COMPILE) {
            Ok(program) => Some((program, name)),
            Err(e) => {
                eprintln!("bambda: {path}: {e}");
                None
            }
        }
    }

    /// The lines to print for these rows, in order.
    fn render(&mut self, rows: &[impl std::borrow::Borrow<net::HistEntry>]) -> Vec<String> {
        let mut out = Vec::new();
        for chunk in rows.chunks(webprobe_core::bambda::MAX_TABLE_ROWS) {
            let exchanges =
                || (chunk.iter()).map(|e| webprobe_core::bambda_rows::history_row(e.borrow()));
            let mut keep: Option<HashMap<u64, bool>> = None;
            if let Some((program, name)) = self.filter.take() {
                match program.apply(Kind::Filter, exchanges(), BAMBDA_ROW) {
                    Ok(outcome) => {
                        if outcome.row_errors > 0 {
                            eprintln!(
                                "{}",
                                webprobe_core::util::plurals(format!(
                                    "bambda filter {name}: {} row(s) threw; those rows are printed",
                                    outcome.row_errors
                                ))
                            );
                        }
                        for id in &outcome.skipped {
                            eprintln!(
                                "bambda: exchange {id} is too large for a script; printed unfiltered"
                            );
                        }
                        keep = Some(
                            outcome
                                .verdicts
                                .iter()
                                .map(|(id, verdict)| (*id, *verdict != Verdict::Hide))
                                .collect(),
                        );
                        self.filter = Some((program, name));
                    }
                    Err(e) => {
                        eprintln!("bambda filter {name} failed: {e}; printing unfiltered")
                    }
                }
            }
            let mut cells: Option<HashMap<u64, String>> = None;
            if let Some((program, name)) = self.column.take() {
                match program.apply(Kind::Column, exchanges(), BAMBDA_ROW) {
                    Ok(outcome) => {
                        if outcome.row_errors > 0 {
                            eprintln!(
                                "{}",
                                webprobe_core::util::plurals(format!(
                                    "bambda column {name}: {} row error(s)",
                                    outcome.row_errors
                                ))
                            );
                        }
                        cells = Some(
                            outcome
                                .cells
                                .iter()
                                .map(|(id, cell)| (*id, cell_text(Some(cell))))
                                .collect(),
                        );
                        self.column = Some((program, name));
                    }
                    Err(e) => {
                        eprintln!("bambda column {name} failed: {e}; no column from here")
                    }
                }
            }
            for entry in chunk.iter().map(|e| e.borrow()) {
                if keep
                    .as_ref()
                    .is_some_and(|keep| keep.get(&entry.id) == Some(&false))
                {
                    continue;
                }
                let mut line = format!(
                    "{}\t{}\t{}\t{}\t{}",
                    entry.id,
                    entry.method,
                    net::history_host(entry),
                    entry.path,
                    entry.status
                );
                if let Some(cells) = &cells {
                    line.push('\t');
                    line.push_str(cells.get(&entry.id).map_or("", String::as_str));
                }
                out.push(line);
            }
        }
        out
    }
}

/// #1313: whether `proxy` starts with task execution paused: when it opened
/// an existing project and `--unpause-spider-and-scanner` was not given, as
/// Burp documents the flag. `scan` never starts paused: it runs its scan.
fn proxy_starts_paused(opened_existing: bool, unpause: bool) -> bool {
    opened_existing && !unpause
}

fn proxy(mut args: Vec<String>) {
    let flags = take_burp_flags(&mut args);
    let mut config = load_burp_configs(&flags);
    let mut listener = std::mem::take(&mut config.listener);
    let api = std::mem::take(&mut config.api);
    // Without a --config-file the headless default stays 8090; with one,
    // the config's listener port applies and an explicit --port beats it.
    let default_port = if flags.config_files.is_empty() {
        8090
    } else {
        listener.port
    };
    let port_flag: Option<u16> =
        take_opt(&mut args, "--port").map(|p| p.parse().unwrap_or_else(|_| usage()));
    let port = port_flag.unwrap_or(default_port);
    // An explicit --port asks for the main listener.
    listener.running |= port_flag.is_some();
    listener.port = port;
    if !listener.running && !listener.others.iter().any(|l| l.enabled) {
        eprintln!("proxy listener disabled by configuration; nothing to do");
        std::process::exit(0);
    }
    // --project-file is Burp's name for --project.
    let project_file = take_project_file(&mut args);
    let (burp_out, burp_base) = take_burp_export(&mut args);
    let burp_project = take_opt(&mut args, "--burp-project");
    if burp_project.is_some()
        && let Some(path) = project_file.as_deref()
        && project_exists(path)
    {
        usage_because(&format!(
            "--burp-project starts a new project: {path} already exists"
        ));
    }
    let seconds: Option<u64> =
        take_opt(&mut args, "--seconds").map(|s| s.parse().unwrap_or_else(|_| usage()));
    // R-16: the headless entry point applies the same Bambda filter and custom
    // column the desktop tables do.
    // Run as a service: with no terminal, standard input is closed (or
    // /dev/null) from the start, and "stop on end of input" would end the
    // proxy at once. --daemon stops only on SIGINT / SIGTERM (or --seconds).
    let daemon = take_flag(&mut args, "--daemon");
    // Scans started over the REST API in this mode need payloads too.
    let collaborator = take_opt(&mut args, "--collaborator");
    let collab_args = take_collab_args(&mut args);
    let bambda_filter = take_opt(&mut args, "--bambda-filter");
    let bambda_column = take_opt(&mut args, "--bambda-column");
    let bambda_check_file = take_opt(&mut args, "--bambda-check");
    let scan_concurrency = take_scan_concurrency(&mut args);
    let scanner_history = take_scanner_history(&mut args);
    let static_js = take_static_js(&mut args);
    let client_certs = take_client_certs(&mut args);
    let export_ca_dir = take_opt(&mut args, "--export-ca");
    let scope_lists = take_scope_lists(&mut args);
    let sensitive_rules = take_opt(&mut args, "--sensitive-rules");
    let logger_export = take_logger_export(&mut args);
    let extensions = take_extension_args(&mut args, |k| std::env::var(k).ok());
    let authz_live = take_authz_live(&mut args);
    if let Some(problem) = leftover_problem(&args, false) {
        usage_because(&problem);
    }
    let shared = net::Shared::new();
    // The project's settings first; options given on the command line win.
    let mut cert_load = None;
    let opened = open_project_with(&shared, project_file.as_deref(), true, &mut cert_load);
    // #1313: Burp pauses the scanner when it opens an existing project,
    // unless --unpause-spider-and-scanner is given (R-15 research notes).
    if proxy_starts_paused(opened.is_some(), flags.unpause_spider_and_scanner) {
        webprobe_core::tasks::set_task_execution_paused(&shared, true);
        eprintln!(
            "task execution is paused: an existing project was opened (--unpause-spider-and-scanner runs it)"
        );
    }
    // Before the config files and the command line, whose scope wins.
    let opened = match burp_project.as_deref() {
        Some(burp) => Some(start_from_burp(&shared, burp).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1);
        })),
        None => opened,
    };
    // #1007: the user's enabled library BChecks run here too.
    webprobe_core::bcheck_library::install(
        &shared,
        webprobe_core::bcheck_library::library_dir().as_deref(),
    );
    apply_run_config(&shared, &flags, config, client_certs, cert_load.as_ref());
    if let Some(dir) = export_ca_dir.as_deref() {
        export_ca(&shared, dir);
    }
    static_js.apply(&shared);
    apply_scanner_history(&shared, scanner_history);
    apply_scope_lists(&shared, &scope_lists);
    apply_sensitive_rules(&shared, sensitive_rules.as_deref());
    // After the config files' resource pool, so the flag wins.
    if let Some(n) = scan_concurrency {
        shared.scan_cfg.concurrency.store(n, Ordering::SeqCst);
    }
    let collab_pump =
        pick_collaborator(collaborator, &collab_args, opened.as_ref()).map(|choice| {
            let keep = project_file.is_some();
            start_collaborator(&shared, &choice, collab_timing(opened.as_ref(), keep))
        });
    if api.enabled {
        // Burp serves the REST API from the running app; for the headless
        // binary that is the long-lived proxy mode. The key is never
        // printed (Burp shows it in its UI; a headless process refuses to
        // start without one instead).
        let defs = report::KnowledgeBase::discover().rest_api_definitions();
        match rest_api::start(&shared, &api, defs) {
            Ok(api_address) => {
                eprintln!("REST API listening on {api_address}");
                webprobe_core::burp_config::api_state(&shared)
                    .started
                    .store(true, Ordering::SeqCst);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
    *webprobe_core::burp_config::api_state(&shared).config.lock() = api;
    // The run's settings, scope and certificates are all in place: extensions
    // start now, so their own start-up requests see them.
    load_extensions_or_exit(&shared, &extensions, opened.as_ref());
    start_logger_export(&shared, logger_export.as_ref());
    if let Some(live) = &authz_live {
        live.start(&shared).unwrap_or_else(|e| {
            eprintln!("--authz-live: {e}");
            std::process::exit(1);
        });
    }
    // The matrix rows of an opened project are not printed again.
    let mut authz_printed = newest_authz_row(&shared);
    if let Err(e) = listener.apply(&shared) {
        eprintln!("--config-file: proxy listeners: {e}");
        std::process::exit(1);
    }
    // Stop on end of standard input (Ctrl+D, or the parent closing it), and
    // on Ctrl+C / SIGTERM: the run then ends normally, so --project is saved.
    // The signals are taken before the proxy listens: whoever waits for
    // "proxy listening" may stop the run right after it, and a signal nobody
    // takes ends the process without a save.
    let stdin_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        let _ = signal_hook::flag::register(sig, stdin_closed.clone());
    }
    net::start_proxy(shared.clone());
    // UG-2: a project's live active audits run in this long-lived mode.
    webprobe_core::live_active::ensure_feeder(&shared);
    let started = Instant::now();
    // The listeners that are switched on, each once it accepts.
    let wanted: Vec<bool> = std::iter::once(listener.running)
        .chain(listener.others.iter().map(|l| l.enabled))
        .collect();
    loop {
        let status = net::listener_status(&shared);
        let on = status.iter().zip(&wanted).filter(|(_, wanted)| **wanted);
        if let Some(((address, ..), _)) = on.clone().find(|((_, running, _), _)| !running) {
            if started.elapsed() > Duration::from_secs(5) {
                eprintln!("could not listen on {address}");
                std::process::exit(1);
            }
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        on.for_each(|((address, ..), _)| eprintln!("proxy listening on {address}"));
        break;
    }
    if seconds.is_none() && !daemon {
        let flag = stdin_closed.clone();
        webprobe_core::util::spawn_contained("webprobe-headless", move || {
            for _ in std::io::stdin().lock().lines() {}
            flag.store(true, Ordering::SeqCst);
        });
    }
    let mut printer = BambdaPrint::new(bambda_filter.as_deref(), bambda_column.as_deref());
    let check = BambdaPrint::load(bambda_check_file.as_deref(), Kind::PassiveCheck);
    // How far the history has been read, and the last id printed.
    let (mut at, mut printed) = (webprobe_core::history::Cursor::default(), 0u64);
    // AR-06: the engine's wake-up call ends the wait below as soon as there
    // is something new, instead of this loop looking every 200 ms.
    let (woken_tx, woken) = std::sync::mpsc::channel::<()>();
    shared.set_waker(Arc::new(move || {
        let _ = woken_tx.send(());
    }));
    loop {
        // Copy only the new rows out, and before printing: a slow pipe must
        // not hold the history lock every proxy thread needs to record. The
        // lines are the proxied exchanges, and the custom passive check runs
        // on them; a Scanner or crawl request that is also listed in history
        // (#1666) is neither printed nor checked.
        let last = printed;
        let mut fresh = shared.history.read_new(&mut at, |row| {
            printed = printed.max(row.id);
            (row.id > last && row.source.is_proxy()).then(|| row.entry())
        });
        if fresh.is_none() {
            // Rows were removed: read again, printing none twice.
            fresh = shared.history.read_new(&mut at, |row| {
                printed = printed.max(row.id);
                (row.id > last && row.source.is_proxy()).then(|| row.entry())
            });
        }
        if let Some(fresh) = fresh.filter(|rows| !rows.is_empty()) {
            for row in printer.render(&fresh) {
                println!("{row}");
            }
            if let Some(check) = &check {
                bambda_check(&shared, check, &fresh);
            }
        }
        if authz_live.is_some() {
            print_authz_rows(&shared, &mut authz_printed);
        }
        let done = stdin_closed.load(Ordering::SeqCst)
            || seconds.is_some_and(|s| started.elapsed() >= Duration::from_secs(s));
        if done {
            break;
        }
        // The bound is for the end conditions, which are flags and a clock.
        let _ = woken.recv_timeout(Duration::from_millis(200));
        while woken.try_recv().is_ok() {}
    }
    if authz_live.is_some() {
        finish_authz_live(&shared, &mut authz_printed);
    }
    // A scan started over the REST API is not waited for; its browser does
    // not stay behind (#1829).
    webprobe_core::driven_browser::end_all();
    if let Some(pump) = collab_pump {
        // One last poll and match before the issues are listed and saved.
        pump.finish(Duration::from_secs(2));
    }
    // AR-05: live audits run on their own thread; let the last ones finish
    // before the issues are listed and saved.
    net::close_open_rows(&shared);
    if !net::live_audit(&shared).wait_idle(Duration::from_secs(10)) {
        eprintln!("some passive audits were still running after 10 s; their issues are not listed");
    }
    if !webprobe_core::live_active::wait_idle(&shared, Duration::from_secs(60)) {
        eprintln!("some items of live active audits were not audited before the run ended");
    }
    finish_logger_export(&shared);
    report_stopped_extensions(&shared);
    settle_sensitive(&shared);
    let issues = shared.issues.lock().clone();
    for i in &issues {
        eprintln!("issue: {}", issue_json(i));
    }
    let kept = burp_out.as_ref().and_then(|_| opened.clone());
    if let Some(path) = &project_file {
        match save_project(&shared, path, opened) {
            Ok(()) => eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "saved {} exchange(s) and {} issue(s) to {path}",
                    shared.history.len(),
                    issues.len()
                ))
            ),
            Err(e) => {
                eprintln!("could not save {path}: {e}");
                std::process::exit(1);
            }
        }
    }
    if let Some(out) = &burp_out {
        let base = burp_base.as_deref();
        export_burp(&shared, kept, base, out, project_file.as_deref());
    }
    end_run(&shared, 0);
}

/// AR-02: start the engine's Collaborator worker for `server`
/// (`webprobe_core::collab_pump`). Exits the process when the server cannot
/// be registered with.
/// The poll interval and retention the opened project saves (#1308): the
/// desktop app applies them to its Collaborator, so a headless run does too.
/// With `keep` the run saves a project, and so its sessions.
fn collab_timing(
    opened: Option<&project::ProjectData>,
    keep: bool,
) -> webprobe_core::collab_pump::Timing {
    let mut timing = opened
        .map(|d| webprobe_core::collab_pump::Timing {
            poll_secs: d.collaborator.poll_secs,
            retention_secs: d.collaborator.retention_secs,
            ..Default::default()
        })
        .unwrap_or_default();
    timing.keep = keep;
    timing
}

fn start_collaborator(
    shared: &Arc<net::Shared>,
    choice: &CollabChoice,
    timing: webprobe_core::collab_pump::Timing,
) -> webprobe_core::collab_pump::Pump {
    let server = &choice.server;
    if choice.restored {
        eprintln!("{}", egress_note(server));
    }
    match webprobe_core::collab_pump::start_configured(shared, server, &choice.token, timing) {
        Ok(pump) => {
            eprintln!("Collaborator payloads use {}", pump.domain);
            if pump.waiting > 0 {
                eprintln!(
                    "{}",
                    webprobe_core::util::plurals(format!(
                        "waiting again for calls to {} id(s) saved in the project",
                        pump.waiting
                    ))
                );
            }
            for e in &pump.errors {
                eprintln!("saved Collaborator session: {e}");
            }
            pump
        }
        Err(e) => {
            eprintln!("--collaborator {server}: {e}");
            if choice.token.is_empty() {
                eprintln!(
                    "If this server needs an auth token, give it with --collaborator-token-env NAME or --collaborator-token-file PATH."
                );
            }
            std::process::exit(1);
        }
    }
}

/// The Collaborator server a run uses, its token, and whether it came from
/// the project file.
#[derive(PartialEq, Eq)]
struct CollabChoice {
    server: String,
    token: String,
    restored: bool,
}

/// The token never shows in debug output or a failed assertion.
impl std::fmt::Debug for CollabChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CollabChoice")
            .field("server", &self.server)
            .field(
                "token",
                &if self.token.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("restored", &self.restored)
            .finish()
    }
}

/// What `--collaborator-from-project` and the token options say, taken out of
/// the arguments. The token is read from the environment or a file, never
/// from the command line.
struct CollabArgs {
    from_project: bool,
    token_env: Option<String>,
    token_file: Option<String>,
}

fn take_collab_args(args: &mut Vec<String>) -> CollabArgs {
    CollabArgs {
        from_project: take_flag(args, "--collaborator-from-project"),
        token_env: take_opt(args, "--collaborator-token-env"),
        token_file: take_opt(args, "--collaborator-token-file"),
    }
}

/// The Collaborator token from --collaborator-token-env or
/// --collaborator-token-file, with the environment lookup given, so a test does
/// not depend on the process environment (#887). A token with a control
/// character is refused here, naming where it came from.
fn read_collab_token_with(
    a: &CollabArgs,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let (token, source) = match (&a.token_env, &a.token_file) {
        (Some(_), Some(_)) => {
            return Err(
                "give --collaborator-token-env or --collaborator-token-file, not both".into(),
            );
        }
        (Some(name), None) => (
            env(name).map(|t| t.trim().to_string()).ok_or_else(|| {
                format!("--collaborator-token-env {name}: the variable is not set")
            })?,
            format!("--collaborator-token-env {name}"),
        ),
        (None, Some(path)) => (
            std::fs::read_to_string(path)
                .map(|t| t.trim().to_string())
                .map_err(|e| format!("--collaborator-token-file {path}: {e}"))?,
            format!("--collaborator-token-file {path}"),
        ),
        (None, None) => return Ok(String::new()),
    };
    webprobe_core::interactsh::check_token(&token).map_err(|e| format!("{source}: {e}"))?;
    Ok(token)
}

/// Pick the Collaborator server. An explicit `--collaborator SERVER` wins.
/// The server saved in the project is used only when asked for with
/// `--collaborator-from-project`: restoring it unasked would send payload
/// traffic to a server the user did not name on this run.
fn choose_collaborator(
    explicit: Option<String>,
    args: &CollabArgs,
    saved: Option<&str>,
) -> Result<Option<CollabChoice>, String> {
    choose_collaborator_with(explicit, args, saved, &|name| std::env::var(name).ok())
}

fn choose_collaborator_with(
    explicit: Option<String>,
    args: &CollabArgs,
    saved: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<CollabChoice>, String> {
    let token = read_collab_token_with(args, env)?;
    if let Some(server) = explicit {
        return Ok(Some(CollabChoice {
            server,
            token,
            restored: false,
        }));
    }
    if !args.from_project {
        return Ok(None);
    }
    match saved.map(str::trim).filter(|s| !s.is_empty()) {
        Some(server) => Ok(Some(CollabChoice {
            server: server.to_string(),
            token,
            restored: true,
        })),
        None => Err("--collaborator-from-project: the project file saves no Collaborator server (use --project FILE, or --collaborator SERVER)".into()),
    }
}

fn egress_note(server: &str) -> String {
    format!(
        "Collaborator: using the server saved in the project, {server}. Payload hits leave this machine for that server; a public relay is a third party and can see them. Only use a project file you trust, since a project can name any server."
    )
}

fn pick_collaborator(
    explicit: Option<String>,
    args: &CollabArgs,
    opened: Option<&project::ProjectData>,
) -> Option<CollabChoice> {
    let saved = opened.and_then(|d| d.collaborator.server.as_deref());
    match choose_collaborator(explicit, args, saved) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

/// The catalogue ids named by `--disable-check`: an exact id, or an id
/// without its `active.`/`passive.` prefix. The first unknown name is the
/// error.
fn resolve_check_ids(names: &[String]) -> Result<Vec<&'static str>, String> {
    let catalogue = webprobe_core::scan::check_catalogue();
    names
        .iter()
        .map(|name| {
            catalogue
                .iter()
                .map(|(id, _, _)| *id)
                .find(|id| *id == name || id.split_once('.').is_some_and(|(_, bare)| bare == name))
                .ok_or_else(|| name.clone())
        })
        .collect()
}

/// Says at scan start when a check is on but lacks the data it needs
/// (roadmap review G-4): a retire.js repository, the CVE List. Without it
/// the check reports nothing, which would otherwise look like a clean result.
fn missing_data_notes(shared: &net::Shared) {
    let config = scan_config::run_config(shared).lock().clone();
    let extra = scan_config::run_extra_checks(shared);
    for (id, own) in [
        (
            webprobe_passive_checks::retirejs::CH_VULNERABLE_JS.id,
            false,
        ),
        (webprobe_passive_checks::known_cves::CH_KNOWN_CVES.id, true),
    ] {
        if (own && !extra) || !config.check_enabled(id) {
            continue;
        }
        if let Some(note) = scan::check_note(id) {
            eprintln!("note: {note}");
        }
    }
}

/// The folder that `path` is to be written in, when there is none.
fn missing_folder(path: &str) -> Option<String> {
    let folder = std::path::Path::new(path).parent()?;
    (!folder.as_os_str().is_empty() && !folder.is_dir()).then(|| folder.display().to_string())
}

/// The exit code of a scan none of whose targets gave a response.
/// docs/HEADLESS-CI.md lists the codes.
const EXIT_NO_ANSWER: i32 = 7;

fn scan_urls(mut args: Vec<String>) {
    let flags = take_burp_flags(&mut args);
    let config = load_burp_configs(&flags);
    let crawl = take_flag(&mut args, "--crawl");
    let report_file = take_opt(&mut args, "--report");
    // Roadmap F-20: JUnit XML beside --report's formats, and a severity
    // threshold that decides the process exit code.
    let junit_file = take_opt(&mut args, "--junit");
    // RV-17: requests sent per check, as JSON.
    let check_stats_file = take_opt(&mut args, "--check-stats");
    // Roadmap F-24: compare the run's issues with an earlier project's.
    let baseline_file = take_opt(&mut args, "--baseline");
    let diff_report_file = take_opt(&mut args, "--diff-report");
    if diff_report_file.is_some() && baseline_file.is_none() {
        usage_because("--diff-report needs --baseline");
    }
    let fail_on = match take_opt(&mut args, "--fail-on").as_deref() {
        None => None,
        Some("high") => Some(0),
        Some("medium") => Some(1),
        Some("low") => Some(2),
        Some("info") | Some("information") => Some(3),
        Some(_) => usage(),
    };
    // AR-02: out-of-band checks need Collaborator payloads, which only the
    // desktop app used to mint. Opt-in: the scan contacts this server.
    let collaborator = take_opt(&mut args, "--collaborator");
    let collab_args = take_collab_args(&mut args);
    let collaborator_wait: u64 = take_opt(&mut args, "--collaborator-wait")
        .map(|s| s.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(10);
    let bambda_check_file = take_opt(&mut args, "--bambda-check");
    let scan_concurrency = take_scan_concurrency(&mut args);
    let scanner_history = take_scanner_history(&mut args);
    // AR-02: keep the scan as a project the desktop app can open.
    let project_file = take_opt(&mut args, "--project");
    let (burp_out, burp_base) = take_burp_export(&mut args);
    // S-04: static JavaScript analysis (off unless asked for).
    let static_js = take_static_js(&mut args);
    // Settings > Scanner > "WebProbe extra checks" (checks Burp does not
    // have, such as gRPC field injection), off unless asked for.
    let extra_checks = take_flag(&mut args, "--extra-checks");
    let discover_content = take_flag(&mut args, "--discover-content");
    let discover_params = take_flag(&mut args, "--discover-params");
    let extended_crawl = take_flag(&mut args, "--extended-crawl");
    // WebProbe: time-based probes beside the host's other requests.
    let parallel_timing = take_flag(&mut args, "--parallel-timing");
    // #1767: the smuggling and desync checks, off unless asked for.
    let desync_checks = take_flag(&mut args, "--desync-checks");
    // PUT, PATCH and DELETE requests of the scan's own, off unless asked for.
    let write_methods = take_flag(&mut args, "--write-methods");
    // #2219: no account made on the target.
    let no_self_register = take_flag(&mut args, "--no-self-register");
    // No login form is tried with a made-up name.
    let no_login_failures = take_flag(&mut args, "--no-login-failures");
    // The crawl follows links and clicks only.
    let no_submit_forms = take_flag(&mut args, "--no-submit-forms");
    // Scripts and data of the pages, from hosts out of scope too.
    let other_hosts = take_flag(&mut args, "--other-hosts");
    let user_agent = take_opt(&mut args, "--user-agent");
    // A new connection for each request of the scan (#2162).
    let new_connections = take_flag(&mut args, "--no-connection-reuse");
    // Checks to leave out, by id (`active.client-side-desync`) or by id
    // without its `active.`/`passive.` prefix; `--list-checks` prints them.
    if take_flag(&mut args, "--list-checks") {
        for (id, issue, scope) in webprobe_core::scan::check_catalogue() {
            println!("{id}\t{scope}\t{issue}");
        }
        return;
    }
    let mut disable_names = Vec::new();
    while let Some(name) = take_opt(&mut args, "--disable-check") {
        disable_names.extend(
            name.split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_string),
        );
    }
    let disabled_checks = match resolve_check_ids(&disable_names) {
        Ok(ids) => ids,
        Err(unknown) => {
            eprintln!(
                "unknown check {unknown:?}; `webprobe-headless scan --list-checks` lists them"
            );
            std::process::exit(2);
        }
    };
    // Settings > Crawl > "JavaScript crawl engine": auto (the default: the
    // WebProbe build of Obscura when installed, else Chromium), chromium,
    // obscura (driven over DevTools behind a confining proxy) or lightpanda.
    let crawl_engine = match take_opt(&mut args, "--crawl-engine").as_deref() {
        None => None,
        Some(e) if e.eq_ignore_ascii_case("auto") => Some(String::new()),
        Some(e) if e.eq_ignore_ascii_case("chromium") => Some("Chromium".to_string()),
        Some(e) if e.eq_ignore_ascii_case("obscura") => Some("Obscura".to_string()),
        Some(e) if e.eq_ignore_ascii_case("lightpanda") => Some("Lightpanda".to_string()),
        Some(_) => usage(),
    };
    let speed = match take_opt(&mut args, "--speed").as_deref() {
        None => None,
        Some("normal") => Some(1),
        Some("fast") => Some(0),
        Some("thorough") => Some(2),
        Some(_) => usage(),
    };
    // Whole requests to audit as written (a POST, a JSON body, a session
    // cookie), beside or instead of URLs. --https sends every --request
    // file over TLS.
    let mut request_files = Vec::new();
    while let Some(path) = take_opt(&mut args, "--request") {
        request_files.push(path);
    }
    let request_https = take_flag(&mut args, "--https");
    // A session the tester already has (an SSO login no form can replay):
    // the named environment variable holds "name=value; other=value", sent
    // with every crawl and audit request to the hosts of the scan's URLs.
    // The value is read from the environment so it never shows in `ps`.
    let session_cookies = take_opt(&mut args, "--session-cookie-env").map(|name| {
        std::env::var(&name)
            .unwrap_or_else(|_| usage_because(&format!("--session-cookie-env: {name} is not set")))
    });
    // R-16: Burp's API-only scan. Each operation of an OpenAPI / Swagger
    // JSON, Postman collection or WSDL becomes a request to audit;
    // --api-base replaces the definition's server URL.
    let mut api_files = Vec::new();
    while let Some(path) = take_opt(&mut args, "--api-definition") {
        api_files.push(path);
    }
    let api_base = take_opt(&mut args, "--api-base");
    // Phase 5: saved collections, scanned with their own auth.
    let mut api_collections = Vec::new();
    while let Some(name) = take_opt(&mut args, "--api-collection") {
        api_collections.push(name);
    }
    let api_folder = take_opt(&mut args, "--api-folder");
    let api_environment = take_opt(&mut args, "--api-environment");
    if api_collections.is_empty() && (api_folder.is_some() || api_environment.is_some()) {
        usage_because("--api-folder and --api-environment need --api-collection");
    }
    let api_secret: HashSet<String> = args
        .windows(2)
        .filter(|w| w[0] == "--api-var-env")
        .filter_map(|w| w[1].split_once('=').map(|(name, _)| name.to_string()))
        .collect();
    let api_list = take_flag(&mut args, "--api-list");
    let api_fail_on_test = take_flag(&mut args, "--api-fail-on-test");
    let api_ws = api_workspace_from_args(&mut args, |k| std::env::var(k).ok())
        .unwrap_or_else(|why| usage_because(&why));
    // G-6: items Burp saved as XML (Save items) are audited as they are.
    let mut burp_item_files = Vec::new();
    while let Some(path) = take_opt(&mut args, "--burp-items") {
        burp_item_files.push(path);
    }
    let mut burp_project_files = Vec::new();
    while let Some(path) = take_opt(&mut args, "--burp-project") {
        burp_project_files.push(path);
    }
    let client_certs = take_client_certs(&mut args);
    let export_ca_dir = take_opt(&mut args, "--export-ca");
    let scope_lists = take_scope_lists(&mut args);
    let sensitive_rules = take_opt(&mut args, "--sensitive-rules");
    let logger_export = take_logger_export(&mut args);
    let extensions = take_extension_args(&mut args, |k| std::env::var(k).ok());
    if let Some(problem) = scan_leftover_problem(
        &args,
        request_files.is_empty()
            && api_files.is_empty()
            && api_collections.is_empty()
            && burp_item_files.is_empty()
            && burp_project_files.is_empty(),
    ) {
        usage_because(&problem);
    }
    let api_requests = api_definition_requests(&api_files, api_base.as_deref(), &api_ws);
    if api_list {
        for (_, ops, ws) in &api_requests {
            for op in ops {
                let off = if ws.disabled.contains(&op.name) {
                    "\toff"
                } else {
                    ""
                };
                println!("{}{off}", op.name);
            }
        }
        return;
    }
    let mut burp_items: Vec<webprobe_core::net::HistEntry> = burp_item_files
        .iter()
        .flat_map(|path| {
            let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
                eprintln!("could not read {path}: {e}");
                std::process::exit(1);
            });
            let items = webprobe_core::burp_items::parse(&text).unwrap_or_else(|e| {
                eprintln!("{path}: {e}");
                std::process::exit(1);
            });
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!("{path}: {} item(s) to audit", items.len()))
            );
            items
        })
        .collect();
    for path in &burp_project_files {
        let (data, summary) =
            webprobe_core::burp_project::import_burp_project(std::path::Path::new(path))
                .unwrap_or_else(|e| {
                    eprintln!("{e}");
                    std::process::exit(1);
                });
        for line in summary.lines() {
            eprintln!("{path}: {line}");
        }
        burp_items.extend(data.history.iter().map(|h| h.to_entry()));
    }
    let requests: Vec<Vec<u8>> = request_files
        .iter()
        .map(|path| {
            std::fs::read(path).unwrap_or_else(|e| {
                eprintln!("could not read {path}: {e}");
                std::process::exit(1);
            })
        })
        .collect();
    // Checked before the first request, not when the scan is over.
    for path in [
        &report_file,
        &junit_file,
        &check_stats_file,
        &diff_report_file,
    ]
    .into_iter()
    .flatten()
    {
        if let Some(folder) = missing_folder(path) {
            eprintln!("could not write {path}: there is no folder {folder}");
            std::process::exit(1);
        }
    }
    let baseline = baseline_file.map(|path| match project::load(std::path::Path::new(&path)) {
        Ok(data) => (path, data.issues),
        Err(e) => {
            eprintln!("could not read baseline {path}: {e}");
            std::process::exit(1);
        }
    });
    let shared = net::Shared::new();
    // The project's settings first; options given on the command line win.
    let mut cert_load = None;
    let opened = open_project_with(&shared, project_file.as_deref(), true, &mut cert_load);
    // #1007: the user's enabled library BChecks run here too.
    webprobe_core::bcheck_library::install(
        &shared,
        webprobe_core::bcheck_library::library_dir().as_deref(),
    );
    apply_run_config(&shared, &flags, config, client_certs, cert_load.as_ref());
    if let Some(dir) = export_ca_dir.as_deref() {
        export_ca(&shared, dir);
    }
    if let Some(speed) = speed {
        shared.scan_cfg.speed.store(speed, Ordering::SeqCst);
    }
    if extra_checks {
        shared.scan_cfg.extra_checks.store(true, Ordering::SeqCst);
    }
    if let Some(engine) = crawl_engine {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .crawl
            .engine = engine;
    }
    if desync_checks {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .desync_checks = true;
    }
    if new_connections {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .reuse_connections = false;
    }
    if write_methods {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .write_methods = true;
    }
    if no_self_register {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .crawl
            .self_register = false;
    }
    if no_login_failures {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .crawl
            .login_failures = false;
    }
    if no_submit_forms {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .crawl
            .submit_forms = false;
    }
    if other_hosts {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .crawl
            .other_hosts = true;
    }
    if let Some(agent) = user_agent {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .crawl
            .user_agent = agent;
    }
    if parallel_timing {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .parallel_timing = true;
    }
    if !disabled_checks.is_empty() {
        webprobe_core::scan_config::shared_config(&shared)
            .lock()
            .disabled_checks
            .extend(disabled_checks.iter().map(|id| id.to_string()));
    }
    if discover_content || discover_params || extended_crawl {
        let config = webprobe_core::scan_config::shared_config(&shared);
        let mut config = config.lock();
        config.crawl.discover_content |= discover_content;
        config.crawl.discover_params |= discover_params;
        config.crawl.extended_links |= extended_crawl;
    }
    apply_scanner_history(&shared, scanner_history);
    start_logger_export(&shared, logger_export.as_ref());
    apply_scope_lists(&shared, &scope_lists);
    apply_sensitive_rules(&shared, sensitive_rules.as_deref());
    // After the config files' resource pool, so the flag wins.
    if let Some(n) = scan_concurrency {
        shared.scan_cfg.concurrency.store(n, Ordering::SeqCst);
    }
    if let Some(cookies) = &session_cookies {
        let mut hosts: Vec<String> = args
            .iter()
            .filter_map(|a| a.split_once("://"))
            .map(|(_, rest)| {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                let host = authority.rsplit('@').next().unwrap_or("");
                host.split(':').next().unwrap_or("").to_ascii_lowercase()
            })
            .filter(|h| !h.is_empty())
            .collect();
        hosts.sort();
        hosts.dedup();
        for host in &hosts {
            let kept = webprobe_core::crawl_login::seed(&shared, host, cookies);
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!("session: {kept} cookie(s) set for {host}"))
            );
        }
        if hosts.is_empty() {
            eprintln!("session: --session-cookie-env needs a URL to scan; no cookie was set");
        }
    }
    static_js.apply(&shared);
    // The run's settings, scope and certificates are all in place: extensions
    // start now, so their own start-up requests see them.
    load_extensions_or_exit(&shared, &extensions, opened.as_ref());
    // S-03: enabled active Bambda checks take part in this scan, so they
    // are loaded before it starts.
    let active_checks = webprobe_core::bambda_active::load_enabled(&shared);
    if active_checks > 0 {
        eprintln!(
            "{}",
            webprobe_core::util::plurals(format!(
                "{active_checks} Bambda active scan check(s) loaded"
            ))
        );
    }
    let pump = pick_collaborator(collaborator, &collab_args, opened.as_ref()).map(|choice| {
        start_collaborator(
            &shared,
            &choice,
            collab_timing(opened.as_ref(), project_file.is_some()),
        )
    });
    let signals = ScanSignals::watch(&shared);
    let started = Instant::now();
    let mut sent = Vec::new();
    for (path, raw) in request_files.iter().zip(&requests) {
        match webprobe_core::crawl::fetch_request(&shared, request_https, raw) {
            Ok(e) => sent.push(e),
            Err(why) => {
                eprintln!("{path}: {why}");
                std::process::exit(1);
            }
        }
    }
    // The targets that gave no response, each with the reason.
    let mut silent: Vec<String> = (request_files.iter().zip(&sent))
        .filter(|(_, e)| webprobe_core::crawl::no_response(e))
        .map(|(path, e)| format!("{path}: {}", e.note.as_deref().unwrap_or("no response")))
        .collect();
    // An item of a Burp file has its response from there.
    let mut answered = !burp_items.is_empty();
    sent.extend(burp_items);
    let mut api_tests_failed = 0;
    let mut api_test_cases: Vec<webprobe_report::junit::ApiTestCase> = Vec::new();
    for (file, ops, ws) in &api_requests {
        let go_on = || signals.stopped_by().is_none();
        let run =
            webprobe_core::api_workbench::run_operations(&shared, ops, ws, &go_on, &mut |line| {
                eprintln!("{file}: {line}")
            });
        if !run.tests.is_empty() {
            eprintln!(
                "{file}: tests: {} passed, {} failed, {} not run",
                run.passed(),
                run.failed(),
                run.tests.len() - run.passed() - run.failed()
            );
        }
        webprobe_core::api_workbench::session::install(&shared, ops, ws, &run, &mut |line| {
            eprintln!("{file}: {line}")
        });
        if go_on()
            && run.entries.iter().all(|e| e.resp_raw.is_none())
            && webprobe_core::api_workbench::enabled(ops, ws)
                .next()
                .is_some()
        {
            eprintln!("{file}: no answer to any of its operations, so the scan ends here");
            std::process::exit(1);
        }
        api_tests_failed += run.failed();
        api_test_cases.extend(run.tests.iter().map(|t| {
            use webprobe_core::api_workbench::TestOutcome;
            webprobe_report::junit::ApiTestCase {
                classname: format!("{file}: {}", t.operation),
                name: t.name.clone(),
                failure: match &t.outcome {
                    TestOutcome::Failed(why) => Some(why.clone()),
                    _ => None,
                },
                skipped: match &t.outcome {
                    TestOutcome::NotRun(why) => Some(why.clone()),
                    _ => None,
                },
            }
        }));
        sent.extend(run.entries);
    }
    for what in &api_collections {
        let set = collection_source(
            &shared,
            what,
            api_folder.as_deref(),
            api_environment.as_deref(),
            &api_ws,
            &api_secret,
        )
        .and_then(|source| {
            webprobe_core::collection_security::prepare_scan(
                &shared,
                &source,
                &|_: &str| true,
                &|| false,
            )
            .map_err(|e| e.to_string())
        })
        .unwrap_or_else(|why| {
            eprintln!("{what}: {why}");
            std::process::exit(1);
        });
        for line in &set.log {
            eprintln!("{what}: {line}");
        }
        for row in &set.rows {
            use webprobe_core::api_workbench::TestOutcome;
            api_tests_failed += row.failed_tests();
            api_test_cases.extend(
                row.tests
                    .iter()
                    .map(|t| webprobe_report::junit::ApiTestCase {
                        classname: format!("{what}: {}", row.name),
                        name: t.name.clone(),
                        failure: match &t.outcome {
                            TestOutcome::Failed(why) => Some(why.clone()),
                            _ => None,
                        },
                        skipped: match &t.outcome {
                            TestOutcome::NotRun(why) => Some(why.clone()),
                            _ => None,
                        },
                    }),
            );
        }
        sent.extend(set.entries);
    }
    missing_data_notes(&shared);
    answered |= !sent.iter().all(webprobe_core::crawl::no_response);
    if !sent.is_empty() {
        scan::audit_requests(&shared, sent);
    }
    let first_item = shared.ids.next_crawl.load(Ordering::SeqCst);
    scan::crawl_and_audit(&shared, &args, !crawl);
    // crawl_and_audit returns once the last item's audit has finished.
    shared.scan.wait_idle(None);
    let unreached = webprobe_core::crawl::without_answer(&shared, &args, first_item);
    answered |= unreached.len() < args.len();
    silent.extend(unreached);
    finish_logger_export(&shared);
    // S-03: the custom passive check sees every exchange the scan recorded.
    if let Some(check) = BambdaPrint::load(bambda_check_file.as_deref(), Kind::PassiveCheck) {
        // The proxied rows of an opened project and the scan's items; not
        // the scan's own requests listed in history (#1666).
        let mut seen = shared.history.select(Which::Proxied, |_| true);
        seen.extend(shared.crawl.items.select(Which::All, |_| true));
        bambda_check(&shared, &check, &seen);
    }
    if let Some(pump) = pump {
        let wait = match signals.stopped_by() {
            Some(_) => collaborator_wait.min(2),
            None => collaborator_wait,
        };
        eprintln!("waiting {wait} s for Collaborator interactions");
        pump.finish(Duration::from_secs(wait));
    }
    settle_sensitive(&shared);
    let issues = shared.issues.lock().clone();
    let found = issues_found_this_run(&issues, opened.as_ref());
    // The scan is saved before anything else is written: what goes wrong with a
    // report, or with the reader of the output, does not cost it.
    let mut failed = false;
    let kept = burp_out.as_ref().and_then(|_| opened.clone());
    if let Some(path) = &project_file {
        match save_project(&shared, path, opened) {
            Ok(()) => eprintln!("saved the scan to {path}"),
            Err(e) => {
                eprintln!("could not save {path}: {e}");
                failed = true;
            }
        }
    }
    let mut not_written = |path: &str, e: &std::io::Error| {
        eprintln!("could not write {path}: {e}");
        failed = true;
    };
    for i in &found {
        println!("{}", issue_json(i));
    }
    eprintln!(
        "{}",
        webprobe_core::util::plurals(format!(
            "{} issue(s) in {:.1} s",
            found.len(),
            started.elapsed().as_secs_f32()
        ))
    );
    for target in &silent {
        eprintln!("nothing was tested at {target}");
    }
    report_stopped_extensions(&shared);
    // Roadmap F-24: with --baseline, compare against that project's stored
    // issues by the engine's merge key (name, host, path, pervasive id) and
    // the place an active check found them at.
    let baseline_diff = baseline.map(|(path, known)| {
        let d = webprobe_report::diff::diff(&known, &issues);
        eprintln!(
            "baseline {path}: {} new, {} still open, {} resolved",
            d.new_issues.len(),
            d.open.len(),
            d.resolved.len()
        );
        d
    });
    if let (Some(path), Some(d)) = (diff_report_file, &baseline_diff) {
        let mut shown = d.clone();
        let hidden = webprobe_report::mask_sensitive_diff(&shared, &mut shown);
        if let Some(note) = webprobe_report::masked_note(hidden) {
            eprintln!("scan diff {path}: {note}");
        }
        match std::fs::write(&path, webprobe_report::diff::render_html(&shown)) {
            Ok(()) => eprintln!("scan diff written to {path}"),
            Err(e) => not_written(&path, &e),
        }
    }
    if let Some(path) = report_file {
        let format = report::ReportFormat::for_path(&path);
        let options = report::ReportOptions {
            format,
            ..Default::default()
        };
        let chosen = report::select_issues(&issues, &options);
        let known = report_rows(&shared, &chosen);
        let (kb, note) = report::KnowledgeBase::discover_checked();
        if let Some(note) = note {
            eprintln!("{note}");
        }
        let mut items = report::build_report_issues(&chosen, &known, &kb);
        let hidden = webprobe_report::mask_sensitive(&shared, &mut items);
        if let Some(note) = webprobe_report::masked_note(hidden) {
            eprintln!("report {path}: {note}");
        }
        let now = webprobe_core::util::now_secs();
        match webprobe_report::write_file(&items, &options, now, &path) {
            Ok(_) => eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "report of {} issue(s) written to {path}",
                    items.len()
                ))
            ),
            Err(e) => not_written(&path, &e),
        }
    }
    if let Some(path) = check_stats_file {
        let stats = webprobe_core::net::check_stats::report(&shared);
        let text = serde_json::to_string_pretty(&stats).unwrap_or_default();
        match std::fs::write(&path, text) {
            Ok(()) => eprintln!(
                "requests per check ({} in all, {} unattributed) written to {path}",
                stats.requests_total, stats.unattributed
            ),
            Err(e) => not_written(&path, &e),
        }
    }
    if let Some(path) = junit_file {
        // A fresh selection with default options: JUnit has no per-format
        // choices, and --report's options stay its own.
        let chosen = report::select_issues(&issues, &report::ReportOptions::default());
        let known = report_rows(&shared, &chosen);
        let (kb, note) = report::KnowledgeBase::discover_checked();
        if let Some(note) = note {
            eprintln!("{note}");
        }
        let mut items = report::build_report_issues(&chosen, &known, &kb);
        let hidden = webprobe_report::mask_sensitive(&shared, &mut items);
        if let Some(note) = webprobe_report::masked_note(hidden) {
            eprintln!("JUnit report {path}: {note}");
        }
        let text = webprobe_report::junit::junit_report_with_tests(
            &items,
            fail_on.unwrap_or(0),
            &api_test_cases,
        );
        match std::fs::write(&path, text) {
            Ok(()) => eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "JUnit report of {} issue(s) written to {path}",
                    items.len()
                ))
            ),
            Err(e) => not_written(&path, &e),
        }
    }
    // With --burp-project and no --burp-base, that file is the base: none
    // of its items are in this run's history.
    let burp_base = burp_base
        .or_else(|| (burp_project_files.len() == 1).then(|| burp_project_files[0].clone()));
    if let Some(out) = &burp_out {
        let base = burp_base.as_deref();
        export_burp(&shared, kept, base, out, project_file.as_deref());
    }
    if failed {
        std::process::exit(1);
    }
    // A scan that was stopped has no verdict: it ends as the signal would
    // have ended it, whatever the checks below would say.
    if let Some(sig) = signals.stopped_by() {
        std::process::exit(128 + sig);
    }
    // Without this a wrong address passes for a clean scan (#1868).
    if !answered {
        eprintln!("webprobe-headless: no target gave a response, so the scan tested nothing");
        end_run(&shared, EXIT_NO_ANSWER);
    }
    // The threshold gate runs last, after every artifact is written, so a
    // CI run keeps its reports on a breach.
    if api_fail_on_test && api_tests_failed > 0 {
        eprintln!(
            "{}",
            webprobe_core::util::plurals(format!(
                "--api-fail-on-test: {api_tests_failed} API test(s) failed"
            ))
        );
        end_run(&shared, 5);
    }
    if let Some(threshold) = fail_on {
        // With --baseline the gate counts only New issues: CI fails on
        // newly introduced risk, not on findings it already knows.
        let (breaches, scope) = match &baseline_diff {
            Some(d) => (d.new_breaches(threshold), "new "),
            None => (
                found
                    .iter()
                    .filter(|i| !i.false_positive && report::severity_index(&i.sev) <= threshold)
                    .count(),
                "",
            ),
        };
        if breaches > 0 {
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "--fail-on {}: {breaches} {scope}issue(s) at or above it",
                    report::SEVERITIES[threshold].to_ascii_lowercase()
                ))
            );
            end_run(&shared, 4);
        }
    }
    end_run(&shared, 0);
}

/// Ends a scan on Ctrl+C or SIGTERM (`docker stop`, a CI time limit): the
/// scan stops as Cancel does in the desktop app, so its browser is closed
/// (#1829) and what was found is still printed, saved and reported. A second
/// signal ends the program at once.
struct ScanSignals {
    /// Each signal, and whether it has come.
    seen: [(i32, Arc<std::sync::atomic::AtomicBool>); 2],
    /// Dropped with this: the thread that acts on them ends.
    _over: std::sync::mpsc::Sender<()>,
}

impl ScanSignals {
    fn watch(shared: &Arc<net::Shared>) -> ScanSignals {
        use signal_hook::{consts, flag};
        use std::sync::mpsc::RecvTimeoutError;
        let seen = [consts::SIGINT, consts::SIGTERM].map(|sig| (sig, Arc::default()));
        for (sig, now) in &seen {
            // Registered first, so it acts from the second signal on.
            for (_, before) in &seen {
                let _ = flag::register_conditional_shutdown(*sig, 128 + *sig, Arc::clone(before));
            }
            let _ = flag::register(*sig, Arc::clone(now));
        }
        let (_over, over) = std::sync::mpsc::channel();
        let signals = ScanSignals { seen, _over };
        let (seen, shared) = (signals.seen.clone(), shared.clone());
        webprobe_core::util::spawn_contained("scan-signals", move || {
            let mut said = false;
            while over.recv_timeout(Duration::from_millis(100)) == Err(RecvTimeoutError::Timeout) {
                if !seen.iter().any(|(_, seen)| seen.load(Ordering::SeqCst)) {
                    continue;
                }
                if !said {
                    eprintln!("stopping the scan; signal again to end at once");
                    said = true;
                }
                // Again and again: a scan that is about to start clears the
                // stop of an earlier one.
                shared.scan.default_run().stop.store(true, Ordering::SeqCst);
                net::abort_scanner_sends(&shared);
            }
        });
        signals
    }

    /// The signal that stopped the scan, if one did.
    fn stopped_by(&self) -> Option<i32> {
        self.seen
            .iter()
            .find(|(_, seen)| seen.load(Ordering::SeqCst))
            .map(|(sig, _)| *sig)
    }
}

/// #985: the operations `decode` accepts, one per line.
fn decode_op_list() -> String {
    let mut out: Vec<String> = decoder_ops::OP_NAMES
        .iter()
        .map(|(name, _)| (*name).to_string())
        .collect();
    out.extend(
        decoder_ops::hash_menu_ops()
            .into_iter()
            .filter_map(|op| match op {
                decoder_ops::Op::Hash(spec) => Some(format!("hash:{}", spec.label)),
                _ => None,
            }),
    );
    out.join("\n")
}

/// Run a comma-separated list of `decode` operations over `input`. A name
/// that is not an operation is an `Err` before anything runs; a step that
/// fails names itself (`decoder_ops::pipeline`).
/// Largest input `decode` reads, and largest result of any one step. An
/// operation list can multiply its text (ASCII-hex encoding makes it four times
/// as long per step), so a short list over a large input must stop with an
/// error before it allocates without bound.
const DECODE_MAX_INPUT: usize = 16 * 1024 * 1024;
const DECODE_MAX_STEP_OUTPUT: usize = 64 * 1024 * 1024;

/// The operations named by a comma-separated list. An empty field (a leading,
/// trailing or doubled comma) or an unknown name is an error: a chain that is
/// quietly shorter than the one asked for gives a plausible wrong result.
fn parse_decode_ops(spec: &str) -> Result<Vec<decoder_ops::Op>, String> {
    if spec.trim().is_empty() {
        return Err("no operation given".into());
    }
    spec.split(',')
        .map(|name| {
            if name.trim().is_empty() {
                return Err("empty operation in the list (check for a stray comma)".to_string());
            }
            decoder_ops::parse_op(name)
                .ok_or_else(|| format!("unknown operation '{}' (see decode --list)", name.trim()))
        })
        .collect()
}

fn run_decode(spec: &str, input: &str) -> Result<String, String> {
    run_decode_within(spec, input, DECODE_MAX_INPUT, DECODE_MAX_STEP_OUTPUT)
}

fn run_decode_within(
    spec: &str,
    input: &str,
    max_input: usize,
    max_step_output: usize,
) -> Result<String, String> {
    let ops = parse_decode_ops(spec)?;
    if input.len() > max_input {
        return Err(format!("input is larger than {max_input} bytes"));
    }
    let mut current = input.to_string();
    for (idx, op) in ops.iter().enumerate() {
        current = decoder_ops::apply(*op, &current)
            .map_err(|e| format!("step {} ({op:?}): {e}", idx + 1))?;
        if current.len() > max_step_output {
            return Err(format!(
                "step {} ({op:?}): result is larger than {max_step_output} bytes",
                idx + 1
            ));
        }
    }
    Ok(current)
}

/// The result as it is shown on a terminal: control characters other than
/// newline and tab are written as `\u{..}` escapes, so decoded text cannot
/// move the cursor, retitle the window or draw over earlier output. A
/// redirected stdout gets the bytes as they are.
fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() && c != '\n' && c != '\t' {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Read at most `DECODE_MAX_INPUT` bytes of `source` as UTF-8 text; more than
/// that is an error rather than an unbounded buffer.
fn read_decode_input(source: impl std::io::Read, what: &str) -> Result<String, String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    source
        .take(DECODE_MAX_INPUT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    if bytes.len() > DECODE_MAX_INPUT {
        return Err(format!(
            "{what} is larger than {} MiB",
            DECODE_MAX_INPUT / (1024 * 1024)
        ));
    }
    String::from_utf8(bytes).map_err(|_| format!("{what} is not valid UTF-8 text"))
}

/// `decode OP[,OP...] [--input TEXT | --file PATH]` (#985).
/// `discover`: content discovery (Burp's Engagement tools > Discover
/// content) from the command line, on the same engine as the desktop
/// dialog. Prints one line per result (`STATUS LENGTH URL`, `/` ending a
/// directory) or JSON lines with `--json`. Names and extensions of results
/// are learned during the run (`--no-learn-names` turns that off) and
/// extensions seen in results are tried (`--extensions-except` leaves some
/// out, `--no-observed-extensions` turns that off); a run from the command
/// line has no site map, so `--no-observed-names` is the only side of that
/// it can change.
/// `subdomains`: passive subdomain enumeration and live-host probing
/// (subfinder / httpx style).
fn subdomains_cmd(mut args: Vec<String>) {
    use webprobe_core::subdomains::{self as sd, SubdomainConfig};
    let flags = take_burp_flags(&mut args);
    let mut cfg = SubdomainConfig::default();
    while let Some(p) = take_opt(&mut args, "--wordlist") {
        let t = std::fs::read_to_string(&p).unwrap_or_else(|e| {
            eprintln!("webprobe-headless: subdomains: cannot read {p}: {e}");
            std::process::exit(1)
        });
        cfg.extra
            .extend(webprobe_core::discovery::parse_wordlist(&t));
    }
    if let Some(v) = take_opt(&mut args, "--threads") {
        cfg.threads = v
            .parse::<usize>()
            .unwrap_or_else(|_| usage_because(&format!("--threads takes a number, not '{v}'")))
            .clamp(1, 256);
    }
    cfg.probe = !take_flag(&mut args, "--no-probe");
    cfg.resolve = cfg.probe || !take_flag(&mut args, "--no-resolve");
    let alive_only = take_flag(&mut args, "--alive");
    let json = take_flag(&mut args, "--json");
    if let Some(flag) = args.iter().find(|a| a.starts_with('-')) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.len() != 1 {
        usage_because("subdomains takes one domain, such as example.com");
    }
    let shared = net::Shared::new();
    configure(&shared, &flags, Vec::new(), None);
    let scope = shared.scope.lock().clone();
    let start = Instant::now();
    match sd::run_on(
        shared,
        &args[0],
        &cfg,
        &|url| scope.admits_found(url),
        &std::sync::atomic::AtomicBool::new(false),
    ) {
        Ok(done) => {
            eprintln!(
                "webprobe-headless: subdomains: sources: {}",
                done.sources.join(", ")
            );
            for s in done.found.iter().filter(|s| !alive_only || s.url.is_some()) {
                if json {
                    println!("{}", serde_json::to_string(s).unwrap_or_default());
                } else {
                    println!(
                        "{:<40} {:<16} {}{}",
                        s.name,
                        s.addresses.first().map(String::as_str).unwrap_or("-"),
                        s.url
                            .as_ref()
                            .map(|u| format!("{u} [{}]", s.status.unwrap_or(0)))
                            .unwrap_or_default(),
                        if s.out_of_scope {
                            "not probed: out of scope".to_string()
                        } else if let Some(note) = s.takeover_note() {
                            note
                        } else {
                            (s.title.as_ref())
                                .map(|t| format!(" {t}"))
                                .unwrap_or_default()
                        }
                    );
                }
            }
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "webprobe-headless: subdomains: {} name(s), {} resolving, {} serving HTTP, in {:.1}s",
                    done.found.len(),
                    done.found
                        .iter()
                        .filter(|s| !s.addresses.is_empty())
                        .count(),
                    done.found.iter().filter(|s| s.url.is_some()).count(),
                    start.elapsed().as_secs_f64()
                ))
            );
        }
        Err(e) => {
            eprintln!("webprobe-headless: subdomains: {e}");
            std::process::exit(1);
        }
    }
}

/// `recon`: subdomains, live sites, technologies, endpoints and secrets,
/// and optionally content, in one run.
fn recon_cmd(mut args: Vec<String>) {
    use webprobe_core::recon::{self as rc, ReconConfig};
    let flags = take_burp_flags(&mut args);
    let mut cfg = ReconConfig::default();
    let num = |name: &str, v: String| -> usize {
        v.parse()
            .unwrap_or_else(|_| usage_because(&format!("{name} takes a number, not '{v}'")))
    };
    if let Some(v) = take_opt(&mut args, "--max-hosts") {
        cfg.max_hosts = num("--max-hosts", v).max(1);
    }
    if let Some(v) = take_opt(&mut args, "--discover-max-requests") {
        cfg.discover_max_requests = num("--discover-max-requests", v);
    }
    if let Some(v) = take_opt(&mut args, "--threads") {
        cfg.threads = num("--threads", v).clamp(1, 64);
    }
    cfg.subdomains = !take_flag(&mut args, "--no-subdomains");
    cfg.discover = take_flag(&mut args, "--discover");
    let json = take_flag(&mut args, "--json");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with('-')) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.len() != 1 {
        usage_because("recon takes one domain or URL");
    }
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    let scope = shared.scope.lock().clone();
    let start = Instant::now();
    let r = rc::run_on(
        shared,
        &args[0],
        &cfg,
        &|url| scope.admits_found(url),
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap_or_else(|e| {
        eprintln!("webprobe-headless: recon: {e}");
        std::process::exit(1)
    });
    if json {
        println!("{}", serde_json::to_string(&r).unwrap_or_default());
    } else {
        for h in &r.hosts {
            println!(
                "== {} [{}]{}",
                h.url,
                h.status.map_or("-".to_string(), |s| s.to_string()),
                h.title
                    .as_ref()
                    .map(|t| format!(" {t}"))
                    .unwrap_or_default()
            );
            for t in &h.technologies {
                println!(
                    "   tech     {}{}",
                    t.name,
                    t.version
                        .as_ref()
                        .map(|v| format!(" {v}"))
                        .unwrap_or_default()
                );
            }
            for e in &h.endpoints {
                println!("   endpoint {e}");
            }
            for s in &h.secrets {
                println!("   secret   {}: {}  ({})", s.kind, s.masked, s.source);
            }
            for c in &h.content {
                println!("   content  {c}");
            }
            if h.scripts_out_of_scope > 0 {
                println!(
                    "   scripts not read, out of scope: {}",
                    h.scripts_out_of_scope
                );
            }
        }
    }
    eprintln!(
        "{}",
        webprobe_core::util::plurals(format!(
            "webprobe-headless: recon: {} subdomain(s), {} live site(s) examined{}{}, in {:.1}s",
            r.subdomains.len(),
            r.hosts.len(),
            if r.out_of_scope > 0 {
                format!(" ({} not probed: out of scope)", r.out_of_scope)
            } else {
                String::new()
            },
            if r.over_limit > 0 {
                format!(" ({} more over --max-hosts)", r.over_limit)
            } else {
                String::new()
            },
            start.elapsed().as_secs_f64()
        ))
    );
    if r.hosts.is_empty() {
        std::process::exit(1);
    }
}

/// `bypass`: 401/403 bypass testing (403 Bypasser / byp4xx style).
fn bypass_cmd(mut args: Vec<String>) {
    use webprobe_core::forbidden_bypass as fb;
    let flags = take_burp_flags(&mut args);
    let mut extra = Vec::new();
    while let Some(h) = take_opt(&mut args, "-H") {
        let Some((k, v)) = h.split_once(':') else {
            usage_because(&format!("-H takes 'Name: value', not '{h}'"))
        };
        extra.push((k.trim().to_string(), v.trim().to_string()));
    }
    let json = take_flag(&mut args, "--json");
    let write_methods = take_flag(&mut args, "--write-methods");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with('-')) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.len() != 1 {
        usage_because("bypass takes one URL, such as https://example.test/admin");
    }
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    match fb::run_on(
        shared,
        &args[0],
        &extra,
        write_methods,
        &std::sync::atomic::AtomicBool::new(false),
    ) {
        Ok(done) => {
            for b in &done.found {
                if json {
                    println!("{}", serde_json::to_string(b).unwrap_or_default());
                } else {
                    println!("{} {:>8}  {}", b.status, b.length, b.technique);
                }
            }
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "webprobe-headless: bypass: {} bypass(es) of a {} from {} request(s)",
                    done.found.len(),
                    done.baseline_status,
                    done.sent
                ))
            );
        }
        Err(e) => {
            eprintln!("webprobe-headless: bypass: {e}");
            std::process::exit(1);
        }
    }
}

/// `smuggling`: the request smuggling and desync checks on one request.
fn smuggling_cmd(mut args: Vec<String>) {
    use webprobe_core::param_discovery as pd;
    use webprobe_core::smuggling_probe as sp;
    let flags = take_burp_flags(&mut args);
    let request = take_opt(&mut args, "--request");
    let https = take_flag(&mut args, "--https");
    let options = sp::ProbeOptions {
        follow_ups: take_flag(&mut args, "--follow-ups"),
        ..Default::default()
    };
    let mut names = Vec::new();
    while let Some(list) = take_opt(&mut args, "--disable-check") {
        names.extend(
            list.split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_string),
        );
    }
    let disabled = resolve_check_ids(&names)
        .unwrap_or_else(|unknown| usage_because(&format!("unknown check '{unknown}'")));
    let json = take_flag(&mut args, "--json");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    let (origin, raw) = match (request, args.len()) {
        (Some(path), 0) => {
            let raw = std::fs::read(&path).unwrap_or_else(|e| {
                eprintln!("webprobe-headless: smuggling: cannot read {path}: {e}");
                std::process::exit(1)
            });
            let raw = pd::crlf_head(&raw);
            let origin = pd::origin_of_request(&raw, https)
                .unwrap_or_else(|| usage_because("the request file has no Host header"));
            (origin, raw)
        }
        (None, 1) => pd::request_for_url(&args[0])
            .unwrap_or_else(|| usage_because(&format!("not a URL: {}", args[0]))),
        _ => usage_because("smuggling takes one URL or --request FILE"),
    };
    let Some((https, host, port, _)) = webprobe_core::discovery::parse_origin(&origin) else {
        usage_because(&format!("not a URL: {origin}"))
    };
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    scan_config::shared_config(&shared)
        .lock()
        .disabled_checks
        .extend(disabled.iter().map(|id| id.to_string()));
    eprintln!("webprobe-headless: smuggling: {}", sp::WARNING);
    let done = sp::run_on(
        &shared,
        &sp::ProbeTarget::new(https, &host, port, &raw),
        &options,
        &std::sync::atomic::AtomicBool::new(false),
        &mut |row| {
            if json {
                println!("{}", row.to_json());
            } else {
                println!(
                    "{:<20} {:<45} {} {}",
                    row.verdict.label(),
                    row.technique,
                    row.timing,
                    row.note
                );
            }
        },
    );
    match done {
        Ok(report) => eprintln!("webprobe-headless: smuggling: {}", report.summary()),
        Err(e) => {
            eprintln!("webprobe-headless: smuggling: {e}");
            std::process::exit(1);
        }
    }
}

/// `fuzz`: ffuf-style keyword fuzzing.
fn fuzz_cmd(mut args: Vec<String>) {
    use webprobe_core::fuzz::{self as fz, FuzzConfig};
    let flags = take_burp_flags(&mut args);
    let mut cfg = FuzzConfig::default();
    let num = |name: &str, v: String| -> usize {
        v.parse()
            .unwrap_or_else(|_| usage_because(&format!("{name} takes a number, not '{v}'")))
    };
    let nums = |name: &str, v: String| -> Vec<usize> {
        v.split(',')
            .filter(|x| !x.trim().is_empty())
            .map(|x| {
                x.trim()
                    .parse()
                    .unwrap_or_else(|_| usage_because(&format!("{name} takes numbers, not '{x}'")))
            })
            .collect()
    };
    let url = take_opt(&mut args, "-u").or_else(|| take_opt(&mut args, "--url"));
    let request = take_opt(&mut args, "--request");
    let https = take_flag(&mut args, "--https");
    let method = take_opt(&mut args, "-X").unwrap_or_else(|| "GET".into());
    let data = take_opt(&mut args, "-d");
    let mut headers = Vec::new();
    while let Some(h) = take_opt(&mut args, "-H") {
        headers.push(h);
    }
    while let Some(p) = take_opt(&mut args, "-w").or_else(|| take_opt(&mut args, "--wordlist")) {
        let t = std::fs::read_to_string(&p).unwrap_or_else(|e| {
            eprintln!("webprobe-headless: fuzz: cannot read {p}: {e}");
            std::process::exit(1)
        });
        cfg.words
            .extend(webprobe_core::discovery::parse_wordlist(&t));
    }
    if let Some(v) = take_opt(&mut args, "-t") {
        cfg.threads = num("-t", v).clamp(1, 512);
    }
    if let Some(v) = take_opt(&mut args, "--rate") {
        cfg.rate_limit = num("--rate", v).min(u32::MAX as usize) as u32;
    }
    if let Some(v) = take_opt(&mut args, "--max-requests") {
        cfg.max_requests = num("--max-requests", v);
    }
    if let Some(v) = take_opt(&mut args, "--mc") {
        cfg.filters.match_status = nums("--mc", v).into_iter().map(|n| n as u16).collect();
    }
    if let Some(v) = take_opt(&mut args, "--fc") {
        cfg.filters.filter_status = nums("--fc", v).into_iter().map(|n| n as u16).collect();
    }
    if let Some(v) = take_opt(&mut args, "--fs") {
        cfg.filters.filter_size = nums("--fs", v);
    }
    if let Some(v) = take_opt(&mut args, "--fw") {
        cfg.filters.filter_words = nums("--fw", v);
    }
    if let Some(v) = take_opt(&mut args, "--fl") {
        cfg.filters.filter_lines = nums("--fl", v);
    }
    cfg.filters.match_regex = take_opt(&mut args, "--mr");
    cfg.filters.filter_regex = take_opt(&mut args, "--fr");
    cfg.auto_calibrate = take_flag(&mut args, "--ac");
    let json = take_flag(&mut args, "--json");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with('-')) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if !args.is_empty() {
        usage_because("fuzz takes -u URL or --request FILE, not bare arguments");
    }
    if cfg.words.is_empty() {
        usage_because("fuzz needs a word list (-w FILE)");
    }
    let (origin, template) = match (url, request) {
        (Some(u), None) => fz::template_from(&u, &method, &headers, data.as_deref())
            .unwrap_or_else(|e| usage_because(&e.0)),
        (None, Some(path)) => {
            let raw = std::fs::read(&path).unwrap_or_else(|e| {
                eprintln!("webprobe-headless: fuzz: cannot read {path}: {e}");
                std::process::exit(1)
            });
            let raw = webprobe_core::param_discovery::crlf_head(&raw);
            let origin = webprobe_core::param_discovery::origin_of_request(&raw, https)
                .unwrap_or_else(|| usage_because("the request file has no Host header"));
            (origin, raw)
        }
        _ => usage_because("fuzz takes -u URL or --request FILE"),
    };
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    let start = Instant::now();
    match fz::run_on(
        shared,
        &origin,
        &template,
        &cfg,
        &std::sync::atomic::AtomicBool::new(false),
    ) {
        Ok(done) => {
            if let Some(c) = &done.calibrated {
                eprintln!("webprobe-headless: fuzz: auto-calibration: {c}");
            }
            for h in &done.hits {
                if json {
                    println!("{}", serde_json::to_string(h).unwrap_or_default());
                } else {
                    println!(
                        "{:<30} [Status: {}, Size: {}, Words: {}, Lines: {}, Duration: {}ms]",
                        h.word, h.status, h.size, h.words, h.lines, h.millis
                    );
                }
            }
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "webprobe-headless: fuzz: {} result(s) from {} request(s) in {:.1}s{}",
                    done.hits.len(),
                    done.sent,
                    start.elapsed().as_secs_f64(),
                    webprobe_core::steady::aside(done.stopped.as_deref(), done.failed)
                ))
            );
        }
        Err(e) => {
            eprintln!("webprobe-headless: fuzz: {e}");
            std::process::exit(1);
        }
    }
}

/// `fast`: the high-rate attack. The target named on the command line is what
/// is in scope, or the project's scope decides when there is one.
fn fast_cmd(mut args: Vec<String>) {
    use webprobe_core::fast_send::{self as fast, Limits, Options, Plan, script};
    fn fail(why: impl std::fmt::Display) -> ! {
        eprintln!("webprobe-headless: fast: {why}");
        std::process::exit(1)
    }
    let flags = take_burp_flags(&mut args);
    let url = take_opt(&mut args, "-u").or_else(|| take_opt(&mut args, "--url"));
    let request = take_opt(&mut args, "--request");
    let https = take_flag(&mut args, "--https");
    let method = take_opt(&mut args, "-X").unwrap_or_else(|| "GET".into());
    let data = take_opt(&mut args, "-d");
    let mut headers = Vec::new();
    while let Some(h) = take_opt(&mut args, "-H") {
        headers.push(h);
    }
    let mut words = Vec::new();
    while let Some(p) = take_opt(&mut args, "-w").or_else(|| take_opt(&mut args, "--wordlist")) {
        let text =
            std::fs::read_to_string(&p).unwrap_or_else(|e| fail(format!("cannot read {p}: {e}")));
        words.extend(webprobe_core::discovery::parse_wordlist(&text));
    }
    let script_file = take_opt(&mut args, "--script");
    let example = take_opt(&mut args, "--example");
    let mut number = |name: &str, default: usize| {
        take_opt(&mut args, name).map_or(default, |v| {
            v.parse()
                .unwrap_or_else(|_| usage_because(&format!("{name} takes a number, not '{v}'")))
        })
    };
    let mut options = Options::default();
    let repeat = number("--repeat", 1);
    options.gate = number("--gate", options.gate);
    options.connections = number("--connections", options.connections);
    options.pipeline = number("--pipeline", options.pipeline);
    options.learn = number("--learn", options.learn);
    options.timeout = Duration::from_secs(number("--timeout", 10) as u64);
    let rate = number("--rate", options.limits.rate() as usize);
    let total = number("--max-requests", options.limits.total());
    options.limits = Limits::new(rate, total).unwrap_or_else(|e| usage_because(&e.to_string()));
    options.only_different = take_flag(&mut args, "--only-different");
    options.encoding.enabled = !take_flag(&mut args, "--no-url-encode");
    options.http2 = take_flag(&mut args, "--http2").then_some(true);
    let project_file =
        take_opt(&mut args, "--project").or_else(|| take_opt(&mut args, "--project-file"));
    let json = take_flag(&mut args, "--json");
    let certs = take_client_certs(&mut args);
    if let Some(problem) = args.first() {
        usage_because(&format!("fast does not take '{problem}'"));
    }
    let (origin, template) = match (url, request) {
        (Some(u), None) => {
            webprobe_core::fuzz::template_from(&u, &method, &headers, data.as_deref())
                .unwrap_or_else(|e| usage_because(&e.0))
        }
        (None, Some(path)) => {
            let raw =
                std::fs::read(&path).unwrap_or_else(|e| fail(format!("cannot read {path}: {e}")));
            let raw = webprobe_core::param_discovery::crlf_head(&raw);
            let origin = webprobe_core::param_discovery::origin_of_request(&raw, https)
                .unwrap_or_else(|| usage_because("the request file has no Host header"));
            (origin, raw)
        }
        _ => usage_because("fast takes -u URL or --request FILE"),
    };
    // FUZZ as for `fuzz`, or Intruder's own marks.
    let mut template = String::from_utf8_lossy(&template).into_owned();
    if !template.contains('\u{a7}') {
        template = template.replace("FUZZ", "\u{a7}FUZZ\u{a7}");
    }
    let shared = net::Shared::new();
    let mut loaded_certs = None;
    if let Some(path) = &project_file {
        if !std::path::Path::new(path).exists() {
            fail(format!("{path} does not exist"));
        }
        open_project_with(&shared, Some(path), false, &mut loaded_certs);
    }
    configure(&shared, &flags, certs, loaded_certs.as_ref());
    if project_file.is_none() {
        // A --config-file's scope decides as a project's does. One that only
        // excludes, or none at all, leaves the target named here in scope.
        let named = fast::origin_of(&origin).unwrap_or_else(|| usage_because("not a URL"));
        let mut scope = shared.scope.lock();
        if !scope.has_includes() {
            scope.add_url(&format!("{named}/"), true);
        }
    }
    let source = match (script_file, example) {
        (None, None) => None,
        (Some(path), None) => {
            Some(std::fs::read(&path).unwrap_or_else(|e| fail(format!("cannot read {path}: {e}"))))
        }
        (None, Some(key)) => match script::example(&key) {
            Some(example) => Some(example.source.as_bytes().to_vec()),
            None => {
                let known: Vec<&str> = script::examples().iter().map(|e| e.key).collect();
                usage_because(&format!("--example takes one of: {}", known.join(", ")))
            }
        },
        _ => usage_because("fast takes either --script or --example"),
    };
    let plan = match source {
        Some(source) => script::load(&source, words)
            .map_err(fast::FastSendError::from)
            .and_then(|script| Plan::from_script(&template, &origin, script, options)),
        None => Plan::from_words(&template, &origin, &words, repeat, options),
    };
    let run = plan
        .and_then(|plan| fast::start(&shared, plan))
        .unwrap_or_else(|e| fail(e));
    let mut shown = 0;
    loop {
        let over = run.wait(Duration::from_millis(200));
        let rows = run.rows_from(shown);
        shown += rows.len();
        for row in rows {
            println!("{}", fast_line(&row, json));
        }
        if over {
            break;
        }
    }
    for line in run.log() {
        eprintln!("webprobe-headless: fast: script: {line}");
    }
    let status = run.status();
    eprintln!(
        "{}",
        webprobe_core::util::plurals(format!(
            "webprobe-headless: fast: {} request(s) sent over {} connection(s) in {:.1}s, {:.0} a second; {} answered, {} different",
            status.sent,
            status.connections,
            status.seconds,
            status.per_second,
            status.answered,
            status.different
        ))
    );
    if !status.note.is_empty() {
        eprintln!("webprobe-headless: fast: {}", status.note);
    }
    if status.state == fast::State::Failed {
        std::process::exit(1);
    }
}

/// One row as `fast` prints it.
fn fast_line(row: &webprobe_core::fast_send::Row, json: bool) -> String {
    if json {
        return serde_json::json!({
            "number": row.number,
            "payload": row.payload,
            "status": row.status,
            "length": row.length,
            "ms": row.ms,
            "different": row.different,
            "gate": row.gate,
            "connection": row.connection,
            "note": row.note,
        })
        .to_string();
    }
    let mut line = format!(
        "{:<30} [Status: {}, Length: {}, Duration: {}ms]",
        row.payload, row.status, row.length, row.ms
    );
    if row.different {
        line.push_str(" different");
    }
    if row.gate != 0 {
        line.push_str(&format!(" gate {}", row.gate));
    }
    if !row.note.is_empty() {
        line.push_str(&format!(" ({})", row.note));
    }
    line
}

/// `jsrecon`: endpoints and secrets in pages and the scripts they load
/// (LinkFinder / jsluice / gitleaks style).
fn jsrecon_cmd(mut args: Vec<String>) {
    use webprobe_core::js_recon as jr;
    let flags = take_burp_flags(&mut args);
    let json = take_flag(&mut args, "--json");
    let no_follow = take_flag(&mut args, "--no-scripts");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.is_empty() {
        usage_because("jsrecon takes one or more page or script URLs");
    }
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    let fetch = |url: &str| -> Option<Vec<u8>> {
        let (origin, req) = webprobe_core::param_discovery::request_for_url(url)?;
        let (https, host, port, _) = webprobe_core::discovery::parse_origin(&origin)?;
        webprobe_core::discovery::sender_for(shared.clone(), https, host, port)(&req)
            .map_err(|e| eprintln!("webprobe-headless: jsrecon: {url}: {e}"))
            .ok()
    };
    let mut c = jr::Collector::default();
    let mut seen = std::collections::BTreeSet::new();
    let mut queue: Vec<String> = args.clone();
    let mut fetched = 0;
    while let Some(url) = queue.pop() {
        if !seen.insert(url.clone()) || fetched >= 200 {
            continue;
        }
        let Some(resp) = fetch(&url) else { continue };
        fetched += 1;
        c.add(&resp, &url);
        if !no_follow && args.contains(&url) {
            queue.extend(jr::script_urls(&resp, &url));
        }
    }
    let r = c.finish();
    if json {
        println!("{}", serde_json::to_string(&r).unwrap_or_default());
    } else {
        for e in &r.endpoints {
            println!("endpoint {}", e.value);
        }
        for s in &r.secrets {
            println!("secret   {}: {}  ({})", s.kind, s.masked, s.source);
        }
    }
    eprintln!(
        "{}",
        webprobe_core::util::plurals(format!(
            "webprobe-headless: jsrecon: {} endpoint(s), {} secret(s) from {} response(s)",
            r.endpoints.len(),
            r.secrets.len(),
            fetched
        ))
    );
}

/// `tech`: technology fingerprinting of fetched pages (Wappalyzer style).
fn tech_cmd(mut args: Vec<String>) {
    use webprobe_core::tech_detect as td;
    let flags = take_burp_flags(&mut args);
    let json = take_flag(&mut args, "--json");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.is_empty() {
        usage_because("tech takes one or more URLs");
    }
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    let mut pages = Vec::new();
    for url in &args {
        let Some((origin, req)) = webprobe_core::param_discovery::request_for_url(url) else {
            usage_because(&format!("not a URL: {url}"))
        };
        let Some((https, host, port, _)) = webprobe_core::discovery::parse_origin(&origin) else {
            usage_because(&format!("not a URL: {url}"))
        };
        match webprobe_core::discovery::sender_for(shared.clone(), https, host, port)(&req) {
            Ok(resp) => pages.push((resp, url.clone())),
            Err(e) => eprintln!("webprobe-headless: tech: {url}: {e}"),
        }
    }
    let found = td::detect_all(pages.iter().map(|(r, u)| (r.as_slice(), u.clone())));
    let index = webprobe_core::cve_list::installed().ok();
    let index = index.as_deref();
    for t in &found {
        if json {
            println!("{}", t.with_known(index));
        } else {
            println!(
                "{:<22} {}{}  [{}]",
                t.category,
                t.name,
                t.version
                    .as_ref()
                    .map(|v| format!(" {v}"))
                    .unwrap_or_default(),
                t.evidence
            );
            // One that is not covered needs no line for each site.
            match t.known(index) {
                webprobe_core::cve_list::Lookup::NotLookedUp => {}
                known => println!("{:<22} {}", "", known.text(index)),
            }
        }
    }
    eprintln!(
        "{}",
        webprobe_core::util::plurals(format!(
            "webprobe-headless: tech: {} technolog{} on {} page(s)",
            found.len(),
            if found.len() == 1 { "y" } else { "ies" },
            pages.len()
        ))
    );
    if pages.is_empty() {
        std::process::exit(1);
    }
}

/// `viewstate`: read ASP.NET ViewState as a tree and, with `--set`, change
/// values and write it back. It sends nothing.
fn viewstate_cmd(mut args: Vec<String>) {
    use webprobe_core::viewstate::command;
    let fail = |reason: String| -> ! {
        eprintln!("webprobe-headless: viewstate: {reason}");
        std::process::exit(1)
    };
    let json = take_flag(&mut args, "--json");
    let mut call = serde_json::Map::new();
    for (flag, name) in [
        ("--field", "field"),
        ("--algorithm", "algorithm"),
        ("--generator", "generator"),
        ("--user-key", "user_key"),
        ("--mac", "mac"),
        ("--validation-key", "validation_key"),
    ] {
        if let Some(v) = take_opt(&mut args, flag) {
            call.insert(name.into(), v.into());
        }
    }
    // The key from the environment keeps it out of the process list.
    if let Some(name) = take_opt(&mut args, "--validation-key-env") {
        match std::env::var(&name) {
            Ok(key) => call.insert("validation_key".into(), key.trim().into()),
            Err(_) => fail(format!("the environment variable {name} is not set")),
        };
    }
    // --set PATH=TEXT and --kind PATH=KIND, joined by path in the order of
    // the --set options; a --kind alone sets a value that needs no text.
    let mut edits: Vec<serde_json::Value> = Vec::new();
    while let Some(set) = take_opt(&mut args, "--set") {
        let Some((path, text)) = set.split_once('=') else {
            usage_because("--set takes PATH=TEXT, such as 0.2=admin")
        };
        edits.push(serde_json::json!({"path": path, "value": text}));
    }
    while let Some(kind) = take_opt(&mut args, "--kind") {
        let Some((path, kind)) = kind.split_once('=') else {
            usage_because("--kind takes PATH=KIND, such as 0.2=string")
        };
        match edits.iter_mut().find(|e| e["path"] == path) {
            Some(edit) => edit["kind"] = kind.into(),
            None => edits.push(serde_json::json!({"path": path, "kind": kind})),
        }
    }
    let message = take_opt(&mut args, "--message").map(|path| {
        std::fs::read(&path).unwrap_or_else(|e| fail(format!("cannot read {path}: {e}")))
    });
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    match (args.len(), message.is_some()) {
        (1, false) => {
            call.insert("value".into(), args.remove(0).into());
        }
        (0, true) => {}
        _ => usage_because("viewstate takes one value, or --message FILE"),
    }
    let changing = !edits.is_empty();
    if changing {
        call.insert("edits".into(), edits.into());
    }
    let call = serde_json::Value::Object(call);
    let result = if changing {
        command::edit(&call, message).map(|answer| {
            if json {
                answer.to_string()
            } else {
                // The new value alone, or the whole message it sits in.
                let whole = answer["message"].as_str().or(answer["value"].as_str());
                eprintln!(
                    "webprobe-headless: viewstate: MAC {}",
                    answer["mac"].as_str().unwrap_or_default()
                );
                whole.unwrap_or_default().to_string()
            }
        })
    } else if json {
        command::decode(&call, message).map(|answer| answer.to_string())
    } else {
        command::decode_text(&call, message).map(|text| text.trim_end().to_string())
    };
    match result {
        Ok(out) => println!("{out}"),
        Err(e) => fail(e.to_string()),
    }
}

/// `--sensitive-rules FILE` (proxy and scan): put a file of sensitive data
/// rules in force and run them over the traffic of this run as it is
/// recorded. Without the option, a project's own rules follow new traffic
/// when the project says so. A file that cannot be read, or holds a
/// pattern that is wrong or too large, ends the run.
fn apply_sensitive_rules(shared: &Arc<net::Shared>, file: Option<&str>) {
    use webprobe_core::sensitive;
    let Some(path) = file else {
        sensitive::follow_new_traffic(shared);
        return;
    };
    let applied = std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|text| {
            sensitive::apply_file(shared, &text, true, false).map_err(|e| e.to_string())
        });
    match applied {
        Ok(count) => eprintln!(
            "{}",
            webprobe_core::util::plurals(format!(
                "sensitive data: {count} rule(s) from {path} run over this run's traffic"
            ))
        ),
        Err(e) => {
            eprintln!("--sensitive-rules {path}: {e}");
            std::process::exit(1);
        }
    }
}

/// Let the sensitive data rules read what was recorded last, before the
/// issues are listed and saved; and say which rules were left out as slow.
fn settle_sensitive(shared: &Arc<net::Shared>) {
    use webprobe_core::sensitive;
    if !sensitive::settle(shared, Duration::from_secs(15)) {
        eprintln!("sensitive data: some exchanges were not read before the run ended");
    }
    for (name, why) in sensitive::left_out_live(shared) {
        eprintln!("sensitive data: rule \"{name}\" {why}");
    }
}

/// `sensitive`: run sensitive data rules over the history of a saved
/// project, and list what they find. It sends nothing and saves nothing.
fn sensitive_cmd(mut args: Vec<String>) {
    use webprobe_core::sensitive;
    let fail = |reason: String| -> ! {
        eprintln!("webprobe-headless: sensitive: {reason}");
        std::process::exit(1)
    };
    let json = take_flag(&mut args, "--json");
    let reveal = take_flag(&mut args, "--reveal");
    let list_rules = take_flag(&mut args, "--list-rules");
    let rules_file = take_opt(&mut args, "--rules");
    let project_file =
        take_opt(&mut args, "--project").or_else(|| take_opt(&mut args, "--project-file"));
    if let Some(flag) = args.first() {
        usage_because(&format!("unknown option '{flag}'"));
    }
    let shared = net::Shared::new();
    if let Some(path) = &project_file {
        if !project_exists(path) {
            fail(format!("{path} does not exist"));
        }
        open_project_with(&shared, Some(path), false, &mut None);
    }
    if let Some(path) = &rules_file {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| fail(format!("cannot read {path}: {e}")));
        if let Err(e) = sensitive::apply_file(&shared, &text, false, false) {
            fail(format!("{path}: {e}"));
        }
    }
    if list_rules {
        let section = sensitive::current(&shared);
        for rule in section.rules().iter() {
            if json {
                println!("{}", serde_json::to_string(rule).unwrap_or_default());
            } else {
                let off = if rule.enabled { "" } else { " (off)" };
                println!("{}\t{}{off}", rule.name, rule.pattern);
            }
        }
        return;
    }
    if project_file.is_none() {
        usage_because("sensitive needs --project FILE, which holds the history to read");
    }
    // Finds are listed here, not added to the project's issues: nothing is saved.
    sensitive::store(&shared).update(|s| s.no_issues = true);
    let summary = sensitive::run_history(&shared, &sensitive::RunControl::default());
    for m in sensitive::matches(&shared).0.iter() {
        let find = if reveal {
            m.value.clone()
        } else {
            webprobe_core::sensitive::hidden(&m.value)
        };
        if json {
            let row = serde_json::json!({
                "rule": m.rule, "severity": m.severity, "url": m.url,
                "part": m.part.label(), "find": find, "history_id": m.id,
            });
            println!("{row}");
        } else {
            println!("{}\t{}\t{}\t{find}", m.rule, m.url, m.part.label());
        }
    }
    eprintln!("webprobe-headless: sensitive: {}", summary.sentence());
}

/// `simulate`: Engagement tools > Simulate manual testing (#2149) over the
/// recorded requests of a saved project. It prints what it would send and
/// to which hosts; only with `--send` does it send. The limits are the
/// engine's: in scope only, recorded requests only, GET, HEAD and OPTIONS
/// unless `--other-methods`, a fixed list of harmless inputs, one request at
/// a time. Ctrl-C stops it.
fn simulate_cmd(mut args: Vec<String>) {
    use webprobe_core::history::Which;
    use webprobe_core::simulate_testing::{self as sim, Config, Control, Recorded};
    let fail = |reason: String| -> ! {
        eprintln!("webprobe-headless: simulate: {reason}");
        std::process::exit(1)
    };
    let flags = take_burp_flags(&mut args);
    let json = take_flag(&mut args, "--json");
    let send = take_flag(&mut args, "--send");
    let scope_lists = take_scope_lists(&mut args);
    let certs = take_client_certs(&mut args);
    let mut cfg = Config {
        other_methods: take_flag(&mut args, "--other-methods"),
        ..Config::default()
    };
    let mut number = |name: &str, min: u64, max: u64| {
        take_opt(&mut args, name).map(|v| match v.trim().parse::<u64>() {
            Ok(n) if (min..=max).contains(&n) => n,
            _ => usage_because(&format!(
                "{name} takes a number from {min} to {max}, not '{v}'"
            )),
        })
    };
    if let Some(n) = number("--max-requests", 1, sim::MAX_REQUESTS as u64) {
        cfg.max_requests = n as usize;
    }
    if let Some(n) = number("--min-gap", 1, 600) {
        cfg.min_gap = Duration::from_secs(n);
    }
    if let Some(n) = number("--max-gap", 1, 600) {
        cfg.max_gap = Duration::from_secs(n);
    }
    cfg.max_gap = cfg.max_gap.max(cfg.min_gap);
    let below = take_opt(&mut args, "--below");
    let project_file =
        take_opt(&mut args, "--project").or_else(|| take_opt(&mut args, "--project-file"));
    if let Some(extra) = args.first() {
        usage_because(&format!("simulate does not take '{extra}'"));
    }
    let Some(path) = project_file else {
        usage_because("simulate needs --project FILE, which holds the recorded requests")
    };
    if !project_exists(&path) {
        fail(format!("{path} does not exist"));
    }
    let shared = net::Shared::new();
    open_project_with(&shared, Some(&path), false, &mut None);
    configure(&shared, &flags, certs, None);
    apply_scope_lists(&shared, &scope_lists);
    // `--below`: only the requests under this address.
    let branch = below.as_deref().map(|url| {
        let Some((scheme, rest)) = url.split_once("://") else {
            fail(format!("--below takes a URL, not '{url}'"))
        };
        match rest.find('/') {
            Some(i) => (format!("{scheme}://{}", &rest[..i]), rest[i..].to_string()),
            None => (format!("{scheme}://{rest}"), "/".to_string()),
        }
    });
    let wanted = |e: &webprobe_core::history::Row| {
        branch.as_ref().is_none_or(|(origin, prefix)| {
            net::history_host_is(e, origin)
                && webprobe_core::sitemap_compare::path_in_branch(e.path(), prefix)
        })
    };
    let mut rows = shared.history.select(Which::Proxied, wanted);
    rows.extend(shared.crawl.items.select(Which::All, wanted));
    let items: Vec<Recorded> = rows
        .iter()
        .map(|e| Recorded {
            https: e.https,
            host: e.host.clone(),
            port: e.port,
            request: e.req_raw.to_vec(),
        })
        .collect();
    let in_scope = sim::target_scope(shared.clone());
    let plan = sim::plan(&items, &cfg, &in_scope);
    let out = &plan.left_out;
    if json {
        let hosts: Vec<_> = (plan.hosts().iter())
            .map(|(host, n)| serde_json::json!({"host": host, "requests": n}))
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "hosts": hosts,
                "methods": plan.methods(),
                "inputs": sim::PAYLOADS,
                "max_requests": cfg.max_requests,
                "left_out": {
                    "out_of_scope": out.out_of_scope, "other_method": out.other_method,
                    "no_parameter": out.no_parameter, "repeated": out.repeated,
                    "over_limit": out.over_limit,
                    "unreadable": out.unreadable,
                },
                "sends": send,
            })
        );
    } else {
        for (host, n) in plan.hosts() {
            println!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "{host}\t{n} recorded request(s) to pick from"
                ))
            );
        }
    }
    eprintln!(
        "webprobe-headless: simulate: left out: {} not in scope, {} with another method than GET, HEAD and OPTIONS, {} without a parameter, {} repeated, {} not readable, {} more than a run picks from",
        out.out_of_scope,
        out.other_method,
        out.no_parameter,
        out.repeated,
        out.unreadable,
        out.over_limit
    );
    if plan.candidates.is_empty() {
        fail("nothing to send: no recorded request in scope has a parameter. The scope is the project's, or --scope-urls FILE".into());
    }
    if !send {
        eprintln!(
            "webprobe-headless: simulate: nothing was sent. With --send it sends up to {} requests, {} to {} seconds apart, with one of these in a parameter: {}",
            cfg.max_requests,
            cfg.min_gap.as_secs(),
            cfg.max_gap.as_secs(),
            sim::PAYLOADS.join("  ")
        );
        return;
    }
    let outcome = sim::run(
        &plan,
        &cfg,
        &sim::sender(shared.clone()),
        &in_scope,
        &Control::new(),
    );
    eprintln!("webprobe-headless: simulate: {}", sim::summary(&outcome));
    if matches!(outcome.ended, sim::Ended::Unanswered(_)) {
        std::process::exit(1);
    }
}

/// `clickbandit`: the click recorder of WebProbe Clickbandit, to run in the
/// console of the page under test, or with `--check` whether the headers of
/// a saved response let another site frame the page. Sends nothing.
fn clickbandit_cmd(mut args: Vec<String>) {
    use webprobe_core::clickbandit::{self, Framing, Options};
    let fail = |reason: String| -> ! {
        eprintln!("webprobe-headless: clickbandit: {reason}");
        std::process::exit(1)
    };
    if let Some(file) = take_opt(&mut args, "--check") {
        if !args.is_empty() {
            usage_because("clickbandit --check takes one file and nothing else");
        }
        let raw = std::fs::read(&file).unwrap_or_else(|e| fail(format!("{file}: {e}")));
        let Some(framing) = clickbandit::framing_of_response(&raw) else {
            fail(format!("{file} does not start with an HTTP status line"))
        };
        println!("{}", framing.text());
        // As a step of a script: 0 when the page can be framed, 2 when not.
        std::process::exit(match framing {
            Framing::AnySite => 0,
            Framing::Refused(_) => 2,
        });
    }
    let mut options = Options {
        block_clicks: !take_flag(&mut args, "--allow-clicks"),
        sandbox: take_flag(&mut args, "--sandbox"),
        ..Default::default()
    };
    if let Some(allow) = take_opt(&mut args, "--allow") {
        options.allow = allow.split(',').map(|f| f.trim().to_string()).collect();
        if let Some(unknown) = options
            .allow
            .iter()
            .find(|f| !clickbandit::ALLOW_FLAGS.contains(&f.as_str()))
        {
            fail(format!(
                "--allow does not know '{unknown}'; it takes {}",
                clickbandit::ALLOW_FLAGS.join(", ")
            ));
        }
        options.sandbox = true;
    }
    let out = take_opt(&mut args, "--out");
    if let Some(extra) = args.first() {
        usage_because(&format!("clickbandit does not take '{extra}'"));
    }
    let script = clickbandit::script(&options);
    match out {
        Some(path) => {
            std::fs::write(&path, script).unwrap_or_else(|e| fail(format!("{path}: {e}")));
            eprintln!("webprobe-headless: clickbandit: the script is in {path}");
        }
        None => print!("{script}"),
    }
}

/// `csrf-poc`: the page that makes a browser send a request again, in the
/// technique that is asked for. Sends nothing: the page is text.
fn csrf_poc_cmd(mut args: Vec<String>) {
    use webprobe_core::csrf_poc::{self, Options, Technique};
    let fail = |reason: String| -> ! {
        eprintln!("webprobe-headless: csrf-poc: {reason}");
        std::process::exit(1)
    };
    let request = take_opt(&mut args, "--request");
    let https = take_flag(&mut args, "--https");
    let technique = match take_opt(&mut args, "--technique") {
        None => Technique::Automatic,
        Some(name) => Technique::parse(&name).unwrap_or_else(|| {
            let names: Vec<&str> = (Technique::ALL).into_iter().map(Technique::id).collect();
            usage_because(&format!(
                "csrf-poc does not know '{name}'; --technique takes {}",
                names.join(", ")
            ))
        }),
    };
    let auto_submit = !take_flag(&mut args, "--no-auto-submit");
    let json = take_flag(&mut args, "--json");
    if let Some(extra) = args.first() {
        usage_because(&format!("csrf-poc does not take '{extra}'"));
    }
    let Some(path) = request else {
        usage_because("csrf-poc needs --request FILE");
    };
    let raw = std::fs::read(&path).unwrap_or_else(|e| fail(format!("{path}: {e}")));
    let raw = webprobe_core::param_discovery::crlf_head(&raw);
    let origin = webprobe_core::param_discovery::origin_of_request(&raw, https)
        .unwrap_or_else(|| fail("the request file has no Host header".into()));
    let poc = csrf_poc::generate(
        &raw,
        &origin,
        &Options {
            technique,
            auto_submit,
        },
    );
    if json {
        println!(
            "{}",
            serde_json::json!({
                "technique": poc.technique.id(),
                "auto_submit": auto_submit,
                "warnings": poc.warnings,
                "page": poc.page,
            })
        );
    } else {
        for warning in &poc.warnings {
            eprintln!("webprobe-headless: csrf-poc: {warning}");
        }
        print!("{}", poc.page);
    }
}

/// `cve-list`: the list of known vulnerabilities on this machine. Only
/// `update` uses the network, and only for the list itself or, with
/// `--exploited`, for CISA's list of the CVEs that are exploited.
fn cve_list_cmd(mut args: Vec<String>) {
    use webprobe_core::cve_list::{self, Source};
    let json = take_flag(&mut args, "--json");
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let fail = |e: &dyn std::fmt::Display| -> ! {
        eprintln!("webprobe-headless: cve-list: {e}");
        std::process::exit(1)
    };
    let update = |source: Source| match cve_list::update(&source, None) {
        Ok(updated) => {
            println!("{}", updated.summary);
            eprintln!("{}", updated.credit);
        }
        Err(e) => fail(&e),
    };
    match args[..] {
        ["update", "--exploited"] => update(Source::DownloadExploited),
        ["update"] => {
            eprintln!(
                "Downloading the CVE List (about 700 MB); Ctrl-C stops it and keeps the old index"
            );
            update(Source::Download);
        }
        ["import", file] => update(Source::File(file.into())),
        ["status"] => {
            let index = cve_list::installed().ok();
            let exploited = cve_list::installed_exploited().ok();
            if json {
                let products: Vec<serde_json::Value> = (index.iter())
                    .flat_map(|i| i.products())
                    .map(|(name, cves, missed)| {
                        serde_json::json!({"product": name, "cves": cves, "entries_not_understood": missed})
                    })
                    .collect();
                let out = serde_json::json!({
                    "status": cve_list::status_text(),
                    "date": index.as_ref().and_then(|i| i.date()),
                    "records": index.as_ref().map(|i| i.records()),
                    "records_without_a_product": index.as_ref().map(|i| i.unnamed()),
                    "records_not_read": index.as_ref().map(|i| i.unreadable()),
                    "products": products,
                    "source": cve_list::SOURCE,
                    "copyright": cve_list::COPYRIGHT,
                    "exploited": {
                        "status": cve_list::exploited_status_text(),
                        "date": exploited.as_ref().and_then(|e| e.date()),
                        "cves": exploited.as_ref().map(|e| e.count()),
                        "source": cve_list::exploited::SOURCE,
                    },
                });
                println!("{out}");
            } else {
                println!("{}", cve_list::status_text());
                for (name, cves, missed) in index.iter().flat_map(|i| i.products()) {
                    println!("{name:<20} {cves:>5} CVEs, {missed} entries not understood");
                }
                println!("{}", cve_list::exploited_status_text());
                eprintln!("{}. {}", cve_list::SOURCE, cve_list::COPYRIGHT);
                if exploited.is_some() {
                    eprintln!("{}", cve_list::exploited::SOURCE);
                }
            }
            if index.is_none() {
                std::process::exit(1);
            }
        }
        ["lookup", product, version] => {
            let index = cve_list::installed().ok();
            let known = cve_list::products::PRODUCTS.iter();
            let name = { known }.find(|p| p.tech.eq_ignore_ascii_case(product));
            let name = name.map_or(product, |p| p.tech);
            let found = cve_list::lookup(index.as_deref(), name, Some(version));
            match &found {
                _ if json => println!("{}", found.json(index.as_deref())),
                cve_list::Lookup::Known(cves) if !cves.is_empty() => {
                    let list = index.as_ref().and_then(|i| i.exploited());
                    for id in cves {
                        match list.and_then(|e| e.since(id)) {
                            Some(day) => {
                                println!("{}", format!("{id}\texploited {day}").trim_end())
                            }
                            None => println!("{id}"),
                        }
                    }
                    eprintln!("{}", found.text(index.as_deref()));
                }
                _ => eprintln!("{}", found.text(index.as_deref())),
            }
        }
        ["licence" | "license"] => {
            print!("{}", cve_list::NOTICE);
            println!("\n{}", cve_list::exploited::NOTICE);
        }
        _ => usage_because(
            "cve-list takes update [--exploited], import FILE, status, lookup PRODUCT VERSION or licence",
        ),
    }
}

/// `shortnames`: whether a server gives away the 8.3 short names of the
/// URL's folder, and which (IIS tilde enumeration).
fn shortnames_cmd(mut args: Vec<String>) {
    use webprobe_core::iis_short_names::{self as isn, Control, ShortNameConfig};
    let flags = take_burp_flags(&mut args);
    let json = take_flag(&mut args, "--json");
    let scope_lists = take_scope_lists(&mut args);
    let certs = take_client_certs(&mut args);
    let mut cfg = ShortNameConfig::default();
    let mut number = |name: &str, max: u64| {
        take_opt(&mut args, name).map(|v| match v.trim().parse::<u64>() {
            Ok(n) if n <= max => n,
            _ => usage_because(&format!("{name} takes a number up to {max}, not '{v}'")),
        })
    };
    if let Some(n) = number("--threads", isn::MAX_THREADS as u64) {
        cfg.threads = n.max(1) as usize;
    }
    if let Some(n) = number("--max-requests", 10_000_000) {
        cfg.max_requests = n as usize;
    }
    if let Some(n) = number("--delay", 60_000) {
        cfg.delay = Duration::from_millis(n);
    }
    if let Some(n) = number("--max-names", 1_000_000) {
        cfg.max_names = n as usize;
    }
    cfg.rare_chars = take_flag(&mut args, "--rare-chars");
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.len() != 1 {
        usage_because("shortnames takes one URL, such as https://example.test/app/");
    }
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    apply_scope_lists(&shared, &scope_lists);
    // The scope is asked before each request. With no scope given, the URL
    // on the command line is what the user chose.
    let scope = shared.clone();
    let gate = move |url: &str| scope.scope.lock().admits_found(url);
    match isn::run_on(shared.clone(), &args[0], &cfg, &gate, &Control::new()) {
        Ok(done) => {
            if json {
                let out = serde_json::json!({
                    "vulnerable": done.detection.is_some(),
                    "detection": done.detection,
                    "names": done.names,
                    "requests_sent": done.sent,
                    "requests_failed": done.failed,
                    "stopped": done.stopped,
                });
                println!("{out}");
            } else {
                for name in &done.names {
                    println!("{}", name.path);
                }
            }
            eprintln!("webprobe-headless: shortnames: {}", isn::summary(&done));
        }
        Err(e) => {
            eprintln!("webprobe-headless: shortnames: {e}");
            std::process::exit(1);
        }
    }
}

/// `load`: at which request rate an in-scope target starts to slow down.
fn load_cmd(mut args: Vec<String>) {
    use webprobe_core::load_probe::{self as lp, Control, LoadConfig};
    use webprobe_core::param_discovery as pd;
    let flags = take_burp_flags(&mut args);
    let json = take_flag(&mut args, "--json");
    let scope_lists = take_scope_lists(&mut args);
    let certs = take_client_certs(&mut args);
    let https = take_flag(&mut args, "--https");
    let request = take_opt(&mut args, "--request");
    let mut number = |name: &str| {
        take_opt(&mut args, name).map(|v| {
            v.trim()
                .parse::<u32>()
                .unwrap_or_else(|_| usage_because(&format!("{name} takes a number, not '{v}'")))
        })
    };
    let mut cfg = LoadConfig::default();
    cfg.max_rate = number("--rate").unwrap_or(cfg.max_rate);
    cfg.start_rate = number("--start-rate").unwrap_or(cfg.start_rate.min(cfg.max_rate));
    cfg.step_rate = number("--step-rate").unwrap_or(cfg.step_rate);
    cfg.max_in_flight = number("--in-flight").map_or(cfg.max_in_flight, |n| n as usize);
    cfg.max_requests = number("--max-requests").map_or(cfg.max_requests, |n| n as usize);
    let seconds = |n: Option<u32>, usual| n.map_or(usual, |n| Duration::from_secs(n.into()));
    cfg.step = seconds(number("--step"), cfg.step);
    cfg.max_time = seconds(number("--max-time"), cfg.max_time);
    cfg.answer_limit = seconds(number("--answer-limit"), cfg.answer_limit);
    cfg.slower = number("--stop-slower").unwrap_or(cfg.slower);
    cfg.failed_percent = number("--stop-failed").unwrap_or(cfg.failed_percent);
    cfg.failed_in_a_row = number("--stop-in-a-row").unwrap_or(cfg.failed_in_a_row);
    cfg.state_changing = take_flag(&mut args, "--include-state-changing");
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if let Err(e) = cfg.check() {
        usage_because(&e.to_string());
    }
    let (origin, request) = match (request, args.len()) {
        (Some(path), 0) => {
            let raw = std::fs::read(&path).unwrap_or_else(|e| {
                eprintln!("webprobe-headless: load: cannot read {path}: {e}");
                std::process::exit(1)
            });
            let raw = pd::crlf_head(&raw);
            let origin = pd::origin_of_request(&raw, https)
                .unwrap_or_else(|| usage_because("the request file has no Host header"));
            (origin, raw)
        }
        (None, 1) => pd::request_for_url(&args[0])
            .unwrap_or_else(|| usage_because(&format!("not a URL: {}", args[0]))),
        _ => usage_because("load takes one URL or --request FILE"),
    };
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    apply_scope_lists(&shared, &scope_lists);
    match lp::run_on(&shared, &origin, &request, &cfg, &Control::default()) {
        Ok(report) => {
            if json {
                println!("{}", serde_json::json!(report));
            } else {
                println!("rate/s  sent  failed  held back  median ms  95 % ms  slowest ms");
                for s in &report.steps {
                    println!(
                        "{:>6}  {:>4}  {:>6}  {:>9}  {:>9}  {:>7}  {:>10}",
                        s.rate, s.sent, s.failed, s.held_back, s.median_ms, s.p95_ms, s.slowest_ms
                    );
                }
            }
            eprintln!("webprobe-headless: load: {}", lp::summary(&report));
        }
        Err(e) => {
            eprintln!("webprobe-headless: load: {e}");
            std::process::exit(1);
        }
    }
}

/// `vhosts`: virtual-host discovery (gobuster vhost / ffuf Host fuzzing).
fn vhosts_cmd(mut args: Vec<String>) {
    use webprobe_core::vhost_discovery::{self as vd, VhostConfig};
    let flags = take_burp_flags(&mut args);
    let mut cfg = VhostConfig::default();
    let num = |name: &str, v: String| -> usize {
        v.parse()
            .unwrap_or_else(|_| usage_because(&format!("{name} takes a number, not '{v}'")))
    };
    if let Some(v) = take_opt(&mut args, "--domain") {
        cfg.domain = v;
    }
    let mut words = Vec::new();
    while let Some(p) = take_opt(&mut args, "--wordlist") {
        let t = std::fs::read_to_string(&p).unwrap_or_else(|e| {
            eprintln!("webprobe-headless: vhosts: cannot read {p}: {e}");
            std::process::exit(1)
        });
        words.extend(webprobe_core::discovery::parse_wordlist(&t));
    }
    if let Some(v) = take_opt(&mut args, "--threads") {
        cfg.threads = num("--threads", v).clamp(1, 256);
    }
    if let Some(v) = take_opt(&mut args, "--max-requests") {
        cfg.max_requests = num("--max-requests", v);
    }
    if let Some(v) = take_opt(&mut args, "--hide-status") {
        cfg.hide_status = v
            .split(',')
            .map(|x| {
                x.trim().parse().unwrap_or_else(|_| {
                    usage_because(&format!("--hide-status takes numbers, not '{x}'"))
                })
            })
            .collect();
    }
    let json = take_flag(&mut args, "--json");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.len() != 1 {
        usage_because(
            "vhosts takes one URL, such as https://203.0.113.7/ with --domain example.com",
        );
    }
    cfg.words = if words.is_empty() {
        vd::default_vhost_words()
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        words
    };
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    let start = Instant::now();
    match vd::run_on(
        shared,
        &args[0],
        cfg,
        &std::sync::atomic::AtomicBool::new(false),
    ) {
        Ok(done) => {
            for v in &done.found {
                if json {
                    println!("{}", serde_json::to_string(v).unwrap_or_default());
                } else {
                    println!(
                        "{} {:>8} {}{}",
                        v.status,
                        v.length,
                        v.host,
                        v.location
                            .as_ref()
                            .map(|l| format!(" -> {l}"))
                            .unwrap_or_default()
                    );
                }
            }
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "webprobe-headless: vhosts: {} host(s) from {} request(s) in {:.1}s{}",
                    done.found.len(),
                    done.sent,
                    start.elapsed().as_secs_f64(),
                    webprobe_core::steady::aside(done.stopped.as_deref(), done.failed)
                ))
            );
        }
        Err(e) => {
            eprintln!("webprobe-headless: vhosts: {e}");
            std::process::exit(1);
        }
    }
}

/// `ports`: TCP port scan with service identification (RustScan style).
fn ports_cmd(mut args: Vec<String>) {
    use webprobe_core::port_scan::{self as ps, PortScanConfig};
    let flags = take_burp_flags(&mut args);
    let mut cfg = PortScanConfig::default();
    let num = |name: &str, v: String| -> u64 {
        v.parse()
            .unwrap_or_else(|_| usage_because(&format!("{name} takes a number, not '{v}'")))
    };
    if let Some(v) = take_opt(&mut args, "--ports") {
        cfg.ports = ps::parse_ports(&v).unwrap_or_else(|e| usage_because(&e.0));
    }
    if let Some(v) = take_opt(&mut args, "--concurrency") {
        cfg.concurrency = num("--concurrency", v).clamp(1, 2048) as usize;
    }
    if let Some(v) = take_opt(&mut args, "--timeout-ms") {
        cfg.connect_timeout = std::time::Duration::from_millis(num("--timeout-ms", v).max(50));
    }
    cfg.identify = !take_flag(&mut args, "--no-identify");
    let json = take_flag(&mut args, "--json");
    let urls_only = take_flag(&mut args, "--urls");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.len() != 1 {
        usage_because("ports takes one host, address or URL");
    }
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    let route = shared.upstream_for(&ps::host_of(&args[0]));
    if route.kind != webprobe_core::upstream::UpstreamKind::None {
        // A port check is a TCP connect of its own: say so instead of
        // letting the tester think it went through their proxy.
        eprintln!(
            "webprobe-headless: ports: nothing was sent: the options set an upstream proxy for this host, and a port scan connects directly. Leave that setting out to scan it."
        );
        std::process::exit(1);
    }
    let start = Instant::now();
    match ps::run_on(
        shared,
        &args[0],
        &cfg,
        &std::sync::atomic::AtomicBool::new(false),
    ) {
        Ok(done) => {
            for p in &done.open {
                if urls_only {
                    if let Some(u) = &p.url {
                        println!("{u}");
                    }
                } else if json {
                    println!("{}", serde_json::to_string(p).unwrap_or_default());
                } else {
                    println!(
                        "{:>5}/tcp {:<8} {}{}",
                        p.port,
                        p.service,
                        p.banner,
                        p.url.as_ref().map(|u| format!("  {u}")).unwrap_or_default()
                    );
                }
            }
            eprintln!(
                "webprobe-headless: ports: {} open of {} on {} ({}) in {:.1}s",
                done.open.len(),
                done.tried,
                done.host,
                done.addr,
                start.elapsed().as_secs_f64()
            );
        }
        Err(e) => {
            eprintln!("webprobe-headless: ports: {e}");
            std::process::exit(1);
        }
    }
}

/// `--authz-live` of `proxy` and the options that go with it.
struct AuthzLive {
    identities: Option<String>,
    filter: Option<String>,
    refused_if: Option<String>,
    include_state_changing: bool,
}

fn take_authz_live(args: &mut Vec<String>) -> Option<AuthzLive> {
    if !take_flag(args, "--authz-live") {
        let needs = [
            "--identities",
            "--live-filter",
            "--refused-if",
            "--include-state-changing",
        ];
        if let Some(name) = needs.iter().find(|n| args.iter().any(|a| a == *n)) {
            usage_because(&format!("{name} needs --authz-live"));
        }
        return None;
    }
    Some(AuthzLive {
        identities: take_opt(args, "--identities"),
        filter: take_opt(args, "--live-filter"),
        refused_if: take_opt(args, "--refused-if"),
        include_state_changing: take_flag(args, "--include-state-changing"),
    })
}

impl AuthzLive {
    fn start(&self, shared: &Arc<net::Shared>) -> Result<(), String> {
        use webprobe_core::authz::{self, follow};
        let say = |e: authz::AuthzError| e.to_string();
        if let Some(path) = &self.identities {
            load_identities(shared, path)?;
        }
        if let Some(text) = &self.filter {
            authz::set_follow_if(shared, text).map_err(say)?;
        }
        if let Some(text) = &self.refused_if {
            authz::set_refused_if(shared, text).map_err(say)?;
        }
        authz::check_ready(shared).map_err(say)?;
        if !shared.scope.lock().has_includes() {
            return Err("the target scope is empty, so nothing would be replayed (--project, --scope-urls or --config-file sets it)".into());
        }
        follow::set_include_state_changing(shared, self.include_state_changing);
        follow::set_enabled(shared, true).map_err(say)
    }
}

fn newest_authz_row(shared: &net::Shared) -> u64 {
    let section = webprobe_core::authz::current(shared);
    section.rows.last().map_or(0, |r| r.id)
}

/// The matrix rows added since the last call.
fn print_authz_rows(shared: &net::Shared, printed: &mut u64) {
    for row in &webprobe_core::authz::current(shared).rows {
        if row.id > *printed {
            eprintln!("authz: {}", authz_line(row, false));
            *printed = row.id;
        }
    }
}

/// Let the waiting requests be replayed, then switch off.
fn finish_authz_live(shared: &Arc<net::Shared>, printed: &mut u64) {
    use webprobe_core::authz::follow;
    if !follow::wait_idle(shared, Duration::from_secs(30)) {
        let left = follow::status(shared).queued;
        eprintln!("authz: the run ended before all was replayed; still waiting: {left}");
    }
    let dropped = follow::status(shared).dropped;
    if dropped > 0 {
        eprintln!("authz: left out because too many were waiting: {dropped}");
    }
    let _ = follow::set_enabled(shared, false);
    // The one in work ends before its next request.
    follow::wait_idle(shared, Duration::from_secs(10));
    print_authz_rows(shared, printed);
}

/// Each `--export FILE.csv|FILE.html` of `authz`.
fn take_authz_exports(args: &mut Vec<String>) -> Vec<(String, webprobe_core::authz::Format)> {
    let mut exports = Vec::new();
    while let Some(path) = take_opt(args, "--export") {
        let Some(format) = webprobe_core::authz::Format::of(&path) else {
            usage_because(&format!(
                "--export takes a .csv or .html file, not '{path}'"
            ));
        };
        exports.push((path, format));
    }
    exports
}

/// Write the whole matrix to each file.
fn write_authz_exports(
    shared: &net::Shared,
    exports: &[(String, webprobe_core::authz::Format)],
) -> Result<(), String> {
    let section = webprobe_core::authz::current(shared);
    for (path, format) in exports {
        let text = webprobe_core::authz::export(&section, *format, &|_| true);
        std::fs::write(path, text).map_err(|e| format!("cannot write {path}: {e}"))?;
        let rows = section.rows.len();
        eprintln!("webprobe-headless: authz: wrote the matrix to {path}, rows: {rows}");
    }
    Ok(())
}

/// Put the identities of a JSON file in force.
fn load_identities(shared: &net::Shared, path: &str) -> Result<(), String> {
    use webprobe_core::authz;
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{path} is not JSON: {e}"))?;
    authz::parse_identities_for(shared, &value)
        .and_then(|identities| authz::set_identities(shared, identities))
        .map_err(|e| e.to_string())
}

/// `params`: hidden parameter discovery (x8 / Param Miner style).
/// `authz`: the authorization matrix over items or a site map branch of a
/// project. The project's scope decides what is sent, and the results are
/// saved back into it. Credentials are read from the identities file and
/// never printed or saved.
fn authz_cmd(mut args: Vec<String>) {
    use webprobe_core::authz;
    let flags = take_burp_flags(&mut args);
    fn fail(why: String) -> ! {
        eprintln!("webprobe-headless: authz: {why}");
        std::process::exit(1)
    }
    let Some(project_file) =
        take_opt(&mut args, "--project").or_else(|| take_opt(&mut args, "--project-file"))
    else {
        usage_because("authz needs --project FILE, which holds the requests and the scope")
    };
    let identities_file = take_opt(&mut args, "--identities");
    // Phase 5: the requests of a saved collection, with identities made
    // from its environments or auth presets.
    let collection = take_opt(&mut args, "--collection");
    let folder = take_opt(&mut args, "--folder");
    let environment = take_opt(&mut args, "--env");
    let mut specs: Vec<webprobe_core::collection_security::IdentitySpec> = Vec::new();
    while let Some(name) = take_opt(&mut args, "--identity-env") {
        specs.push(webprobe_core::collection_security::IdentitySpec {
            name: String::new(),
            from: webprobe_core::collection_security::IdentityFrom::Environment {
                environment: name,
            },
        });
    }
    let presets_file = take_opt(&mut args, "--identity-presets");
    if collection.is_none()
        && (folder.is_some()
            || environment.is_some()
            || !specs.is_empty()
            || presets_file.is_some())
    {
        usage_because("--folder, --env, --identity-env and --identity-presets need --collection");
    }
    let (given, secret) = collection_variables_from_args(&mut args);
    let items = take_opt(&mut args, "--items");
    let branch = take_opt(&mut args, "--scope");
    let only_export = collection.is_none() && items.is_none() && branch.is_none();
    let max_requests: usize = take_opt(&mut args, "--max-requests").map_or(0, |v| {
        v.parse()
            .unwrap_or_else(|_| usage_because(&format!("--max-requests takes a number, not '{v}'")))
    });
    let refused_if = take_opt(&mut args, "--refused-if");
    let exports = take_authz_exports(&mut args);
    if only_export && !exports.is_empty() && (identities_file.is_some() || refused_if.is_some()) {
        usage_because(
            "--identities and --refused-if are for a run: give --items, --scope or --collection too",
        );
    }
    let include_state_changing = take_flag(&mut args, "--include-state-changing");
    let json = take_flag(&mut args, "--json");
    let certs = take_client_certs(&mut args);
    if let Some(problem) = leftover_problem(&args, false) {
        usage_because(&problem);
    }
    if !project_exists(&project_file) {
        fail(format!("{project_file} does not exist"));
    }
    let shared = net::Shared::new();
    let mut loaded_certs = None;
    let opened = open_project_with(&shared, Some(&project_file), true, &mut loaded_certs);
    configure(&shared, &flags, certs, loaded_certs.as_ref());
    if let Some(path) = identities_file {
        load_identities(&shared, &path).unwrap_or_else(|e| fail(e));
    }
    if let Some(text) = refused_if {
        authz::set_refused_if(&shared, &text).unwrap_or_else(|e| fail(e.to_string()));
    }
    if let Some(path) = presets_file {
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| fail(format!("cannot read {path}: {e}")));
        let more: Vec<webprobe_core::collection_security::IdentitySpec> =
            serde_json::from_str(&text).unwrap_or_else(|e| fail(format!("{path}: {e}")));
        specs.extend(more);
    }
    if let Some(what) = &collection {
        if items.is_some() || branch.is_some() {
            usage_because("authz takes --collection, --items LIST or --scope URL, one of them");
        }
        let source = collection_source(
            &shared,
            what,
            folder.as_deref(),
            environment.as_deref(),
            &given,
            &secret,
        )
        .unwrap_or_else(|why| fail(why));
        let input = webprobe_core::collection_security::prepare_matrix(
            &shared,
            &source,
            &specs,
            include_state_changing,
            &|_: &str| true,
            &|| false,
        )
        .unwrap_or_else(|e| fail(e.to_string()));
        for line in &input.log {
            eprintln!("webprobe-headless: authz: {line}");
        }
        let options = authz::RunOptions {
            include_state_changing,
            max_requests,
        };
        let done = authz::run(&shared, &input.items, options, &|_: &str| true, &|| false)
            .unwrap_or_else(|e| fail(e.to_string()));
        webprobe_core::api_client::mark(
            &shared,
            &source.collection.id,
            &input.replayed,
            webprobe_core::api_client::Reached::Matrix,
        );
        let section = authz::current(&shared);
        for row in section.rows.iter().filter(|r| done.rows.contains(&r.id)) {
            println!("{}", authz_line(row, json));
        }
        if let Err(e) = save_project(&shared, &project_file, opened) {
            fail(e);
        }
        write_authz_exports(&shared, &exports).unwrap_or_else(|e| fail(e));
        eprintln!(
            "{}",
            webprobe_core::util::plurals(format!(
                "webprobe-headless: authz: {} row(s), {} request(s) sent, {} row(s) not sent",
                done.rows.len(),
                done.sent,
                done.not_sent
            ))
        );
        return;
    }
    if only_export && !exports.is_empty() {
        // The matrix as the project has it; nothing is sent or saved.
        write_authz_exports(&shared, &exports).unwrap_or_else(|e| fail(e));
        return;
    }
    let items = match (items, branch) {
        (Some(list), None) => {
            let ids: Vec<u64> = list
                .split(',')
                .map(|v| {
                    v.trim().parse().unwrap_or_else(|_| {
                        usage_because(&format!("--items takes history ids, not '{v}'"))
                    })
                })
                .collect();
            authz::history_items(&shared, &ids)
        }
        (None, Some(url)) => authz::branch_items(&shared, &url),
        _ => usage_because("authz takes either --items LIST or --scope URL"),
    }
    .unwrap_or_else(|e| fail(e.to_string()));
    let options = authz::RunOptions {
        include_state_changing,
        max_requests,
    };
    let done = authz::run(&shared, &items, options, &|_: &str| true, &|| false)
        .unwrap_or_else(|e| fail(e.to_string()));
    let section = authz::current(&shared);
    for row in section.rows.iter().filter(|r| done.rows.contains(&r.id)) {
        println!("{}", authz_line(row, json));
    }
    if let Err(e) = save_project(&shared, &project_file, opened) {
        fail(e);
    }
    write_authz_exports(&shared, &exports).unwrap_or_else(|e| fail(e));
    eprintln!(
        "{}",
        webprobe_core::util::plurals(format!(
            "webprobe-headless: authz: {} row(s), {} request(s) sent, {} row(s) not sent",
            done.rows.len(),
            done.sent,
            done.not_sent
        ))
    );
}

/// One row of the matrix as `authz` prints it.
fn authz_line(row: &webprobe_core::authz::Row, json: bool) -> String {
    if json {
        let cells: Vec<serde_json::Value> = row
            .cells
            .iter()
            .map(|c| {
                serde_json::json!({
                    "identity": c.identity,
                    "verdict": c.verdict.key(),
                    "status": c.status,
                    "length": c.length,
                    "note": c.note,
                })
            })
            .collect();
        return serde_json::json!({
            "method": row.method,
            "url": row.url,
            "original_status": row.original_status,
            "cells": cells,
            "lowest": row.lowest(),
            "note": row.note,
        })
        .to_string();
    }
    let mut line = format!("{} {} [{}]", row.method, row.url, row.original_status);
    for c in &row.cells {
        line.push_str(&format!("  {}={}", c.identity, c.verdict.key()));
        if c.status != 0 {
            line.push_str(&format!("({})", c.status));
        }
    }
    line.push_str(&format!("  lowest={}", row.lowest().unwrap_or("-")));
    if !row.note.is_empty() {
        line.push_str(&format!("  # {}", row.note));
    }
    line
}

fn params_cmd(mut args: Vec<String>) {
    use webprobe_core::param_discovery::{self as pd, ParamConfig, ParamLocation};
    let flags = take_burp_flags(&mut args);
    let mut cfg = ParamConfig::default();
    let num = |name: &str, v: String| -> usize {
        v.parse()
            .unwrap_or_else(|_| usage_because(&format!("{name} takes a number, not '{v}'")))
    };
    if let Some(v) = take_opt(&mut args, "--location") {
        cfg.location = ParamLocation::parse(&v).unwrap_or_else(|| {
            usage_because(&format!(
                "--location takes query, body, json, header or cookie, not '{v}'"
            ))
        });
    }
    let mut words = Vec::new();
    while let Some(p) = take_opt(&mut args, "--wordlist") {
        let t = std::fs::read_to_string(&p).unwrap_or_else(|e| {
            eprintln!("webprobe-headless: params: cannot read {p}: {e}");
            std::process::exit(1)
        });
        words.extend(webprobe_core::discovery::parse_wordlist(&t));
    }
    // A built-in payload list, beside or instead of the files.
    let list = take_opt(&mut args, "--list");
    if let Some(v) = take_opt(&mut args, "--batch") {
        cfg.batch = num("--batch", v).max(1);
    }
    if let Some(v) = take_opt(&mut args, "--threads") {
        cfg.threads = num("--threads", v).clamp(1, 64);
    }
    if let Some(v) = take_opt(&mut args, "--max-requests") {
        cfg.max_requests = num("--max-requests", v);
    }
    cfg.cache_buster = !take_flag(&mut args, "--no-cache-buster");
    let request = take_opt(&mut args, "--request");
    let https = take_flag(&mut args, "--https");
    let json = take_flag(&mut args, "--json");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    let (origin, base) = match (request, args.len()) {
        (Some(path), 0) => {
            let raw = std::fs::read(&path).unwrap_or_else(|e| {
                eprintln!("webprobe-headless: params: cannot read {path}: {e}");
                std::process::exit(1)
            });
            let raw = pd::crlf_head(&raw);
            let origin = pd::origin_of_request(&raw, https)
                .unwrap_or_else(|| usage_because("the request file has no Host header"));
            (origin, raw)
        }
        (None, 1) => pd::request_for_url(&args[0])
            .unwrap_or_else(|| usage_because(&format!("not a URL: {}", args[0]))),
        _ => usage_because("params takes one URL or --request FILE"),
    };
    if list.is_some() || words.is_empty() {
        let source = list.map_or(pd::WordList::Default, pd::WordList::BuiltIn);
        match source.words(cfg.location) {
            Ok(w) => words.extend(w),
            Err(e) => usage_because(&e.to_string()),
        }
    }
    cfg.words = words;
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    let start = Instant::now();
    match pd::run_on(
        shared,
        &origin,
        &base,
        &cfg,
        &std::sync::atomic::AtomicBool::new(false),
    ) {
        Ok(done) => {
            for h in &done.hits {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"name": h.name, "location": h.location, "reason": h.reason})
                    );
                } else {
                    println!("{} {} ({})", h.location.as_str(), h.name, h.reason);
                }
            }
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "webprobe-headless: params: {} name(s) from {} request(s) in {:.1}s{}",
                    done.hits.len(),
                    done.sent,
                    start.elapsed().as_secs_f64(),
                    webprobe_core::steady::aside(done.stopped.as_deref(), done.failed)
                ))
            );
        }
        Err(e) => {
            eprintln!("webprobe-headless: params: {e}");
            std::process::exit(1);
        }
    }
}

fn discover_cmd(mut args: Vec<String>) {
    let flags = take_burp_flags(&mut args);
    let mut cfg = webprobe_core::discovery::DiscoveryConfig::default();
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let read_list = |path: &str| -> Vec<String> {
        std::fs::read_to_string(path)
            .map(|t| webprobe_core::discovery::parse_wordlist(&t))
            .unwrap_or_else(|e| {
                eprintln!("webprobe-headless: discover: cannot read {path}: {e}");
                std::process::exit(1)
            })
    };
    // A --wordlist feeds both sides, as in feroxbuster and ffuf.
    while let Some(p) = take_opt(&mut args, "--wordlist") {
        let w = read_list(&p);
        files.extend(w.iter().cloned());
        dirs.extend(w);
    }
    while let Some(p) = take_opt(&mut args, "--dir-wordlist") {
        dirs.extend(read_list(&p));
    }
    let list = |v: String| -> Vec<String> {
        v.split([',', ' '])
            .map(|x| x.trim().trim_start_matches('.').to_string())
            .filter(|x| !x.is_empty())
            .collect()
    };
    let nums = |name: &str, v: String| -> Vec<u64> {
        list(v)
            .iter()
            .map(|x| {
                x.parse()
                    .unwrap_or_else(|_| usage_because(&format!("{name} takes numbers, not '{x}'")))
            })
            .collect()
    };
    let num = |name: &str, v: String| -> usize {
        v.parse()
            .unwrap_or_else(|_| usage_because(&format!("{name} takes a number, not '{v}'")))
    };
    if let Some(v) = take_opt(&mut args, "--extensions") {
        cfg.extensions = list(v);
    }
    if let Some(v) = take_opt(&mut args, "--threads") {
        cfg.threads = num("--threads", v).clamp(1, webprobe_core::discovery::MAX_THREADS);
    }
    if let Some(v) = take_opt(&mut args, "--depth") {
        cfg.max_depth = num("--depth", v).max(1);
    }
    if let Some(v) = take_opt(&mut args, "--max-requests") {
        cfg.max_requests = num("--max-requests", v);
    }
    if let Some(v) = take_opt(&mut args, "--rate-limit") {
        cfg.rate_limit = num("--rate-limit", v).min(u32::MAX as usize) as u32;
    }
    if let Some(v) = take_opt(&mut args, "--time-limit") {
        cfg.time_limit_secs = num("--time-limit", v) as u64;
    }
    if let Some(v) = take_opt(&mut args, "--match-status") {
        cfg.match_status = nums("--match-status", v)
            .into_iter()
            .map(|n| n as u16)
            .collect();
    }
    if let Some(v) = take_opt(&mut args, "--hide-status") {
        cfg.hide_status = nums("--hide-status", v)
            .into_iter()
            .map(|n| n as u16)
            .collect();
    }
    if let Some(v) = take_opt(&mut args, "--hide-length") {
        cfg.hide_lengths = nums("--hide-length", v)
            .into_iter()
            .map(|n| n as usize)
            .collect();
    }
    cfg.recurse = !take_flag(&mut args, "--no-recurse");
    cfg.test_variants = !take_flag(&mut args, "--no-variants");
    cfg.test_numbers = !take_flag(&mut args, "--no-numbers");
    cfg.learn_names = !take_flag(&mut args, "--no-learn-names");
    cfg.test_observed_names = !take_flag(&mut args, "--no-observed-names");
    cfg.test_observed_extensions = !take_flag(&mut args, "--no-observed-extensions");
    if let Some(v) = take_opt(&mut args, "--extensions-except") {
        cfg.extensions_except = list(v);
    }
    cfg.head_first = take_flag(&mut args, "--head");
    // As in feroxbuster, links in results are followed unless turned off.
    cfg.extract_links = !take_flag(&mut args, "--no-extract-links");
    // feroxbuster's request pattern: one request per word, directories from
    // redirects and links.
    cfg.slash_probe = !take_flag(&mut args, "--one-request-per-word");
    let files_only = take_flag(&mut args, "--files-only");
    let dirs_only = take_flag(&mut args, "--dirs-only");
    if files_only && dirs_only {
        usage_because("discover takes --files-only or --dirs-only, not both");
    }
    if files_only {
        cfg.mode = webprobe_core::discovery::DiscoverMode::FilesOnly;
    } else if dirs_only {
        cfg.mode = webprobe_core::discovery::DiscoverMode::DirectoriesOnly;
    }
    let json = take_flag(&mut args, "--json");
    let export = take_opt(&mut args, "--export-ca");
    let certs = take_client_certs(&mut args);
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.len() != 1 {
        usage_because("discover takes one URL, such as https://example.test/app/");
    }
    let url = args.remove(0);
    let Some((scheme, rest)) = url.split_once("://") else {
        usage_because(&format!("not a URL: {url}"))
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    cfg.start_dir = match path.split(['?', '#']).next().unwrap_or("/").rfind('/') {
        Some(i) => path[..=i].to_string(),
        None => "/".into(),
    };
    let origin = format!("{scheme}://{authority}");
    if files.is_empty() && dirs.is_empty() {
        let (f, d, src) = webprobe_core::discovery::default_words();
        eprintln!("webprobe-headless: discover: word lists: {src}");
        files = f;
        dirs = d;
    } else if dirs.is_empty() {
        dirs = files.clone();
    }
    cfg.file_words = files;
    cfg.dir_words = dirs;
    let shared = net::Shared::new();
    configure(&shared, &flags, certs, None);
    if let Some(dir) = export {
        export_ca(&shared, &dir);
    }
    let start = Instant::now();
    let never = std::sync::atomic::AtomicBool::new(false);
    let result = webprobe_core::discovery::run_to_end(shared.clone(), &origin, cfg, &never, |f| {
        let url = format!("{origin}{}", f.path);
        if json {
            println!(
                "{}",
                serde_json::json!({"url": url, "path": f.path, "status": f.status,
                    "length": f.length, "directory": f.is_dir})
            );
        } else {
            println!("{} {:>8} {url}", f.status, f.length);
        }
    });
    match result {
        Ok(done) if done.unanswered => {
            let why = done.stopped.unwrap_or_default();
            eprintln!("webprobe-headless: discover: {why}");
            std::process::exit(1);
        }
        Ok(done) => {
            eprintln!(
                "{}",
                webprobe_core::util::plurals(format!(
                    "webprobe-headless: discover: {} result(s) from {} request(s) in {:.1}s{}",
                    done.found.len(),
                    done.sent,
                    start.elapsed().as_secs_f64(),
                    webprobe_core::steady::aside(done.stopped.as_deref(), done.failed)
                ))
            );
        }
        Err(e) => {
            eprintln!("webprobe-headless: discover: {e}");
            std::process::exit(1);
        }
    }
}

fn decode_cmd(mut args: Vec<String>) {
    if take_flag(&mut args, "--list") {
        println!("{}", decode_op_list());
        return;
    }
    let text = take_opt(&mut args, "--input");
    let file = take_opt(&mut args, "--file");
    if text.is_some() && file.is_some() {
        usage_because("decode takes --input or --file, not both");
    }
    if let Some(flag) = args.iter().find(|a| a.starts_with("--")) {
        usage_because(&format!("unknown option '{flag}'"));
    }
    if args.len() != 1 {
        usage_because("decode takes one operation list, such as base64-decode,url-decode");
    }
    let spec = args.remove(0);
    // Check the list before reading anything: a typo must not wait on stdin.
    if let Err(reason) = parse_decode_ops(&spec) {
        eprintln!("webprobe-headless: decode: {reason}");
        std::process::exit(1);
    }
    let input = match (text, file) {
        (Some(text), _) => text,
        (None, Some(path)) => std::fs::File::open(&path)
            .map_err(|e| format!("cannot read {path}: {e}"))
            .and_then(|f| read_decode_input(f, &path))
            .unwrap_or_else(|e| {
                eprintln!("webprobe-headless: {e}");
                std::process::exit(1)
            }),
        (None, None) => read_decode_input(std::io::stdin(), "standard input").unwrap_or_else(|e| {
            eprintln!("webprobe-headless: {e}");
            std::process::exit(1)
        }),
    };
    match run_decode(&spec, &input) {
        Ok(out) if std::io::IsTerminal::is_terminal(&std::io::stdout()) => {
            println!("{}", printable(&out))
        }
        // Redirected: the result and nothing else, so a pipe into another
        // command or a hash sees exactly the decoded bytes.
        Ok(out) => {
            use std::io::Write as _;
            let mut stdout = std::io::stdout().lock();
            if stdout
                .write_all(out.as_bytes())
                .and_then(|()| stdout.flush())
                .is_err()
            {
                std::process::exit(1);
            }
        }
        Err(reason) => {
            eprintln!("webprobe-headless: decode: {reason}");
            std::process::exit(1);
        }
    }
}

/// `--api URL [--key KEY | --key-env NAME]`: the running instance a `tools`
/// or `tool` command talks to, in place of a session of its own.
#[cfg(feature = "agent")]
fn remote_client(args: &mut Vec<String>) -> Option<webprobe_sdk::Client> {
    let base = take_opt(args, "--api")?;
    let key = match take_opt(args, "--key-env") {
        Some(name) => std::env::var(&name).unwrap_or_else(|_| {
            eprintln!("webprobe-headless: the environment variable {name} is not set");
            std::process::exit(2);
        }),
        None => take_opt(args, "--key").unwrap_or_default(),
    };
    Some(webprobe_sdk::Client::new(base.trim_end_matches('/'), key))
}

#[cfg(feature = "agent")]
fn tools_cmd(mut args: Vec<String>) {
    // Short forms for a reader with a small context: --names prints one
    // line per tool (name and the first sentence of its description),
    // --describe NAME prints one tool's description and parameters.
    let names = take_flag(&mut args, "--names");
    let describe = take_opt(&mut args, "--describe");
    let catalog = match remote_client(&mut args) {
        Some(client) => client.tools().unwrap_or_else(|e| {
            eprintln!("webprobe-headless: {e}");
            std::process::exit(1)
        }),
        None => webprobe_core::agent::artex::catalog::list(),
    };
    let tools = catalog
        .get("tools")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let text = |tool: &serde_json::Value, key: &str| {
        tool.get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    if let Some(wanted) = describe {
        match tools.iter().find(|t| text(t, "name") == wanted) {
            Some(tool) => println!(
                "{}",
                serde_json::to_string_pretty(tool).unwrap_or_else(|_| tool.to_string())
            ),
            None => {
                eprintln!("tools: no tool named {wanted:?}; `tools --names` lists them");
                std::process::exit(2);
            }
        }
        return;
    }
    if names {
        for tool in &tools {
            let description = text(tool, "description");
            let first = description.split(". ").next().unwrap_or_default();
            println!("{}\t{}", text(tool, "name"), first.trim_end_matches('.'));
        }
        return;
    }
    println!("{catalog}");
}

/// The JSON arguments of `tool NAME [JSON | @FILE | -]`: inline, from a
/// file, or from standard input. A file or standard input keeps a cookie or
/// a key out of the process list.
#[cfg(feature = "agent")]
fn tool_arguments(arg: Option<&String>) -> Result<serde_json::Value, String> {
    let text = match arg.map(String::as_str) {
        None => "{}".to_string(),
        Some("-") => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .map_err(|e| format!("cannot read standard input: {e}"))?;
            text
        }
        Some(path) if path.starts_with('@') => std::fs::read_to_string(&path[1..])
            .map_err(|e| format!("cannot read {}: {e}", &path[1..]))?,
        Some(inline) => inline.to_string(),
    };
    serde_json::from_str(text.trim()).map_err(|e| format!("invalid JSON arguments: {e}"))
}

/// Print a tool call's outcome. With `--content`: only what the tool
/// answered (pretty-printed when it is JSON), and exit 1 when the call
/// failed, so a script or an agent reads the answer without unwrapping an
/// envelope and a string inside it.
#[cfg(feature = "agent")]
fn print_outcome(outcome: &serde_json::Value, content_only: bool) {
    if !content_only {
        println!("{outcome}");
        return;
    }
    let content = outcome
        .get("content")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    match serde_json::from_str::<serde_json::Value>(content) {
        Ok(parsed) => println!(
            "{}",
            serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| content.to_string())
        ),
        Err(_) => println!("{content}"),
    }
    if !outcome
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        std::process::exit(1);
    }
}

#[cfg(feature = "agent")]
fn tool_cmd(mut args: Vec<String>) {
    if args.is_empty() {
        eprintln!(
            "usage: webprobe-headless tool NAME [JSON | @FILE | -] [--content] [--origins URL]... [--project NAME] [--api URL [--key KEY | --key-env NAME]]"
        );
        std::process::exit(2);
    }
    // Options are taken first, so they may stand before or after the name.
    let mut origins = Vec::new();
    while let Some(origin) = take_opt(&mut args, "--origins") {
        origins.push(origin);
    }
    let remote = remote_client(&mut args);
    let content_only = take_flag(&mut args, "--content");
    let project = take_opt(&mut args, "--project").unwrap_or_else(|| "cli".into());
    if args.is_empty() {
        eprintln!("tool: a tool name is needed");
        std::process::exit(2);
    }
    let name = args.remove(0);
    let payload = tool_arguments(args.first()).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2);
    });
    // With --api the tool runs in that instance, on its history, issues
    // and settings; without it, in a session that lasts for this one call.
    if let Some(client) = remote {
        return match client.call_in_scope(&name, payload, &origins) {
            Ok(outcome) => print_outcome(&outcome, content_only),
            Err(e) => {
                eprintln!("webprobe-headless: {e}");
                std::process::exit(1);
            }
        };
    }
    let shared = net::Shared::new();
    let result = webprobe_core::agent::artex::catalog::call(
        &shared,
        0,
        &project,
        "headless tool call",
        &origins,
        &name,
        payload,
    );
    print_outcome(&result, content_only);
}

/// Serve the REST API without the proxy or the desktop UI.
fn api_cmd(mut args: Vec<String>) {
    let port: u16 = take_opt(&mut args, "--port")
        .map(|p| p.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(8080);
    // --key-env keeps the key off the command line, where other users of
    // the machine could read it.
    let key = match take_opt(&mut args, "--key-env") {
        Some(name) => std::env::var(&name).unwrap_or_else(|_| {
            usage_because(&format!("the environment variable {name} is not set"))
        }),
        None => take_opt(&mut args, "--key").unwrap_or_default(),
    };
    let insecure = take_flag(&mut args, "--insecure");
    let proxy_port: Option<u16> =
        take_opt(&mut args, "--proxy-port").map(|p| p.parse().unwrap_or_else(|_| usage()));
    let project_file = take_opt(&mut args, "--project");
    let logger_export = take_logger_export(&mut args);
    if let Some(problem) = leftover_problem(&args, false) {
        usage_because(&problem);
    }
    let api = webprobe_core::burp_config::ApiConfig {
        enabled: true,
        port,
        keys: if key.is_empty() {
            Vec::new()
        } else {
            vec![key]
        },
        insecure_mode: insecure,
        ..Default::default()
    };
    let shared = net::Shared::new();
    // The same two steps a client can take later with the project_open and
    // proxy_start tools, done before the API answers its first request.
    #[cfg(feature = "agent")]
    for (tool, args) in [
        project_file.map(|path| ("project_open", serde_json::json!({ "path": path }))),
        proxy_port.map(|port| ("proxy_start", serde_json::json!({ "port": port }))),
    ]
    .into_iter()
    .flatten()
    {
        let out = webprobe_core::agent::artex::catalog::call(
            &shared,
            0,
            "api",
            "api start",
            &[],
            tool,
            args,
        );
        if out["ok"] != true {
            eprintln!(
                "webprobe-headless: {}",
                out["content"].as_str().unwrap_or("failed")
            );
            std::process::exit(1);
        }
        eprintln!("{tool}: {}", out["content"].as_str().unwrap_or_default());
    }
    #[cfg(not(feature = "agent"))]
    if project_file.is_some() || proxy_port.is_some() {
        usage_because("--project and --proxy-port need a build with the agent feature");
    }
    start_logger_export(&shared, logger_export.as_ref());
    let defs = report::KnowledgeBase::discover().rest_api_definitions();
    match rest_api::start(&shared, &api, defs) {
        Ok(address) => {
            eprintln!("REST API listening on {address}");
            loop {
                std::thread::park();
            }
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

#[cfg(feature = "agent")]
fn openapi_cmd(mut args: Vec<String>) {
    let server = take_opt(&mut args, "--server").unwrap_or_else(|| "/".into());
    println!("{}", webprobe_core::openapi::document(&server));
}

/// A running instance as an MCP session's backend (`mcp --api URL`): the
/// catalog and every call go to that instance over its REST API, so the
/// agent works on the history, issues and tasks a person sees in the app.
#[cfg(feature = "agent")]
struct RemoteBackend(webprobe_sdk::Client);

#[cfg(feature = "agent")]
impl webprobe_core::mcp_server::Backend for RemoteBackend {
    fn list(&self) -> serde_json::Value {
        self.0
            .tools()
            .unwrap_or_else(|_| serde_json::json!({"tools": []}))
    }
    fn call(
        &self,
        name: &str,
        arguments: serde_json::Value,
        origins: &[String],
        _project: &str,
    ) -> serde_json::Value {
        self.0
            .call_in_scope(name, arguments, origins)
            .unwrap_or_else(|e| serde_json::json!({"ok": false, "content": e.to_string()}))
    }
}

#[cfg(feature = "agent")]
fn mcp_cmd(mut args: Vec<String>) {
    let served = match remote_client(&mut args) {
        Some(client) => webprobe_core::mcp_server::serve_stdio_with(&RemoteBackend(client)),
        None => webprobe_core::mcp_server::serve_stdio(&net::Shared::in_memory()),
    };
    if let Err(e) = served {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn main() {
    // #1191: Script-mode match and replace rules run through the sidecar.
    webprobe_core::mr_script::install();
    webprobe_core::diagnostics::init_stderr();
    webprobe_core::notice::set_console(|line| eprintln!("webprobe-headless: {line}"));
    webprobe_active_checks::register();
    webprobe_passive_checks::register();
    webprobe_core::cve_list::use_installed();
    webprobe_core::register_runtime();
    // The user's JWT keys: one file for the desktop app and these programs.
    webprobe_core::jwt_keys::use_user_file(webprobe_core::jwt_keys::default_user_file());
    // What the user allows a connected agent (#2105).
    #[cfg(feature = "agent")]
    webprobe_core::agent_access::use_user_file(webprobe_core::agent_access::default_user_file());
    #[cfg(feature = "agent")]
    webprobe_report::agent_tools::register();
    // #1026 (1): built with the `keychain` feature, a headless run uses the
    // same OS key store as the desktop, so a project's key references
    // resolve here too. A default build keeps the in-memory store: a
    // reference reads as missing and says so, and no key is ever written
    // into the project in its place.
    #[cfg(feature = "keychain")]
    webprobe_core::keystore::set_key_store(std::sync::Arc::new(
        webprobe_core::keystore::OsKeyStore,
    ));
    // Burp writes `--config-file=FILE`; both spellings are accepted.
    let mut args: Vec<String> = webprobe_core::util::split_flag_values(std::env::args().skip(1));
    if args.is_empty() {
        usage();
    }
    // Burp's --data-dir and --diagnostics work before the subcommand.
    if let Some(dir) = take_opt(&mut args, "--data-dir") {
        // No threads exist yet, so setting the environment is race-free
        // here. paths::Lookup reads WEBPROBE_DATA_DIR at call time.
        // SAFETY: no worker threads exist yet.
        unsafe { std::env::set_var("WEBPROBE_DATA_DIR", &dir) };
    }
    if take_flag(&mut args, "--allow-unsigned-bapps") {
        webprobe_core::bapp_file::allow_unsigned(true);
    }
    // The extension_load tool starts code from a path its caller names:
    // only the operator who starts the process turns it on.
    #[cfg(feature = "agent")]
    if take_flag(&mut args, "--allow-extension-load") {
        webprobe_core::agent_tools::allow_extension_load(true);
    }
    if take_flag(&mut args, "--diagnostics") {
        println!("webprobe-headless {}", env!("CARGO_PKG_VERSION"));
        println!("os: {} {}", std::env::consts::OS, std::env::consts::ARCH);
        println!(
            "data dir: {}",
            webprobe_core::paths::Lookup::process().data_dir().display()
        );
        return;
    }
    if args.is_empty() {
        usage();
    }
    burp_command_first(&mut args);
    let command = args.remove(0);
    GOES_ON.store(goes_on_unread(&command, &args), Ordering::SeqCst);
    match command.as_str() {
        "--version" => println!("webprobe-headless {}", env!("CARGO_PKG_VERSION")),
        "--help" => println!("{USAGE}"),
        "proxy" => proxy(args),
        "scan" => scan_urls(args),
        "decode" => decode_cmd(args),
        "discover" => discover_cmd(args),
        "params" => params_cmd(args),
        "authz" => authz_cmd(args),
        "collection" => collection_cmd(args),
        "ports" => ports_cmd(args),
        "vhosts" => vhosts_cmd(args),
        "tech" => tech_cmd(args),
        "viewstate" => viewstate_cmd(args),
        "shortnames" => shortnames_cmd(args),
        "load" => load_cmd(args),
        "clickbandit" => clickbandit_cmd(args),
        "csrf-poc" => csrf_poc_cmd(args),
        "simulate" => simulate_cmd(args),
        "cve-list" => cve_list_cmd(args),
        "sensitive" => sensitive_cmd(args),
        "jsrecon" => jsrecon_cmd(args),
        "fuzz" => fuzz_cmd(args),
        "fast" => fast_cmd(args),
        "bypass" => bypass_cmd(args),
        "smuggling" => smuggling_cmd(args),
        "subdomains" => subdomains_cmd(args),
        "recon" => recon_cmd(args),
        #[cfg(feature = "agent")]
        "tools" => tools_cmd(args),
        #[cfg(feature = "agent")]
        "tool" => tool_cmd(args),
        "api" => api_cmd(args),
        #[cfg(feature = "agent")]
        "openapi" => openapi_cmd(args),
        #[cfg(feature = "agent")]
        "mcp" => mcp_cmd(args),
        _ => usage(),
    }
    if NOT_PRINTED.load(Ordering::SeqCst) {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn disable_check_names_resolve_with_or_without_their_prefix() {
        webprobe_active_checks::register();
        webprobe_passive_checks::register();
        let ids = super::resolve_check_ids(&[
            "active.client-side-desync".to_string(),
            "client-side-desync".to_string(),
        ])
        .unwrap();
        assert_eq!(
            ids,
            ["active.client-side-desync", "active.client-side-desync"]
        );
        assert_eq!(
            super::resolve_check_ids(&["no-such-check".to_string()]),
            Err("no-such-check".to_string())
        );
    }

    /// #1026 (1): a default build installs no OS key store, so a project's
    /// key reference reads as missing on open, the note names the
    /// reference, and no key is loaded in its place.
    #[cfg(not(feature = "keychain"))]
    #[test]
    fn a_default_build_reports_a_key_reference_as_missing() {
        let shared = net::Shared::in_memory();
        let (cert_pem, _key) = shared.mitm.client_certificate("client").unwrap();
        let reference =
            webprobe_core::keystore::new_client_cert_key_reference("kc.test", &cert_pem).unwrap();
        let mut data = project::ProjectData::default();
        data.proxy.client_certificates = vec![project::ProjectClientCertificate {
            host: "kc.test".into(),
            certificate_pem: cert_pem,
            key_keychain: reference.clone(),
            ..Default::default()
        }];
        let load = project::apply_engine_settings(&shared, &data);
        assert_eq!(
            load.keychain_missing,
            vec![("kc.test".to_string(), reference.clone())]
        );
        assert!(load.rules[0].key_pem.is_empty());
        assert_eq!(
            load.rules[0].key_keychain, reference,
            "the reference is kept"
        );
        let notes = project::notes_for_client_cert_load(&load);
        assert!(notes.iter().any(|n| n.contains(&reference)), "{notes:?}");
    }

    /// #886 item 6: a project entry a config-file rule replaced gets no
    /// missing-key note; one still in effect does.
    #[test]
    fn notes_describe_only_the_rules_in_effect() {
        let shared = net::Shared::in_memory();
        let (cert, key) = shared.mitm.client_certificate("client").unwrap();
        let mut data = project::ProjectData::default();
        data.proxy.client_certificates = ["gone.test", "kept.test"]
            .iter()
            .map(|h| project::ProjectClientCertificate {
                host: (*h).into(),
                certificate_pem: cert.clone(),
                key_path: "/definitely/not/there/key.pem".into(),
                ..Default::default()
            })
            .collect();
        let load = project::apply_engine_settings(&shared, &data);
        add_config_certs(
            &shared,
            vec![net::ClientCertRule {
                host_pattern: "GONE.test".into(),
                cert_pem: cert.clone(),
                key_pem: key,
                ..Default::default()
            }],
        );
        let rules = shared.egress.client_certs.lock().clone();
        let notes = project::notes_for_effective_client_certs(&load, &rules);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("kept.test") && !notes[0].contains("gone.test"),
            "{notes:?}"
        );
    }

    #[test]
    fn config_file_certificates_replace_the_matching_project_entry() {
        // #886 item 4: a --config-file certificate drops the project entry
        // with the same host (any case) and certificate, as the desktop does.
        let shared = net::Shared::in_memory();
        let rule = |host: &str, cert: &str| net::ClientCertRule {
            host_pattern: host.into(),
            cert_pem: cert.into(),
            ..Default::default()
        };
        shared.egress.client_certs.lock().extend([
            rule("h.test", "CERT"),
            rule("other.test", "CERT2"),
            rule("same-cert.test", "CERT"),
        ]);
        add_config_certs(&shared, vec![rule("H.test", "CERT")]);
        let rules = shared.egress.client_certs.lock();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].host_pattern, "H.test");
        assert_eq!(rules[1].host_pattern, "other.test");
        assert_eq!(
            rules[2].host_pattern, "same-cert.test",
            "another host's rule stays"
        );
    }

    /// #985: Decoder operations from the command line, chained left to right.
    #[test]
    fn decode_runs_the_named_operations_in_order() {
        assert_eq!(run_decode("hex-encode", "255"), Ok("ff".into()));
        // "hi?" -> base64 "aGk/" -> URL-encoded, every byte as Burp's
        // Decoder does (#894).
        assert_eq!(
            run_decode("base64-encode,url-encode", "hi?"),
            Ok("%61%47%6b%2f".into())
        );
        assert_eq!(
            run_decode("Base64-Decode, rot13", "dXJ5eWI="),
            Ok("hello".into())
        );
        assert_eq!(
            run_decode("sha256", "abc"),
            Ok("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into())
        );
        assert_eq!(
            run_decode("hash:md5", "abc"),
            Ok("900150983cd24fb0d6963f7d28e17f72".into())
        );
    }

    #[test]
    fn decode_refuses_an_unknown_name_before_running_anything() {
        let err = run_decode("base64-encode,frobnicate", "x").unwrap_err();
        assert!(err.contains("unknown operation 'frobnicate'"), "{err}");
        assert!(run_decode("", "x").is_err());
        assert!(run_decode(" , ", "x").is_err());
        // A stray comma is refused, not skipped: the chain would be shorter
        // than the one asked for.
        for spec in [",hex-encode", "hex-encode,", "hex-encode,,sha256"] {
            let err = run_decode(spec, "x").unwrap_err();
            assert!(err.contains("empty operation"), "{spec}: {err}");
        }
        assert!(parse_decode_ops("hex-encode,frobnicate").is_err());
    }

    /// The reason for a failed smart decode never repeats the input (it may be
    /// a secret and the message goes to logs).
    #[test]
    fn a_failed_decode_does_not_echo_the_input() {
        let err = run_decode("smart-decode", "hunter2-secret").unwrap_err();
        assert!(!err.contains("hunter2"), "{err}");
    }

    /// An operation list that multiplies its text stops with an error instead
    /// of allocating without bound.
    #[test]
    fn a_growing_operation_list_stops_at_the_step_limit() {
        // Each ASCII-hex step makes the text four times as long: 4 -> 16 ->
        // 64 -> 256 -> 1024 bytes, so a 500-byte step limit stops step 4.
        let spec = ["ascii-hex-encode"; 8].join(",");
        let err = run_decode_within(&spec, &"a".repeat(4), 100, 500).unwrap_err();
        assert!(err.starts_with("step 4"), "{err}");
        assert!(err.contains("larger than 500 bytes"), "{err}");
        let err = run_decode_within("md5", &"a".repeat(101), 100, 500).unwrap_err();
        assert!(err.contains("input is larger"), "{err}");
        // Within both limits the chain runs.
        assert!(run_decode_within("md5", "a", 100, 500).is_ok());
    }

    #[test]
    fn input_is_read_up_to_the_limit_and_no_further() {
        use std::io::Read as _;
        let ok = read_decode_input(std::io::repeat(b'a').take(1000), "standard input");
        assert_eq!(ok.unwrap().len(), 1000);
        let err = read_decode_input(std::io::repeat(b'a'), "standard input").unwrap_err();
        assert!(err.contains("larger than 16 MiB"), "{err}");
        assert!(
            read_decode_input(&[0xff, 0xfe][..], "x")
                .unwrap_err()
                .contains("UTF-8")
        );
    }

    #[test]
    fn terminal_output_escapes_control_characters() {
        assert_eq!(
            printable("a\x1b[31mb\n\tc\u{7}"),
            "a\\u{1b}[31mb\n\tc\\u{7}"
        );
        assert_eq!(printable("plain é"), "plain é");
    }

    #[test]
    fn a_failing_decode_step_names_itself() {
        let err = run_decode("url-encode,base64-decode", "!!").unwrap_err();
        assert!(err.starts_with("step 2 (Base64Decode)"), "{err}");
    }

    #[test]
    fn decode_list_names_every_operation_and_the_hash_menu() {
        let list = decode_op_list();
        let lines: Vec<&str> = list.lines().collect();
        assert!(lines.contains(&"smart-decode"));
        assert!(lines.contains(&"hash:SHA-384"));
        assert_eq!(
            lines.len(),
            decoder_ops::OP_NAMES.len() + decoder_ops::hash_menu_ops().len()
        );
        for line in lines {
            assert!(decoder_ops::parse_op(line).is_some(), "{line}");
        }
    }

    /// #1308: a headless run polls and keeps interactions as the project
    /// says, as the desktop app does with it.
    #[test]
    fn the_projects_collaborator_timing_reaches_a_headless_run() {
        assert_eq!(collab_timing(None, false), Default::default());
        let mut data = project::ProjectData::default();
        data.collaborator.poll_secs = Some(30);
        data.collaborator.retention_secs = Some(3600);
        assert_eq!(
            collab_timing(Some(&data), false),
            webprobe_core::collab_pump::Timing {
                poll_secs: Some(30),
                retention_secs: Some(3600),
                keep: false,
            }
        );
    }

    fn collab_args(from_project: bool, env: Option<&str>, file: Option<&str>) -> CollabArgs {
        CollabArgs {
            from_project,
            token_env: env.map(str::to_string),
            token_file: file.map(str::to_string),
        }
    }

    /// #842: a run that does not ask for it never contacts the server a
    /// project saved.
    #[test]
    fn the_saved_collaborator_server_is_not_used_by_default() {
        let args = collab_args(false, None, None);
        assert_eq!(
            choose_collaborator(None, &args, Some("collab.example")),
            Ok(None)
        );
    }

    /// #842: the flag restores the saved server, with the token read from a
    /// file, and flags it as restored so the egress note prints.
    #[test]
    fn the_flag_restores_the_saved_server_with_a_token_from_a_file() {
        let path = std::env::temp_dir().join(format!("wp-collab-token-{}", std::process::id()));
        std::fs::write(&path, "s3cret\n").unwrap();
        let args = collab_args(true, None, path.to_str());
        let got = choose_collaborator(None, &args, Some(" collab.example:8443 ")).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            got,
            Some(CollabChoice {
                server: "collab.example:8443".into(),
                token: "s3cret".into(),
                restored: true
            })
        );
        assert!(egress_note("collab.example:8443").contains("leave this machine"));
        // An explicit --collaborator still wins over the saved one.
        let explicit = choose_collaborator(
            Some("other.example".into()),
            &collab_args(true, None, None),
            Some("collab.example"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            (explicit.server.as_str(), explicit.restored),
            ("other.example", false)
        );
    }

    /// #842: the flag with nothing saved, or a token source that is missing,
    /// fails with a message that names the problem.
    #[test]
    fn a_token_with_a_control_character_is_refused() {
        for bad in ["abc\r\nX-Evil: 1", "a\nb", "a\u{0}b", "a\tb"] {
            let err = choose_collaborator_with(
                Some("collab.example".into()),
                &collab_args(false, Some("WP_TOKEN"), None),
                None,
                &|_| Some(bad.to_string()),
            )
            .unwrap_err();
            assert!(err.contains("--collaborator-token-env WP_TOKEN"), "{err}");
            assert!(err.contains("control character"), "{err}");
        }
        // Surrounding whitespace, a trailing newline included, is trimmed.
        let ok = choose_collaborator_with(
            Some("collab.example".into()),
            &collab_args(false, Some("WP_TOKEN"), None),
            None,
            &|_| Some(" s3cret-token\n".to_string()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.token, "s3cret-token");
    }

    #[test]
    fn a_missing_saved_server_or_token_source_is_a_clear_error() {
        let none = choose_collaborator(None, &collab_args(true, None, None), None).unwrap_err();
        assert!(none.contains("saves no Collaborator server"), "{none}");
        // The lookup is injected, so a variable of that name in the test's
        // environment cannot make this pass or fail (#887).
        let env = choose_collaborator_with(
            None,
            &collab_args(true, Some("WP_NO_SUCH_COLLAB_TOKEN_842"), None),
            Some("collab.example"),
            &|_| None,
        )
        .unwrap_err();
        assert!(
            env.contains("WP_NO_SUCH_COLLAB_TOKEN_842") && env.contains("not set"),
            "{env}"
        );
        let file = choose_collaborator(
            None,
            &collab_args(true, None, Some("/nonexistent/wp-collab-token")),
            Some("collab.example"),
        )
        .unwrap_err();
        assert!(file.contains("--collaborator-token-file"), "{file}");
        let both = choose_collaborator(None, &collab_args(true, Some("A"), Some("B")), Some("c"))
            .unwrap_err();
        assert!(both.contains("not both"), "{both}");
    }
    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    fn hist_entry(id: u64) -> net::HistEntry {
        net::HistEntry {
            id,
            method: "GET".into(),
            host: "example.test".into(),
            path: "/".into(),
            status: "200".into(),
            req_raw: webprobe_core::body::Body::from(&b"GET / HTTP/1.1\r\n\r\n"[..]),
            ..net::HistEntry::default()
        }
    }

    /// R-16: the two Bambda flags are consumed like every other option, and a
    /// missing script file leaves the run unfiltered instead of aborting it.
    #[test]
    fn bambda_flags_are_consumed_and_a_broken_script_does_not_stop_the_run() {
        let mut args = strings(&[
            "--bambda-filter",
            "f.bambda",
            "--bambda-column",
            "c.bambda",
            "--seconds",
            "2",
        ]);
        assert_eq!(
            take_opt(&mut args, "--bambda-filter").as_deref(),
            Some("f.bambda")
        );
        assert_eq!(
            take_opt(&mut args, "--bambda-column").as_deref(),
            Some("c.bambda")
        );
        assert_eq!(args, strings(&["--seconds", "2"]));

        let missing = std::env::temp_dir().join("webprobe-r16-missing.bambda");
        let mut print = BambdaPrint::new(Some(missing.to_str().unwrap()), None);
        assert!(print.filter.is_none());
        assert_eq!(
            print.render(&[hist_entry(1), hist_entry(2)]),
            vec![
                "1\tGET\thttp://example.test\t/\t200".to_string(),
                "2\tGET\thttp://example.test\t/\t200".to_string()
            ]
        );
    }

    #[test]
    fn bambda_cell_text_shows_values_and_row_errors() {
        assert_eq!(cell_text(Some(&Cell::Text("fixture".into()))), "fixture");
        assert_eq!(cell_text(Some(&Cell::Failed("boom".into()))), "Error: boom");
        assert_eq!(cell_text(None), "");
    }

    #[test]
    fn leftover_arguments_are_named() {
        let unknown = strings(&["http://a.test/", "--bogus"]);
        assert_eq!(
            leftover_problem(&unknown, true).as_deref(),
            Some("unknown option '--bogus'")
        );
        assert_eq!(
            leftover_problem(&[], true).as_deref(),
            Some("no URL to scan")
        );
        assert_eq!(leftover_problem(&strings(&["http://a.test/"]), true), None);
        assert_eq!(leftover_problem(&[], false), None);
        assert_eq!(
            leftover_problem(&strings(&["extra"]), false).as_deref(),
            Some("unexpected argument 'extra'")
        );
    }

    #[test]
    fn scan_takes_urls_beside_request_files() {
        let url = strings(&["http://a.test/"]);
        assert_eq!(scan_leftover_problem(&url, false), None);
        assert_eq!(scan_leftover_problem(&url, true), None);
        assert_eq!(scan_leftover_problem(&[], false), None);
        assert_eq!(
            scan_leftover_problem(&[], true).as_deref(),
            Some("no URL to scan")
        );
        assert_eq!(
            scan_leftover_problem(&strings(&["http://a.test/", "--bogus"]), false).as_deref(),
            Some("unknown option '--bogus'")
        );
    }

    #[test]
    fn burp_command_first_ignores_flag_values() {
        // a flag value that happens to be `proxy` is not the command word
        let mut args = strings(&["--config-file", "proxy", "scan"]);
        burp_command_first(&mut args);
        assert_eq!(args, ["scan", "--config-file", "proxy"]);
        // flags before the command rotate as Burp allows
        let mut args = strings(&["--unpause-spider-and-scanner", "proxy"]);
        burp_command_first(&mut args);
        assert_eq!(args, ["proxy", "--unpause-spider-and-scanner"]);
        // every command that takes a config file, and a word of its own that
        // is a command's name stays where it is
        let mut args = strings(&["--config-file", "o.json", "fuzz", "-w", "scan"]);
        burp_command_first(&mut args);
        assert_eq!(args, ["fuzz", "--config-file", "o.json", "-w", "scan"]);
        // no command word: untouched
        let mut args = strings(&["--config-file", "scan"]);
        burp_command_first(&mut args);
        assert_eq!(args, ["--config-file", "scan"]);
    }

    /// Burp's repeatable config flags collect in order (last wins on
    /// apply) and are removed from the remaining arguments.
    #[test]
    fn burp_flags_are_repeatable_and_ordered() {
        let mut args = strings(&[
            "--config-file",
            "a.json",
            "--crawl",
            "--config-file",
            "b.json",
            "--user-config-file",
            "u.json",
            "--unpause-spider-and-scanner",
            "http://x/",
        ]);
        let flags = take_burp_flags(&mut args);
        assert_eq!(
            flags.config_files,
            vec!["a.json".to_string(), "b.json".to_string()]
        );
        assert_eq!(flags.user_config_files, vec!["u.json".to_string()]);
        assert!(flags.unpause_spider_and_scanner);
        assert_eq!(args, strings(&["--crawl", "http://x/"]));
    }

    /// #1313: `proxy` opening an existing project starts paused unless
    /// `--unpause-spider-and-scanner` is given; a new project never does.
    #[test]
    fn proxy_on_an_existing_project_starts_paused_unless_unpaused() {
        assert!(proxy_starts_paused(true, false));
        assert!(!proxy_starts_paused(true, true));
        assert!(!proxy_starts_paused(false, false));
    }

    /// --config-file feeds both the proxy listener and R-11's scan
    /// configuration model; the proxy section is applied to the listener
    /// and kept out of the scan overlay.
    #[test]
    fn config_file_feeds_listener_and_scan_library() {
        let dir = std::env::temp_dir().join(format!("webprobe-r15-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("config.json");
        std::fs::write(
            &f,
            r#"{"proxy": {"request_listeners": [{"listener_port": 9091}]}, "scanner": {"insertion_point_types": {"insert_cookies": false}}}"#,
        )
        .unwrap();
        let mut args = strings(&["--config-file", f.to_str().unwrap()]);
        let flags = take_burp_flags(&mut args);
        let RunConfig {
            listener,
            scan_configs: configs,
            ..
        } = load_burp_configs(&flags);
        assert_eq!(listener.port, 9091);
        assert_eq!(configs.len(), 1);
        assert!(configs[0].tree.get("proxy").is_none());
        assert!(configs[0].tree.get("scanner").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Burp's flag-before-command order is accepted.
    #[test]
    fn burp_flags_may_precede_the_command() {
        let mut args = strings(&["--config-file", "a.json", "proxy", "--seconds", "1"]);
        burp_command_first(&mut args);
        assert_eq!(args[0], "proxy");
        let mut args = strings(&["scan", "http://x/"]);
        burp_command_first(&mut args);
        assert_eq!(args[0], "scan");
    }

    #[test]
    fn a_burp_file_given_as_the_project_is_told_about_burp_project() {
        let text = burp_given_as_project("x.burp");
        assert!(text.contains("proxy --burp-project x.burp"), "{text}");
    }

    /// --project-file is an alias of --project; the last one given wins.
    #[test]
    fn project_file_alias_last_wins() {
        let mut args = strings(&["--project", "first.burp", "--project-file", "second.burp"]);
        let project_file = take_project_file(&mut args);
        assert_eq!(project_file.as_deref(), Some("second.burp"));
        assert!(args.is_empty());
        let mut args = strings(&["--project-file", "first.burp", "--project", "second.burp"]);
        assert_eq!(take_project_file(&mut args).as_deref(), Some("second.burp"));
        assert!(args.is_empty());
        let mut args = strings(&["--project", "a", "--project", "b", "--project-file", "c"]);
        assert_eq!(take_project_file(&mut args).as_deref(), Some("c"));
        assert!(args.is_empty());
    }

    /// #964: no flag, no extension: a default run asks for nothing.
    #[test]
    fn extension_flags_default_to_none() {
        let mut args = strings(&["--port", "8080"]);
        let ext = take_extension_args(&mut args, |_| None);
        assert!(!ext.request.is_requested());
        assert_eq!(ext.timeout, Duration::from_secs(60));
        assert_eq!(args, ["--port", "8080"], "other options are left alone");
    }

    /// Repeatable `--extension`, the environment jar counts as one more,
    /// `--disable-extensions` wins over every source.
    #[test]
    fn extension_flags_collect_every_source_and_disable_wins() {
        let mut args = strings(&[
            "--extension",
            "a.jar",
            "--installed-extensions",
            "--extension",
            "b.jar",
            "--extension-timeout",
            "5",
        ]);
        let ext = take_extension_args(&mut args, |k| {
            (k == "WEBPROBE_EXT_JAR").then(|| "env.jar".into())
        });
        assert_eq!(ext.request.jars, ["a.jar", "b.jar", "env.jar"]);
        assert!(ext.request.installed && ext.request.is_requested());
        assert_eq!(ext.timeout, Duration::from_secs(5));
        assert!(args.is_empty(), "{args:?}");
        let mut args = strings(&["--disable-extensions", "--extension", "a.jar"]);
        let ext = take_extension_args(&mut args, |k| {
            (k == "WEBPROBE_EXT_JAR").then(|| "env.jar".into())
        });
        assert!(!ext.request.is_requested(), "disable beats every source");
        // WEBPROBE_NO_EXTENSIONS is the same opt-out as the flag.
        let mut args = strings(&["--extension", "a.jar", "--installed-extensions"]);
        let ext = take_extension_args(&mut args, |k| {
            (k == "WEBPROBE_NO_EXTENSIONS").then(|| "1".into())
        });
        assert!(!ext.request.is_requested(), "the environment opt-out wins");
        // An empty environment value is not an extension.
        let ext = take_extension_args(&mut Vec::new(), |k| {
            (k == "WEBPROBE_EXT_JAR").then(|| "  ".into())
        });
        assert!(ext.request.jars.is_empty());
    }

    fn stored_issue(name: &str, id: u64) -> project::ProjectIssue {
        project::ProjectIssue {
            id,
            severity: "high".into(),
            name: name.into(),
            host: "old.test".into(),
            path: "/was".into(),
            detail: "already in the file".into(),
            false_positive: false,
            confidence: "Firm".into(),
            timestamp: 1,
            type_id: 1,
            evidence: Vec::new(),
            ident: String::new(),
            insertion_point: String::new(),
        }
    }

    /// `scan --project` prints issues this run recorded. An issue the opened
    /// project already held is not among the lines the scan log prints, and
    /// it is still in the file afterwards.
    #[test]
    fn scan_print_skips_issues_already_in_the_opened_project() {
        let dir =
            std::env::temp_dir().join(format!("webprobe-509-scan-print-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("opened.webprobe");
        let mut data = project::ProjectData::default();
        data.issues.push(stored_issue("Old stored issue", 4));
        project::save(&path, &data).unwrap();

        let shared = net::Shared::in_memory();
        let path_str = path.to_str().unwrap();
        let opened = open_project(&shared, Some(path_str)).expect("project opens");
        let before = shared.issues.lock().clone();
        let lines: Vec<String> = issues_found_this_run(&before, Some(&opened))
            .into_iter()
            .map(issue_json)
            .collect();
        assert!(
            lines.is_empty(),
            "a scan that found nothing new printed the stored issue: {lines:?}"
        );

        scan::add_issues(
            &shared,
            vec![scan::ScanIssue {
                name: "Found this run".into(),
                host: "new.test".into(),
                path: "/now".into(),
                sev: "low".into(),
                ..Default::default()
            }],
        );
        let after = shared.issues.lock().clone();
        let lines: Vec<String> = issues_found_this_run(&after, Some(&opened))
            .into_iter()
            .map(issue_json)
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("Found this run"), "{lines:?}");
        assert!(!lines[0].contains("Old stored issue"), "{lines:?}");
        // With no opened project the filter keeps every issue on the list.
        assert_eq!(issues_found_this_run(&after, None).len(), after.len());

        save_project(&shared, path_str, Some(opened)).unwrap();
        let saved = project::load(&path).unwrap();
        let names: Vec<&str> = saved
            .issues
            .iter()
            .map(|issue| issue.name.as_str())
            .collect();
        assert_eq!(names, ["Old stored issue", "Found this run"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `--config-file`'s `project_options.resource_pools` (Burp's own
    /// export shape) sets the scan pool: its limit, delay and back-off. A
    /// project saved with a pool gives it back when opened.
    #[test]
    fn a_config_files_resource_pool_is_applied() {
        let dir = std::env::temp_dir().join(format!("webprobe-pool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("pool.json");
        std::fs::write(
            &config,
            r#"{"project_options":{"resource_pools":{"custom_resource_pools":[],"default_resource_pool":{"auto_backoff":true,"auto_backoff_after_429_status_returned":true,"auto_backoff_after_503_status_returned":true,"concurrent_request_limit":3,"concurrent_request_limit_enabled":true,"custom_auto_backoff_status_codes":[],"custom_auto_backoff_status_codes_enabled":false,"name":"Default resource pool","throttle_interval_enabled":true,"throttle_interval_millis":750,"throttle_random_enabled":false}}}}"#,
        )
        .unwrap();
        let mut args = strings(&["--config-file", config.to_str().unwrap()]);
        let flags = take_burp_flags(&mut args);
        let configs = load_burp_configs(&flags).scan_configs;
        assert!(
            scan_library::not_applied_options_import(&configs.iter().collect::<Vec<_>>())
                .is_empty(),
            "every pool key is applied"
        );
        let shared = net::Shared::in_memory();
        apply_scan_configs(&shared, &configs, false);
        let pool = webprobe_core::resource_pool::pool_state(&shared).options();
        assert_eq!(shared.scan_cfg.concurrency(), 3);
        assert!(pool.throttle_interval_enabled && pool.auto_backoff_after_503_status_returned);
        assert_eq!(pool.throttle_interval_millis, 750);

        let path = dir.join("pool.webprobe");
        let mut data = project::ProjectData::default();
        data.scanner.resource_pool = Some(pool.clone());
        project::save(&path, &data).unwrap();
        let fresh = net::Shared::in_memory();
        open_project(&fresh, Some(path.to_str().unwrap())).expect("project opens");
        assert_eq!(
            webprobe_core::resource_pool::pool_state(&fresh).options(),
            pool
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--scan-concurrency`, `--speed` and `--config-file` change the run.
    /// Saving writes the project's scanner settings back, not those
    /// overrides, and a client certificate used for the run stays out of
    /// the file.
    #[test]
    fn run_flags_are_not_written_back_into_the_project() {
        let dir = std::env::temp_dir().join(format!("webprobe-509-flags-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("opened.webprobe");
        let mut data = project::ProjectData::default();
        data.scanner.speed = 2;
        data.scanner.concurrency = Some(4);
        project::save(&path, &data).unwrap();

        let shared = net::Shared::in_memory();
        let path_str = path.to_str().unwrap();
        let opened = open_project(&shared, Some(path_str)).expect("project opens");
        // The same stores `scan` and `proxy` do for the two flags, after open.
        shared.scan_cfg.concurrency.store(9, Ordering::SeqCst);
        shared.scan_cfg.speed.store(0, Ordering::SeqCst);
        let config = dir.join("scan.json");
        std::fs::write(
            &config,
            r#"{"scanner":{"javascript_analysis":{"use_static_analysis":true}}}"#,
        )
        .unwrap();
        let mut args = strings(&["--config-file", config.to_str().unwrap()]);
        let flags = take_burp_flags(&mut args);
        let configs = load_burp_configs(&flags).scan_configs;
        apply_scan_configs(&shared, &configs, false);
        shared.egress.client_certs.lock().push(net::ClientCertRule {
            host_pattern: "mtls.test".into(),
            cert_pem: "CERT-NOT-SAVED".into(),
            key_pem: "KEY-NOT-SAVED".into(),
            ..Default::default()
        });
        assert_eq!(shared.scan_cfg.concurrency.load(Ordering::SeqCst), 9);
        assert_eq!(shared.scan_cfg.speed.load(Ordering::SeqCst), 0);
        assert!(
            webprobe_core::scan_config::shared_config(&shared)
                .lock()
                .static_js
        );

        save_project(&shared, path_str, Some(opened)).unwrap();
        let saved = project::load(&path).unwrap();
        assert_eq!(saved.scanner.speed, 2);
        assert_eq!(saved.scanner.concurrency, Some(4));
        assert!(!saved.scanner.static_js_analysis);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("CERT-NOT-SAVED"), "{text}");
        assert!(!text.contains("KEY-NOT-SAVED"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn run_with_config(name: &str, json: &str, shared: &Arc<net::Shared>) {
        let dir = std::env::temp_dir().join(format!("webprobe-1869-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("options.json");
        std::fs::write(&config, json).unwrap();
        let mut args = strings(&["--config-file", config.to_str().unwrap()]);
        let flags = take_burp_flags(&mut args);
        configure(shared, &flags, Vec::new(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1869: a tool takes the routing, scope and HTTP options of a
    /// `--config-file`, not only the proxy's message handling.
    #[test]
    fn a_tool_takes_every_section_of_a_config_file() {
        let shared = net::Shared::in_memory();
        run_with_config(
            "sections",
            r#"{"project_options":{
                "connections":{
                    "upstream_proxy":{"use_user_options":false,"servers":[{"enabled":true,
                        "destination_host":"*","proxy_host":"proxy.test","proxy_port":3128,"auth_type":"none"}]},
                    "out_of_scope_requests":{"drop_all_out_of_scope":true,"scope_option":"suite"}},
                "http":{"http2":{"enable_http2":false}}},
              "target":{"scope":{"advanced_mode":false,
                "include":[{"enabled":true,"prefix":"http://in.test/"}],
                "exclude":[{"enabled":true,"prefix":"http://in.test/admin"}]}}}"#,
            &shared,
        );
        let route = shared.upstream_for("in.test");
        assert_eq!(
            (route.host.as_str(), route.port.as_str()),
            ("proxy.test", "3128")
        );
        {
            let scope = shared.scope.lock();
            assert!(scope.in_scope("http://in.test/a"));
            assert!(!scope.in_scope("http://in.test/admin/x"));
            assert!(!scope.in_scope("http://other.test/"));
        }
        assert!(net::out_of_scope_requests(&shared).drop_all);
        assert!(!scan_config::http_options(&shared).http2_enabled);
    }

    /// #1869: the project's HTTP/2 and keep-alive settings hold unless a
    /// config file names them, each on its own.
    #[test]
    fn a_projects_http_options_hold_unless_a_file_names_them() {
        let project = burp_config::HttpOptions {
            http2_enabled: false,
            keep_alive: true,
        };
        let shared = net::Shared::in_memory();
        scan_config::apply_http_options(&shared, &project);
        configure(&shared, &BurpFlags::default(), Vec::new(), None);
        assert_eq!(scan_config::http_options(&shared), project);
        run_with_config("silent", r#"{"target":{}}"#, &shared);
        assert_eq!(scan_config::http_options(&shared), project);
        run_with_config(
            "keep",
            r#"{"project_options":{"http":{"http1":{"enable_keep_alive":false}}}}"#,
            &shared,
        );
        let now = scan_config::http_options(&shared);
        assert!(!now.http2_enabled && !now.keep_alive, "{now:?}");
    }
}
