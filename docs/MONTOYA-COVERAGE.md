# Montoya API coverage (2026-11-18)

Burp extensions (`.jar`, Montoya API) run in a sidecar JVM (`app/sidecar/*.java`, host side
`app/core/src/ext_host.rs` and `ext_calls.rs`). A call WebProbe does not support throws
`UnsupportedOperationException("<Interface>.<method> is not supported by WebProbe")` and is logged
once in the extension's Errors pane.

Requirements: a JDK 17 or later, and the Montoya API jar, which the user supplies (found in `~/.m2`,
a Burp install, or `WEBPROBE_BURP_JAR`). Its POM names the Burp Suite Professional Licence Agreement,
so WebProbe does not ship it.

The nightly store load test (the four verified BApps plus ten more, pinned and sandboxed) is
`docs/BAPP-REGISTRY.md` (roadmap F-23).

| `MontoyaApi` accessor | State | Missing |
|---|---|---|
| ai | partial | `isEnabled` returns false. `prompt().execute(..)` throws `PromptException("AI is not available in WebProbe")` for every overload (not planned: WebProbe has no Burp AI service). `PromptOptions` and `Message` can be built |
| bambda | full | `importBambda(text)` adds the script to WebProbe's Bambda library and returns LOADED_WITHOUT_ERRORS, or LOADED_WITH_ERRORS with the reason (text that is not a valid `.bambda`, or an id already in the library, which is never replaced). The script is stored only: it is not compiled or run, and it stays off until the user enables it |
| burpSuite | partial | `exportProjectOptionsAsJson` returns only the proxy listener, the HTTP/2 switch, HTTP/1 keep-alive, `http.streaming_responses`, `proxy.match_replace_rules` (#633; the `request_header` and `response_header` rule types are as a Burp export writes them, the other five follow the same naming and are unverified) , `target.scope`, `connections.out_of_scope_requests`, `proxy.intercept_web_sockets_messages`, `proxy.ws_match_replace_rules`, `proxy.match_replace_disable_out_of_scope`, `proxy.ws_match_replace_disable_out_of_scope` `proxy.miscellaneous.strip_sec_websocket_extensions_headers_in_incoming_requests` and `sessions.cookie_jar` (which tools' traffic updates the cookie jar; `monitor_extender` and `monitor_burp_ai` are always false, WebProbe does not feed that traffic into the jar) and `sessions.macros` (WebProbe's macros in the shape of a Burp 2026.7.3 export; no recorded responses, so `status_code` is 0) in Burp's key names (the last five since #633 row 2, names and defaults as a Burp 2026 export writes them; every other path comes back empty: those settings are not modelled in this export yet, and upstream proxy credentials and client certificate keys are left out on purpose, #571; each further path is added with its own test, #628 rows 6-7); `target.scope` is written as the list that decides: advanced rules as they are, simple rules only when they mean the same in Burp: a literal that starts with `http://` or `https://` is written as an anchored prefix (WebProbe matches a literal anywhere in the URL, so an exported include can be narrower, and an exported exclude can exclude less in Burp, which makes the scope there wider: the export writes one event-log note for each such exclude, #768), a rule read from a Burp prefix is written back as it was, and and when any enabled rule has no Burp form (a literal that does not start with a scheme, a hand-written regex) the export fails closed: the whole `target.scope` section is left out, so an importing Burp keeps its own scope, and the event log names each such rule and why (#768; includes too: an include left unwritten can leave no enabled include, which Burp reads as nothing in scope); a `target.scope` with no enabled include, read from a headless `--config-file` or from the JSON given to `importProjectOptionsFromJson`, puts nothing in scope, as in Burp (before, everything not excluded); the headless run says so on stderr and the import adds the note to its event-log line (#751). `importProjectOptionsFromJson` also replaces the scope with a readable `target.scope` (#736), so an extension that imports an empty or exclude-only `target.scope` now clears the scope (nothing is in scope) where before it left everything not excluded in scope (#751); `importProjectOptionsFromJson` applies the HTTP/2 switch, HTTP/1 keep-alive and the streaming-response settings, replaces the HTTP match and replace rules with a `proxy.match_replace_rules` list (an entry of an unknown rule type or category is skipped with a note, #633), applies `connections.out_of_scope_requests` (the drop-all switch with its suite or custom scope, #831) the three `proxy.intercept_web_sockets_messages` switches, the two match-and-replace in-scope-only switches, the Sec-WebSocket-Extensions strip and the `sessions.cookie_jar` monitor switches and `sessions.macros` (merged as WebProbe's own project-options load does: a macro of the same name is replaced, others are added; custom parameters and parameter types WebProbe cannot substitute are reported) (only the keys named change; turning on `monitor_extender` or `monitor_burp_ai`, and any other `sessions` section, is reported; any other `proxy.miscellaneous` key is reported, #633) (only the keys named change; a key of the wrong type is reported and left alone), read at the top level or under `project_options`: a proxy listener change (an extension would rebind the proxy) and every other setting are reported in the event log and left alone, and text that is not JSON throws; import of user options is bridged with extension-boundary hardening (REST API keys redacted on export, only the API port accepted on import from an extension), and `shutdown` is not planned (an extension quitting the app is not something WebProbe offers, #722); setting the task engine state is recorded only; `version()` reports the honest name `WebProbe` with Burp's shape (major 2026, minor 11, build 2, the release WebProbe was measured against, a 17-digit `buildNumber` (YYYYMMDD + 9 zeros, the shape Sharpener decodes; not Burp's real internal number), COMMUNITY_EDITION); the suite frame always has a menu bar (empty until an extension adds menus) so BApps that gate on the version load (#627). Extensions that gate on the Burp version therefore see a claimed Burp 2026.11.2 API level (the release WebProbe's behaviour was measured against); the Montoya API level WebProbe actually implements is the pinned `montoya-api` 2026.7 artifact, and the accessor table above says which of its calls are supported |
| collaborator | full | `generatePayload(customData)` is implemented; an empty `customData` string is dropped (the payload reports it as absent, `Optional.empty()`), tracked in #643 |
| comparer | full | |
| decoder | full | |
| extension | full | |
| http | partial | `RequestOptions.withHttpMode` selects the protocol for that send: `HTTP_1` pins HTTP/1.1, `HTTP_2` offers h2 through ALPN, `HTTP_2_IGNORE_ALPN` forces h2 on its own connection. The other `RequestOptions` are carried to the sender but only some take effect: `withResponseTimeout` bounds each wait for response data on an HTTP/1 send (a response that keeps trickling bytes is not cut off at that total time; a close-delimited body, with no length and no chunking, is held to the same timeout, and a wait that runs out there is an error, not a truncated response; a timeout the socket refuses fails the send before the request is written), and HTTP/2 sends ignore it and say so in the event log (with the opt-in h2c upgrade, `WEBPROBE_H2C=1`, the timeout is in force before the upgrade request is written and bounds the wait for the answer; if the server declines the upgrade, a close-delimited fallback body keeps the fixed 10 s open-ended timeout, and a wait that runs out there fails the send with an error (a length-delimited or chunked fallback body that stalls is returned cut off; #732); its answer is still logged as not applied to HTTP/2); `withConnectionId` is accepted and logged, the connection is not pinned (the pooled one is used; not planned, #722); `withUpstreamTLSVerification` is logged and has no effect, because upstream TLS verification is always on (turning it off per request is not planned, #722). The request execution engine runs its queue on worker threads: `sendAll()` returns at once, `results()` come back in completion order (each result keeps its label), at most 4 sends are on the wire per engine (lower when `RequestEngineOptions.withResourcePool` sets a `withConcurrentRequestLimit` below 4; the limit belongs to the pool, not the engine: every engine that names no pool shares the default pool's 4 permits, and engines given the same pool share its limit, so one engine's `sendAll` can hold every permit and the others' sends wait for it, #878; an engine send with no `withResponseTimeout` waits at most 120 s for response data, the same as the bridge's wire wait, so a host that stops answering frees the permit, #868; past 32 sends of one extension at once the rest wait for a slot, in order, and that wait counts against the bridge's 120 s wait for the answer, so the 120 s is not always counted from the moment a send goes on the wire; a send that waited more than 100 s is not sent, #732), `stats()` is live, `lifetime().pause/resume/cancel` work (a send already on the wire finishes; cancel gives every request not started the status `DROPPED`, because this Montoya version has no cancelled status), `onComplete` runs once per handler (a throwing handler is logged), and `sendAll(Duration)` counts pause time toward its deadline and gives requests not started when it ends `TIMED_OUT`. A second `sendAll` while a run is active is rejected with `IllegalStateException` (Montoya's engines are single-use; unverified against Burp, chosen for safety, #713); cancelling the run does not lift that until a send already on the wire completes. A resource pool's `withThrottle` spaces the starts of the sends from that pool (every engine on the pool waits on one clock; retries included), and `withMaxRetries` tries a send that got no answer again up to that many times, unless the run is ending (#633). A send with no answer is one with no response bytes: a server that closes the connection without a byte gives `CONNECTION_FAILED`, not an empty `RESPONDED`. `existingResourcePool(name)` returns the default pool for "Default resource pool" and, with an event-log line, for any other name too, since WebProbe has no other named pools (WebProbe's choice; unverified against Burp). `RequestExecution.queue` adds a request to a run that is still active (a finished run refuses it with `IllegalStateException`). Every `sendAll` overload is supported: a `RequestSource` is pulled one request at a time, after the engine's own queue, with no lock held, until it returns null (an exception ends it too, logged), and pulling stops when the run is cancelled, stopped or past its deadline; a `ResponseHandler` is told of each sent request after its permit is released, and its `Retention` decides whether `results()` keeps it (`DROP` leaves it out, the stats still count it; a throwing handler keeps it; during unload it is not called). Requests swept at the deadline or on cancel are not passed to the handler. Not modelled: interrupting a send that is on the wire. `HttpRequest.http2Request(service, headers, body)` behaves as Burp 2026.7's: `headers()` returns the list as given, pseudo-headers included; the text form is "METHOD PATH HTTP/2" with `Host` from `:authority` first, other names capitalised per `-` segment, cookies joined with "; " and `:scheme` left out; `bodyOffset()` is 0 and parameter offsets count inside their part (path, cookie value or body); edits keep the request HTTP/2. Handler results (`RequestToBeSentAction`, `ResponseReceivedAction`, the Proxy and session-rule results) keep null annotations when the extension gave none (the exchange then keeps its own), compare by value, print as Burp prints them, and `continueWith(null)` / `spoof(null)` throw `IllegalArgumentException` as in Burp. HTTP handlers (`registerHttpHandler`) see the requests of every tool, each with its tool source: Proxy traffic at the listener, Repeater, and Intruder, Scanner, Sequencer, Target and the extensions' own sends (as the Extensions tool) in the engine's send path after session handling; session-handling macros do not reach them. `RequestToBeSentAction.spoof(response)` answers the request with the handler's response, as Burp 2026.7 does: nothing is sent, later handlers do not see the request, no response handler runs, and the Proxy client or the tool gets the response byte for byte (`qa/burp-captures-2026-12-09/spoof/`) |
| intruder | full | `HttpRequestTemplate.httpRequestTemplate(request, options)` marks each parameter value (URL, body, cookie, JSON, XML, multipart) in the order of its start offset, as Burp does: the whole value, or an empty range at its end with `APPEND_OFFSETS_TO_BASE_PARAMETER_VALUE`; templates compare and print as Burp's (golden corpus, #635). a payload generator is asked with the base value of the position it fills: Sniper asks once per position, Pitchfork and Cluster bomb ask for set *i* with position *i*'s base, and Battering ram (one payload in every position) uses the first position's base; a position whose base equals the first one reuses that answer, so the extension is not asked twice for it. A payload processor on a copy-other set runs once over the source set's (already processed) payloads (one batched call, no deduplication) and a skipped or added payload is refused before any request is sent; A payload processor on a recursive-grep set runs once per probe, on the payload the walk made (the raw extracted value is what the stop-on-duplicate check compares), with the base value of the position it fills; it is called off the runtime thread with a 20 s limit, and a failure, a timeout, or a result that is not exactly one payload stops the attack with a line in the event log and the error shown, and no further request is sent. `sendToIntruder` opens a new Intruder tab (or fills the first tab while it is still empty), titled with the tab name when one is given (#663) |
| logging | full | |
| organizer | full | |
| persistence | full |. `PersistedObject.persistedObject()` and the `PersistedList` factories behave as Burp 2026.7.1's (golden corpus of 88 calls, `qa/burp-captures-2026-12-09/montoya-persist/`): a null key is the key "null", a null value keeps its key, key sets are copies in hash order, child objects and lists are stored by reference (later changes show, and reach the saved data), a list not made by the Montoya API is refused, a list's `listIterator`, `subList` and its iterator's `remove` are not supported, `sort(null)` throws, and `toArray()` holds element holders as Burp's does. A child object stored inside itself no longer loops on save |
| project | full | `name` is the open project file's name without its extension ("WebProbe project" when no file is open or it is the temporary recovery project); `id` is a UUID stored in the project file, as Burp stores its own, so it stays the same when the file is moved, copied or saved under another name (#642). A project file from before ids were stored (or one whose id is not a UUID) gets, when it is opened, the id its path gave before, and keeps it after a move; the next save writes it into the file. A new project, saved to a path or temporary, gets a fresh random id. The desktop app and headless runs (`--project`) do the same. Files that store an id need a build with #642 (format floor 2), since an older build would drop it |
| proxy | full | a message an extension sends over a proxied WebSocket goes through the relay as if the peer had sent it: Proxy WebSocket handlers, match and replace and the intercept see it (the handlers' own verdicts apply), and the relay lists it in WebSockets history (only text and binary messages; close is sent as given). A frame the intercept holds stalls that direction's traffic just as a peer's frame does. `send` returns once the frame is queued, before the handlers and the intercept decide, as Burp's void `sendTextMessage` / `sendBinaryMessage` do: an extension that expects the frame on the wire at once can race with a frame the intercept holds or a handler drops. Waiting for the verdict is not offered, because a send made from inside a Proxy WebSocket handler would then wait on itself, and a held frame waits for the user (#865). The `ProxySendVerdictExtension` stage test shows a handler dropping one extension frame and rewriting another; an intercepted request or response reports listenerInterface() as the name of the proxy listener that is processing it - its configured bind address and port, as the Proxy Listeners UI shows it ("127.0.0.1:8080", #880); when two listeners share a port, the one bound to the address the connection reached is named, then a wildcard bind (#897); sourceIpAddress() is the proxied client's address, the connection's peer (null on an HTTP/2 stream, which has no socket of its own), and destinationIpAddress() is the target host resolved by the sidecar when an extension first asks, null when it does not resolve (#885); a legacy IInterceptedProxyMessage.getClientIpAddress() returns the same client address. `history()` items follow Burp 2026.7.3 (burp.Ziv6): `request()` and `finalRequest()` are the request as sent, edits included; `response()` and `originalResponse()` are the response as the server sent it; `contains()` searches the notes before the messages; `mimeType()` follows the row; `time()` is in the system zone (`qa/burp-captures-2026-12-09/proxy-history/`). `timingData()` is Burp's: whole milliseconds from when the request was sent to the first and last byte of the response, a null duration where nothing was measured, and null for an item with no timing (burp.Ziv6, burp.Zgcw). The engine times every HTTP/1 and HTTP/2 exchange (for HTTP/2, the start is the stream's first HEADERS frame). `HttpRequestResponse.timingData()` on an `http().sendRequest` result is the exchange's own timer in nanoseconds, as Burp's is, and empty when no response came back (the last hop's after redirects). Bambda filters and columns get the whole item, as an extension does: annotations, edited flag, listener port, time, MIME type, the original response and the timing. Logger rows sent by a tool carry their own timing |
| repeater | full | |
| scanner | partial | `bChecks().importBCheck(script, loadAnyway)` accepts `loadAnyway` and ignores it on purpose (#561); `bChecks`; `startAudit` queues each added request as a Dashboard task. The built-in configuration is read from the pinned Montoya API 2026.7 (`BuiltInAuditConfiguration` has two values): `LEGACY_PASSIVE_AUDIT_CHECKS` runs WebProbe's passive checks on the request and the response given and sends no request at all (WebProbe's own definition of passive; not compared with real Burp), and the status message says so, also when no response was given; `LEGACY_ACTIVE_AUDIT_CHECKS` is the active scan under WebProbe's own scan settings. Any other configuration value is refused with an error and an event-log line, never run as an active audit. The ranges of `addRequest(request, ranges)` keep only the insertion points whose span in the request overlaps a range; spans are found by injecting a marker with the scan's own injector and diffing the request, so they are heuristic where points share bytes, and the ranges are mapped across invalid UTF-8 in the request (each invalid byte, or truncated multi-byte sequence, is one three-byte character in the text the scan reads), so they still cover the bytes the extension meant (#724; a range that starts or ends inside a truncated multi-byte sequence is widened to cover its replacement), and a point whose span cannot be located is dropped when ranges are given. A range set that matches no point attacks nothing, and the task status and the event log say so (no full-scan fallback); an empty range list means the whole request. Request count is audited items; `insertionPointCount` is the number of points attacked (0 for passive); `errorCount` is the number of the audit's probe requests that got no response because the send failed (connect, TLS, timeout or reset; a request cut short by pause, cancel or stop is not an error; other Scanner requests sent while the audit's task runs, such as an extension's crawl or a direct scan, are counted with it, so `errorCount` can include failures that are not the audit's own (#735)); `startCrawl` only crawls, as Montoya's `CrawlConfiguration` carries no audit flag (an audit is `startAudit`; its requests are sent and logged as the Scanner's), reports items found as its request count, never reports errors, and `delete` forgets the task: a running crawl finishes the seed URL it is on and does not start the next; `generateReport` writes the issues it is given with their requests and responses (XML `requestresponse` elements in Burp's DTD shape, base64; HTML as escaped blocks; `responseRedirected` is always false); an audit issue handler hears of a new issue within about a second (the issue list is polled) |
| scope | full | `registerScopeChangeHandler` handlers hear changes the extension makes through the API and changes made in WebProbe's own UI (the Target scope editor, "Add to scope" and "Remove from scope" in the site map, Proxy history and Logger menus), one call per change when they come one at a time. A change made in WebProbe's own UI or by an import is delivered as a queued notification, without blocking the UI: the handlers run on their own thread, so a slow one does not hold up that extension's menus and hotkeys, and changes that arrive while a handler is still running or waiting are delivered as one further call, not one each (#777). A change the extension makes through `includeInScope` or `excludeFromScope` calls the handlers inline, on the thread of that call, so it is neither on the scope thread nor coalesced. A scope replaced by an extension's `importProjectOptionsFromJson` is reported to every enabled extension, the importing one included (whether Burp tells the importer is unconfirmed). The `ScopeChange` event carries no detail. Not reported: a scope replaced by opening a project (#628 row 20) |
| siteMap | full | `SiteMapFilter.prefixFilter(prefix)` matches a node whose URL starts with the prefix as written (case-sensitive); a null prefix matches every node, as in Burp |
| userInterface | partial | `registerHotKeyHandler` hotkeys fire in every context: the Repeater request editor (`HTTP_MESSAGE_EDITOR`, while its text has the keyboard), the selected Proxy history row (`PROXY_HTTP_HISTORY`), the selected Intruder attack-results row (`INTRUDER_ATTACK_RESULTS`), the selected Organizer entry (`ORGANIZER_ENTRIES`; no dedicated InvocationType in this Montoya build, so the event reports PROXY_HISTORY) and the selected site-map contents row (`SITE_MAP_CONTENTS_TABLE`, reported as SITE_MAP_TABLE); key names WebProbe does not know are ignored; WebSocket message editors are shown like the HTTP ones: a WebSockets history row's "Open in extension editors" sends its message to every registered provider, in the extension window; Swing shows in the extension's own window, not inside WebProbe's (not planned: embedding Swing in the egui window is not feasible, #722); settings panels (`SettingsPanelBuilder`, `SettingsPanelSetting`) validate as Burp's do (empty or duplicate names, list defaults that are not an option and settings made outside the factory are refused) and read "", false or 0 until the panel is registered; a registered panel shows as a tab of the extension's window named after its title and keeps its values in memory (`NONE`), in the project (`PROJECT_SETTINGS`, out of sight of `extensionData()`) or in a file of its own beside the extension's preferences (`USER_SETTINGS`), which WebProbe writes |
| utilities | partial | `shellUtils`. The JSON node types (`JsonNode.jsonNode`, `JsonObjectNode`, `JsonArrayNode`, `JsonStringNode`, `JsonNumberNode`, `JsonBooleanNode`, `JsonNullNode`) behave as Burp's on a 362-line corpus (`jn.*` lines of `qa/burp-captures-2026-12-09/montoya-http`; #635): the parser is Burp's lax one (single-quoted strings, unquoted keys that start with a letter, extra commas, `NaN`/`Infinity`, no comments), a parsed integer is the smallest of Byte/Short/Integer/Long that holds it (larger fails), a parsed decimal is a Float when a float holds it exactly and a Double otherwise, a built object keeps a HashMap and a parsed one a LinkedHashMap, and `toJsonString` is Burp's two-space pretty print (a whole Float up to 2^53, or Double below it, is printed without a fraction; NaN and Infinity throw `JsonException`; `/` is escaped only at the start or after `<`). html, base64, compression, crypto, string, number and byte utilities give what Burp's own implementation gives on a 624-call corpus, exceptions included (`montoya_utilities_match_burp`, golden file `qa/burp-captures-2026-12-09/montoya-utils`; M5 step 6, #635): strings become bytes by their low byte (U+4E2D is 0x2D), HTML decoding knows Burp's 111 entity names and returns the input's UTF-8 bytes as ISO-8859-1, DEFLATE is raw, data that does not decompress comes back unchanged, Brotli decompresses (compressing it throws as in Burp) and every `DigestAlgorithm` is answered (the JDK's own, else the Decoder's hash list); `rankingUtils().rank` is Burp's ANOMALY ranking, ported from Burp's own code (burp.Zbrx; M5 step 5, #635): ten response attributes, each weighted 1.0 times 0.9 per distinct value seen, and an item's rank is round(10000 x the sum over the attributes with more than one value of weight / number of responses sharing its value); the list keeps the order given, an item without a response ranks -1, and `compareTo` puts the higher rank first, as in Burp; `rankingUtils().rank` ranks as Burp 2026.7.1 does (burp.Zb1o, Zbrx) on an eleven-set corpus, every rank and each response's ten ranking attributes alike (`qa/burp-captures-2026-12-09/montoya-rank/`); `HttpResponse.attributes(..)` lists the types asked for once each, in Burp's own order (burp.Zb6a), and an opening tag of an HTML void element counts as self-closing in TAG_NAMES (burp.Zws9). |
| websockets | partial | `createWebSocket` connects through WebProbe's own proxy listener while the proxy runs, ws:// and wss:// alike (for wss:// the sidecar trusts WebProbe's CA on that socket's client only, plus the JDK's own roots for a host the proxy passes through without interception; ADR 0003, #649; with intercept on, creation can block until the handshake is forwarded, as in Burp), so the socket is listed in WebSockets history, its messages reach the Proxy WebSocket handlers, match and replace and the intercept, and WebProbe's upstream proxy settings apply; with the proxy stopped it connects directly (not listed). A handler that calls `createWebSocket` synchronously, or from a thread it starts (#996), connects directly even for ws:// (a proxied handshake would re-enter the waiting handler and stall), so that socket bypasses the proxy WebSockets history by design (#667, #995); logging such sockets to the history is not offered, and would be an opt-in the owner has not asked for. `upgradeResponse` is empty. Through the proxy, `CONNECTION_FAILED` and `UNKNOWN_HOST` come only from WebProbe's own marked answer (the server could not be reached, or its name has no address; a lookup that timed out is `CONNECTION_FAILED`); a 502 the server sends is `NON_UPGRADE_RESPONSE`, as it is directly, and a marker header a server sends is not passed on. If the proxy refuses the connection (it stopped, moved or is restarting), creation asks again once and connects through the port it has then, the same one included, or directly. Creation that has not finished after 15 s (a handshake held by the intercept) reports `CONNECTION_FAILED`, and a handshake that completes later is aborted (#650). A WebSockets history row's context menu offers extensions' `provideMenuItems(WebSocketContextMenuEvent)` items (`messageEditorWebSocket` is empty; the event carries the upgrade request as sent upstream and the socket's TLS flag and port, also after the socket closed or its handshake row was evicted, for the last 4096 closed sockets with up to 8 MiB of upgrade requests in all. A saved project keeps each connection's TLS flag and port, and its upgrade request as the connection's handshake row, so the rows of a reopened project carry both; only a row whose handshake row and connection record are both gone carries a synthetic `GET /` upgrade request, with TLS and port taken from the row's host (and project files from before #650 carry no TLS flag or port). The menu is desktop-only: headless `proxy` and `scan` have no WebSockets history view to open a menu on) |

Session handling: extension actions are available as the rule action "invoke extension"; they receive
an empty macro list.

Proxy WebSocket handlers run in Burp's order: "received" handlers before interception (their verdict
can force or skip it), "to be sent" handlers after the user's edit. Calls into an extension's JVM
(payload generation and processing, context-menu items, extension editors) never run on the UI thread.

## Unmodified BApps checked on the QA display (screenshots in `qa/r03-2026-11-18/`)

| BApp | Loaded | Exercised |
|---|---|---|
| JWT Monitor 1.1.1 | yes | with a JWT entered in its window, proxied requests get the Authorization header replaced |
| JSON Web Tokens (JWT4B) | yes | suite tab, context menu, editor tab and history notes work; a payload edit comes back into Repeater |
| JWT Editor 2.6.2 | yes | Keys tab works (key created), editor tab shows the token, a token signed in the editor comes back into Repeater, its Intruder payload processor is listed |
| MCP Server | yes | listens on 127.0.0.1:9876; its tools were not exercised |

The sample is four BApps, three of them JWT tools. Other BApps may hit the unsupported calls above.

## Static survey of 13 more BApps (2026-11-28)

Not a load test. Each BApp was downloaded from the BApp Store and its bytecode read with `javap` for
the Montoya interface methods it references (`scripts/bapp_montoya_survey.py` does the same for one
jar). Nothing was run, so this says which unsupported calls a BApp can reach, not whether it loads or
works. Loading them unmodified is still to do.

| BApp (store version) | `MontoyaApi` accessors used | Unsupported calls it references |
|---|---|---|
| Reshaper (28) | comparer decoder extension http intruder logging organizer persistence proxy repeater scope siteMap userInterface utilities websockets | WebSocket `sendTextMessage` / `sendBinaryMessage` (proxy and created sockets) |
| Hackvertor (68) | ai burpSuite http intruder logging persistence repeater userInterface utilities websockets | `ai` (reports itself switched off); hotkey registration (fires in every Montoya hotkey context, see the userInterface row) |
| InQL (27) | burpSuite extension http intruder logging persistence proxy repeater scanner userInterface | `burpSuite().exportProjectOptionsAsJson` |
| Param Miner (39) | burpSuite http logging organizer scope userInterface utilities websockets | `exportProjectOptionsAsJson`, `importProjectOptionsFromJson` (the settings paths listed in the burpSuite row; others are reported and skipped, #633), `websockets().createWebSocket`; hotkey registration (fires in every Montoya hotkey context, see the userInterface row) |
| Turbo Intruder (69) | collaborator http organizer userInterface utilities | hotkey registration (fires in every Montoya hotkey context, see the userInterface row) |
| HTTP Request Smuggler (52) | burpSuite http organizer scanner scope siteMap userInterface utilities websockets | `websockets().createWebSocket` |
| Stepper (10) | burpSuite extension http intruder logging persistence project repeater userInterface | none known (`project()` now answers) |
| Backslash Powered Scanner (29) | http organizer scope userInterface utilities websockets | `websockets().createWebSocket` |
| Sharpener (45) | burpSuite extension http logging persistence proxy userInterface | none known |
| WebSocket Turbo Intruder (5) | ai extension logging organizer persistence userInterface websockets | `ai`, `websockets().createWebSocket` |
| SAML Raider (29) | collaborator extension http logging userInterface utilities | none known |
| Collaborator Everywhere (11), Bypass Bot Detection (2) | not read: their classes sit under a package the survey skips | not known |

"None known" means none of the calls listed as missing in the table above; a call missing from that
table would not show here. The most common gap is `websockets().createWebSocket` (4 of 11), then the
options export (2).

## R-20 keyword analysis slice (2026-11-22)

`http().createResponseKeywordsAnalyzer` and `HttpResponse.keywordCounts(...)`
count keywords as Burp does (burp.Ziwz over burp.Zpbf): each keyword's chars
cut to their low byte, searched across the complete response (headers and
body) with ASCII case ignored, each search resuming after the last match, so
matches do not overlap. Since M5 step 4 (#635, 2026-12-09) the counting runs
in Rust (`webprobe_variations::keyword_counts`) over the `response.keywords`
host call; `keywordCounts` was not implemented before. Case folding beyond
ASCII was not measured against Burp and is not done. The analyzer follows
Burp's (burp.Zb5q), matching real Burp 2026.11.2 as measured in
docs/parity/2026-11-22-real-burp: before the first response both result sets
are empty; the first response seeds every keyword invariant, including
keywords with zero occurrences; once a count changes, that keyword remains
variant. A null keyword list, keyword or response throws
IllegalArgumentException, as in Burp. Result sets are immutable snapshots and
analyzers do not retain response bodies. Empty keywords are accepted, as in
Burp; an empty keyword counts length + 1 positions, so it tracks response
length changes.

`http().createResponseVariationsAnalyzer` returns an analyzer over every
Montoya `AttributeType` (the factory previously threw
UnsupportedOperationException; real Burp 2026.11.2 returns an object), and
`HttpResponse.attributes(...)` returns the values. Since M5 step 3 (#635,
2026-12-09) both read WebProbe's Rust port of Burp's attribute engine
(`app/variations`, burp.Zx33, the same numbers Burp's scanner compares) over
the `response.attributes` host call; the Java tag scan is gone. Montoya names
map onto the engine as Burp's own table does (burp.Zb6a): `OUTBOUND_EDGE_COUNT`
and `OUTBOUND_EDGE_TAG_NAMES` are the engine's potential-action attributes. An
attribute the engine does not record for a response (no ETag, no cookies) is
0. The analyzer follows Burp's (burp.Zm7a): every type invariant before the
first response, and a type is variant once a later value differs from the
first. `rankingUtils` asks for all of its responses in one host call.

Purpose-built extensions exercise both analyzers through the public Montoya
API, loaded by the real sidecar JVM with JDK 21 and the published Montoya
2026.7 API jar. They check case-insensitive counts, absent keywords, headers,
repeated keywords, empty keywords, independent analyzers, immutable
snapshots, invalid inputs, per-attribute variation and variant persistence.
This establishes WebProbe's behavior against the measured Burp fixture, not
full parity against a running Burp installation. The ten additional
unmodified BApps required by R-20 have not been checked in this slice; R-20
remains open.

`CollaboratorPayload.server()` now returns an empty Optional when
`WITHOUT_SERVER_LOCATION` was requested, matching the API contract. This applies
to both a client and the default payload generator. A second purpose-built
extension checks the default and bare forms, their ids, and independent metadata
with deterministic host-provided payloads. It fails before the fix and passes
after it on JDK 25 with Montoya 2026.7. No live Collaborator server is needed.

CI now sets up Temurin 21, downloads the pinned Montoya 2026.7 jar with a SHA-256
check, and runs both new regressions with `WEBPROBE_REQUIRE_JAVA=1`. When that
variable is set, a missing JDK or API jar fails these tests instead of silently
skipping. For a local required run, set `WEBPROBE_JAVA` and `WEBPROBE_BURP_JAR`
to the JDK's `bin/java` and API jar paths, then run:

```
WEBPROBE_REQUIRE_JAVA=1 cargo test -p webprobe-core --locked ext_host::tests::montoya_ -- --test-threads=1
```

The API jar is downloaded only into the runner's temporary directory, not
vendored or shipped in WebProbe. The older checked-in demo extension jar needs
Java 25; the two new regressions compile from source and work on Java 21.

## BApp load check (2026-12-06)

Ten popular store BApps downloaded unmodified (Param Miner, Reshaper,
Hackvertor, InQL, Turbo Intruder, HTTP Request Smuggler, Stepper, Backslash
Powered Scanner, Sharpener, WebSocket Turbo Intruder) and loaded headless via
`bapp_compat_survey` (`WEBPROBE_BAPP_JARS=... --ignored --nocapture`).
Store downloads are bundles wrapping the real jar (`<name>-all.jar` plus
`BappManifest.bmf`); the bridge unpacks nested jars when discovering
extensions, as Burp does (without this, nothing store-downloaded is found).
Six load: Backslash Powered Scanner, HTTP Request
Smuggler (2 scan checks registered), Param Miner, Turbo Intruder and
WebSocket Turbo Intruder (context menus registered), Stepper (one editor and
a session handler; it logs a headless tab-registration error but loads).
A quiet Errors pane is not a health signal for them: stubs that return null
or a no-op never log an unsupported call, so "no unsupported calls" says
nothing about whether the extension actually works. Four fail to load: Hackvertor and InQL die with
`NoClassDefFoundError: burp/IBurpExtender` — legacy-only entry classes
(WebProbe's Montoya-only bridge provides no legacy extender API); Reshaper
dies headless building Swing components (`HeadlessException` in its UI
init); Sharpener walks Burp's root tabbed pane and dies with a
`NullPointerException` when the bridge's frame has none (it needs Burp's
own Swing tree).

Update (legacy entry shim, slice 1, lane-measured against real BApps, JDK 21):
dual-entry and legacy-only extensions get `registerExtenderCallbacks` first,
with real helpers, then `initialize`, matching real Burp 2026.3.3
(`docs/specs/legacy-shim-probe.md`). Hackvertor now loads (its legacy
`registerIntruderPayloadProcessor` and `addSuiteTab` are logged as
unsupported and do not stop it, #656). InQL got past the legacy entry and
stopped on `HttpRequest.withDefaultHeaders`; that call is now implemented (#657,
the build 51467 default set, unit-tested); after the editor component names
(#1209) InQL loads in the desktop app: Loaded yes, status Running, its suite
tab opens, and its message editor and scan checks register
(`qa/bapps/evidence-606/`). As of 2026-12-09 all ten BApps above load
unmodified, and the eight the harness drives pass their exercise checks
(table below). The
shim does not change what the bridge reports as its Burp version; that claim
belongs to #637. Legacy scan checks (slice 2, #625) now run in real passive and active
scans, with insertion points; legacy proxy listeners are still logged as "not
run" (#658). `addScanIssue` records the issue (#1001). `doActiveScan` and
`doPassiveScan` start a WebProbe audit of the request and return the legacy
scan queue item; `helpers.makeScannerInsertionPoint` builds an
extension-provided point and fixes Content-Length for body points (#837,
#838). The stage test covers `makeScannerInsertionPoint` and
`doPassiveScan`; `doActiveScan` is not stage-tested because it sends requests. The insertion point type names
(`INS_*`) are mapped by name and the mapping is inferred. Lane run log: `docs/specs/legacy-shim-lane-gate.md`
(CI does not run those tests).

Montoya-native BApps already on disk load in the same survey: JWT Monitor
1.1.1 ("JWT Monitor" tab registered) and burp-mcp ("MCP" tab). JWT Editor 2.6.2 fails
headless by design: its `initialize()` calls `swingUtils().suiteFrame()`,
which the bridge refuses while running headless (it loads in the desktop
GUI; see the 2026-11-18 QA display).

## BApp exercise harness (2026-12-07)

`qa/bapps/verify.py` drives the desktop app on the QA display (Xvfb) with
the unmodified store jars from the load check, pinned by SHA-256, against
two planted servers (HTTP on 127.0.0.1:17668, WebSocket echo on 17669).
Each BApp has a fixed pass criterion anchored on a positive signal - an
Event log load line, a registered context-menu item, or a probe payload
reaching the plant - so a run that exercises nothing cannot pass. Baseline
on parity before the lane-1 bridge fixes (#622-#627). The Sharpener row is
updated for the #637 merge and the Reshaper row for its #608 functional
exercise. The Stepper, Backslash, Smuggler, Param Miner and WebSocket Turbo
Intruder rows come from the 2026-12-09 sweep under `qa/bapps/run-sandboxed.sh`
(all eight BApps pass their harness criterion):

| BApp (store version) | Loaded | Exercised |
|---|---|---|
| Reshaper (28) | yes | PASS (functional, 2026-12-09 late sandboxed sweep): a rule saved in Reshaper's preferences (one When event direction = Request, one Then set value of header X-Reshaped) is read back at start and runs on proxied traffic: the plant receives `X-Reshaped: rule-ran`. Before, a saved rule stopped Reshaper from starting: Jackson inside it resolves its rule classes through the thread context class loader, which the bridge left as its own (fixed: extension threads now use the extension's loader, as Burp's do). #880 (listenerInterface) and #881 (rules lost on restart) were fixed earlier. The harness also checks registration, the Extension UI tab and the Swing window after Open |
| Stepper (10) | yes | PASS (2026-12-09 sandboxed sweep): the sequence 'm6seq' runs and 1 new GET /pm reaches the plant after Run all; the driver finds the Installed row and Open by label (#653, #1182) |
| Backslash Powered Scanner (29) | yes | PASS (2026-12-09 sandboxed sweep): 1 probe shape on /reflect that the no-jar control never sent, so the scan check is attributable to the extension (#625, #706) |
| HTTP Request Smuggler (52) | yes | PASS (2026-12-09 sandboxed sweep): after "Smuggle probe" and the extension's "Attack Config" dialog (accepted with its defaults), 184 requests with both Content-Length and Transfer-Encoding reach the plant; the no-jar control sends none. The earlier FAIL was in the harness: it invoked "Parser discrepancy scan" and never answered the dialog (#622, #1182) |
| Param Miner (39) | yes | PASS (2026-12-09 sandboxed sweep): "Guess query params" with the "Attack Config" dialog accepted sends its wordlist batches (470 requests), and 30 requests isolate `debug` after the response changed. The earlier FAIL was in the harness: a stale history row with a dead port, the dialog left open, and a plant that only answered to debug=1, which a guesser using random values never sends (#623, #1182) |
| Turbo Intruder (69) | yes | PASS in the harness (2026-12-09 late sweep): after the driver clicks the window's Run button, the plant receives at least the 10 `/ti/` requests the default script queues (#706 item 17: all ten, not the first five), and the settled X-root capture shows the results table. The table is Swing pixels the accessibility tree cannot read, so that capture is its evidence. The driver waits for Turbo Intruder's window to appear (Jython start-up under load took longer than the old fixed wait). The trailing "User Python error" after "done" is triaged: the jar's default script (examples/default.py) then opens /usr/share/dict/words, which may not exist on the QA box; an environment artifact, not a bridge bug (#624) |
| WebSocket Turbo Intruder (5) | yes | PASS (2026-12-09 sandboxed sweep): from this run's WebSockets history row, the WSTI window opens and its Attack runs the default script; the extension opens its own socket and sends 10 messages to the planted echo (10 echoes back in its results table). Needs the WS history rows' AccessKit node (#1180); the gate counts a socket opened after the driver's offset, since the default script replays the seed message (#626, #1182) |
| Sharpener (45) | yes (after #637) | PASS: loads and stays loaded (#637; evidence in `qa/bapps/evidence/2026-12-07-sharpener-637/`; pre-fix it unloaded itself at startup, #627). Exercised manually in a QA-lane session: registers 2 proxy request + 1 proxy response handlers and context-menu items, and Extensions > Sharpener > Print request runs end-to-end (the proxied request prints to the extension output). No suite tab by design - the extension's own extension.properties ships hasSuiteTab=false, so the tab is disabled by the extension build, not the bridge |
