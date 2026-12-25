# Workflows, parity run 2026-12-25 (Part B)

Written before the workflows were tried in WebProbe in this run (the branch was squashed before it was published).
Source: what a tester does in each Burp Suite Professional 2026.11.3 tab.
Verdicts: match, partial, gap, better (with the reason), not checked.
A row is match only with evidence from this run or a named capture.
Verdicts are in `tabs-verdicts.md`, WebProbe evidence in `tabs-webprobe.md`.

## Dashboard

- DB-1 Start a new scan from seed URLs, choosing crawl and audit and a named configuration | pass: task starts with the chosen scan type and configuration
- DB-2 Watch a running scan: progress, request and error counts, current phase | pass: progress, request count, error count and phase change while running
- DB-3 Pause, resume and delete one task without affecting the others | pass: only that task pauses, resumes or disappears
- DB-4 Triage issues: list by severity and confidence, open one and read advisory, request and response | pass: list sorts by severity and confidence; advisory, request and response shown
- DB-5 Read the event log and filter it to errors | pass: events listed; error filter leaves only errors
- DB-6 Create a live passive task or live audit task limited to chosen tools and scope | pass: new task only processes the chosen tools and scope
- DB-7 Change a task resource pool (concurrency, delay) while it runs | pass: new concurrency or delay shows in the request timing

## Target

- TG-1 Browse the site map tree and see the requests under a folder | pass: tree nodes list their requests
- TG-2 Filter the site map (in scope only, status classes, MIME, search term) | pass: each filter hides exactly the non-matching rows
- TG-3 Add a host to scope from the site map and exclude one path | pass: host in scope, excluded path reported out of scope
- TG-4 Use advanced scope control with protocol, host, port and file | pass: rule with all four fields matches and rejects as entered
- TG-5 Compare two site maps (two sessions) and read the differences | pass: added, removed and changed items listed
- TG-6 Run content discovery on a branch and see found items appear | pass: known unlinked paths appear in the site map
- TG-7 Use the engagement tools on a branch: find comments, find scripts, find references, analyze target | pass: each tool returns the planted comment, script and reference
- TG-8 Delete an issue or change its severity, then include the branch in a report | pass: issue changed or gone; report holds only the branch

## Proxy

- PX-1 Hold a request in intercept, edit it and forward; drop another | pass: origin receives the edited request; dropped one never arrives
- PX-2 Intercept a response, change it and forward it to the client | pass: client receives the changed response
- PX-3 Search and filter HTTP history, then sort by a column | pass: rows match the filter; order follows the column
- PX-4 Add a match-and-replace rule and see it applied to new traffic | pass: origin or client sees the rewritten value
- PX-5 Add a second listener or enable invisible proxying and send a request through it | pass: request through the second or invisible listener reaches the origin
- PX-6 Intercept and edit a WebSocket message in either direction | pass: peer receives the edited frame
- PX-7 Annotate a history item (highlight, comment) and send it to another tool from the context menu | pass: colour and comment stay; the other tool holds the same bytes
- PX-8 Open the built-in browser through the proxy and see its traffic in history | pass: browser traffic appears in history

## Intruder

- IN-1 Mark payload positions, run a sniper attack with a simple list and sort results by status and length | pass: one request per payload per position; sorting works
- IN-2 Run a cluster bomb attack with two payload sets | pass: request count is the product of the two sets
- IN-3 Generate payloads with a numbers or brute-forcer type | pass: generated values equal the settings
- IN-4 Apply payload processing (encode, hash, prefix) and URL-encoding of characters | pass: wire bytes equal the processed payload
- IN-5 Grep-match and grep-extract a value from responses into columns | pass: columns hold the matched and extracted values
- IN-6 Limit rate and concurrency with a resource pool and pause or resume the attack | pass: rate and concurrency stay under the pool; pause stops traffic
- IN-7 Save the attack results and request table to a file | pass: file holds every row

## Repeater

- RP-1 Send a request, edit it, send again and step back through the request history | pass: earlier request and response come back
- RP-2 Edit parameters and headers in the Inspector and see the request updated | pass: edit appears in the raw request
- RP-3 Switch protocol between HTTP/1 and HTTP/2 and change the target | pass: origin sees the chosen protocol and target
- RP-4 Follow a redirect manually and automatically | pass: redirect followed by hand and by setting
- RP-5 Group tabs and send the group in sequence or in parallel (single-packet) | pass: parallel group arrives within one packet or a few ms
- RP-6 Rename, reorder, close and reopen tabs | pass: names and order kept; closed tab reopens
- RP-7 Send a WebSocket message from a Repeater tab and read the reply | pass: reply frame shown

## Collaborator

- CO-1 Configure a private Collaborator server and pass the health check | pass: health check passes against the private server
- CO-2 Generate a payload and copy it | pass: payload is on the private domain and in the clipboard
- CO-3 Trigger HTTP and DNS interactions and see them with details after polling | pass: both interaction types listed with details
- CO-4 Have a scan detect an out-of-band vulnerability using the private server | pass: a finding cites an interaction from the private server
- CO-5 Use more than one Collaborator tab, keep them separate and rename them | pass: tabs keep separate payloads and names

## Sequencer

- SQ-1 Define a token location in a response and run a live capture to a chosen sample size | pass: capture reaches the chosen count
- SQ-2 Pause, resume, stop, copy and save the captured tokens | pass: each control works; saved file holds the tokens
- SQ-3 Load tokens from a file manually and analyse them | pass: analysis runs on the file
- SQ-4 Read the analysis: overall quality, effective entropy, character-level and bit-level results | pass: quality, entropy, character and bit results shown
- SQ-5 Change analysis options (base64 decode before analysis, significance level) and re-analyse | pass: changed option changes the result

## Decoder

- DE-1 Decode URL, HTML, base64 and hex and encode them back | pass: round trip returns the input bytes
- DE-2 Chain several transformations in stacked panes | pass: each pane follows the one above
- DE-3 Use smart decode on a multiply encoded value | pass: original value recovered
- DE-4 Hash a value with a chosen algorithm | pass: digest equals a reference digest
- DE-5 Edit bytes in hex view including non-printable bytes and send selections to Decoder from another tool | pass: bytes unchanged apart from the edit; send-to arrives

## Comparer

- CM-1 Load two items by paste, file and send-to | pass: all three sources load
- CM-2 Compare by words and read added, deleted and modified | pass: counts of added, deleted, modified shown and correct
- CM-3 Compare by bytes | pass: byte differences shown
- CM-4 Sync views and switch text or hex in the compare window | pass: both panes scroll together; hex toggle works
- CM-5 Remove items and clear the list | pass: items gone

## Logger

- LG-1 See requests from all tools with the tool that sent them | pass: rows from proxy, repeater, intruder and scanner name their tool
- LG-2 Set a capture filter so that only chosen tools or scope are logged | pass: excluded traffic is not logged
- LG-3 Set a view filter and a text search | pass: only matching rows shown
- LG-4 Add or remove columns including a custom column | pass: chosen and custom columns show values
- LG-5 Send a logged entry to Repeater or Intruder from the context menu | pass: target tool holds the same request
- LG-6 Export the log or selected entries | pass: file holds the entries

## Organizer

- OR-1 Send a message to Organizer from history | pass: item appears with the same bytes
- OR-2 Set status and add a note to an item | pass: status and note kept
- OR-3 Create a collection and move items into it | pass: item moved into the collection
- OR-4 Search and filter items | pass: only matching items shown
- OR-5 Send an item back to Repeater, and delete an item | pass: Repeater holds it; deleted item gone

## Extensions

- EX-1 Add a Java (Montoya) extension jar and see its output and errors | pass: load message and a thrown error both shown
- EX-2 Unload, reload, reorder and remove an extension | pass: hooks stop on unload and return on load; order applies
- EX-3 Install an extension from the BApp Store | pass: extension installed and running
- EX-4 Use a suite tab and a context-menu item an extension registered | pass: tab and menu item work
- EX-5 Load a Python or Ruby legacy extension | pass: script runs and its hook fires
- EX-6 Write, test and enable a BCheck | pass: issue raised by the BCheck on a matching response
- EX-7 Write a Bambda and apply it as a history filter | pass: history shows only rows the Bambda keeps

## Discover

- DI-1 Open the Discover tab and reach documentation for a tool | pass: documentation for the tool opens
- DI-2 Follow the getting-started steps to get traffic through the proxy | pass: a request appears in history
- DI-3 Install or export the CA certificate from the setup help | pass: CA installed or exported as a certificate file
- DI-4 Open the embedded browser from the setup help | pass: browser opens through the proxy
- DI-5 Find a keyboard shortcut or command from the tab | pass: shortcut or command found

## Settings

- ST-1 Search settings for a term and jump to the setting | pass: search lands on the setting
- ST-2 Change a user setting and a project setting and see the scope of each | pass: scope of each is shown and the project one stays in the project
- ST-3 Save the project options to a file and load them into another project | pass: second project behaves like the first
- ST-4 Change a hotkey and use it | pass: new key triggers the action
- ST-5 Change theme and font size | pass: theme and size change
- ST-6 Restore a section to defaults | pass: section back at defaults
- ST-7 Set an upstream proxy rule for one destination host and see it used | pass: the upstream proxy receives only that host
