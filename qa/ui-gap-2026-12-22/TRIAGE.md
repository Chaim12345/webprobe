# UI gap triage

Written by triage.py from the gap list and the verdicts in triage.rules.

| Verdict | Rows |
|---|---:|
| present | 374 |
| missing | 3 |
| not planned | 49 |
| not a control | 15 |

## Menu bar

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | menu item | Intruder > Do passive scan | MENU BAR | Intruder > Scan defined insertion points |
| present | menu item | Intruder > Do active scan | MENU BAR | Intruder > Scan defined insertion points |
| not planned | menu item | View > Academy | MENU BAR | PortSwigger's own service |

## Top bar

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | button | Open search window | TOP BAR | Search in the top bar |
| present | button | Open settings window | TOP BAR | Settings in the top bar |
| not a control | button | p.burp | TOP BAR | the object name of an icon |
| not a control | label | p.burp | TOP BAR | the object name of an icon |

## Dashboard

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | button | Pause all tasks | Dashboard | "Pause task execution" in the task list's header |
| present | button | Expand all | Dashboard > Audit items | the Inspector's title row |
| present | button | Collapse all | Dashboard > Audit items | the Inspector's title row |
| present | label | Resource | Dashboard > New live task [New live task] | the step is called "Resource pool" |
| present | button | Go to custom scan checks | Dashboard > New live task [New live task] > step 2 > Custom | Extensions > Custom scan checks |
| present | button | Options | Dashboard | the filter bar of the task's log |
| present | button | Rename task | Dashboard | the pencil beside the task's name |
| present | column | URL | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | column | Passive phases | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | column | Active phases | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | column | JavaScript phases | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | column | Insertion points | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | column | Scanned insertion points | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | column | Start time | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | column | End time | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | tab | Base request | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | tab | Base response | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | tab | Insertion points | Dashboard > Audit items | the walk did not open it; the text is in the code of the interface |
| present | column | Insertion point | Dashboard > Issues | the walk did not open it; the text is in the code of the interface |
| present | label | View filter | Dashboard > Logger | the walk did not open it; the text is in the code of the interface |
| present | label | Showing all items | Dashboard > Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Tool | Dashboard > Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Method | Dashboard > Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Query | Dashboard > Logger | the Logger's columns |
| present | column | Param count | Dashboard > Logger | the Logger's columns |
| present | column | Status code | Dashboard > Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Length | Dashboard > Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Start response timer | Dashboard > Logger | the Logger's column |
| present | column | Action | Dashboard > Audit log | the walk did not open it; the text is in the code of the interface |
| present | label | pool | Dashboard > New live task [New live task] | the walk did not open it; the text is in the code of the interface |
| present | option | Choose predefined task... | Dashboard > New live task [New live task] | the walk did not open it; the text is in the code of the interface |
| present | option | Passively scan all traffic through Proxy | Dashboard > New live task [New live task] | the walk did not open it; the text is in the code of the interface |
| present | option | Actively scan all in-scope traffic through Proxy | Dashboard > New live task [New live task] | the walk did not open it; the text is in the code of the interface |
| present | option | Add all items requested through Proxy to site map | Dashboard > New live task [New live task] | the walk did not open it; the text is in the code of the interface |
| present | option | Add all links observed in traffic through Proxy to site map | Dashboard > New live task [New live task] | the walk did not open it; the text is in the code of the interface |
| present | tab | Custom | Dashboard > New live task [New live task] > step 2 | the walk did not open it; the text is in the code of the interface |
| present | column | JavaScript | Dashboard > New live task [New live task] > step 2 > Built-in | the walk did not open it; the text is in the code of the interface |
| present | column | Detection methods | Dashboard > New live task [New live task] > step 2 > Built-in | beside each type under "Select individual issues" |
| present | column | Check | Dashboard > New live task [New live task] > step 2 > Extension | the walk did not open it; the text is in the code of the interface |
| present | check box | Automatic throttling | Dashboard > New live task [New live task] > step 3 | the walk did not open it; the text is in the code of the interface |
| present | label | Other | Dashboard > New live task [New live task] > step 3 | the walk did not open it; the text is in the code of the interface |
| not planned | column | Check runs | Dashboard > New live task [New live task] > step 2 > Extension | every check of a loaded extension runs, as often as it was registered for; "Loaded" in Extensions turns them off |

## Target

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | button | Expand all | Target > Site map > Contents | the Inspector's title row |
| present | button | Collapse all | Target > Site map > Contents | the Inspector's title row |
| present | button | Expand | Target > Site map > Contents | a click on the section |
| present | context menu item | Remove from scope | Target > Site map [menu on tree] | the walk did not open it; the text is in the code of the interface |
| present | context menu item | Expand branch | Target > Site map [menu on tree] | the walk did not open it; the text is in the code of the interface |
| present | context menu item | Expand requested items | Target > Site map [menu on tree] | the walk did not open it; the text is in the code of the interface |
| present | context menu item | Passively scan this host | Target > Site map [menu on tree] | the walk did not open it; the text is in the code of the interface |
| present | context menu item | Actively scan this host | Target > Site map [menu on tree] | the walk did not open it; the text is in the code of the interface |
| present | context menu item | Copy URLs in this host | Target > Site map [menu on tree] | the walk did not open it; the text is in the code of the interface |
| present | context menu item | Copy links in this host | Target > Site map [menu on tree] | the walk did not open it; the text is in the code of the interface |
| present | column | Method | Target > Site map > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | URL | Target > Site map > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Params | Target > Site map > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Status code | Target > Site map > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Length | Target > Site map > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | MIME type | Target > Site map > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Time requested | Target > Site map > Contents | the walk did not open it; the text is in the code of the interface |
| present | tab | Advisory | Target > Site map > Issues | the walk did not open it; the text is in the code of the interface |
| present | label | Include in scope | Target > Scope | the walk did not open it; the text is in the code of the interface |
| present | label | Exclude from scope | Target > Scope | the walk did not open it; the text is in the code of the interface |
| present | button | Paste URL | Target > Scope | the walk did not open it; the text is in the code of the interface |
| present | column | Prefix | Target > Scope | the walk did not open it; the text is in the code of the interface |
| present | column | Include subdomains | Target > Scope | a check box on each scope prefix |
| present | button | Open in browser | Target > Issues | the walk did not open it; the text is in the code of the interface |
| missing | context menu item | Engagement tools > Simulate manual testing | Target > Site map [menu on tree] | UG-19; waits for the decision in #1710 |
| not a control | label | Site map filter | Target > Site map | the name of the filter bar, which reads "Filter: ..." |
| not a control | context menu item | Highlight > 127.0.0.1 | Target > Site map > Contents [menu on table [Host, Method, URL, Params...]] | the menu's last entry is named after the host in the table |

## Proxy

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | button | Options | Proxy > Intercept | the settings button of the filter bar or the screen |
| present | column | Method | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | URL | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | Params | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | Edited | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | Status code | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | Length | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | MIME type | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | IP | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | Listener port | Proxy > HTTP history | the walk did not open it; the text is in the code of the interface |
| present | column | Start response timer | Proxy > HTTP history | a column of the history, off by default |
| present | context menu item | Remove from scope | Proxy > HTTP history [menu on table [#, Host, Method, URL...]] | the walk did not open it; the text is in the code of the interface |
| present | column | Item | Proxy > Match and replace | the walk did not open it; the text is in the code of the interface |
| not a control | context menu item | Highlight > 127.0.0.1 | Proxy > HTTP history [menu on table [#, Host, Method, URL...]] | the menu's last entry is named after the host in the table |

## Intruder

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | option | Fuzzing - email splitting at... | Intruder > 1 | "Fuzzing - email splitting attacks", cut short in Burp's list |
| present | context menu item | Convert selection > URL > URL-encode key characters (Unicode) (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > URL > URL-encode all characters (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > Base64 URL > Base64 URL-decode (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > Base64 URL > Base64 URL-encode (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > Construct string > (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > Construct string > Create string in JavaScript (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > Construct string > Create string in Microsoft SQL Server (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > Construct string > Create string in Oracle (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > Construct string > Create string in MySQL (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | option | Sniper attack | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Battering ram attack | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Pitchfork attack | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Cluster bomb attack | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | label | Payload type | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Simple list | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Runtime file | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Custom iterator | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Character substitution | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Case modification | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Recursive grep | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Illegal Unicode | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Character blocks | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Numbers | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Dates | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Brute forcer | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Null payloads | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Character frobber | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Bit flipper | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Username generator | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | ECB block shuffler | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Extension-generated | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Copy other payload | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Collaborator payloads | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | label | Payload count | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | label | Request count | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | label | Payload configuration | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Add from list... | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Fuzzing - quick | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Fuzzing - full | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Short words | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | a-z | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | 0-9 | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Directories - short | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Directories - long | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Filenames - short | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Filenames - long | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Extensions - short | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Extensions - long | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Format strings | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Form field names - short | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Form field names - long | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Form field values | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Server-side variable names | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | SSRF targets | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Fuzzing - JSON_XML injection | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Fuzzing - out-of-band | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Fuzzing - SQL injection | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | option | Fuzzing - XSS | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | label | Payload processing | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | column | Rule | Intruder > 1 | the walk did not open it; the text is in the code of the interface |
| present | context menu item | Convert selection > URL > URL-decode {shift ctrl U} (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > URL > URL-encode all characters (Unicode) (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > HTML > HTML-decode {shift ctrl H} (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > HTML > HTML-encode all characters (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > HTML > HTML-encode all characters (numeric entities) (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > HTML > HTML-encode all characters (hex entities) (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |
| present | context menu item | Convert selection > Base64 > Base64-decode {shift ctrl B} (disabled) | Intruder > 1 [menu on editor syntaxTextArea] | same submenu of the message editor |

## Repeater

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | button | Expand all | Repeater > inv | the Inspector's title row; a click on one section |
| present | button | Collapse all | Repeater > inv | the Inspector's title row; a click on one section |
| present | button | Expand | Repeater > inv | the Inspector's title row; a click on one section |
| not planned | button | Explore request in Burp AT | Repeater > inv | Burp's AI service |

## Collaborator

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| not planned | label | Don't show this again | Collaborator | the introduction has no such notice |

## Decoder

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | option | OID.2.16... | Decoder | the two OID hashes are in the list under their full names |
| present | option | Decode as ... | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | Plain | Decoder | the text as it is |
| present | option | URL | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | Base64 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | ASCII hex | Decoder | "ASCII hex encode/decode", "Octal encode/decode" |
| present | option | Octal | Decoder | "ASCII hex encode/decode", "Octal encode/decode" |
| present | option | Binary | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | Gzip | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | Encode as ... | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | Hash ... | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE2B-160 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE2B-256 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE2B-384 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE2B-512 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE2S-128 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE2S-160 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE2S-224 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE2S-256 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | BLAKE3-256 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | DSTU7564-256 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | DSTU7564-384 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | DSTU7564-512 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | GOST3411 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | GOST3411-2012-256 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | GOST3411-2012-512 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | HARAKA-256 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | HARAKA-512 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | KECCAK-224 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | KECCAK-256 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | KECCAK-288 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | KECCAK-384 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | KECCAK-512 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | MD2 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | MD4 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | MD5 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | OID.1.0.10118.3.0.55 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | OID.1.2.804.2.1.1.1.1.2.2.1 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | OID.1.2.804.2.1.1.1.1.2.2.2 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | OID.1.2.804.2.1.1.1.1.2.2.3 | Decoder | the walk did not open it; the text is in the code of the interface |
| present | option | OID.2.16.840.1.101.3.4.2.10 | Decoder | the walk did not open it; the text is in the code of the interface |

## Comparer

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | column | Length | Comparer | the walk did not open it; the text is in the code of the interface |
| present | column | Data | Comparer | the walk did not open it; the text is in the code of the interface |

## Logger

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | label | View filter | Logger | the walk did not open it; the text is in the code of the interface |
| present | label | Showing all items | Logger | the walk did not open it; the text is in the code of the interface |
| present | button | Options | Logger | the settings button of the filter bar or the screen |
| present | column | Tool | Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Method | Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Query | Logger | the Logger's columns |
| present | column | Param count | Logger | the Logger's columns |
| present | column | Status code | Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Length | Logger | the walk did not open it; the text is in the code of the interface |
| present | column | Start response timer | Logger | the Logger's column |
| present | context menu item | Remove from scope | Logger [menu on table [#, Time, Tool, Method...]] | the walk did not open it; the text is in the code of the interface |
| present | context menu item | Clear log | Logger [menu on table [#, Time, Tool, Method...]] | the walk did not open it; the text is in the code of the interface |
| not a control | context menu item | Highlight > 127.0.0.1 | Logger [menu on table [#, Time, Tool, Method...]] | the menu's last entry is named after the host in the table |

## Organizer

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | label | Showing all items | Organizer > Contents | the walk did not open it; the text is in the code of the interface |
| present | button | Options | Organizer > Contents | the settings button of the filter bar or the screen |
| present | column | Tool | Organizer > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Method | Organizer > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Query | Organizer > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Param count | Organizer > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Status code | Organizer > Contents | the walk did not open it; the text is in the code of the interface |
| present | column | Length | Organizer > Contents | the Contents table's column |
| present | context menu item | Move to... > New collection | Organizer > Contents [menu on table [#, Time, Status, Tool...]] | "Move to" and "Copy to" in the item's menu |
| present | context menu item | Move to... > Inbox | Organizer > Contents [menu on table [#, Time, Status, Tool...]] | "Move to" and "Copy to" in the item's menu |
| present | context menu item | Copy to... > New collection | Organizer > Contents [menu on table [#, Time, Status, Tool...]] | "Move to" and "Copy to" in the item's menu |
| present | context menu item | Copy to... > Inbox | Organizer > Contents [menu on table [#, Time, Status, Tool...]] | "Move to" and "Copy to" in the item's menu |
| present | context menu item | Remove from scope | Organizer > Contents [menu on table [#, Time, Status, Tool...]] | the walk did not open it; the text is in the code of the interface |
| not a control | option | burp.Zzh2@fa4e | Organizer | an object name or half a sentence that the walk of Burp printed |
| not a control | context menu item | Highlight > 127.0.0.1 | Organizer > Contents [menu on table [#, Time, Status, Tool...]] | the menu's last entry is named after the host in the table |

## Extensions

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | column | System impact | Extensions > Installed | "Total estimated system impact" above the table |
| present | context menu item | Unload | Extensions > Installed [menu on table [Loaded, Type, Name, AI enabled...]] | the "Loaded" box of the row |
| present | context menu item | Auto-reload when file changes [ ] | Extensions > Installed [menu on table [Loaded, Type, Name, AI enabled...]] | "Reload extension automatically when file changes" |
| present | label | Burp Extender APIs | Extensions > APIs | the APIs tab |
| present | button | Download starter project | Extensions > APIs | the APIs tab |
| present | button | Download interface files | Extensions > APIs | the APIs tab |
| present | button | Download Javadoc files | Extensions > APIs | the APIs tab |
| present | column | Loaded | Extensions > Installed | the walk did not open it; the text is in the code of the interface |
| present | column | Auto-reload | Extensions > Installed | the walk did not open it; the text is in the code of the interface |
| present | check box | Extension loaded | Extensions > Installed > Details | the walk did not open it; the text is in the code of the interface |
| present | column | Item | Extensions > Installed > Details | the first column of the extension's details |
| present | radio | Output to system console | Extensions > Installed > Output | the walk did not open it; the text is in the code of the interface |
| present | radio | Save to file: | Extensions > Installed > Output | the same choices without a colon |
| present | radio | Show in UI: | Extensions > Installed > Output | the same choices without a colon |
| present | button | Select file ... | Extensions > Installed > Output | the browse button beside the path |
| present | button | Options | Extensions > BApp Store | the settings button of the filter bar or the screen |
| present | column | Rating | Extensions > BApp Store | the walk did not open it; the text is in the code of the interface |
| present | column | Popularity | Extensions > BApp Store | the walk did not open it; the text is in the code of the interface |
| present | column | Last updated | Extensions > BApp Store | the walk did not open it; the text is in the code of the interface |
| present | label | Rating | Extensions > BApp Store | the walk did not open it; the text is in the code of the interface |
| present | label | Popularity | Extensions > BApp Store | the walk did not open it; the text is in the code of the interface |
| present | label | Version | Extensions > BApp Store | the details of the selected BApp |
| present | label | Updated | Extensions > BApp Store | the details of the selected BApp |
| present | label | Showing all items | Extensions > Bambda library | the walk did not open it; the text is in the code of the interface |
| present | button | New script | Extensions > Bambda library | the Bambda library's "New" button |
| not planned | column | AI credits used | Extensions > Installed | WebProbe has no AI credits |
| not planned | toggle | Featured | Extensions > BApp Store | the store's own editing and ratings |
| not planned | toggle | Recently updated | Extensions > BApp Store | the store's own editing and ratings |
| not planned | label | Submit rating | Extensions > BApp Store | the store's own editing and ratings |
| not planned | label | Overall | Extensions > BApp Store | the store's own editing and ratings |
| not planned | label | CPU | Extensions > BApp Store | the store's own editing and ratings |
| not planned | button | Browse scripts on GitHub | Extensions > Bambda library | PortSwigger's script collection |
| not planned | label | View GitHub repository | Extensions > Bambda library | PortSwigger's script collection |
| not planned | column | AI enabled | Extensions > Installed | each extension asks before its first use of AI in a session |
| not a control | label | MCP Server | Extensions > BApp Store | the BApp that was selected |
| not a control | label | Daniel S, PortSwigger & Daniel Allen, PortSwigger | Extensions > BApp Store | the BApp that was selected |

## Academy

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| not planned | label | About the Web Security Academy | Academy | PortSwigger's own service |
| not planned | button | Sign in | Academy | PortSwigger's own service |

## Discover

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| not planned | button | Launch Burp AT | Discover | PortSwigger's own service |
| not planned | label | Web Security Academy | Discover | PortSwigger's own service |
| not planned | label | Discord | Discover | PortSwigger's own service |
| not planned | label | LinkedIn | Discover | PortSwigger's own service |
| not planned | label | YouTube | Discover | PortSwigger's own service |
| not planned | label | Discover more | Discover | PortSwigger's own service |
| not planned | button | Take me there | Discover | PortSwigger's own service |
| not a control | label | redefined. | Discover | an object name or half a sentence that the walk of Burp printed |

## Settings

| Verdict | Kind | Burp shows | Where in Burp | Note |
|---|---|---|---|---|
| present | label | Master interception is turned off | Settings [Settings] > Settings > Tools | Proxy > Intercept says it |
| present | check box | Remove tags | Settings [Settings] > Settings > Tools | Burp says "Remove <object> tags"; Proxy > Response modification has it |
| present | column | Host / IP range | Settings [Settings] > Settings > Tools | Tools > Proxy |
| present | label | WebSocket messages | Settings [Settings] > Settings > Tools | Tools > Proxy |
| present | radio | Restore the settings that was selected in the Proxy &gt; Intercept tab when Burp closed | Settings [Settings] > Settings > Tools | Settings > Proxy: the default interception state can be the last one |
| present | label | Display mode | Settings [Settings] > Settings > Tools > Intruder | Tools > Intruder |
| present | button | Select directory ... | Settings [Settings] > Settings > Tools > Intruder | the browse button beside the path |
| present | label | Message modification | Settings [Settings] > Settings > Tools > Repeater | Tools > Repeater, and the Repeater menu |
| present | button | Select folder ... | Settings [Settings] > Settings > Tools > Burp's browser | the browse button beside the path |
| present | check box | Override options for this project only | Settings [Settings] > Settings > Project > Collaborator | each page says whether it is a user or a project setting |
| present | radio | Use the default Collaborator server | Settings [Settings] > Settings > Project > Collaborator | one field for the server, with the public ones to choose from |
| present | radio | Use a private Collaborator server: | Settings [Settings] > Settings > Project > Collaborator | one field for the server, with the public ones to choose from |
| present | label | Server location | Settings [Settings] > Settings > Project > Collaborator | one field for the server, with the public ones to choose from |
| present | label | Polling location (optional) | Settings [Settings] > Settings > Project > Collaborator | Project > Collaborator |
| present | label | Schedule tasks | Settings [Settings] > Settings > Project > Tasks | "Schedule task" in the engagement tools |
| present | button | Open sessions tracer | Settings [Settings] > Settings > Sessions | Sessions: what each rule did to a request, and why one did not act |
| present | check box | Prompt for credentials on platform authentication failure | Settings [Settings] > Settings > Network > Connections | Settings > Network > Connections; the request is not held up |
| present | check box | Use SOCKS proxy | Settings [Settings] > Settings > Network > Connections | Network > Connections: a rule for each destination, SOCKS5 included |
| present | label | No proxy configured. | Settings [Settings] > Settings > Network > Connections | Network > Connections: a rule for each destination, SOCKS5 included |
| present | label | TLS negotiation workarounds | Settings [Settings] > Settings > Network > TLS | "Legacy TLS hosts" |
| present | label | TLS trust | Settings [Settings] > Settings > Network > TLS | "Verify upstream server certificates" |
| present | check box | Verify upstream TLS | Settings [Settings] > Settings > Network > TLS | "Verify upstream server certificates" |
| present | column | Subject | Settings [Settings] > Settings > Network > TLS | the certificates page shows a certificate's name and issuer |
| present | column | Issuer | Settings [Settings] > Settings > Network > TLS | the certificates page shows a certificate's name and issuer |
| present | column | Intermediate CA | Settings [Settings] > Settings > Network > TLS | Settings > Network > TLS > Server TLS certificates |
| present | label | Allowed redirect types | Settings [Settings] > Settings > Network > HTTP | "Redirections" |
| present | check box | Remove 100 Continue headers | Settings [Settings] > Settings > Network > HTTP | "Keep interim responses" is the opposite of the first; they are always understood |
| present | column | Wrap text | Settings [Settings] > Settings > User interface > Side panel | User interface > Side panel |
| present | label | Message editor request views | Settings [Settings] > Settings > User interface > Message editor | User interface > Message editor |
| present | label | Message editor response views | Settings [Settings] > Settings > User interface > Message editor | User interface > Message editor |
| present | button | Change font ... | Settings [Settings] > Settings > User interface > Message editor | Settings > User interface > Message editor: a font file |
| present | check box | Hide decoded text on hover | Settings [Settings] > Settings > User interface > Message editor | User interface > Message editor |
| present | option | 14 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 15 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 18 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 24 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 28 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | label | Scaling | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | check box | Configure scaling settings | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | check box | Use system DPI settings | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | label | Scale factor | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 0.75 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 1.25 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 1.75 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 2.25 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 2.75 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | label | Title bar appearance | Settings [Settings] > Settings > User interface > Display | the menu bar can be hidden and shares the title's row |
| present | check box | Merge top-level menu with system title bar | Settings [Settings] > Settings > User interface > Display | the menu bar can be hidden and shares the title's row |
| present | label | Table appearance | Settings [Settings] > Settings > User interface > Display | "Shade alternate table rows" |
| present | radio | Zebra stripe | Settings [Settings] > Settings > User interface > Display | "Shade alternate table rows" |
| present | radio | No zebra stripe | Settings [Settings] > Settings > User interface > Display | "Shade alternate table rows" |
| present | radio | Grouped evidence | Settings [Settings] > Settings > User interface > Display | Appearance, "Evidence groups" |
| present | radio | Ungrouped evidence | Settings [Settings] > Settings > User interface > Display | Appearance, "Evidence groups" |
| present | label | Evidence groups | Settings [Settings] > Settings > User interface > Display | Appearance, "Evidence groups" |
| present | radio | Expanded | Settings [Settings] > Settings > User interface > Display | Appearance, "Evidence groups" |
| present | label | Title bar actions | Settings [Settings] > Settings > User interface > Display | Appearance > Window |
| present | button | Add action or separator | Settings [Settings] > Settings > User interface > Display | Appearance > Window |
| present | label | Performance | Settings [Settings] > Settings > Suite > Performance | Suite > Performance: a CSV file of numbers |
| present | check box | Log performance data to a local directory: | Settings [Settings] > Settings > Suite > Performance | Suite > Performance: a CSV file of numbers |
| present | button | Choose folder ... | Settings [Settings] > Settings > Suite > Performance | the browse button beside the path |
| present | radio | Use default system temp directory | Settings [Settings] > Settings > Suite > Temporary files location | an empty "Temporary files location" |
| present | label | Unrecognized project files | Settings [Settings] > Settings > Suite > Startup behavior | Suite > Startup behavior: asks before a project this computer did not save |
| present | check box | Always trust project files | Settings [Settings] > Settings > Suite > Startup behavior | Suite > Startup behavior: asks before a project this computer did not save |
| present | check box | Automatically update installed BApps on startup | Settings [Settings] > Settings > Extensions > Core extension settings | Extensions settings; off by default |
| present | label | Load behavior | Settings [Settings] > Settings > Extensions > Core extension settings | "Automatically reload extensions on startup" |
| present | check box | Hide dialog on reload | Settings [Settings] > Settings > Extensions > Core extension settings | "Hide the load dialog when an extension loads successfully" |
| present | column | Support HTTP/2 | Settings [Settings] > Settings > Tools | Tools > Proxy |
| present | button | Import / export CA certificate | Settings [Settings] > Settings > Tools | Tools > Proxy |
| present | column | Item | Settings [Settings] > Settings > Tools | Tools > Proxy |
| present | check box | Apply to out-of-scope items | Settings [Settings] > Settings > Tools | Tools > Proxy, "TLS pass through" |
| present | button | Paste URL | Settings [Settings] > Settings > Tools | Project > Scope |
| present | radio | Edited | Settings [Settings] > Settings > Tools | Tools > Proxy |
| present | radio | Left | Settings [Settings] > Settings > Tools > Intruder | Tools > Intruder |
| present | radio | Right | Settings [Settings] > Settings > Tools > Intruder | Tools > Intruder |
| present | label | Payload list location | Settings [Settings] > Settings > Tools > Intruder | Tools > Intruder |
| present | check box | Allow HTTP/2 ALPN override | Settings [Settings] > Settings > Tools > Repeater | Tools > Repeater, and the Repeater menu |
| present | check box | Normalize HTTP/1 line endings | Settings [Settings] > Settings > Tools > Repeater | Tools > Repeater, and the Repeater menu |
| present | check box | Strip Connection header over HTTP/2 | Settings [Settings] > Settings > Tools > Repeater | Tools > Repeater, and the Repeater menu |
| present | label | Streaming response timeout (seconds) | Settings [Settings] > Settings > Tools > Repeater | Tools > Repeater, and the Repeater menu |
| present | option | Ungrouped | Settings [Settings] > Settings > Tools > Repeater | Tools > Repeater, and the Repeater menu |
| present | button | Clear all | Settings [Settings] > Settings > Tools > Burp's browser | Tools > Embedded browser |
| present | label | Include in scope | Settings [Settings] > Settings > Project > Scope | Project > Scope |
| present | label | Exclude from scope | Settings [Settings] > Settings > Project > Scope | Project > Scope |
| present | column | Prefix | Settings [Settings] > Settings > Project > Scope | Project > Scope |
| present | column | Include subdomains | Settings [Settings] > Settings > Project > Scope | a check box on each scope prefix |
| present | label | Burp Collaborator server | Settings [Settings] > Settings > Project > Collaborator | one field for the server, with the public ones to choose from |
| present | column | Description | Settings [Settings] > Settings > Sessions | Sessions |
| present | button | Open cookie jar | Settings [Settings] > Settings > Sessions | Sessions |
| present | column | Domain hostname | Settings [Settings] > Settings > Network > Connections | Network > Connections: a rule for each destination, SOCKS5 included |
| present | label | Upstream proxy servers | Settings [Settings] > Settings > Network > Connections | Network > Connections: a rule for each destination, SOCKS5 included |
| present | column | Proxy port | Settings [Settings] > Settings > Network > Connections | Network > Connections: a rule for each destination, SOCKS5 included |
| present | label | SOCKS proxy | Settings [Settings] > Settings > Network > Connections | Network > Connections: a rule for each destination, SOCKS5 included |
| present | column | Hostname | Settings [Settings] > Settings > Network > DNS | Network > DNS |
| present | column | IP address | Settings [Settings] > Settings > Network > DNS | Network > DNS |
| present | column | Alias | Settings [Settings] > Settings > Network > TLS | the client certificate list |
| present | column | Key | Settings [Settings] > Settings > Network > TLS | the client certificate list |
| present | check box | Understand 100 Continue responses | Settings [Settings] > Settings > Network > HTTP | "Keep interim responses" is the opposite of the first; they are always understood |
| present | label | Font | Settings [Settings] > Settings > User interface > Message editor | Settings > User interface > Message editor: a font file |
| present | column | Header | Settings [Settings] > Settings > User interface > Message editor | User interface > Message editor |
| present | column | Action | Settings [Settings] > Settings > User interface > Hotkeys | User interface > Hotkeys |
| present | column | Category | Settings [Settings] > Settings > User interface > Hotkeys | User interface > Hotkeys |
| present | label | Display | Settings [Settings] > Settings > User interface > Display | "Appearance" |
| present | label | Theme | Settings [Settings] > Settings > User interface > Display | "Appearance" |
| present | option | 8 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 9 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 10 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 11 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 12 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 13 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 16 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 17 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 20 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 32 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 36 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 40 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 48 | Settings [Settings] > Settings > User interface > Display | an entry of the font size list; here a number field |
| present | option | 0.5 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 1.0 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 1.5 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 2.0 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 2.5 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | option | 3.0 | Settings [Settings] > Settings > User interface > Display | the text size in Appearance scales the whole window, on top of the system's scale |
| present | radio | Collapsed | Settings [Settings] > Settings > User interface > Display | Appearance, "Evidence groups" |
| present | radio | Auto | Settings [Settings] > Settings > User interface > Display | Appearance, "Evidence groups" |
| present | label | Service URL | Settings [Settings] > Settings > Suite > REST API | Suite > REST API |
| present | button | Change... | Settings [Settings] > Settings > Suite > REST API | Suite > REST API |
| present | column | Created | Settings [Settings] > Settings > Suite > REST API | Suite > REST API |
| present | button | Select file ... | Settings [Settings] > Settings > Extensions > Core extension settings | the browse button beside the path |
| missing | label | Ruby environment | Settings [Settings] > Settings > Extensions > Core extension settings | UG-19: Ruby extensions do not load |
| missing | label | Location of JRuby JAR file | Settings [Settings] > Settings > Extensions > Core extension settings | UG-19: Ruby extensions do not load |
| not planned | button | Expand all | Settings [Settings] > Settings > Tools | the list of settings pages is always open |
| not planned | button | Collapse all | Settings [Settings] > Settings > Tools | the list of settings pages is always open |
| not planned | check box | Include agent browser traffic in Proxy history | Settings [Settings] > Settings > Tools | Burp's AI agent |
| not planned | check box | Show progress dialog during backups | Settings [Settings] > Settings > Project > Automatic backup | a backup runs in the background and never stops the work |
| not planned | radio | Use the default protocols and ciphers of your Java installation | Settings [Settings] > Settings > Network > TLS | WebProbe has no Java TLS; its own protocols and ciphers are listed |
| not planned | radio | Use all supported protocols and ciphers of your Java installation | Settings [Settings] > Settings > Network > TLS | WebProbe has no Java TLS; its own protocols and ciphers are listed |
| not planned | check box | Allow unsafe renegotiation (required for some client certificates) | Settings [Settings] > Settings > Network > TLS | TLS 1.3 and rustls have none, on purpose |
| not planned | label | Java TLS settings | Settings [Settings] > Settings > Network > TLS | WebProbe has no Java TLS; its own protocols and ciphers are listed |
| not planned | check box | Enable algorithms blocked by Java security policy (requires restart) | Settings [Settings] > Settings > Network > TLS | WebProbe has no Java TLS; its own protocols and ciphers are listed |
| not planned | check box | Disable Java SNI extension (requires restart) | Settings [Settings] > Settings > Network > TLS | WebProbe has no Java TLS; its own protocols and ciphers are listed |
| not planned | label | HTML rendering | Settings [Settings] > Settings > User interface > Message editor | Render never reaches the network, so looking at a stored response tells its server nothing |
| not planned | check box | Make additional HTTP requests if required to render the page | Settings [Settings] > Settings > User interface > Message editor | Render never reaches the network, so looking at a stored response tells its server nothing |
| not planned | label | Updates | Settings [Settings] > Settings > Suite > Updates | WebProbe is built from source and has no update channels |
| not planned | label | Updates [installer version only] | Settings [Settings] > Settings > Suite > Updates | WebProbe is built from source and has no update channels |
| not planned | check box | Enable auto-updates (requires restart) | Settings [Settings] > Settings > Suite > Updates | WebProbe is built from source and has no update channels |
| not planned | label | Channel | Settings [Settings] > Settings > Suite > Updates | WebProbe is built from source and has no update channels |
| not planned | option | No Channel Selected | Settings [Settings] > Settings > Suite > Updates | WebProbe is built from source and has no update channels |
| not planned | label | Performance feedback | Settings [Settings] > Settings > Suite > Performance | nothing is sent to anyone |
| not planned | check box | Automatically submit feedback about Burp's performance | Settings [Settings] > Settings > Suite > Performance | nothing is sent to anyone |
| not planned | button | Email support to report a bug | Settings [Settings] > Settings > Suite > Performance | nothing is sent to anyone |
| not planned | label | Debug ID | Settings [Settings] > Settings > Suite > Performance | nothing is sent to anyone |
| not planned | label | Maximum memory usage | Settings [Settings] > Settings > Suite > Performance | there is no Java heap to size |
| not planned | radio | Set to half of system memory | Settings [Settings] > Settings > Suite > Performance | there is no Java heap to size |
| not planned | radio | Set custom value: | Settings [Settings] > Settings > Suite > Performance | there is no Java heap to size |
| not planned | label | AI features | Settings [Settings] > Settings > AI | AI is off until the user gives an endpoint, and off again without one |
| not planned | check box | Disable AI features | Settings [Settings] > Settings > AI | AI is off until the user gives an endpoint, and off again without one |
| not planned | button | Check for updates | Settings [Settings] > Settings > Suite > Updates | WebProbe is built from source; the Help menu entry is disabled |
| not a control | button | Manage global settings | Settings [Settings] > Settings > Tools | a link from the project page to the user page; both are in one list here |
| not a control | option | Zplg[ZP8=open_embedded_browser] | Settings [Settings] > Settings > User interface > Display | an object name or half a sentence that the walk of Burp printed |
| not a control | option | Zplg[ZP8=open_command_palette] | Settings [Settings] > Settings > User interface > Display | an object name or half a sentence that the walk of Burp printed |
| not a control | option | Zplg[ZP8=open_burp_suite_search] | Settings [Settings] > Settings > User interface > Display | an object name or half a sentence that the walk of Burp printed |
