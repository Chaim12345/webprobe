# Simulate manual testing: Burp against WebProbe

Written 2026-12-25 for #2149 (part of #1710).

**How sure this is.** The Burp side is the one sentence PortSwigger's public
documentation gives the tool: it sends common test payloads to random URLs and
parameters of the selected items at irregular intervals, to generate traffic
that looks like manual testing. Which payloads, how many requests and how far
apart is not documented, and Burp was not run for this. No code or text of
Burp's was used. The WebProbe side was run against a server on the loopback
address.

| What Burp's documentation describes | WebProbe |
|---|---|
| In Engagement tools, for the selected items | Present: Site map > Engagement tools > Simulate manual testing, for the selected branch |
| Common test payloads | Present: a fixed list of eleven harmless inputs |
| Random URLs and parameters of the selected items | Present: a random recorded request of the branch, a random parameter of its query string or form body |
| Irregular intervals | Present: a random wait between two bounds the user sets (2 to 15 seconds by default) |

## WebProbe's own limits

Burp's documentation names none of these; the owner asked for them (#2149).

- Only items in the Target scope, asked again before each request.
- Only recorded requests, with one parameter's value replaced.
- GET, HEAD and OPTIONS unless the user ticks other methods.
- No payload that deletes, changes or slows down anything.
- A window that says what is sent and to which hosts before it starts; Stop.
- A cap on the number of requests, and one request at a time.
- The Logger lists the requests with the source "Simulated testing".
- `webprobe-headless simulate` for a saved project.

## Not compared

Burp's payloads, pace and choice of URLs are not known, so how like Burp's
traffic WebProbe's looks to a monitoring system is not known either.
