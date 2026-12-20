# Collaborator against a real interactsh server, 2026-12-11 (#610, #1308)

WebProbe's `--collaborator` client was run against projectdiscovery's own
`interactsh-server` 1.4.1 (built with `go install`) with DNS, HTTP, HTTPS
and SMTP listeners. The client scanned a deliberately vulnerable application
whose fetcher made the out-of-band calls itself.

## Setup (all loopback, one machine)

- `interactsh-server -d oast.test -ip 127.0.0.1 -lip 127.0.0.1 -cert chain.pem -privkey leaf.key -se -debug`.
  Certificate from a throwaway CA for `oast.test` and `*.oast.test`; WebProbe
  trusted it through `WEBPROBE_EXTRA_CA`.
- A private mount namespace (`unshare -m`) bound a `resolv.conf` naming
  127.0.0.1, so the target and WebProbe resolved `*.oast.test` through the
  interactsh DNS server. The rest of the machine was untouched.
- Target: BurpSy `demo-target` (`burpsy-go/cmd/demo-target`) on 127.0.0.1:3012.
  Its SSRF fetchers dial loopback only.
- `webprobe-headless scan <4 URLs> --collaborator oast.test --collaborator-wait 30 --report report.xml`
  with an empty data directory.

## Bug found and fixed

The first run reported nothing out-of-band, although the server log showed
the target's DNS lookups and `GET /about.html` requests for the payload
hosts. interactsh-server 1.4 attributes an interaction to a session only
when the payload id's first 20 characters are in the xid alphabet
(`0-9a-v`) and the 13-character nonce is z-base-32
(`pkg/server/util.go`, `isCorrelationID`). WebProbe drew both from
`a-z0-9`, so every id held a character the server rejects, and every poll
came back empty. The official `interactsh-client` against the same server
received its interactions, which isolated the fault to WebProbe.

`collab/src/interactsh.rs` now draws the correlation id from the xid
alphabet and the nonce from z-base-32; a unit test checks both.

## Result after the fix

| path | issue | issues in report |
|---|---|---|
| /ssrf/preview | External service interaction (DNS) | 3 |
| /ssrf/preview | External service interaction (HTTP) | 2 |
| /ssrf/preview | Out-of-band resource load (HTTP) | 2 |
| /ssrf/safe/preview | Input returned in response (reflected) | 1 |
| /ssrf/safe/thumbnail | Cross-site scripting (reflected) | 1 |
| /ssrf/safe/thumbnail | Input returned in response (reflected) | 1 |
| /ssrf/safe/thumbnail | XPath injection | 1 |
| /ssrf/thumbnail | External service interaction (DNS) | 3 |
| /ssrf/thumbnail | External service interaction (HTTP) | 2 |
| /ssrf/thumbnail | Out-of-band resource load (HTTP) | 2 |

Both vulnerable rows (`Out-of-band resource load (HTTP)` on `/ssrf/preview`
and `/ssrf/thumbnail`) are found. Their safe twins raise no out-of-band
issue. Server log: `Registered correlationID`, then `Polled N interactions`
with N > 0.

## Not shown

- The server ran on loopback, not on a public host with real DNS
  delegation. The protocol path is the same; internet reachability is not tested.
- SMTP interactions were not exercised by this target.
- Several issues of one name on one parameter (one per payload variant)
  were kept as separate issues. Whether Burp consolidates them was not
  checked: there is no Burp capture of this case.
- The XSS and XPath issues on `/ssrf/safe/thumbnail` come from its echo of
  the parameter in a `text/plain` body without `nosniff`. Burp reported the
  same kind of XSS on a text/plain twin in the 2026-12-07 baseline, so it
  was left as is.
