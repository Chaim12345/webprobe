# Burp's macro, TLS and BApp Store pages, beside WebProbe's

Burp Suite Professional 2026.11.3, 2026-12-24, for #1708, #1709 and #1678. Read
from the screen; nothing was sent to a target.

## Macros (#1708)

| Burp | WebProbe |
|---|---|
| Recorder: the proxy history with its filter; pick items, OK | the same, with a plain text filter; the order of picking counts |
| Recording and "Re-analyze macro" set each parameter to "Derive from prior response" or "Use preset value" | the recorder does since #1708; before, every parameter kept its recorded value |
| Per item: "Add cookies received in responses to the session handling cookie jar", "Use cookies from the session handling cookie jar in requests" | the same words |
| Per parameter: "Derive from prior response", "Use preset value" | both, and "Use the value in the request" |
| Custom parameter locations in response | the same since #1770 |
| "Test macro" | the same, with each step's request and response |
| "Re-record macro" replaces the items, after a question | recording adds steps; "Remove step" takes them out |

Burp derives a parameter when the recorded value is the one the response gave.
In a macro whose form had `csrf` = `tok-1234-abcd` and whose request sent
`csrf=old`, "Re-analyze macro" chose "Use preset value".

## TLS negotiation (#1709)

| Burp | WebProbe |
|---|---|
| Verify upstream TLS | "Verify upstream server certificates" |
| Use all supported / the default protocols and ciphers of your Java installation / custom | all supported / custom; there is no Java installation |
| Protocols: TLSv1.3, 1.2, 1.1, 1 on; SSLv3 and SSLv2Hello off | 1.3 and 1.2; 1.0 and 1.1 for the hosts on the legacy list, with the `legacy-tls` feature; no SSLv3 |
| "Select all", "Select none" beside both lists | single ticks; the lists have 2 and 9 entries |
| Allow unsafe renegotiation | not possible with this TLS library, and an import says so |
| Disable TLS session resume | the same |

## BApp Store (#1678)

A table with Name, Author, Rating, Popularity, Installed, Last updated and
Detail ("Pro extension"), the chips Featured, Recently updated and PortSwigger,
a search field, and beside it the chosen BApp with "Install" and "Submit
rating". How Burp shows an update was not seen: no BApp was installed.
