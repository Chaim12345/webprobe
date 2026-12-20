# 05 Repeater

**Purpose.** Edit one request and resend it until it does what you want.

**Entry points.** Proxy row (`Ctrl+R`, row menu), Intruder result, Repeater tab.

**States.** empty tab strip with `+`, populated with N tabs (`tab-repeater--1.png`),
response views (`--pretty`, `--raw`, `--hex`, `--render`), result line
(`test-R01.png`).

**Controls.**
| Control | Behaviour | Test |
|---|---|---|
| `+` | New tab (numbered 1..N) | R03 |
| Tab `x` | Closes the tab | R03 |
| `Send` | Sends; result line shows the status, bytes, millis, protocol | R01 |
| `Cancel` | Disabled while idle | R02 |
| `<-` `->` | History navigation | inventory |
| Request `Pretty`/`Raw`/`Hex` | View switch | inventory |
| `Target:` field + pencil | Edit scheme/host/port | inventory |
| Inspector panes | Parsed request/response attributes | inventory |

**Stories.** US-019, US-020, US-021.
