# TLS pass through

Settings > Proxy > TLS pass through holds a list of lines. A `CONNECT` that a
line names is tunnelled as it is: WebProbe does not decrypt it, and nothing of
it reaches the history. The same list is used by the desktop app,
`webprobe-headless proxy` (from a project or from Burp options) and the
options calls of extensions.

## Lines

| Line | Tunnelled |
|---|---|
| `bank.example` | that host, every port |
| `*.bank.example` | one label before `.bank.example`, every port |
| `bank.example:8443` | that host on port 8443 |
| `bank.example:8000-8099` | that host on ports 8000 to 8099 |
| `10.1.0.0/16`, `fd00::/8` | every address of the range |
| `10.1.1-20.1-127` | an IPv4 address with each part in its range |
| `192.0.2.7`, `::1` | one address |
| `10.1.0.0/16:8443`, `[fd00::/8]:8443`, `[::1]:8443` | the same on port 8443 |
| `*:8443` | every host on port 8443 |

- A line without a port means every port.
- An IPv6 address or range needs square brackets when a port follows.
- A line that cannot be read tunnels nothing. The settings page names such lines.
- A dot at the end of a name is the same host: `bank.example.` and `bank.example` are one.

## Address ranges are not resolved

A range, or a single address, is compared with the address the client wrote in
`CONNECT`. A host name is never resolved for it: `CONNECT bank.example:443`
does not match `10.1.0.0/16`, whatever the name resolves to.

Burp does resolve here. Measured with Burp Suite Professional 2026.11.3: the
rule `127.0.0.0/8` also passes `CONNECT localhost:18496`. So a host that Burp
passes through by a range can be intercepted in WebProbe. Add a line with the
host's name to pass it through.

## Automatically add entries

With "Automatically add entries on client TLS negotiation failure" on, a client
that refuses WebProbe's certificate gets a line for the host and the port of
that connection, for example `pinned.example:443`. Other ports of the host
stay read.

## Burp options

| Burp rule | Line |
|---|---|
| host `^shop\.example\.test$`, port `^8443$` | `shop.example.test:8443` |
| host `10.1.0.0/16` | `10.1.0.0/16` |
| host `^[^.]+\.bank\.example$` or `^.*\.bank\.example$` | `*.bank.example` |
| host `plain.example` (a regex in Burp) | `plain.example`, with a note that it is read as that host alone |
| port `^(443|8443)$` | one line for each port or run of ports |
| empty host, port `^8443$` | `*:8443` |

**WebProbe keeps to the port of a rule; Burp does not.** Measured with Burp
Suite Professional 2026.11.3: the port of a rule changes nothing there. The
rule `^localhost$` with port `^1$` passes localhost on every port, and a rule
with a port and no host passes every host. So a host that Burp passed through
on another port is intercepted in WebProbe. The import says so once when a rule
has a port.

A rule is never read as more than it says. A rule whose host or port is a
freer regex (`^(a|b)\.example$`, `^84.*$`), or whose protocol is `http`, is
named in a note and left out whole. Burp applies the protocol too: a rule for
`http` passed nothing there. `file` is not used, in Burp or here: a tunnel has
no path.

On export a host becomes an anchored regex, a range is written as it is, a port
becomes `^8443$`, and a range of ports is written as every port of it. Ports 1 to
65535 are every port and get no port rule. A line with more than 1,000 ports,
or one that cannot be read, is left out and named in a note.
