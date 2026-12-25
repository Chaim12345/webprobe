# Legacy TLS hosts

WebProbe speaks TLS 1.3 and 1.2 to destination servers. Old appliances,
embedded devices and legacy back ends often speak only TLS 1.0 or 1.1, or
offer only cipher suites that are no longer accepted. The scanner reports
such a server ("Deprecated TLS protocol version supported"); to send it
requests, list its host as a legacy TLS host.

## The build

The legacy connector is a vendored OpenSSL behind a cargo feature that is
off by default, because it adds a C build (perl and make) to the build:

```sh
cargo build --release --features legacy-tls
```

The feature builds that OpenSSL with the cipher suites its default build
leaves out: RC4 and 3DES (the `weak-crypto` feature of the `openssl-src`
crate, OpenSSL's `enable-weak-ssl-ciphers`), IDEA, SEED and Camellia. They
are switched on in `app/engine/Cargo.toml`; nothing else is needed on
Linux, Windows or macOS beyond what the feature needed before (perl, and
`make` or `nmake`). The settings page names the families the running build
has.

A build without the feature keeps the list with the project and refuses
requests to a listed host with an error that says why. It does not fall
back to the usual connector, which is known not to work for that host.

## Listing a host

- Desktop app: Settings > Network > TLS negotiation > Legacy TLS hosts, one
  host per line.
- `webprobe-headless proxy|scan` and the API: the `legacy_tls_hosts` list
  in the TLS negotiation settings (`project_options.ssl.negotiation`), from
  the project or from `--config-file`:

  ```json
  {"project_options": {"ssl": {"negotiation": {
    "legacy_tls_hosts": ["old-appliance.example", "*.plant.example"]
  }}}}
  ```

An entry is a host name (matched whole, case ignored) or `*.example.com`
(any host under it, not `example.com` itself). The list is saved with the
project; it is left out of the settings JSON while it is empty.

## What a legacy connection does

- Offers TLS 1.0, 1.1 and 1.2, with every cipher suite the vendored
  OpenSSL was built with, at OpenSSL security level 0: among them the RC4,
  3DES, IDEA, SEED and Camellia suites, suites with anonymous key
  exchange, and small keys and MD5 or SHA-1 signatures. RC4, IDEA and SEED
  come from OpenSSL's legacy provider, which the connector loads. The
  suites are offered strongest first; the server chooses.
- Does not offer what that OpenSSL (4.1) no longer has, whatever it is
  built with: SSL 3 and SSL 2, the export suites and the single-DES
  suites. See "What cannot be offered" below.
- Uses HTTP/1.1. There is no ALPN, so no HTTP/2.
- Does not check the server's certificate. With "Verify upstream server
  certificates" on, a request to a legacy host is refused.
- Applies to HTTP requests from the proxy, Repeater (send-in-parallel
  groups included), Intruder and the scanner.
- WebSockets to a legacy host use the legacy connector too: through the
  proxy, from WebSocket Repeater, from the agent tools and in the
  cross-site WebSocket hijacking check.

Hosts that are not listed are not affected: they use the usual connector
with its usual checks.

## What cannot be offered

Checked in the source of the vendored OpenSSL (`openssl-src`
400.1.0+4.1.0):

- **SSL 3 and SSL 2.** `Configure` lists `ssl3`, `ssl3-method` and `ssl2`
  among its deprecated options, which it accepts and ignores, and the
  library has no method for either protocol. The `ssl3` feature of
  `openssl-src` therefore changes nothing.
- **Export suites (40- and 56-bit) and single-DES suites.** They are not
  in the library's table of suites (`ssl/s3_lib.c`); they left OpenSSL
  with 1.1.0.

No build option brings these back. A server that speaks only these needs
another TLS library, which WebProbe does not have. A handshake with a
listed host that fails for want of a common protocol or suite says so.

## What was agreed

The Inspector's Request attributes show the protocol and cipher suite of an
HTTPS message's server, for example "TLS 1.0, AES256-SHA". The TLS column
of the Proxy's HTTP history shows the protocol ("TLS 1.0") in place of the
tick, and the suite in the cell's tooltip; the TLS column of the intercept
table shows the protocol. It is what the last connection to that server in
this session agreed on, for legacy and other hosts alike. It is looked up
by server and not saved with the message, so every row of a server shows
the same, and a project opened again shows the tick until a new connection
is made. A suite has the name its library gives it: OpenSSL's for a legacy
host (`RC4-SHA`), the standard one otherwise
(`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`).

## When a handshake fails

A failed handshake with a listed host that looks like a server with
nothing in common with the legacy connector either ends its error with what
that connector cannot offer.

A failed handshake that looks like a server too old for the usual
connector (a protocol-version or handshake-failure alert) ends its error
with a pointer to this setting, or, in a build without the feature, with a
note that the build cannot speak those protocols.
