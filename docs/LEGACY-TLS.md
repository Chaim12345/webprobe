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
  OpenSSL was built with, at OpenSSL security level 0. SSL 3 and suites
  that library is built without (RC4 and 3DES in its default build) are
  not offered.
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

## What was agreed

The Inspector's Request attributes show the protocol and cipher suite of an
HTTPS message's server, for example "TLS 1.0, AES256-SHA". It is what the
last connection to that server in this session agreed on, for legacy and
other hosts alike; it is not saved with the message, so a project opened
again shows it only after a new connection.

## When a handshake fails

A failed handshake that looks like a server too old for the usual
connector (a protocol-version or handshake-failure alert) ends its error
with a pointer to this setting, or, in a build without the feature, with a
note that the build cannot speak those protocols.
