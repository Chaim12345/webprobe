# The certificate and TLS protocols of a listener in the running app (#2157)

Taken on 2026-12-25 on Linux with Xvfb, debug build, with a home folder made
for the look. `fixed-host-tls13.png`: the listener on port 6566 set to a
certificate for the one host name `fixed.test` and to TLS 1.3 only.

Checked from outside with `openssl s_client -proxy 127.0.0.1:6566 -connect
asked.test:443`:

| Client | Result |
|---|---|
| `-tls1_2` | refused: alert "protocol version" |
| `-tls1_3` | TLSv1.3, certificate `CN = fixed.test` although `asked.test` was asked for |
