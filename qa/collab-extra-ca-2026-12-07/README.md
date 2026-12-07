# Private-CA Collaborator — `WEBPROBE_EXTRA_CA` live proof (#610 subset)

The interactsh client only ever used WebPKI roots, so a private server
presenting a certificate from an operator CA could not validate. This run
proves the new production path (`verified_service_config()` +
`WEBPROBE_EXTRA_CA`) end to end, with a negative control.

## Setup

- Local CA and leaf for `127.0.0.1`/`localhost` generated with openssl
  (`/tmp/wp610/`, not committed).
- Minimal TLS sink on `127.0.0.1:18443` (`tls_server.py`, not committed):
  logs every decrypted request line, answers `200 {}`. Client session
  `id`/`secret` values are redacted in `server-side/server-log.txt`.
- WebProbe built `--features mcp`, driven through rerun `egui_mcp`:
  Collaborator tab → Get started → gear → server
  `127.0.0.1:18443` → **Use server**.

## Positive run (with `WEBPROBE_EXTRA_CA=/path/ca.pem`)

- Sink log: `POST /register`, repeated `GET /poll`, and `POST /deregister`
  on exit — a full client session over TLS verified against the private CA.
- UI: gear panel shows the server and “Registering…” (`shots/01`).

## Negative control (same build, env var unset)

- Sink log: `TLSV1_ALERT_UNKNOWN_CA`; **no** HTTP request line from this run.
- UI: registration attempt in flight, never completing (`shots/02`) — the
  TLS layer rejects the private CA, as designed.

`CONN-ERROR` in the log is the pre-flight curl probe without `--cacert`
during sink setup, not part of either WebProbe run.

## What this does and does not close

This closes the code gap recorded on #610 (no production caller for the
extra-roots path). #610 stays open for its remaining done-when items: a
real private interactsh-server (or public OAST) on a reachable host, and a
scan reporting an out-of-band finding — neither is possible from the
sandbox used for this run (no egress to `oast.*`).

## Evidence index

- `shots/01-register-and-poll-with-extra-ca.png` — gear panel mid-registration.
- `shots/02-registering-without-extra-ca.png` — negative control attempt.
- `server-side/server-log.txt` — sink log (session values redacted).
