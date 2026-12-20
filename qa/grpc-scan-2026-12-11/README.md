# gRPC scanning end to end, 2026-12-11 (#1318)

## Target

`grpclab.go`: a gRPC lab target built from the Go standard library (HTTP/2 over TLS on
127.0.0.1:3443, self-signed). `POST /shop.Orders/Find` takes a message with two string
fields:
- **Field 1** is pasted into a query. An odd number of quotes fails with MySQL's syntax
  error, sent as a trailers-only gRPC error with a percent-encoded `grpc-message`.
- **Field 2** is handled safely.

## Run

Build it with `go mod init grpclab && go build`. The request is a hand-built frame:
`0a 05 "alice" 12 04 "note"`, uncompressed, sent as `HTTP/2` with
`Content-Type: application/grpc`.

```sh
webprobe-headless scan --request req.bin --https --speed fast                  # default
webprobe-headless scan --request req.bin --https --speed fast --extra-checks   # extra checks on
```

## Result

| run | gRPC probes sent | issues |
|---|---|---|
| default | none (Burp has no gRPC insertion points) | Strict transport security not enforced |
| `--extra-checks` | field 1 and field 2 | the same, plus **SQL injection, high, Firm**, on gRPC field `1` |

Field 2, the safe one, is not reported. The `''` confirmation (two quotes, no error) is
what raises the confidence to Firm.

## Not shown

- No real gRPC framework server (grpc-go, grpc-java). The lab speaks the same wire format
  with hand-written framing.
- Compressed messages (`grpc-encoding`) and grpc-web are skipped, not scanned.
- Only error-based SQL injection uses gRPC fields so far. Other injection classes still
  see only the URL and header insertion points.
