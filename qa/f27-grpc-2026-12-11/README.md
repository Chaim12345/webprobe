# F-27 slice 1: a real gRPC client through WebProbe (2026-12-11)

Part of #1318. This checks that a real gRPC client (grpcio 1.84, Python) can make a unary call through WebProbe's proxy listener, and that it gets the call status that travels in the response trailers.

## Run

```sh
cd app
cargo test -p webprobe-engine --lib grpc_client_interop_through_the_proxy -- --ignored --nocapture
```

The test needs `python3` with `grpcio`, and runs entirely on 127.0.0.1:
- an h2 origin in the test: TLS with ALPN h2, answering one message plus the trailers `grpc-status: 0` and `grpc-message: ok`;
- WebProbe's proxy listener (`handle_conn`), which intercepts the TLS with its own CA;
- `grpc_client.py`, which connects through the proxy with `grpc.http_proxy` and trusts WebProbe's CA.

## Result

See `result.txt`.
