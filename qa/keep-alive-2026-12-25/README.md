# Keep-alive for scan requests: the test server (#2162, point 3)

`lab.py` is a small vulnerable app on 127.0.0.1 behind a relay that adds a
round trip. `run.sh` starts it, scans it and prints the time and connections.

For TLS, first make a throwaway certificate in this folder (do not commit it):

    openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 30 \
      -subj /CN=localhost -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

    BIN=.../webprobe-headless ./run.sh NAME PORT MODE RTT_MS TLS [--keep-alive] -- [scan options]

Modes: `normal`, `single` (one connection at a time), `four` (four at a time),
`short` (closes a kept connection after 15 ms idle).
