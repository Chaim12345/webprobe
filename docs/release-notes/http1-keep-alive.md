# HTTP/1 keep-alive

Scans on Linux reuse connections by default, whatever this setting says; see "Connection reuse" in `docs/HEADLESS-API.md`. "Reuse connections" in the scan configuration, `scan --no-connection-reuse` or `reuse_connections` in `settings_set` changes that.

"Use keep-alive for HTTP/1 if the server supports it" lets Repeater, Intruder and the scanner reuse a connection for the next request to the same host. It is off by default, as in Burp's project defaults. Turn it on in Settings (under HTTP/1, beside HTTP/2), in the project file, or with `http.http1.enable_keep_alive` in a `--config-file`.

With it off, every HTTP/1 request opens a new connection; on an HTTPS target that is a TLS handshake per request.

Up to 16 idle connections are kept per host and closed after 30 seconds without use. A connection is reused only for the same host and port over the same route (direct, or the same upstream proxy) and, for TLS, under the same client-certificate and trust settings. A request of a scan that gets no byte of an answer on a reused connection is sent once more on a new one, so in rare cases the server gets it twice. No other tool sends a request again by itself.

On Linux a reused connection asks for immediate acknowledgements, which avoids a 40 ms wait per response with servers that write the response head and body separately. macOS and Windows have no such option, so a keep-alive scan of such a server can be slow there.
