# Client TLS certificates

Settings > Network > Connections has a "Client TLS certificates" list: the certificate WebProbe presents when a destination host asks for one (mutual TLS). Each entry is a host (`api.example.com` or `*.example.com`), a PEM certificate file and a PEM key file; the first matching entry is used. The entries, including the private key, are saved in the project file.

Headless: `--client-cert HOST=CERT.pem[,KEY.pem]` for `proxy` and `scan` (repeatable), a Burp `--config-file` with `project_options.ssl.client_certificates` (one entry per `destination_hosts` entry, `certificate_file` and an optional `private_key_file`), or open a project that has them with `--project`. When more than one source names the same host, the first match wins: `--client-cert`, then `--config-file`, then the project.

Files: PEM only. The certificate file may hold a chain (leaf first). The key may be PKCS#8, RSA ("BEGIN RSA PRIVATE KEY") or EC, and may be in the certificate file. Convert PKCS#12 with `openssl pkcs12 -in file.p12 -out file.pem -nodes`.

Fixed: a connection that presented a client certificate checked the server against the public CA list, so every host behind a private CA failed with "UnknownIssuer". The server is now accepted on the same terms as any other upstream connection.
