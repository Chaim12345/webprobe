# Client TLS certificates

Settings > Network > Connections has a "Client TLS certificates" list: the certificate WebProbe presents when a destination host asks for one (mutual TLS). Each entry is a host (`api.example.com` or `*.example.com`), a PEM certificate file and a PEM key file; the first matching entry is used. A saved project keeps the certificate and the paths of the files it was read from, not the private key (issue #571). A certificate file that also holds the key (one combined PEM) is saved without its private key block; only its path is saved, and the key is read from that file when the project opens. The key is read from its file again when the project opens; if that file moved, the entry opens without a key and a warning names the host. A certificate from a `.p12` or `.pfx` archive needs to be added again, because its password is never saved.

Headless: `--client-cert HOST=CERT.pem[,KEY.pem]` or `HOST=FILE.p12[,PASSWORD]` for `proxy` and `scan` (repeatable), a Burp `--config-file` with `project_options.ssl.client_certificates` (one entry per `destination_hosts` entry, `certificate_file`, an optional `private_key_file`, and `password` for a `.p12` or `.pfx`), or open a project that has them with `--project`. When more than one source names the same host, the first match wins: `--client-cert`, then `--config-file`, then the project.

Files: a PEM certificate (a chain is sent whole, leaf first) and a PKCS#8, RSA ("BEGIN RSA PRIVATE KEY") or EC private key, which may be in the certificate file. A `.p12` or `.pfx` file needs its password, which may be blank.

Storing keys in the project: the "Store private keys in the project file" checkbox embeds the keys as cleartext PEM, as a Burp project does. It is off by default and warns on every save while it is on. Project files are shared and attached to reports, so anyone who has the file has the keys.

Older projects: a project saved before this change holds cleartext keys. It opens and works, with a one-time warning; the next save leaves the keys out unless the checkbox is on. An entry with no key file path loses its key on that save, so add it again from its files first. Not planned in this change: an OS keychain reference instead of a path.

Fixed: a connection that presented a client certificate checked the server against the public CA list, so every host behind a private CA failed with "UnknownIssuer". The server is now accepted on the same terms as any other upstream connection.

Duplicates: when a project is opened, a saved entry with the same host and the same certificate as a `--config-file` rule counts as that rule, even if its key differs; the config-file one stays in front and the saved one is dropped. The note says whether the two keys are one key pair (their public halves are compared), differ, or could not be compared, and says so when the saved entry has no working key.
