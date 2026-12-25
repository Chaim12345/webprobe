# Proxy listeners: certificate and TLS protocols

Settings > Proxy > Proxy listeners: select a listener, then choose below the
table which certificate it shows a client that starts TLS, and which TLS
protocols it offers.

- **Certificate:** one for each host, signed by WebProbe's CA (as before);
  self-signed; one for a host name you give, signed by WebProbe's CA; or the
  certificate and key of a PKCS#12 file (`.p12`, `.pfx`).
- **The password of the file** is used once to open it and is not kept. A
  listener whose file is not open answers CONNECT with an error. It never
  shows another certificate in the place of yours.
- **TLS protocols:** TLS 1.2, TLS 1.3 or both. A listener cannot offer
  anything older.

For now both settings last until WebProbe closes. Saving them with the
project, and reading and writing them in a Burp settings file, come next.
