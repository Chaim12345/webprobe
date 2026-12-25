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

The project keeps both settings and the path of a certificate file, never its
password: give the password again after the project is opened. Until then the
listener says in the table that its file is not open. A project that another
computer saved does not put these settings in force by itself; they are held
back with its other settings of that kind until you allow them.

Reading and writing them in a Burp settings file comes next.
