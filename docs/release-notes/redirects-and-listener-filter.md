# Redirects with only a host or a port, and a filter by listener

- A proxy listener can redirect to only a host or only a port. The part left out stays as the client asked. In the settings, type `host:port`, `host` or `:port`. Such redirects are taken over from a Burp options file, where they were left out before.
- The HTTP history can show only what came in on one proxy listener. The setting is read from and written to Burp options files.
- Advisory texts are shown without control characters.
