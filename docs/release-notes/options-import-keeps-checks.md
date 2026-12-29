# Project options: an import keeps the settings it does not name

A project options file with a TLS negotiation section replaced all of
WebProbe's TLS negotiation settings. A file that said nothing about "verify the
server's certificate" so switched the check off. Now only the settings that the
file names change.

An import that an extension or an API client starts can no longer switch the
certificate check off, or add a CA certificate, which would get other servers
past that check. It also cannot change where the Collaborator is polled,
or have it polled over unencrypted HTTP, because each poll carries the
session's secret. The event log says what was left out. You can still change
these in Settings, load them from a file yourself, or pass a `--config-file`.

A polling location that is not a host, or a host with a port, is ignored.
