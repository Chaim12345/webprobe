# TLS without a server name

WebProbe can now leave the server name (SNI) out of the TLS handshake. This
shows which site and certificate a server answers with by default, and it
reaches servers that refuse a name they do not know.

- **Settings > Network > TLS > Do not send the server name (SNI)** switches it
  off for all tools. The switch is read from and saved to a user options file.
- **For one Repeater tab**, tick "Override SNI" in the target dialog and leave
  the name empty.

A name given for a tab is sent even when the setting is on. The certificate
check, when it is on, still compares with the host that was asked for.
