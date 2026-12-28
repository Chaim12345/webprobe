# Fewer false cleartext reports, more directory listings found

*Unencrypted communications* is no longer reported when a plain HTTP request is
only redirected to HTTPS, by the status and `Location` header or by a refresh tag
in the page. That is how a site should answer. A page served over plain HTTP is
reported as before.

*Directory listing* is now also reported for an Apache index that has a title of
its own, and for the output of the Windows `dir` command.
