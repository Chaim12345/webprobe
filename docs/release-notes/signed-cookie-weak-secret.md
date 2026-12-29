# Cookies signed with a well-known secret

Express applications sign their session cookie (`s:VALUE.SIGNATURE`). With the
WebProbe extra checks on, the secrets that are tried on JSON web tokens, and the
ones from the Express documentation and tutorials such as `keyboard cat`, are now
tried on such cookies as well: *Cookie signed with a weak secret*
(`passive.signed-cookie-weak-secret`), High. The check sends nothing. It tries
three values of each cookie name on a host, since all are signed with the same
secret.
