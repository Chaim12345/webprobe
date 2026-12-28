# A supplied session that ends is noticed

A scan started with a session cookie, or with a token from a session handling rule, cannot sign in again. When that session ended, the scan went on against sign-in pages and looked complete. The scanner now finds a page that answers differently with and without the session and asks for it again after each audited item. When it answers twice as it does without a session, the event log says that the session has ended and that the scan is incomplete. Pages that now refuse the scan get passive checks only; public pages are audited as before. If you renew the token in its rule, the audit of the remaining pages goes on.

If no page tried answers differently without the session cookie you gave, the event log says so, as the cookie may not be valid.

The check follows the scan setting "maintain session" and is left out of the fastest crawl strategy. A scan that has a login signs in again, as before.

A session handling rule used to write a line to the event log for every request it changed, which pushed every other message of a scan off the log. The same line is now written at most once a minute.
