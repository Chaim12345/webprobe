# A Burp settings file: what is not taken is named

When you load Burp project options or user options, WebProbe now names every
setting it does not take, one by one. Before, `user_options.misc` was passed over
without a word, other sections of the user options were named only as a whole,
and some project options were dropped: a renamed default resource pool, a
Collaborator server of your own, the list of file extensions a filter shows, and
what the cookie jar's rule says beside its tools.

The certificate mode and the TLS protocols of a proxy listener are not named yet;
that comes with their own settings (#2157).
