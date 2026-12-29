# A Burp settings file: what is not taken is named

When you load Burp project options or user options, WebProbe now names every
setting it does not take, one by one. Before, `user_options.misc` was passed over
without a word, other sections of the user options were named only as a whole,
and some project options were dropped: a renamed default resource pool, a
Collaborator server of your own, the list of file extensions a filter shows, and
what the cookie jar's rule says beside its tools.


**Inside session rules and macros** the same holds now: a word WebProbe does not
know, such as another kind of match, is named and no longer taken for one it
knows, and so is a macro step whose URL is on another server than its Host
header. WebProbe sends the step to the server in the Host header.

**The message after loading** shows the first five notes, those about settings
that were read before those WebProbe does not have. The event log has them all.
