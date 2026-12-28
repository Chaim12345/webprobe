# Username enumeration: no longer reported for a login that answers every name alike

With the extra checks on, the scan compares how a login answers a name that exists and
one that cannot. It takes the name out of each answer first, because many pages repeat
it. For the name "user" that also changed "Invalid username or password", so such a
login was reported although both answers were the same.

The scan now takes every name it tries out of every answer. An answer that says there
were too many requests is no longer taken for a message about the name either.
