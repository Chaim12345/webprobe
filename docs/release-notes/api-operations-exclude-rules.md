# Operations of an API definition obey the exclude rules

A scan that was given an API definition (`scan --api-definition`, the API scan
of the desktop app, and the agent's) sent and audited every operation in it,
also those that an exclude rule of the target scope named. Pages are excluded
because a request to them does harm: they sign the user out, or reset the
database. Such an operation is now left out, and the scan says so.

Collections, the crawl, and definitions that a crawl finds by itself already
obeyed the rules.
