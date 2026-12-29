# Target scope: an include and an exclude list, with Paste URL and Load

The Scope page showed one list with a small "include" or "exclude" switch on
every row. It now has Burp's two lists, "Include in scope" and "Exclude from
scope". Each has Add, Paste URL and Load, so a scope list from an engagement
goes in at once: one URL or host per line. The advanced scope control had
these already.

A host that is pasted, loaded or typed without a protocol, such as
`10.0.0.5`, is that host and no other: not `10.0.0.50`, and not a page of
another site that has the address in its query. Rules of saved projects stay
as they were.
