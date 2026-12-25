# More of Burp's session rules

**New actions** (Sessions, under the rules):

| Action | What it does |
| --- | --- |
| update header | changes the header where the request has it; "set header" also adds it |
| update parameter or cookie | changes the parameter or cookie of that name where the request has one |
| update or add URL parameter, body parameter, cookie | the same, and adds it there when the request has none |
| match and replace | replaces text, or what an expression matches, in the request line, the headers and the body |

A body parameter is added to a form or to a request without a body. A JSON,
multipart or chunked body is left as it is, and the session tracer says so. A
field of a multipart body is not looked for: the parameter counts as missing.
"Match and replace" tells upper from lower case and, as in Burp, does not use
the rule's parameter scope. A header line it leaves empty is removed.

**Two more tools.** Rules and the cookie jar can serve **Extensions**: the
requests an extension sends itself. The jar can also put its cookies in
requests of the **Proxy**. Both are off until you switch them on. With them on
for the Proxy, a cookie of your browser is replaced by the jar's of that name.

**Burp's settings files.** All of these are read from a Burp file and written
back as Burp has them. Before, "match and replace" and the Extensions tool were
left out, and "add if not present" was not followed.

**Changed: in a scan, no rule overwrites what the scan put in a request, or puts
back a header it left out.** This
held for cookies and most parameters. It now also holds for "set header", and
for a parameter that is both in the URL and in the body. A cookie that the jar
has refreshed can now be set by a rule in a scan too.
