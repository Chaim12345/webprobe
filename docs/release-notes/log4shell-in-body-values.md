# Log4Shell is looked for in the values of the request body

The *Log4Shell remote code execution* check (`active.log4shell`) put its lookup
expression in four request headers and in the values of the query string. A
value sent in the body of a request was not tested, although applications log
those values too.

The scan now also sends the request once more with the expression in every
value of the body: form fields, JSON values, multipart parts that are not files
and the text of XML elements. The headers and the query of that request stay as
they were, and the request with the header payloads keeps its body. An issue is
reported, as before, only when the server looks the name up at the Collaborator
server, and it names the request body as the place.

A scan sends one more request for every audited request that has values in its
body, and uses one more Collaborator payload for it. Requests without such a
body get no extra request. The check still needs a Collaborator server and
"WebProbe extra checks" on.
