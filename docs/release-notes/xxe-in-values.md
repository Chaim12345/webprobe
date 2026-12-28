# XXE is looked for in values that are XML documents

*XML external entity injection* was tested only when the whole request body was
XML. Applications also take documents inside other requests: in a form field, in
a JSON string, as an uploaded file or SVG image, or in Base64 as SAML sign-in
messages are.

The scan now tests each value that begins with `<` and ends with `>`, also
after Base64 decoding. It tries to read a file, and when nothing comes back and
a Collaborator server is configured, it makes the parser look a name up. Other
values get no extra requests. The check is `active.xxe-in-value`.

*XML entity expansion* had the same limit and is now tested in the same values,
with a harmless amount of expansion: `active.xml-entity-expansion-in-value`.
