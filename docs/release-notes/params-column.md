# Requests with a JSON, XML or multipart body count as parameterized

The **Params** column of HTTP history and the site map had no tick for them, and
**Show only parameterized requests** hid them, so the requests of most APIs were
missing under that filter. Logger's **Capture only parameterized requests** left
them out too.

A cookie alone no longer counts as a parameter. In a signed-in session every
request has one, so the filter hid nothing.
