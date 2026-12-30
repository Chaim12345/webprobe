# Code behind a password label is no secret

"Secret in script" no longer reports code such as `"Password:"),show("…` or a
query that is put together, `"password="+encode(p)`. Swagger UI's own script
was reported for it.
