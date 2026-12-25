# A scan reads the API definitions it finds

A crawl now looks for an OpenAPI or Swagger definition in the usual places of
each site, and reads any other it comes across, Swagger UI's own script
included. Each operation is requested with the method, parameters and body the
definition gives, and is then audited like any other page. Before, a definition
was only reported, so endpoints no page links to were not tested.

- PUT, PATCH and DELETE operations are not sent by default, since they can
  change or delete data. The task's log names them. **Send PUT, PATCH and DELETE
  requests** in the scan configuration, `webprobe-headless scan
  --write-methods`, or `settings_set` with `write_methods` turns them on.
- The check for "HTTP PUT method is enabled", which uploads a file, now needs
  the same setting. It used to run in every scan.
- Operations on another host are left out unless the Target scope has it.
- The crawl setting **Parse API definitions** turns this off. It is read from
  and written to Burp scan configurations.
- **Chunked and compressed answers.** Scans and crawls now read them decoded, as
  the proxy's history shows them. The chunk sizes used to stay in the body, so a
  definition sent in chunks was not recognised, and a check could miss a value
  that two chunks shared.
