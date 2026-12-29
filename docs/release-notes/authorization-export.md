# Authorization: export the matrix as CSV or HTML

Target > Authorization > **Export** saves the rows the table lists, so the verdict
filter counts. There is one row for each request and, for each identity and for
"No credential", the verdict, status, length and note. The HTML file is one page
with the colours of the table.

Messages are not in it, and neither are the values in a URL whose names say that they
are secrets (`token`, `sid`, `api_key`, `password` and the like).

- `webprobe-headless authz --export FILE.csv` (or `.html`, repeatable) writes the
  whole matrix of the project. Without `--items`, `--scope` or `--collection` it
  sends nothing and only writes the file.
- The agent tool `authz_results` returns it with `export`: `csv` or `html`.
