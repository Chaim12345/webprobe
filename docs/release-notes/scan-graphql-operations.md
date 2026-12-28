# A scan audits the operations of a GraphQL API

A crawl now looks for a GraphQL API in the usual places of the start origin,
and at every address the site's own pages send GraphQL to. It asks the API for
its schema and requests each query and mutation once, with example values. Each
is then audited like any other page. Before, such an API was reported and only
the operations the site's own pages sent were audited, one for each address.

- Operations whose names say that they delete or change data
  (`deleteUser`, `updateProfile`) are left out and named in the log. **Send PUT,
  PATCH and DELETE requests** (`scan --write-methods`) includes them.
  Subscriptions are never sent.
- An API that keeps its schema to itself is still audited, with the query
  `{__typename}`.
- An operation that takes no values gets the passive checks only when another
  operation of the same API is attacked.
- The crawl setting **Parse API definitions** turns this off.
