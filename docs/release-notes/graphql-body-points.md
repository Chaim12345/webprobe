# GraphQL: a query sent as the whole body is scanned inside

A request with `Content-Type: application/graphql` carries the query as its
whole body. A scan tested that body as one value only. Now the values inside
the query are insertion points, as they are for a query in a JSON body or in
a `query` parameter: quoted strings, numbers, and the first items of a list.

Such a body is no longer read as a form when a default value puts a `=` in
it.
