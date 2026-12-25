# GraphQL: numbers and list items are scanned

A scan of a GraphQL request now tests the numbers written into the query, and
the items of a list:

- `user(id: 5)`: the `5` is an insertion point. Before, a query with no quoted
  string in it had no insertion point inside the query at all, so an id written
  into the query was never tested.
- `find(tags: ["a", "b"], ids: [1, 2])`: each item is a point of the argument
  that holds the list. Of a long list the first five items are points, as for
  an array of a JSON body; the scan configuration's setting for all array
  elements lifts that for both.

A payload that is a number takes the number's place as it is. Any other
payload goes in as a quoted string, so that the server can still read the
query. An `ID` argument, and many scalars a server defines itself, take a
string; an `Int` argument answers with a type error, and the payload does not
reach the code behind it.

Quoted string arguments, batched requests, a GET `query` parameter and the
values of `variables` were points already and are unchanged.

**Not points:** enum values, booleans, `null`, variables and their default
values. A query sent as the whole body with `Content-Type: application/graphql`
still gets no point inside it.

A scan of a GraphQL API with numbers in its queries sends more requests than
before: one more insertion point for each number.
