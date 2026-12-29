# GraphQL operations: follow a cycle, and names worth a look

Engagement tools > GraphQL operations has two more things for a loaded schema.

**A query that follows a cycle.** "Type cycles" listed the cycles among the
schema's types (`User.posts > Post.author > User`). Now you can pick one, say
how many times round, and choose "Build in Repeater". The query starts at the
field of the Query type that reaches the cycle soonest, gives each argument
that must be given a variable with a placeholder value, and ends in
`__typename`. Its answer grows with every round, which shows whether the
server limits depth. It is built, not sent: sending it is yours to do, and a
server without a limit can be slowed down by a deep one. Five rounds unless
you ask for more; 400 levels of nesting at most.

**Names worth a look.** The types, fields and arguments whose names point at
credentials, tokens and keys, roles and access, personal data, files and
paths, addresses the server may call, debug switches and internals, or
deletes and resets, each kind with its places (`Mutation.resetPassword(token)`).
A name is read word by word, so `key` is not found in `monkey`. Nothing is
sent for it, and a name proves nothing about what is behind it.

For agents and scripts: `graphql_operations` returns `points_of_interest`, and
`graphql_build_request` takes `cycle` (`docs/HEADLESS-API.md`).
