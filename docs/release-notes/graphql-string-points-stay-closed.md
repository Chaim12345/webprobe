# GraphQL: a check can no longer end a string argument by accident

Two scan checks build their whole value themselves and place it without the
escaping of the place it goes to: the quick first look at a point that occurs
in many requests, and the check for external service interaction. Inside a
GraphQL string argument, a `"` in such a value ended the string early. The
server then refused the whole query, and the check tested nothing there.

Both checks now write their value as GraphQL where the point is in a GraphQL
document. As a second guard, a value that is placed as it is between a
string's quotes has its quote, its line ends and a backslash at its very end
escaped, so that no check, old or new, can break the document this way. A
value that is escaped already is left as it is.

Nothing changes for points that are not in a GraphQL document.
