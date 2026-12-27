# Scanner: findings added and false ones removed

- **Login operator injection.** A login form with one password field is also
  sent as a JSON object, to find servers that take query operators from a JSON
  body. This needs "WebProbe extra checks".
- **Redirects and form targets.** Link manipulation and form action hijacking
  are also found where the application accepts an address only if the original
  one is in it, or starts it.
- **Fewer false SQL injections.** An error saying a table is missing, or exists
  already, no longer counts: it means the database is being rebuilt, not that
  the quote changed the statement.
