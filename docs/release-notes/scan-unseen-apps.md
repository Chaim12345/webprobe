# The scanner on applications it had not seen

- The operations of a found API definition whose server address is empty, as
  Connexion (Flask) writes it, are requested from the root of the site. They
  were looked for below the definition itself, where nothing is.
- SQL injection is found on SQLite by the database's own message, and where a
  single quote goes unnoticed: in a statement that has the value twice, and in
  one that puts it in double quotes.
- With WebProbe's extra checks on, an answer to one of the scan's own requests
  that shows a database error, a stack trace or a debugger is reported, once
  per page and kind. Before, only the site's ordinary pages were read for them.
- New kinds of error page: SQLite, PostgreSQL, SQL Server, MongoDB, JavaScript,
  .NET, Ruby, the debug pages of Django and Rails, and Werkzeug's interactive
  debugger. Stack traces are now rated low. Scripts and style sheets are no
  longer read for error messages.
- The directory listings of Express, Jetty and IIS are recognised.
- Pages that only content discovery finds have their forms submitted too. In a
  signed-in scan these are mostly the login and the sign-up page, which nothing
  links to; what would start another session is sent without the scan's own.
- Server-side JavaScript injection found by a delay is no longer lost when it
  is confirmed: the name the confirmation makes up could begin with a digit.
- The username enumeration check also tries the names admin, administrator,
  test and user, and compares with made-up names of the same length.
- Weak JWT secrets: some 80 words in their usual spellings and the names of the
  host are tried.
- "Broken access control" leaves out scripts, style sheets, images and pages
  that ask for a password.
