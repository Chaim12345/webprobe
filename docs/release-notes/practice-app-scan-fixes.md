# Four more kinds of flaw, and fewer mistakes on a target that changes

Scans of two practice applications, VAmPI and OWASP NodeGoat, showed what the
scanner missed. All of this is part of the WebProbe extra checks
(`--extra-checks`), since Burp has no counterpart.

**New**

- *Regular expression denial of service* (`active.regular-expression-dos`): a
  value is checked with a regular expression that takes exponential time. The
  test starts with 16 characters and grows in small steps, so it keeps the
  target busy for seconds at most. A finding needs the time to grow with the
  length, several times over. It runs before the other checks on a value, and
  when it finds something they are left out there: an ordinary payload with a
  long word in it would hang the application.
- *Cross-site scripting* through Markdown (`active.markdown-link-xss` and
  `active.markdown-link-xss-stored`): a value turned into HTML by a Markdown
  converter that lets a `javascript:` link through.
- *Broken access control*, mass assignment where an object is created
  (`active.mass-assignment`): a sign-up that takes a field such as `admin` from
  the request. A recorded page has to show the field. Two objects are created,
  with and without it, and **stay on the target**; the issue names them.
- *Insecure direct object reference* for objects that go by a name
  (`active.idor`): a list names the objects of several users, and the session
  gets those of two of them with a field such as `secret`.

**Corrected**

- *Username enumeration* is found also when another request changes the
  accounts while the login is tested.
- *Authentication attempts not rate limited* is no longer reported for a
  sign-up form.
- *Server-side parameter pollution* in structured data, and *SQL injection*
  from a general error, are asked for more often before they are reported: an
  application that failed now and then could look like either.
