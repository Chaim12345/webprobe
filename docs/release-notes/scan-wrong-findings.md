# Fewer wrong findings in a scan

A comparison with Burp, page by page, showed these (#2183):

- **Cross-site scripting (reflected)** is no longer reported when `javascript:` comes back in the middle of a link, where it does not run, or in the body of a redirect, which no browser shows.
- **Cross-site scripting** is now found when the page shows the value in another letter case, such as a name in capitals.
- **SQL injection** is no longer reported for an XPath error. *XPath injection* is reported there.
- **Out-of-band resource load (HTTP)** is checked with a second request when the content of the Collaborator server seems to be in the answer: a page that reverses its input is not reported.
- **Cookie scoped to parent domain** is no longer reported for a cookie with an empty `Domain`.

- Parameter pollution, link manipulation and form action hijacking are told
  apart by where the value ends up in the URL: its site or path, or its query.
  A value shown only in a header, a path or a script is no longer reported as
  parameter pollution, and a page that accepts only its own paths is now
  tested with such a path in front.
- Checks that build on a parameter's value read it decoded. An open redirect
  behind `next=https%3A%2F%2Fclient.example%2F` is found as well as one behind
  the unencoded address.
- File path manipulation is also tested on plain words such as `carlos`. It
  has high severity only when another file was read; without that it is
  reported as information.
- Of several start URLs that differ only in their parameter values, each one
  that gets a different kind of answer (another status or content type) is
  audited, and not only the first.
- **Active probe: value of parameter ... appears stored** names the parameter
  that stored the value, once. A page that showed what another page had stored
  was reported for a parameter of its own, and again for each later one.
- **Cross-site scripting (reflected)** behind a NUL byte says what happened: a
  page that answers the byte with an error printing the value was described as
  a file name check that stops at the byte.
- A **DOM-based** finding whose data comes from `window.name` or
  `document.referrer` names that source and who can set it. It said that the
  data came from the URL.
