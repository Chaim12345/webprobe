# Compare site maps: safer re-requests, and comparing only what you name

- When site map 1 is requested again in another session, requests that may
  change something (POST, PUT, DELETE and others) are left out unless you tick
  "Also send requests that may change something". They are listed as "Not
  requested", so they are not mistaken for checked.
- With "Response headers" off, the headers you name are still compared.
  `Location` is there by default: it tells a redirect to the page from a
  redirect to the login. The same goes for form fields.
- Requests match although one of them has the fields that ASP.NET adds to a form
  (`__VIEWSTATE`, `__EVENTTARGET` and others). `Referer` and `User-Agent` no
  longer part two requests when headers are matched, and a different `Via` is no
  difference between two responses.
