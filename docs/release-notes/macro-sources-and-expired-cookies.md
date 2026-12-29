# Macros find more values, and expired cookies are not sent again

- A macro finds the value of a parameter in the address a response redirects to, in the action of a form and in a link. It looks there only when the response has no cookie, input field or JSON member of that name, so macros that worked find what they found before.
- The fields of a multipart form can be derived and preset, also in macros from a Burp options file. Files are left as they are.
- A cookie the server has deleted, or that expired more than a day ago, is taken out of requests that get the cookie jar's cookies. The request kept the old value before.
