# Another user's page is found by its number

*Insecure direct object reference* (`active.idor`, a WebProbe extra check) read
JSON answers only. It now reads HTML pages too: when `/allocations/2` is the
user's own page and `/allocations/3` shows somebody else's to the same session,
that is reported.

Many pages have neighbours that everybody may see, so the test asks for a lot.
The site may link to the user's own number only. The name that changes on the
page has to be the user's own, known from another page such as the profile. And
neither a made-up number nor a request without the session may give the page.
A page without the user's name on it is not reported.
