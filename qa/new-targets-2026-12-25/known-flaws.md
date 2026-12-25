# Known flaws, written before the first scan (#2164)

Taken from each app's own documentation and source on 2026-12-25, before
WebProbe sent it a request. **Expected** says whether an automatic scan can be
expected to see the flaw: *yes*, *partly* (only signed in, only with a
description of the API, or only a sign of it) or *no* (it needs a human to
know what the data mean). Changes after the first scan are listed at the end.

## Juice Shop 20.5.0

From `data/static/challenges.yml` (118 challenges) and the routes. Left out:
challenges that are puzzles, business rules, another person's password, the
blockchain and the chatbot, and those about a package that is not visible from
outside. This version was also scanned on 2026-12-19 (`qa/juice-2026-12-19`).

| Id | Flaw | Where | Parameter | Expected |
|---|---|---|---|---|
| J1 | SQL injection | `GET /rest/products/search` | `q` | yes |
| J2 | SQL injection, login bypass | `POST /rest/user/login` | `email` | yes |
| J3 | NoSQL injection (`$where`) | `GET /rest/products/:id/reviews` | `id` | partly |
| J4 | NoSQL injection (`$where`) | `GET /rest/track-order/:id` | `id` | partly |
| J5 | NoSQL operator injection | `PATCH /rest/products/reviews` | `id` | partly, signed in |
| J6 | DOM XSS | `/#/search` | `q` in the fragment | yes, with the browser |
| J7 | Reflected XSS | `/#/track-result` | `id` in the fragment | partly |
| J8 | Stored XSS, API only | `PUT /api/Products/:id`, shown in the search | `description` | partly |
| J9 | Stored XSS through a header | `GET /rest/saveLoginIp` | `True-Client-IP` | no |
| J10 | Open redirection, bypass of the list | `GET /redirect` | `to` | yes |
| J11 | Directory listing | `/ftp`, `/encryptionkeys`, `/support/logs` | | yes |
| J12 | Backup and confidential files | `/ftp/*.bak`, `/ftp/acquisitions.md` | | partly |
| J13 | Null byte passes the file type check | `/ftp/<file>%2500.md` | path | partly |
| J14 | Metrics open to everyone | `/metrics` | | yes |
| J15 | Error pages with a stack trace | for example `/rest/qwertz` | | yes |
| J16 | SSRF | `POST /profile/image/url` | `imageUrl` | partly, signed in |
| J17 | Template injection, code execution | `POST /profile` | `username` | partly, signed in |
| J18 | XXE | `POST /file-upload` | the XML file | partly |
| J19 | Local file read through the layout | `POST /dataerasure` | `layout` | no |
| J20 | JWT with `alg: none`, or signed with the public key | any request with a token | `Authorization` | partly, signed in |
| J21 | Another user's basket | `GET /rest/basket/:id` | `id` | partly, signed in |
| J22 | Products changed without a login | `PUT /api/Products/:id` | | no |
| J23 | Password change by GET, old password not needed | `GET /rest/user/change-password` | | partly, signed in |
| J24 | Any origin trusted (CORS) | every response | | yes |
| J25 | JSONP gives user data away | `GET /rest/user/whoami` | `callback` | partly |
| J26 | JavaScript libraries with known flaws | the start page | | yes |
| J27 | Credentials and a key in the script | `main.js` | | yes |
| J28 | CSRF | `POST /profile` | | partly, signed in |
| J29 | Rate limit passed with a header | `POST /rest/user/reset-password` | `X-Forwarded-For` | partly |

## VAmPI (commit 9d79f9d)

From the README's list and `api_views/`, `models/`, `app.py`. The app has no
page with a link: `/` answers JSON.

| Id | Flaw | Where | Parameter | Expected |
|---|---|---|---|---|
| V1 | SQL injection | `GET /users/v1/{username}` | `username` in the path | yes, once the path is known |
| V2 | Any user's password changed | `PUT /users/v1/{username}/password` | `username` | partly, signed in |
| V3 | Another user's book and secret | `GET /books/v1/{book_title}` | `book_title` | partly, signed in |
| V4 | Mass assignment of `admin` | `POST /users/v1/register` | `admin` | partly |
| V5 | All passwords shown | `GET /users/v1/_debug` | | yes, once the path is known |
| V6 | User names told apart at login | `POST /users/v1/login` | `username` | yes, with the description |
| V7 | Slow regular expression | `PUT /users/v1/{username}/email` | `email` | partly, signed in |
| V8 | No rate limit | `POST /users/v1/login` | | partly |
| V9 | JWT signed with a weak key (`random`) | any request with a token | `Authorization` | yes, signed in |
| V10 | User list with addresses open to everyone | `GET /users/v1` | | partly |
| V11 | The database can be reset by anyone | `GET /createdb` | | no |
| V12 | Flask's debugger is on: `debug=True` in `app.py` | error pages, `/console` | | yes |

V10 to V12 are from the source, not from the README.

## NodeGoat 1.3.0 (commit c5cb68a)

From the tutorial pages, the handlers in `app/routes` and `app/data`, and the
settings left out in `server.js`. All but the login, the sign-up and the
tutorial need a login.

| Id | Flaw | Where | Parameter | Expected |
|---|---|---|---|---|
| N1 | Server-side JavaScript injection (`eval`) | `POST /contributions` | `preTax`, `afterTax`, `roth` | yes, signed in |
| N2 | NoSQL injection (`$where`) | `GET /allocations/:userId` | `threshold` | yes, signed in |
| N3 | NoSQL operator injection at login | `POST /login` (a JSON body) | `userName`, `password` | partly |
| N4 | Reflected XSS, no login needed | `POST /login` | `userName` | yes |
| N5 | Reflected XSS, no login needed | `POST /signup` | `userName`, `email` | yes |
| N6 | Reflected and stored XSS | `POST /profile`, shown on every page | `firstName`, `lastName` and the others | yes, signed in |
| N7 | Stored XSS through Markdown | `POST /memos` | `memo` | partly, signed in |
| N8 | Another user's allocations | `GET /allocations/:userId` | `userId` | partly, signed in |
| N9 | Admin function open to every user | `GET` and `POST /benefits` | | no |
| N10 | CSRF on every form | `/profile`, `/contributions`, `/memos`, `/benefits` | | yes, signed in |
| N11 | Open redirection | `GET /learn` | `url` | yes, signed in |
| N12 | SSRF | `GET /research` | `url` | partly, signed in |
| N13 | Slow regular expression | `POST /profile` | `bankRouting` | partly, signed in |
| N14 | User names told apart at login | `POST /login` | `userName` | yes |
| N15 | Session not renewed at login | `POST /login` | cookie `connect.sid` | partly |
| N16 | Session secret in the source, a weak one | cookie `connect.sid` | | no |
| N17 | No frame protection, no CSP, `X-Powered-By` | every page | | yes |
| N18 | jQuery 1.10.2 and Bootstrap 3.0.0 | the pages | | yes |
| N19 | Error pages with details | for example `/allocations/x` | | yes, signed in |
| N20 | Personal data in clear text (SSN, bank account) | `GET /profile` | | partly, signed in |
| N21 | Passwords stored and compared in clear text | the database | | no |
| N22 | Password in clear text over HTTP | `/login`, `/signup` | | yes |

## Changes after the first scan

None.
