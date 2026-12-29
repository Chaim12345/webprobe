# Known flaws of VAmPI and NodeGoat

Written on 2026-12-25 from the documentation and the source of the apps, before
WebProbe had scanned either of them, and not changed since. "Expected" says
whether a scanner can be expected to see the flaw.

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
