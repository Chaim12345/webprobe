# Session fixation is found where the server issues every session itself

The check (WebProbe extra checks, `active.session-management`) planted a made-up
session cookie before a login. Many applications refuse a value they did not
issue, but keep the session they gave to a visitor when that visitor signs in.
That is now tested as well: a visitor's cookie must not open the page the login
leads to, must open it unchanged after the login, and another visitor's must
still not.

The session checks also use the scan's own account, the one it was given or
signed up for. Until now they sent the login form as it was crawled, with
made-up values, so the login never succeeded. A scan that was only given a
session cookie has no account and cannot test this.
