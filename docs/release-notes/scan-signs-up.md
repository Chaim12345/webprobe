## The scan signs up and signs in by itself

With no login and no session cookies given, a scan now looks for a site's sign-up form, makes an account with a made-up name and an `example.com` address, and crawls and audits signed in with it (#2219). The pages shown before the sign-up are audited too.

- **The account stays on the site.** The event log names it; delete it after testing.
- It is on by default, also for saved projects. Turn it off with "Sign up for an account when no login is given", `--no-self-register`, or Burp's `crawler.login_functions.attempt_to_self_register_a_user` in a configuration file.
- It is skipped when a session handling rule of the Scanner applies to the host, or the project's cookie jar is used by the Scanner and already holds cookies for it.
- A sign-up form that only scripts build is filled and sent in the crawl's browser. After such a sign-up the scan cannot log in again if the session ends.
- An account that needs a captcha or a confirmation e-mail is not made.

Also fixed: the answer to a request sent without the scan's session no longer replaces the session's cookies.
