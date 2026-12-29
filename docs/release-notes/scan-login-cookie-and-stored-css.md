# Scanner: a session token in the login's cookie, and CSS injection next to stored XSS

**A JWT in a cookie that scripts can read.** "JWT credential insufficiently
protected" looked only at the response in front of it. A site sets its session
cookie once, at the login, so the issue was found only on a page that sets the
cookie again. The scan now looks for the response that set the cookie in the
site's traffic. It reports a cookie found this way once for the site, and shows
the response that set it.

**CSS injection (stored).** The scan stored its script injection payloads first.
On a page that lists stored values inside one `<style>` element, such a payload
ends the element, and the check for CSS injection then found its own value
outside of it. The checks that store plain words and addresses now run first.
