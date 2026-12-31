# Analyze target: cookies, assets, and where a parameter is taken

"Analyze target" (site map > Engagement tools) counted a cookie as a parameter. After signing in to a site every request has a session cookie, so every URL was "dynamic" and the list of static URLs was empty.

- A URL is dynamic when a request to it carried a parameter in its query string or body. Cookies are still listed under Parameters, with the type "cookie", and have their own line in the summary.
- Images, scripts, style sheets, fonts, sound and video without parameters are no longer listed as static URLs. The summary says how many there are.
- Select a URL to see its parameters, each with a value it was sent with, and one of its requests.
- Select a parameter to see the URLs that take it and the value each was sent.
- "Send to Repeater" opens the request shown.
- The saved report names the parameters of each dynamic URL. It has no values, since they may be passwords or tokens.
- The `target_analyze` tool gives the parameter names of each URL (at most 50), `unique_cookie_names` and `assets_not_listed`. Its `parameters` count no longer includes cookies.
