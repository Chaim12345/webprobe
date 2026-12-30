# Compare site maps misses less

For finding what one session may see and another may not:

- **No answer is shown.** An item the second session got no answer for was
  counted as unmodified, and hidden with "Hide unmodified items". It now says
  "No response".
- **A refused file is a difference.** A PDF or image for one session and "403"
  for the other was "Not compared". The status and the headers of such responses
  are now compared, only their content is not.
- **Like is compared with like.** Of several requests to one page, `?id=2` is
  compared with `?id=2` of the other map, not with whichever came first.
- **JSON and multipart bodies match by their parameters**, as forms do. Any JSON
  request to an address matched any other.
- **Request headers** can be matched without those of the session. Cookies and
  the like are left out from the start.
- **Requesting the site map again** sends five requests at once and tries again
  when there is no answer. Both can be changed. After Stop, items not requested
  yet are left out and no longer shown as deleted.
