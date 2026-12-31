# CSRF PoC options

**Engagement tools > Generate CSRF PoC** now lets you choose how the page
sends the request. It also says what the page cannot send.

**The technique.** A list picks one of five ways to send the request:

- **automatic** is the default. It uses the form that sends the body exactly,
  and the script where no form can.
- **url-encoded form**, **multipart form** and **plain-text form** are the
  three forms a browser can post.
- **script** is a `fetch` with credentials `include` that sends
  the bytes of the body as they are, so a JSON or a binary body arrives
  unchanged. GET, HEAD and POST need no pre-flight: the three types a form has
  are kept, and any other is sent as `text/plain`. Another method, such as PUT,
  is sent with its own type and needs a server that lets other sites send it.

**Exact bodies.** A form cannot send every body. A plain-text form adds an
`=` and a line end to what it is given, so a JSON body does not arrive as it
was. The script sends the exact bytes, and `automatic` chooses it in that
case.

**Also fixed.** A page opened from a file now submits by itself. The browser
refuses to change the address of such a page, and that ended the script before
it submitted. A value with bytes that are not UTF-8, or with a line end that a
form changes, is now said not to be exact.

**Auto-submit.** "Submit as soon as the page opens" is on, as before. Switch
it off and the page only shows a button.

**Warnings.** Above the page, and in the page as a comment, the window lists
what the page cannot reproduce:

- a header that a page can set only with a pre-flight;
- a method that needs a pre-flight;
- cookies, which some browsers leave out of a script's request to another site;
- a Content-Type that a form cannot send;
- a body that the chosen technique cannot send exactly;
- a method that a form cannot send.

**The request is editable.** Change it in the window and click "Generate
again". The page is made from the request as it then reads.

**Outside the window.** `webprobe-headless csrf-poc --request FILE` prints
the same page, with `--https`, `--technique NAME`, `--no-auto-submit` and
`--json` (`docs/HEADLESS-API.md`). The agent tool `csrf_poc` returns the page
and the warnings for a request or a history item. Neither sends anything.

**Limits.** A page cannot set a header that needs a pre-flight, and it cannot
choose the boundary of a multipart body. The page is text for a target you
are allowed to test.
