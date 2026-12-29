# Reflected XSS: found inside addresses and inside event handlers

**A value inside an address.** For a value in a link, a form action or a frame address,
the scan tried only `javascript:`, which works only where the address begins. In
`action="/done?next=VALUE"` nothing else was tried, so a page that encodes nothing at
all was not reported. The scan now also tries to end the attribute, as it does for
every other attribute.

**A value inside an event handler.** In `onclick="go('VALUE')"` a page often encodes the
quote for HTML. That does not help: the browser decodes the attribute before it runs
the script, and the quote ends the string. The scan now reports this, and says why the
encoding is not enough. The same goes for `javascript:` links,
where the browser decodes `%27` as well.

**A `>` inside a quoted value.** In `onclick="if(n>0)go('VALUE')"` the scan took the `>`
for the end of the tag, so it tried payloads for the wrong place.

**Fewer repeated findings.** With the extra checks on, "Active probe: DOM-based
cross-site scripting (reflected)" was reported next to nearly every reflected XSS
finding. It is now reported only where the XSS check itself found nothing.
