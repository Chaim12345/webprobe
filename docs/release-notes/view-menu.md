# A right click in any request or response

The Request and Response views that only show a message have the menu that
Repeater's request editor has: in the Proxy history, the site map, Logger,
Organizer, the Locator, an issue's evidence, the results of an attack, and
Repeater's response. Until now a right click there offered little more than
Copy.

- Scan the message, or send it to Intruder, Repeater, Sequencer, Comparer,
  Decoder or Organizer.
- Open the response or the request in the browser, record an issue, find
  references, make a CSRF PoC, guess parameters.
- Copy the URL or a curl command, copy the message to a file, save the item.
- The extensions' own menu items.

With text selected, Decoder, Comparer and "Copy to file" take the selection.
That holds in Repeater's and Intercept's request editor too, where Decoder and
Comparer used to get the whole message.

A request sent from an issue or from a scanner result in the Locator goes to
the port and scheme its host was seen on. The Locator used to send it to port
443.
