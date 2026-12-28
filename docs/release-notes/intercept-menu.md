# A held message has a menu

A right click on a message held in Proxy > Intercept, on its row or in its editor, offered next to nothing. For a request it now has what Burp has there: send it to Repeater, Intruder, Sequencer, Comparer, Decoder or Organizer as it is edited at that moment, change its method or body encoding, insert a Collaborator payload, copy its URL or a curl command, and the extensions' own items. Ctrl+R, Ctrl+I and Ctrl+O mean the held request while the Intercept tab is open.

- **Do intercept > Response to this request** holds the one response, whatever the response interception rules say.
- **Don't intercept requests** adds a rule that leaves out the host, the file extension or the directory of the request. It is in the table in Proxy settings, where it can be changed or removed.

Agent tools: `intercept_release` takes `hold_response`, and `intercept_list` gives the method and URL of held requests too.
