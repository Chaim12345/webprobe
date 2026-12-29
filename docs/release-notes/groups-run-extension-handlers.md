# Extensions see the requests of a send group

Extension HTTP handlers now run on each request sent with "Send group", under the tool name Repeater, as they do for a single send. They can change or answer a request, and change its response. A tab that an extension drops, or whose session rule fails, is left out; the other tabs are still sent, also in parallel over HTTP/2, where one such tab used to stop the whole group.

A group sends known platform authentication credentials from the start. It does not answer a 401 with a second request, since that would change the order or the timing of the group.
