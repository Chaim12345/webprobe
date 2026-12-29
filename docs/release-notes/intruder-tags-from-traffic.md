# Intruder: a conversion tag in somebody else's request is text

With "Expand conversion tags" on, an attack expanded every tag in its request,
also a tag that was already in a request from the history. The page that caused
the request could so use one of your own tags, with the key in it.

Tags that come with traffic are now sent as text, as in Repeater. This holds
for a request from the history, the site map, another attack or an extension,
for "Scan defined insertion points", and for a tab that a project or an attack
configuration brings back. A request that you send from Repeater keeps what
Repeater knows about it.

The tags you write in the tab work as before. The one exception is a tag with
the same name as one that came with the traffic: in that tab, it is text too.
A payload cannot complete or rename a tag either.

A tab saved in a project by an older version has no record of where its text
came from, so its tags are still read as yours.
