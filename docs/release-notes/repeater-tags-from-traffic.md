# Repeater: a conversion tag in somebody else's request is text

With "Expand conversion tags" on, Repeater expanded every tag in the request it
sent, also a tag that was already in a request from the history. The page that
caused the request could so use one of your own tags, with the key in it.

Tags that come with traffic are now sent as text. This holds for a request from
the history, the site map, an attack or an extension, a followed redirection, a
pasted URL and an imported Burp project, and for a tab that you copy, reopen or
save. It makes no difference when you switch the setting on. A command that
decodes a part of the request does not make a tag either. The Comparer's "send
again" works the same way.

The tags you write in such a tab work as before. The one exception is a tag with
the same name as one that came with the traffic: in that tab, it is text too.

A tab saved in a project by an older version has no record of where its text
came from, so its tags are still read as yours.
