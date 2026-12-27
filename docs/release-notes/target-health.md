# A target that stops answering is noticed

An audit of a server that had crashed used to run to a normal finish, sending requests that got no answer. After an item with failed requests, the scanner now asks the server for its start page and goes on asking for about a minute. If the server comes back, the item is audited again in the follow-up pass. If it does not, the remaining items of that server get passive checks only and the event log says the scan is incomplete. A server that only drops attack requests answers the first time and is audited as before.
