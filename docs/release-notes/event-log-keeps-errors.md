# The event log keeps errors while you browse

The event log holds 500 events. The proxy wrote a line for every request, so
an error was gone after 500 requests. Lines about ordinary traffic (requests,
streamed responses, HTTP/2 connections and TLS pass-through tunnels) now have
the type Debug, and they are the first to go when the log is full.

Debug events are hidden until you tick "Debug" above the list.
