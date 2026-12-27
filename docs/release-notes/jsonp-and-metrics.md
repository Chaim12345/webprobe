# JSONP and exposed metrics

With extra checks on, the scanner now reports an endpoint that wraps its JSON answer in a function named by the request (JSONP). It rates this higher when the wrapped data changes with the user's cookie, because another site can then read it.

The passive checks now also report application metrics in the Prometheus text format that the server publishes to anyone.
