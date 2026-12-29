# A JWT that a session rule adds is audited

The JWT checks (signature not verified, "none" algorithm, self-signed keys and the rest) look at the tokens of the request under audit. A token that a session handling rule writes into the `Authorization` header came in only when each request was sent, so an API scanned with such a rule never had its token tested. The scanner now puts the rule's JWT into the request before its audit begins. The rule still renews it in every request that a check has not changed.
