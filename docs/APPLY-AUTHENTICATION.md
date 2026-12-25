# Applying authentication

The session rule action **apply authentication** writes a credential into
each request that the rule is for: scans, attacks, Repeater, the Proxy. It
needs no macro. It has the eight kinds of Burp 2026.12's action of this name
and reads and writes them in Burp's form (#2098, export of 2026.12.4 in
`qa/burp-captures-2026-12-25/burp-2026.12.4`).

Settings > Sessions > Session handling rules: add a rule, choose the action
"apply authentication", choose the kind and fill in its settings. The rule's
tools, host and URL scope decide which requests get the credential.

| Kind | What the request carries |
|---|---|
| Bearer token | `Authorization: Bearer` with a fixed token, or one that is fetched |
| Basic auth | `Authorization: Basic` with user name and password |
| API key / Custom token | a header or a query parameter with a fixed value, or one that is fetched |
| OAuth 2.0 | `Authorization: Bearer` with an access token; grants: client credentials, password, refresh token |
| WS-Security UsernameToken | a `wsse:Security` element in the header of a SOAP message, the password as text or as a digest, with a timestamp when wanted |
| JWT | a JWT signed for the request, in a header behind a prefix or in a query parameter; HS, RS and PS 256 to 512, ES256, ES384 |
| ASAP | `Authorization: Bearer` with a JWT for service to service calls: issuer, subject, audience, an id of its own, at most an hour |

(Burp counts the two OAuth 2.0 grants as two kinds.)

A `{name}` in a setting is filled from the last macro's response, as in the
other rules, but not in JSON (claims, a JSON body).

- **In the rule's turn.** Rules after it see the credential; "sign request"
  still comes last. The credential replaces the one the request has. The rest
  of the request goes out as the tool wrote it.
- **Never without.** When the credential cannot be made (an empty token, a
  key that is not one, a token server that refuses), the request is not sent,
  and the error names the rule. One exception: a request that is not a SOAP
  message goes out without a UsernameToken, since there is no place for it.
- **A scan's payload stays.** Where a check has put its payload in the place
  of the credential, the payload goes out.

Digest and NTLM are not here: platform authentication does them.

## Tokens that are asked for

This is for OAuth 2.0 and for a fetched token.

- **A fetched token** has a request of its own: URL, method, headers, body.
  "Token is at" says where it is in the answer: a JSON field or dot-separated
  path (`data.token`, `list.0.id`), an XPath expression, the name of a
  response header, or nothing for the whole body. Of XPath, names, `*`, `//`,
  `text()` and `@name` are read, not conditions such as `[1]`.
- The token is asked for when the first request needs it, once, however many
  requests wait. It is kept in memory, never in a file. An OAuth 2.0 token is
  shared with the API client when the settings are the same and no environment
  is chosen there.
- It is renewed 30 seconds before it ends (the answer's `expires_in`, or the
  `exp` of a JWT), and after the interval when there is one. OAuth 2.0 uses the
  refresh token when it has one, else the grant.
- A 401 to a request that carries it causes a new token, and the request is
  sent once more. Not for a token younger than 10 seconds, and not again for
  an address that refuses the new one too. A request through the Proxy is not
  sent again: the client gets the 401, and the next request has a new token.
- When the token server refuses, it is not asked again for a minute, so a scan
  with a wrong password does not lock the account.
- The token request goes out as the tool's own request, through the upstream
  proxy, but not through the session rules. Its URL need not be in scope;
  "Drop out-of-scope requests" holds for it.
- The authorization code grant works only with a token that the API client got
  with the same settings (Auth, Get new access token).

## Settings files, `webprobe-headless` and agents

An action of a rule in `project_options.sessions.session_handling_rules`, as
Burp writes it:

```json
{"type": "authentication", "enabled": true, "label": "id server",
 "authentication_type": "oauth2_password",
 "token_url": "https://id.example/token", "client_authentication": "request_body",
 "client_id": "app", "client_secret": "...",
 "username": "ann", "password": "...",
 "parameters": [{"name": "scope", "value": "read"}]}
```

A Burp rule with several actions becomes one WebProbe rule for each.

Three words are not in the export and are WebProbe's guess: `query` for a place
in the query (`location`, `destination`), `basic_auth_header` for a client named
in a header (`client_authentication`), and `{"name", "value"}` for a header of
the token request. A word that is not known is reported and the action is
skipped. `oauth2_refresh_token` and `oauth2_authorization_code` are WebProbe's
own.

`webprobe-headless --config-file FILE scan ...` and `proxy` use the rule, and
the agent tools `session_rules_get` and `session_rules_set` read and set it.
An agent call that is held to some hosts cannot have a token asked for
elsewhere.

**Secrets** are left out of exports and tool answers and are not logged:
passwords, tokens, key values, client secrets, private keys, and the body, the
header values and the values in the URL's query of a token request. In that
query, values that only say what is asked for stay (`version`, `tenant`,
`audience`, `scope` and the like). The API client's collection export does the
same with its OAuth 2.0 addresses. A file without them keeps those of the rule
it replaces only when nothing else of the method and of the rule's scope changes.
The project file holds them in the clear, like those of "sign request".
