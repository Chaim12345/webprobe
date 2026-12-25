# Applying authentication

The session rule action **apply authentication** writes a credential into
each request that the rule is for: scans, attacks, Repeater, the Proxy. It
needs no macro. Burp 2026.12 has an action of this name; this one was made
from its release notes and not compared with a running Burp (#2098).

Settings > Sessions > Session handling rules: add a rule, choose the action
"apply authentication", choose the method and fill in its settings. The
rule's tools, host and URL scope decide which requests get the credential.

| Method | Settings | What the request carries |
|---|---|---|
| Basic | user name, password | `Authorization: Basic ...` |
| Bearer token | token | `Authorization: Bearer ...` |
| API key | name, value, header or query | the header or the parameter |
| OAuth 2.0 | grant (client credentials, password, refresh token), token URL, client id and secret, user name and password, scope | `Authorization: Bearer` with the access token |
| JWT | algorithm (HS, RS, PS 256 to 512, ES256, ES384), secret or private key, claims, more header fields, lifetime | `Authorization: Bearer` with a JWT signed for the request |

A `{name}` in a setting is filled from the last macro's response, as in the
other rules, but not in a JWT's claims.

- **In the rule's turn.** Rules after it see the credential; "sign request"
  still comes last. The credential replaces the one the request has. The rest
  of the request goes out as the tool wrote it.
- **Never without.** When the credential cannot be made (an empty token, a
  key that is not one, a token endpoint that refuses), the request is not
  sent, and the error names the rule.
- **A scan's payload stays.** Where a check has put its payload in the place
  of the credential, the payload goes out.

Digest and NTLM are not here: platform authentication does them.

## OAuth 2.0

- The token is asked for when the first request needs it, once, however many
  requests wait. It is kept in memory, never in a file, and shared with the
  API client when the settings are the same and no environment is chosen.
- It is renewed 30 seconds before it ends, with the refresh token when there
  is one, else with the grant.
- A 401 to a request that carries it causes a new token, and the request is
  sent once more. Not for a token younger than 10 seconds, and not again for
  an address that refuses the new one too. A request through the Proxy is not
  sent again: the client gets the 401, and the next request has a new token.
- When the token endpoint refuses, it is not asked again for a minute, so a
  scan with a wrong password does not lock the account.
- The token request goes out as the tool's own request, through the upstream
  proxy, but not through the session rules. The token URL need not be in
  scope; "Drop out-of-scope requests" holds for it.
- The authorization code grant works only with a token that the API client got
  with the same settings (Auth, Get new access token).

## Settings files, `webprobe-headless` and agents

An action of a rule in `project_options.sessions.session_handling_rules`:

```json
{"type": "apply_authentication", "enabled": true, "authentication": {
  "method": "oauth2", "grant": "password",
  "token_url": "https://id.example/token", "client_id": "app",
  "username": "ann", "password": "..."}}
```

`method` is `basic`, `bearer`, `api_key`, `oauth2` or `jwt`. The key names are
WebProbe's own: how Burp 2026.12 writes this action is not known.

`webprobe-headless --config-file FILE scan ...` and `proxy` use the rule, and
the agent tools `session_rules_get` and `session_rules_set` read and set it.
An agent call that is held to some hosts cannot set a token URL elsewhere.

**Secrets** (password, token, key's value, client secret, refresh token, JWT
key) are left out of exports and tool answers, and are not logged. A file
without them keeps those of the rule it replaces only when nothing else of the
method and of the rule's scope changes. The project file holds them in the
clear, like those of "sign request".
