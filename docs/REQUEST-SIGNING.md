# Signing requests

Some APIs want a signature over each request: AWS Signature Version 4,
OAuth 1.0a, Hawk, Akamai EdgeGrid. A request that Repeater, Intruder or the
Scanner has changed still carries the signature of the request it was made
from, and the server refuses it before it looks at the payload. A session
rule with the action **sign request** signs each request again, just before
it is sent.

The same signing code is behind the API client's auth kinds AWS Signature,
OAuth 1.0, Hawk and Akamai EdgeGrid (`app/engine/src/signing`).

## The rule

Settings > Sessions > Session handling rules: add a rule, choose the action
"sign request", choose the scheme and fill in its settings. The rule's
tools, host and URL scope decide which requests are signed, as for any
other rule. Tick Scanner for scans, Intruder for attacks, Repeater for
manual work.

| Scheme | Settings |
|---|---|
| AWS Signature Version 4 | access key, secret key, session token, region, service |
| OAuth 1.0a | consumer key and secret, token and secret, signature method (HMAC-SHA1, HMAC-SHA256, RSA-SHA256, PLAINTEXT), private key for RSA, realm, `oauth_version`, body hash, header or query |
| Hawk | id, key, algorithm (sha256, sha1), payload hash, ext, app, dlg |
| Akamai EdgeGrid | client token, client secret, access token, headers to sign, max body |

A `{name}` in a setting is filled from the last macro's response, as in the
other rules: a login macro can supply a temporary key or token.

## When the signature is made

- **Last.** Whatever the rule's place in the list, it is done after every
  other session rule, also when a "check session" rule found the session
  valid and ended the rules. A tool has put its payload in by then.
- **For the Proxy, after match and replace.** The Proxy's match and replace
  rules come after its session rules, so a "sign request" rule for the
  Proxy signs once those are through. The sessions tracer shows it as an
  entry of its own.
- **Anew for each request.** Each request gets the time of its sending and a
  new nonce: each request of an attack, each request of a scan, each
  request that follows a redirect.
- **In place of an old signature.** The scheme's header (and for OAuth 1.0a
  in the query, its `oauth_` parameters) are replaced, not added to.

What comes after the signature and can break it:

- An extension's HTTP handler that changes the request. Handlers run after
  the session rules.
- Platform authentication (Basic, NTLM) for the same host: it writes the
  Authorization header that Hawk, EdgeGrid, AWS and OAuth 1.0a in the
  header also use. Do not configure both for one host.
- A request that is sent again on a new connection, because the connection
  it went out on had been closed by the server, goes out with the same
  bytes. The server did not get the first one, so the nonce is new to it.

A rule that cannot sign (an RSA method without a usable private key, for
example) stops the request with an error that names the rule. The request
is not sent unsigned.

Requests that a macro sends, and the request a "check session" rule sends
to try the session, are not signed: session rules do not run for those.

## What is signed

- **AWS Signature Version 4**: the Host and Content-Type headers, every
  `X-Amz-` header, the path, the query and the SHA-256 of the body. The
  path is signed as written; dot segments are not removed. AWS has no
  nonce: two requests of the same second differ only in what they carry.
- **OAuth 1.0a**: method, scheme, host, port, path, the query's and a form
  body's parameters, and the `oauth_` parameters. RSA-SHA1 is not offered:
  the build has no SHA-1 RSA signer.
- **Hawk**: method, path with query, host, port, timestamp, nonce, ext, and
  with "payload hash" the body and its content type.
- **Akamai EdgeGrid**: method, scheme, host, path with query, the listed
  headers and, for a POST, the first "max body" bytes of the body.

The body is signed as the bytes that are sent. A request with
`Transfer-Encoding: chunked` is therefore signed over its chunk framing,
which a server that checks the decoded body refuses: send a signed body
with a Content-Length.

The request is not written again for signing. Only the scheme's own header
lines (Authorization, and for AWS the `X-Amz-Date`, `X-Amz-Security-Token`
and `X-Amz-Content-Sha256` headers) are taken out and added as the last
headers, and OAuth 1.0a in the query changes the query alone. A space in the
target, bytes that are not UTF-8, a header line without a colon and bare
line feeds go out as the tool wrote them.

The host and port are those of the request's Host header, as the server
sees them, and the tab's or item's target when there is none.

## Without a window

A settings file (`webprobe-headless --config-file FILE proxy|scan`, the
Settings import, and the agent tool `session_rules_set`) takes the rule in
the list of session handling rules, with WebProbe's own action type:

```json
{"project_options": {"sessions": {"session_handling_rules": {"rules": [{
  "description": "sign the API",
  "enabled": true,
  "tools_scope": ["Scanner", "Repeater", "Intruder"],
  "url_scope": "all",
  "actions": [{"type": "sign_request", "enabled": true, "signing": {
    "scheme": "hawk", "id": "dh37fgj492je", "key": "...", "algorithm": "sha256",
    "payload_hash": true
  }}]
}]}}}}
```

`scheme` is `aws_sigv4`, `oauth1`, `hawk` or `edgegrid`; the other keys are
the settings of the table above in lower case with underscores
(`access_key`, `secret_key`, `session_token`, `region`, `service`;
`consumer_key`, `consumer_secret`, `token`, `token_secret`,
`signature_method`, `private_key`, `realm`, `version`, `body_hash`,
`in_query`; `id`, `key`, `algorithm`, `payload_hash`, `ext`, `app`, `dlg`;
`client_token`, `client_secret`, `access_token`, `headers_to_sign`,
`max_body`). Burp's own settings files have no such action; Burp skips it.

The agent tools `session_rules_get` and `session_rules_set` read and set
the rules in the same form.

## Secrets

The keys and secrets of a signing rule are kept as the API client's auths
are:

- saved in the project file, in the clear, with the rule;
- left out of an exported settings file, of what an extension reads as the
  project's options, and of the agent tool's answers. An exported file read
  back changes a rule and leaves its secrets as they are, as long as the
  rule's tools, hosts, URLs and parameters are not widened and its way of
  signing is the same. Otherwise the secrets are not kept, the rule is put
  in force without them and a note says so: a file cannot send a secret it
  did not bring to another place, or in the clear;
- never written to the event log or the sessions tracer. Both say that a
  request was signed and with which scheme; the tracer shows the signed
  request, which carries the signature and the key's public id, not the
  key.

## Test vectors

Each scheme is checked against published vectors
(`app/engine/src/signing/tests.rs`):

| Scheme | Source |
|---|---|
| AWS Signature Version 4 | the AWS test suite (awslabs/aws-c-auth, `tests/aws-signing-test-suite/v4`): `get-vanilla`, `post-vanilla`, `get-vanilla-query-order-key-case` |
| OAuth 1.0a | RFC 5849 section 1.2; sections 3.1 and 3.4.1 with the signature of the RFC's verified erratum 2550 |
| Hawk | the Hawk documentation (mozilla/hawk, `API.md`): "Protocol Example" and "Payload Validation" |
| Akamai EdgeGrid | the test data of Akamai's client libraries (akamai/AkamaiOPEN-edgegrid-node `test/test_data.json`, eleven cases; akamai/AkamaiOPEN-edgegrid-python `jsontest_hash`) |

The cases of the AWS suite that sign further headers (`get-header-value-trim`,
`post-x-www-form-urlencoded`) are not used: this signer signs the headers
named above, which AWS accepts, and those cases expect others.
