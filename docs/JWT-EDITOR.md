# JSON Web Tokens

WebProbe reads, edits, signs, checks, attacks, decrypts and encrypts JSON Web Tokens without an
extension. The same code serves the desktop tab and the agent tools; nothing here sends a
request.

## Where

| Where | What |
| --- | --- |
| Desktop | The "JSON Web Token" tab of a message pane. It is offered when the message holds a token: in a header, a cookie, the URL or the body. A read-only pane gives a token to copy; an editable one (Repeater, Intercept) writes it into the message. |
| Agent tools, MCP, `webprobe-headless mcp` | `jwt_decode`, `jwt_sign`, `jwt_attack`, `jwt_decrypt`, `jwt_encrypt`, `jwt_keys_list`, `jwt_keys_edit` |

## Signed tokens (JWS)

- Header and claims are edited as JSON text. A part that was not changed keeps its exact bytes.
- Sign with an HMAC secret (HS256, HS384, HS512), an RSA key (RS and PS, 256 to 512), an EC key
  (ES256 on P-256, ES384 on P-384, ES512 on P-521) or an Ed25519 key (EdDSA), keep the old
  signature, or use `alg: none`.
- Verify against a secret, a public key or a stored key.
- "Weak secret" tries a word list as the HMAC secret.

## Attacks

Each makes its tokens in one step; "Use" puts one into the message.

| Attack | Tool name | What it makes |
| --- | --- | --- |
| None algorithm | `none` | `alg` none in three spellings, no signature |
| Embedded JWK | `embedded_jwk` | your public key in the `jwk` header, signed with it |
| Algorithm confusion | `alg_confusion` | HS256 keyed with the server's public key, in the forms servers hold it |
| Key ID (kid) injection | `kid` | a `kid` that leads to a key you know: a path to an empty file, an SQL union, or your own |
| Zero ECDSA signature | `zero_signature` | a signature of zeros (CVE-2022-21449) |
| Empty key | `empty_key` | HS256, HS384 and HS512 signed with a key of no bytes |
| Key URL (jku, x5u) | `key_url` | a `jku` or `x5u` header with your URL. With an RSA or EC key of yours the token is signed with it, and for `jku` you get the key set to serve at the URL. Without a key the signature is kept: enough to see whether the server fetches the URL, for example a Collaborator address |

## Encrypted tokens (JWE)

A token of five parts is shown with its protected header. "Decrypt" needs the key; the plaintext
can then be edited and encrypted again under the header shown, where `alg` and `enc` choose the
algorithms. A signed token can be put inside an encrypted one under "Encrypt (JWE)" (a nested
token, `cty: JWT`).

| | Supported |
| --- | --- |
| Key management (`alg`) | `dir`; `A128KW`, `A192KW`, `A256KW`; `A128GCMKW`, `A192GCMKW`, `A256GCMKW`; `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW`; `RSA-OAEP`, `RSA-OAEP-256`, `RSA-OAEP-384`, `RSA-OAEP-512`, `RSA1_5`; `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256, P-384 and P-521) |
| Content encryption (`enc`) | `A128GCM`, `A192GCM`, `A256GCM`, `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` |
| Compression (`zip`) | `DEF` |

- An RSA or EC private key decrypts; the public half is enough to encrypt. A shared key is for
  `dir` and the AES key wraps; a password is for PBES2.
- The header is sent as it is written, without the white space. The algorithm sets the members it
  needs (`epk`, `iv`, `tag`, and `p2s` and `p2c` when they are missing), each in its old place.
- A token that asks for more than 10,000,000 PBKDF2 rounds is not decrypted, and a compressed
  plaintext may grow to 16 MiB: a token comes from the server under test.

## Keys

Keys are the user's, not the project's.

- They are kept in `jwt-keys.json` in the settings folder (`$XDG_CONFIG_HOME/webprobe` or
  `~/.config/webprobe`; on Windows `%APPDATA%\webprobe`), a file only its owner can read
  (mode 0600 on Unix; elsewhere the folder's permissions apply). The desktop app,
  `webprobe-headless` and `webprobe-mcp` use the same file.
- No project file, exported setting or report holds them. A project given to someone else carries
  no key.
- A key is an HMAC secret (also used as a shared key or a password), or an RSA, EC (P-256, P-384,
  P-521) or Ed25519 key as PEM (PKCS#8, PKCS#1, SEC1, a public key) or JWK. "Generate key" makes
  an EC P-256, EC P-384, EC P-521, Ed25519 or RSA 2048 key, or a secret of 32 random bytes. An
  Ed25519 key signs and verifies; it does not encrypt.
- **An encrypted PEM file** is added with its password: the Keys section shows a password field
  when the key text is encrypted, and `jwt_keys_edit` takes `key_password`. The key is opened once
  and kept decrypted in the file described above; the password is not kept. Read are PKCS#8
  `ENCRYPTED PRIVATE KEY` (PBES2 with PBKDF2 or scrypt, AES-CBC or triple DES) and the older
  OpenSSL form with `Proc-Type: 4,ENCRYPTED` (AES-CBC, DES-EDE3-CBC). A file that asks for more
  than 10,000,000 PBKDF2 rounds or more than 1 GiB for scrypt is refused. `jwt_sign`,
  `jwt_decrypt` and the other tools that take `private_key` for one call take `key_password` too.
  The other key fields of the JWT tab do not ask for a password: add the key under Keys first.
- The file is not encrypted. Whoever can read the user's files can read the keys, as with the CA
  key beside it.
- If the file cannot be read, WebProbe says so and does not write to it.

**Keys in older projects.** Earlier versions saved keys in the project file, unencrypted. Such a
key is still read, usable and saved back with that project, so nothing is lost by opening it. The
Keys section marks it "in the project file"; "Move to my keys" (tool: `jwt_keys_edit` with
`move_to_user`) takes it out of the project and into the user's file. New keys always go to the
user's file.

The agent tools never return key material: a key is named by its id or name and described by its
public half.

## Not supported

- Ed448, X25519 and X448 keys (so no ECDH-ES with an OKP key), secp256k1.
- Encrypted PEM files under PBES1, and encrypted OpenSSH key files.
- The JSON serializations of JWS and JWE (several signatures or recipients); only the compact form.
- Making the certificate chain an `x5u` or `x5c` attack needs.

## Tests

The JWE code is tested against the RFCs' own vectors, cut out of the RFC texts by
`scripts/jose-rfc-vectors.py` into `app/support/src/jwe_rfc_vectors.json`: AES key wrap
(RFC 3394 section 4), AES-CBC with HMAC (RFC 7518 appendix B), ECDH-ES (RFC 7518 appendix C), the
three tokens of RFC 7516 appendix A, the password-protected key of RFC 7517 appendix C, and nine
tokens of RFC 7520 section 5. Six of those nine are also made again byte for byte from the RFC's
keys, content keys and initialization vectors.

The key kinds are tested the same way, with `scripts/jose-key-rfc-vectors.py` and
`app/support/src/jose_rfc_vectors.json`: the ES512 tokens of RFC 7515 appendix A.4 and RFC 7520 section 4.3, the Ed25519
key and token of RFC 8037 appendix A (the signature must be the RFC's, byte for byte), the
Ed25519 PEM blocks of RFC 8410 section 10, and the scrypt-encrypted PKCS#8 key of RFC 7914
section 13. No RFC has an example of a PBKDF2-encrypted key or of the older OpenSSL form: those
are tested with files made by the OpenSSL command line from a known key
(`app/support/src/jose_openssl_fixtures.json`).
