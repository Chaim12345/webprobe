# Conversion tags

A conversion tag is text in a request that is converted when the request is
sent. The editor keeps the tag; the server gets the result.

```
POST /login HTTP/1.1
Host: h.test
Content-Length: 0

token=<@base64-encode>user:<@md5>value</@md5></@base64-encode>
```

## Switching it on

Each tool has its own project setting, off by default.

| Where | Repeater | Intruder |
| --- | --- | --- |
| Desktop | Repeater settings menu and Settings page | Intruder Settings panel and page |
| Agent tools | `settings_set {"repeater_expand_tags": true}` | `settings_set {"intruder_expand_tags": true}` |
| Project options JSON | `misc.repeater_expand_conversion_tags` | `misc.intruder_expand_conversion_tags` |

With the switch off, a tag is ordinary text. No other tool reads tags: a
proxied, scanned or crawled message is never expanded.

## Syntax

| Text | Meaning |
| --- | --- |
| `<@name>text</@name>` | `text` converted by the operation `name` |
| `<@name(a,'b c')>text</@name>` | the same, with arguments |
| `<@@` | the two characters `<@` |
| `</@@` | the three characters `</@` |

- `name` is a Decoder operation under its own name, in any letter case:
  `url-encode`, `url-decode`, `html-encode`, `html-decode`, `base64-encode`,
  `base64-decode`, `ascii-hex-encode`, `ascii-hex-decode`, `hex-encode`,
  `hex-decode`, `octal-encode`, `octal-decode`, `binary-encode`,
  `binary-decode`, `gzip-encode`, `gzip-decode`, `rot13`, `md5`, `sha1`,
  `sha256`, `sha512`, `smart-decode`, and `hash:LABEL` for each entry of the
  Decoder's Hash menu (`hash:SHA-384`). Each does exactly what the Decoder
  does; `url-encode`, for one, encodes every byte.
- A Decoder operation takes no argument. The hash algorithm is part of the
  name.
- Tags nest and the innermost is converted first, up to 16 deep.
- `<@` or `</@` not followed by a letter or `@` is ordinary text.
- All the tags of one request may produce 16 MiB together and take 10,000
  steps (a step is one tag converted).

The "Conversion tags" submenu of the request editor's context menu puts the
selection inside a tag. "Show expanded" shows the result without sending, and
the agent tool `tags_expand {"text": ...}` does the same.

## Tags with arguments

| Tag | Gives |
| --- | --- |
| `<@hmac-sha256('key')>` | HMAC of the text under the key, as hex. Also `hmac-md5`, `hmac-sha1`, `hmac-sha384`, `hmac-sha512`. A second argument `raw` gives the bytes instead |
| `<@aes-encrypt('key','AES/CBC/PKCS5Padding','iv')>` | AES encryption of the text, as bytes: put it inside `base64-encode` or `ascii-hex-encode` |
| `<@aes-decrypt('key','AES/CBC/PKCS5Padding','iv')>` | the decrypted bytes |
| `<@xor('key')>` | each byte XORed with the key, repeated; bytes |
| `<@jwt('HS256','secret')>` | the text as the claims of a signed token (`HS256`, `HS384`, `HS512`, or `none` without a secret) |
| `<@repeat(3)>` | the text that many times |
| `<@replace('find','with')>` | every occurrence replaced |
| `<@substring(0,8)>` | the bytes from the first position up to the second; without the second, to the end |
| `<@uppercase>`, `<@lowercase>`, `<@length>` | the text in upper or lower case; its length in bytes |

**Arguments** are separated by commas. An argument is text in single or
double quotes, or a word without spaces or quotes (`3`, `HS256`, `hex:0b0b`).
In quotes, a backslash writes `\\`, `\'`, `\"`, `\n`, `\r`, `\t`, `\0` and
`\xHH`. An argument is never read for tags.

**Keys, vectors and additional data** are the bytes of the text as written.
`hex:` or `base64:` in front gives bytes that cannot be typed
(`hex:000102`, `base64:AAEC`, either Base64 alphabet), and `text:` takes the
rest as it is.

**AES.** The key is 16, 24 or 32 bytes. The second argument is the mode, as
`CBC`, `ECB` or `GCM`, or written like a Java transformation
(`AES/CBC/PKCS5Padding`, `AES/CBC/NoPadding`, `AES/ECB/PKCS5Padding`,
`AES/GCM/NoPadding`); without it, CBC with padding. The third is the
initialization vector: 16 bytes for CBC, 12 for GCM, none for ECB. GCM takes
additional data as a fourth argument, gives the ciphertext followed by its
16-byte tag, and reads that form.

```
sig=<@base64-encode><@hmac-sha256('s3cret',raw)>user=alice&ts=1</@hmac-sha256></@base64-encode>
data=<@base64-encode><@aes-encrypt('0123456789abcdef',CBC,'fedcba9876543210')>{"admin":true}</@aes-encrypt></@base64-encode>
```

A key written in a request is saved with it, in the project and in Repeater's
history. It is not looked up anywhere: a tag reads nothing but its arguments
and its text.

## Your own tags

A tag of your own stands for other tags. It has a name, the names of its
arguments, and a definition: tag text in which

- `$input` is the text between the tags,
- `$name` is the argument of that name, as text or as an argument of a tag
  inside,
- `$$` is a dollar sign.

| Name | Arguments | Definition |
| --- | --- | --- |
| `sign` | `key` | `<@base64-encode><@hmac-sha256($key,raw)>$input</@hmac-sha256></@base64-encode>` |

`<@sign('s3cret')>user=alice</@sign>` then gives the Base64 of the HMAC.

- Define them under "Conversion tags > My tags > Edit..." in a request
  editor's menu, with the agent tool `conversion_tags_edit` (`list`, `set`,
  `remove`), or in project options JSON as `misc.conversion_tags`, a list of
  `{"name", "params", "body", "note"}`.
- They are saved with the project, so a request that uses one expands the
  same for everyone who opens the project.
- A name cannot be a built-in tag's. A tag may use other tags of yours,
  defined before or after it, 16 deep, but not itself.
- What is put in for `$input` or an argument is never read for tags: a tag
  is only what the request and the definitions spell out.

**A tag is text, never a program.** There are no scripted tags. A project or
options file from someone else can define tags, and opening it runs nothing:
definitions are read and checked, not expanded. When a request that uses
them is sent, they can only do what the built-in tags do, within the limits
above (16 MiB, 10,000 steps, 16 deep), and they read no file, clock or
network. A definition that cannot be used (a bad name, text that is not well
formed, a tag that uses itself) is kept and marked; a request that uses it is
refused with the reason, and the other tags work.

## What is sent and recorded

- Text outside tags is not changed.
- Repeater restamps `Content-Length` after expansion while "Update
  Content-Length" is on; the agent tool `repeater_send` always does. Intruder
  always does.
- The Logger row of an expanded request holds what was sent and the note
  "Conversion tags expanded". Repeater's tab history holds what was sent and
  says so on its status line, so stepping back shows the expanded request.
- A tag that cannot be read (unknown, never closed, too deep) stops the send
  with a message naming the line and column. A group send is refused whole; an
  Intruder attack does not start.

## Intruder

Payloads are placed first, then tags are expanded, so a payload inside a tag
is converted. Payload text is never read as a tag. Payload URL-encoding runs
when the payload is placed, before the tag converts it: turn it off for
characters that should be converted as typed. A payload its tag cannot convert
(a `base64-decode` of text that is not Base64) is not sent; the request's row
shows an error and the event log gives the reason.
