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

Each place has its own project setting, off by default.

| Place | Desktop | Agent tool `settings_set` | Project options JSON, under `misc` |
| --- | --- | --- | --- |
| Repeater | Repeater settings menu and Settings page | `repeater_expand_tags` | `repeater_expand_conversion_tags` |
| Intruder | Intruder Settings panel and page | `intruder_expand_tags` | `intruder_expand_conversion_tags` |
| Match and replace rules for requests | Proxy > Match and replace | `match_replace_expand_tags` | `match_replace_expand_conversion_tags` |
| Session rules | Sessions, under the rules | `session_rules_expand_tags` | `session_rules_expand_conversion_tags` |

`webprobe-headless proxy` and `scan` take the options file with
`--config-file`.

With a switch off, a tag in that place is ordinary text. Tags are read only
from text the user wrote: a request in Repeater or Intruder, the replacement
of a rule, the value of a session rule. A proxied, scanned or crawled message
is never read for tags, whatever the switches say.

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
| `<@url-encode-key>`, `<@url-encode-unicode>` | only the characters with a meaning in a URL as `%XX`; every character as `%uXXXX` |
| `<@url-decode-path>` | `%XX` undone; a plus sign stays, where `url-decode` makes it a space |
| `<@html-encode-all('decimal')>` | every character as a numeric reference: `hex` (without an argument) or `decimal` |
| `<@base64url-encode>`, `<@base64url-decode>` | Base64 as tokens have it: `-` and `_`, no padding. Decoding takes either alphabet, with or without padding |
| `<@jwt-decode>` | the header and the claims of a signed token as JSON, and its signature as written. The signature is not checked |
| `<@compress('zlib')>`, `<@decompress('zlib')>` | `gzip` (without an argument), `zlib`, `deflate` (raw), `br` or `zstd`. Compressing gives bytes |
| `<@escape('js')>` | the text as it is written inside a string: `js` (without an argument), `json`, `unicode` (what is not ASCII as `\uXXXX`) or `unicode-all` |
| `<@unescape>` | `\n`, `\xNN`, `\uXXXX`, `\u{X}` and octal escapes as their characters. An escape that is not complete stays |
| `<@hide>`, `<@reveal>` | printable ASCII as Unicode tag characters, which no screen shows and a language model may still read, and back. `hide('bare')` leaves out the language tag in front and the cancel tag behind |
| `<@json-indent>`, `<@json-minify>` | JSON with a line for each value, or without white space. Order, numbers and repeated names stay |
| `<@charset('utf-8','utf-16le')>` | the text of one character set in the bytes of another: `utf-8`, `utf-16` (with a byte order mark), `utf-16be`, `utf-16le`, `utf-32`, `iso-8859-1`, `us-ascii`, or a name that browsers know (`windows-1252`, `shift_jis`) |
| `<@unix-time>` | a Unix time as a date in UTC, or a date as a Unix time. A number of twelve digits or more is milliseconds; `unix-time('ms')` or `('seconds')` says it |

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

Tags that came with the request from the history or another tool are sent as
text, also when the switch goes on later. A tag you write yourself is expanded,
unless a tag with the same name came with the request.

## Match and replace rules

With the switch on, the replacement of a Settings-mode rule for requests may
hold tags. The Proxy expands them each time the rule matches:

| Match (regex) | Replace |
| --- | --- |
| `^X-User: (.*)$` | `X-User: <@base64-encode>$1</@base64-encode>` |

- The tags are read from the replacement first. A regex group (`$1`) is
  filled into the text between the tags afterwards and converted as it is. A
  group that is written like a tag stays text: it cannot open or close a tag.
- Groups are filled into the text of the replacement, not into the arguments
  of a tag.
- The message the rule works on is not expanded.
- The rules apply to WebSocket upgrade requests as to any other request.
- Outside the body (header, first line and parameter rules) a tag may not
  give a line break: that would add a line to the head of the request. In a
  body rule a line break is a byte like any other.
- A replacement that cannot be made (an unknown tag, one never closed, a group
  its tag cannot convert, a line break in the head) changes nothing in that
  message. The event log says why, once for each problem. It names the rule
  by its place in the list and its comment or match text, and never quotes
  the replacement, which may hold a key. The rule dialog's Test shows the
  same result as the Proxy, and says the reason in the dialog.
- A replacement is read once for a message and made for each match. All that
  one message converts is within the 16 MiB limit.
- Rules for responses, Script-mode rules and WebSocket rules do not expand
  tags.

## Session rules

With the switch on, the value of a rule that sets a header, a cookie or a
parameter may hold tags; the replacement of "match and replace" may not. They are expanded for every request the rule is
applied to, in every tool the rule is for: Proxy, Repeater, Intruder, Scanner
and the others.

```
set header     X-Signature: <@hmac-sha256('key')>{request:body}</@hmac-sha256>
set parameter  data=<@base64-encode>{request:param:data}</@base64-encode>
```

A blank in the value is filled in after the tags were read, as text to
convert and never as a tag:

| Blank | Filled with |
| --- | --- |
| `{name}` | the value of that name in the last macro response, as before |
| `{request:body}` | the body of the request the rule is applied to |
| `{request:method}`, `{request:path}` | its method, and its path with the query |
| `{request:header:Name}` | that header's value |
| `{request:param:name}` | that parameter's value as it stands in the request |

The `{request:...}` blanks are filled only while the switch is on. A value
that cannot be made, one whose tags give bytes that are not text, or one that
would hold a line break sets nothing; the event log and the session tracer say
why.

## Scans

A scan builds its requests from a message in the history, and a message in
the history is never read for tags. Tags reach a scan in two ways:

- A session rule whose tools include the Scanner converts or signs every
  request the scan sends, payload included, as described above. This is the
  way to scan a parameter that travels encoded, or a request that must be
  signed.
- Intruder's "Scan defined insertion points" hands the scan a request the
  user wrote. With Intruder's switch on its tags are expanded once, when the
  scan is queued. A payload position inside a tag is refused with the reason:
  a scan places its payloads itself, so the payload would go out unconverted.
