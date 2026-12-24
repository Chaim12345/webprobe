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
- No operation takes an argument. The hash algorithm is part of the name.
- Tags nest and the innermost is converted first, up to 16 deep.
- `<@` or `</@` not followed by a letter or `@` is ordinary text.
- All the tags of one request may produce 16 MiB together.

The "Conversion tags" submenu of the request editor's context menu puts the
selection inside a tag. "Show expanded" shows the result without sending, and
the agent tool `tags_expand {"text": ...}` does the same.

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
