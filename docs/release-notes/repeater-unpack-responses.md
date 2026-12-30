# Repeater: compressed responses are unpacked

- "Unpack compressed responses" in the Repeater menu now does something. It was a
  ticked box that could not be changed, while a gzip, deflate, Brotli or zstd
  response was shown packed.
- It is on, as in Burp: the response is shown and kept unpacked, without its
  `Content-Encoding` and with the length of the plain body. Switched off, it is
  shown as the server sent it. A body that is cut off or damaged is always shown
  as it came.
- A tab can have its own choice, from the gear beside Send. Groups and the
  masked comparison follow it, and it is saved in the project.
- Burp's `repeater.unpack_gzip_deflate` is imported and exported, also for an
  extension that reads the project options.
