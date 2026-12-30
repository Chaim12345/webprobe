# More Decoder operations

"Transform ..." in Decoder has thirteen more operations. They also work in recipes
and as conversion tags in Repeater, Intruder and the rules:

- compress and decompress as gzip, zlib, raw DEFLATE, Brotli or zstd;
- Base64url, and a JSON Web Token read as JSON;
- string escapes of JavaScript and JSON and `\uXXXX`, added and undone;
- text hidden in invisible Unicode tag characters, and hidden text revealed, for
  tests of applications with a language model;
- JSON indented or without white space, with nothing else changed;
- conversion between character sets, such as UTF-16 for a filter that reads UTF-8;
- Unix time to a date and back.
