# Decoder: Hex encode converts a leading decimal run to hex

Encode as -> Hex now parses the leading run of decimal digits and shows it as lowercase hexadecimal (`448378203247` -> `68656c6c6f`, `12abc` -> `cabc`, `0123` -> `7b`), as in Burp. The rest of the input passes through unchanged, and input with no leading digits is left alone with no error (`hello` -> `hello`, `-5` -> `-5`). This is the inverse of Hex decode's hex-integer-to-decimal reading. Encoding text bytes to hex pairs (`AB` -> `4142`) is not this operation; use ASCII hex tooling for byte-wise encoding.
