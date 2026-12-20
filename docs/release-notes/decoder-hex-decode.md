# Decoder: Hex decode shows a hex integer's decimal value

Decode as -> Hex now reads the input as one hexadecimal integer and shows its decimal value (`68656c6c6f` -> `448378203247`), as in Burp. Input that is not a hex integer, or is larger than 64 bits, is shown as an inline error. Decoding hex pairs to bytes now lives in ASCII hex decode, which accepts bare pairs (`68656c6c6f` -> `hello`) as well as `\xNN` escapes.
