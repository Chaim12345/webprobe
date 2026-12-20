# Migration: Decoder Hex decode now shows an integer, not bytes

Decode as -> Hex changed meaning to match the reference product. Before, it decoded hex pairs to bytes (`4142` -> `AB`). Now it reads the input as one hexadecimal integer and shows its decimal value (`4142` -> `16706`, `68656c6c6f` -> `448378203247`). Input that is not a single hex integer, or is larger than 64 bits, shows an inline error.

If you relied on pairs-to-bytes decoding, use Decode as -> ASCII hex instead. It accepts bare pairs (`4142` -> `AB`) and `\xNN` escapes, scans for pairs inside other text, and passes everything else through unchanged.

Encode as -> Hex goes the other way from the new decode, though it is not an exact inverse (`12abc` -> `cabc` does not decode back to `12abc`): it converts a leading run of decimal digits to lowercase hex (`448378203247` -> `68656c6c6f`) and leaves the rest of the input unchanged.
