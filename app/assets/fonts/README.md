# Interface fonts

Both faces are compiled into the desktop app (`src/theme.rs`, `install_fonts`).
They are the unmodified files from the sources below.

| File | Used for | Version | Source | Licence |
| --- | --- | --- | --- | --- |
| `Roboto.ttf` | Interface text | 3.015 | github.com/google/fonts, `ofl/roboto/Roboto[wdth,wght].ttf`, commit ba5b6e57f9ba | SIL OFL 1.1, `Roboto-OFL.txt` |
| `SourceCodePro-Regular.ttf` | Messages, hex and code | 2.042 | github.com/adobe-fonts/source-code-pro, `TTF`, branch `release`, commit 803b7e23ec97 | SIL OFL 1.1, `SourceCodePro-OFL.txt` |

Ubuntu Light, Hack, Phosphor and the emoji faces stay behind them as
fallbacks for characters these two lack.

Both have digits of one width, so numbers in tables line up. Lato was tried
first for the interface: its kerning pulls the slashes of `http://` into one
stroke.
