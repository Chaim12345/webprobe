# Intruder: correct overlong forms of letters and backslashes

The "Illegal Unicode" payloads for characters from `@` up (letters, `\`, `|`,
`~` and others) were wrong: a backslash gave `%c0%9c`, which decodes to another
character. It now gives `%c1%9c` and `%e0%81%9c`. The forms of `/`, `.`, `<` and
other characters below `@` were right and stay as they are.
