# Predefined Intruder payload lists

Source: every `*.txt` file here was written for WebProbe from general
security-testing knowledge (well-known probe strings, standard names,
common words). None is copied from PortSwigger's files or from another
wordlist project.

Licence: the same terms as the rest of the WebProbe repository.

This covers all the lists. `support/src/payload_lists.rs` names each list and
the files it is made of; a `_extra` file holds what a "long" list adds to
its "short" one, and `words.txt` is cut by word length into "Short words"
and the "N letter words" lists. "a-z", "A-Z", "0-9" and "Fuzzing - full"
have no file of their own.

One entry per line, no blank lines, no duplicates within a file.
`{domain}` and `{file}` are placeholders: replace them with a
Match/replace payload processing rule.
