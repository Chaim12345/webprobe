# OS command injection: a filter that drops carets is no longer reported

With the extra checks on, the scan looks for the output of an injected command. For
Windows it sends `echo A^B` and expects `AB`, because the Windows command line drops
the caret. An application that only removes special characters from the value also
answers `AB`, and was reported as OS command injection, high and certain.

The scan now asks a second time with the caret escaped. The Windows command line prints
one caret then, and a filter still prints none.
