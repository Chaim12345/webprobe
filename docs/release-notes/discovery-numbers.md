# Content discovery: the numbers next to a found number

A word list holds `img07.png` but not `img06.png` or `img08.png`, though the
server has them. Content discovery now tries the numbers next to a number it
finds in a file name.

- For each discovered file, the number is the last run of digits in its name
  without the extension: never one in a folder or in the extension, so
  `song.mp3` has none and `v2/readme.txt` has none.
- The numbers 10 below and 10 above it are tried, never below 0. Leading zeros
  are kept (`img007` gives `img006` and `img017`, `img099` gives `img100`); a
  number written without them stays without them (`10` gives `9`).
- A run of more than 9 digits is a time stamp or an id, and is left alone.
- A neighbour that is found gets its own neighbours, so a longer series is
  followed. No neighbour is asked for twice, and one series (the same folder, text
  before the number and text after it) gets at most 200 neighbours in one run.
- Neighbours are checked like every other candidate: the same "not found"
  recognition, filters, scope, request and rate limits, and stop.
- The option is on by default. `webprobe-headless discover --no-numbers` turns
  it off, and the desktop dialog has "Test numbers next to the number in a
  discovered file's name" under the variant extensions.
