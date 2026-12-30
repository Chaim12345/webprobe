# Sequencer for the agent, extensions in the history filter, an empty site map

- The agent's `sequencer_analyze` runs the same tests as the desktop's Sequencer
  from 100 tokens on: effective entropy, a verdict, its reliability and each test.
  It only had statistics of the characters, which can look good for tokens that are
  easy to guess.
- HTTP history can show only some file extensions ("Show only:" in its filter), as
  the site map can. Burp's setting for it is read and written.
- An empty site map says when no proxy listener is running, or when Proxy traffic is
  not logged.
