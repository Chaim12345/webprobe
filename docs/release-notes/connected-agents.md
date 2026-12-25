# Control over connected agents

Settings > Suite > REST API > **Connected agents** has a row for each API key.
There you can:

- give the connection a name
- choose its tools: all, the ones that only read, or a list of your own. A tool
  that a later version adds is not allowed until you choose it.
- pause it. This holds while the service runs, for every route of the API, and
  stops the calls that are running. A scan that was started goes on until you
  stop it.
- look at its newest calls: time, tool, arguments and result, refused ones too

A key you have not set up may use every tool, as before. An agent that is
refused a call is told why.

**One key for each agent.** A connection is known by its API key, not by the
name a client sends about itself. With "Allow access without API key" on, an
agent can leave its key out, so there is only one row then, for everybody.

**A new key in place of an old one.** When you remove a key that was limited, a
new key is held back: it may do nothing until you give it the old limits or
choose its tools. The same holds for access without a key. "Forget" drops the
limits of the removed key, and new keys may use every tool again.
`webprobe-headless api` has no window to ask in and does not hold keys back.

**The list of calls** is not saved. It shows numbers, switches, a few short
words, host names, and addresses without user, password, query and parts of the
path that could be a token. Of any other text it shows only the length, because
secrets can stand there.

**Limits.** The settings are in `agent-connections.json` in the settings
folder, with a hash in place of each key. If that file cannot be read, no agent
may use a tool until it is put right. A running WebProbe does not see what
another one changed there. This keeps an agent within bounds; it does not hold
back a program that runs as you and can read files itself, nor an agent that
may use a tool that runs code or writes files, such as `extension_load`.
