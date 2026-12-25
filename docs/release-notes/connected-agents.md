# Control over connected agents

Settings > Suite > REST API > **Connected agents** has a row for each API key.
There you can:

- give the connection a name
- choose its tools: all, the ones that only read, or a list of your own. A tool
  that a later version adds is not allowed until you choose it.
- pause it. This holds while the service runs, for every route of the API, and
  stops the calls that are running. What a call started in the background goes
  on until you stop it: a scan, a crawl, a high-rate attack.
- look at its newest calls: time, tool, arguments and result, refused ones too

A key you have not set up may use every tool, as before. An agent that is
refused a call is told why.

**What an agent made** is marked in cyan: a diamond on a Repeater tab, with the
agent's name when you point at it, and the highlight of an Organizer item. Both
are saved with the project; the mark of a tab keeps the name you gave the
connection, and nothing else of it. You can change the highlight as any other.

**One key for each agent.** A connection is known by its API key, not by the
name a client sends about itself. With "Allow access without API key" on, an
agent can leave its key out, so there is only one row then, for everybody.

**A new key in place of an old one.** When you remove a key that was limited, a
new key is held back: it may do nothing until you give it the old limits or
choose its tools. "Forget" drops the limits of the removed key, and new keys may
use every tool again. A key that has worked before is not held back. Access
without a key is held back in the same way while any key is limited.
`webprobe-headless api` has no window to ask in and does not hold keys back.

**The list of calls** is not saved. It shows numbers, switches, a few short
words, host names, and of an address only the server. Of any other text it shows
only the length, because secrets can stand there.

**Limits.** The settings are in `agent-connections.json` in the settings
folder, with a hash in place of each key. If that file cannot be read, no agent
may use a tool until it is put right. A running WebProbe does not see what
another one changed there. This keeps an agent within bounds; it does not hold
back a program that runs as you and can read files itself, nor an agent that
may use a tool that runs code or writes files, such as `extension_load` or
`project_save`.
