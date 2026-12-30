# Repeater: settings for one tab

- The gear beside Send now changes the settings of the tab it is in: whether
  Content-Length is updated, how redirections are followed, line endings,
  connection reuse and the HTTP/2 options. The other tabs keep following
  Repeater's settings, which are in the Repeater menu and in Settings.
- The gear is coloured in a tab with settings of its own. "Restore global
  defaults" lets the tab follow Repeater's settings again.
- A tab's settings go with it when it is duplicated, reopened or saved in a
  project, and each tab of a group is sent with its own.
- A group of HTTP/1 tabs can be sent in parallel while HTTP/1 connection reuse is
  on. It was refused, though each request has a connection of its own.
- Conversion tags and the timeout of streaming responses stay one setting for all
  tabs.
- "Strip Connection header over HTTP/2" is saved in the project. It came back
  switched on before.
