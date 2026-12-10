# Montoya message editor corpus (#635)

`EditorCorpus.java` exercises the editors an extension creates with
`userInterface().createRawEditor`, `createHttpRequestEditor`,
`createHttpResponseEditor` and `createWebSocketMessageEditor`: option
arguments, contents round trips, the modified flag, the caret and selection,
null messages, read-only and editable state, and the component names
extensions look up. User edits and selections are made through the editor's
own text area (found by Burp's name for it, `syntaxTextArea`).

`burp-2026.7.1-editors.txt` is its output inside Burp Suite Professional
2026.7.1 (build 51467): `EditorExt.java` loaded as an extension in an
isolated Burp (own home directory, Xvfb, fresh project file, `project.json`
as the project options), run twice on 2026-12-10 with identical output.

What the run shows about Burp:

- A null options array, or a null option, throws `NullPointerException`.
- Setting a message (request, response or contents) leaves the editor
  unmodified and the caret at 0; an edit typed into the text area marks it
  modified, and setting a message again clears that.
- `setCaretPosition` clamps to the text: -1 gives 0, a position past the end
  gives the end.
- `setRequest(null)` empties the editor and `getRequest()` is then null; a
  request set without a service reads back without one. `setResponse(null)`
  and `setContents(null)` empty the editor. Bytes 0x00-0xff round trip.
- `READ_ONLY` and `setEditable(false)` make the text area read-only.
- `uiComponent()` is a `JComponent`: named `messageAnalyser` for an HTTP
  or WebSocket editor, unnamed for a raw editor, with a `messageEditor` that
  holds the `syntaxTextArea`.

Not compared, because Burp builds it lazily and the result depends on timing:
what a fresh request editor's `getRequest()` returns (null or an empty
request, across runs), and the rest of the component tree (the Pretty, Raw
and Hex tabs, their toggles, and a GraphQL tab that appears later).

WebProbe runs the same corpus in `montoya_editors_match_burp`
(engine/src/ext_host.rs), with `EditorCorpusExtension.java` in
`app/sidecar/stage-tests/` (the corpus, unchanged but for the class name).
