# Saved session actions and Decoder recipes

**Session handling.** Each rule has "Saved actions": save the rule's action
under a name and use it in another rule or another project. The rule keeps its
own name, tools and scope.

**Decoder.** "Recipes" saves the chain of operations on the page and runs it on
another input.

The library is a folder outside the projects (`saved` in WebProbe's data
directory), so secrets stay out of it:

- The secrets of "sign request" and "apply authentication" are never saved. A
  `{{variable}}` reference is.
- The value of "set header", "set cookie" and "set parameter" is saved only with
  "with its value" ticked. A value that a macro fills in (`Bearer {token}`) is
  always saved.
- The keys of Decoder operations are not saved. The recipe stops at such an
  operation, asks for the key, and goes on when it is applied.
- A Decoder operation can take its key from the JWT key store by name: write
  `key:` and the name in the field of the key (`key:signing`), or choose it
  under "Stored key ...". Only the name is saved, in the project and in a
  recipe. A recipe whose key is not in the key store says so and asks for a
  key. Only a secret can be used, not an RSA or EC key. For a key that
  itself starts with `key:`, write `text:` in front of it. Conversion tags do
  not look names up.
- An action names a macro but does not bring it along. The page says when the
  project has no macro of that name.

A settings file, also for `webprobe-headless --config-file`, can name a saved
action in a rule's `actions`:

```json
{"type": "saved_action", "name": "log in"}
```

What is missing for it is in the notes of the import.
