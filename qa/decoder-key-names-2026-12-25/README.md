# Decoder and saved lists in the running app (#2095, #2111)

Taken on 2026-12-25 on Linux with Xvfb and the software renderer, debug build,
window 900 by 700, with a home folder made for the look. Every key and value
in the pictures is made up.

| Picture | What it shows |
|---|---|
| `before-form-dark.png` | #2140 as it was: the form of an operation between "Transform ..." and "Smart decode", dark theme |
| `stored-key-used-light.png` | HMAC with the stored key "signing": the field holds `key:signing`, the stage says which key |
| `recipe-asks-for-missing-key.png` | a recipe that names a key the key store does not have: the form opens with the name and says what to do |
| `saved-actions-two-rules.png` | two rules with "Saved actions" open: the message is under the rule that was changed only |

Frame times were not measured: they mean nothing in a debug build.
