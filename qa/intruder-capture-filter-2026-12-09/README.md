# Intruder capture filter (2026-12-09)

Burp Suite Professional (build 51467): the Intruder attack has an "Apply capture filter"
toggle (`intruderCaptureFilterEnabledToggle`) and a dialog (`burp.Zr3g`) with "Capture by
status code" (2xx/3xx/4xx/5xx), "Capture by annotation", "Capture by response type",
"Capture by search term" (Regex, Case sensitive, Negative search), "Discard items without
responses", Show all / Hide all.

WebProbe keeps the same conditions except annotation (a result has no annotation when it
is captured). Response type uses the history filter's MIME groups. `settings.png`: the
section in Intruder > Settings, QA app on :97 with egui-mcp, "Apply capture filter" on.
