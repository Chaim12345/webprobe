# Reflected XSS behind a filter that knows the usual payloads

An application that takes `<script>`, `<img>` or `alert` out of its input but
shows everything else as it was sent is still open to cross-site scripting. The
scanner tried two or three payloads and gave up.

When they do not come back, it now sends a made-up tag, or a plain word where
the script was. When that is shown unencoded, it tries other scripts, other
event handlers and other tags, among them a tag with a made-up name, which is
on no list. A page that encodes its output costs one more request for each way
of sending the value.
