# Headless scan of a saved request

`webprobe-headless scan --request FILE` audits a whole request read from a file: a POST, a JSON body, a request that carries a session cookie or token. Before, the headless scan took only URLs and sent a plain GET to each.

The file is a raw HTTP request, as copied from the proxy history or Repeater. The target is its `Host` header; add `--https` to send over TLS. `--request` can be given several times and beside URLs. The request is sent once as written, and that exchange is audited.

Line endings of the head are normalised to CRLF, and `Content-Length` is set to the body's real length, so a file saved in an editor works. A trailing newline the editor added after the body is sent as part of the body.

`--https` applies to every `--request` of the run. The request files are not crawled from: `--crawl` applies to the URLs only.
