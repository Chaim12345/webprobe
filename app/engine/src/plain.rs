//! A response as the server meant it: the transfer and content encodings
//! undone.

use webprobe_support::util;

/// A response's body as the server meant it: chunks joined and the content
/// encoding undone.
pub fn decoded_body(resp: &[u8]) -> Vec<u8> {
    let parts = util::parse_http(resp);
    let mut body = resp[parts.head_len.min(resp.len())..].to_vec();
    if util::get_header(&parts.headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        && let Some((plain, _)) = webprobe_codec::codec::decode_chunked(&body)
    {
        body = plain;
    }
    if let Some(encoding) = util::get_header(&parts.headers, "content-encoding") {
        body = webprobe_codec::codec::decode_content(&body, &encoding);
    }
    body
}

/// A response with its body in the clear, so that a value is read from text
/// and not from a compressed or chunked stream.
pub(crate) fn plain(response: &[u8]) -> Vec<u8> {
    let parts = util::parse_http(response);
    if util::get_header(&parts.headers, "Content-Encoding").is_none()
        && util::get_header(&parts.headers, "Transfer-Encoding").is_none()
    {
        return response.to_vec();
    }
    let body = decoded_body(response);
    let head = util::remove_header(response, "Content-Encoding");
    let head = util::remove_header(&head, "Transfer-Encoding");
    let head = util::replace_or_add_header(&head, "Content-Length", &body.len().to_string());
    let mut out = head[..util::parse_http(&head).head_len.min(head.len())].to_vec();
    out.extend_from_slice(&body);
    out
}
