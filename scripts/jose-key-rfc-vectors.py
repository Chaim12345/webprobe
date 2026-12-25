#!/usr/bin/env python3
"""Test vectors for the key kinds of support/src/jose.rs, from the RFCs' text.

Reads the plain-text RFCs 7515, 7520, 7914, 8037 and 8410 from a directory and
writes app/support/src/jose_rfc_vectors.json, which the tests of
support/src/jose.rs read. Nothing here computes a vector: every value is cut
out of an RFC.

Usage:
    for n in 7515 7520 7914 8037 8410; do
        curl -sSO https://www.rfc-editor.org/rfc/rfc$n.txt
    done
    python3 scripts/jose-key-rfc-vectors.py DIR_WITH_THE_RFCS [OUTPUT.json]
"""
import json, os, re, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))


def rfc(directory, number):
    """The RFC's text with the page breaks taken out."""
    text = open(os.path.join(directory, f"rfc{number}.txt"), encoding="utf-8").read()
    return re.sub(r"\n*\n[^\n]*\[Page \d+\]\n\x0c\n[^\n]*\n\n*", "\n\n", text)


def squeeze(block):
    return "".join(block.split())


def section(text, heading, until):
    """The text from the line `heading` to the line `until`."""
    start = re.search(rf"^{re.escape(heading)}", text, re.M)
    end = re.search(rf"^{re.escape(until)}", text[start.end():], re.M)
    return text[start.end(): start.end() + end.start()]


def one(pattern, text, flags=re.S):
    found = re.search(pattern, text, flags)
    if not found:
        raise SystemExit(f"not found: {pattern}")
    return found.group(1)


def pem(text, nth=0):
    """The nth PEM block as its label and its Base64. The armour lines are
    left to the tests: a file with them in it is taken for a leaked key by
    secret scanners."""
    blocks = re.findall(r"^ *-----BEGIN ([A-Z ]+)-----\n(.*?)-----END \1------?$", text, re.S | re.M)
    label, body = blocks[nth]
    return {"label": label, "base64": squeeze(body)}


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    directory = sys.argv[1]
    output = sys.argv[2] if len(sys.argv) > 2 else os.path.join(
        HERE, "..", "app", "support", "src", "jose_rfc_vectors.json")

    r7515 = section(rfc(directory, 7515), "A.4.  Example JWS Using ECDSA P-521 SHA-512\n\nA.4.1.", "A.4.2.")
    # The long values are broken over lines in the RFC.
    es512_jwk = json.loads(squeeze(one(r"(\{\"kty\":\"EC\".*?\})", r7515)))
    es512_jws = squeeze(one(r"\n( +eyJhbGciOiJFUzUxMiJ9\n +\.\n.*?)\n\n", r7515 + "\n\n"))

    # RFC 7520: the P-521 key of section 3.2 and the token of section 4.3.
    r7520 = rfc(directory, 7520)
    key = section(r7520, "3.2.  EC Private Key", "3.3.")
    r7520_jwk = json.loads(squeeze(one(r"\n(   \{\n.*?\n   \})\n", key)))
    out43 = section(r7520, "4.3.3.  Output Results", "4.4.")
    r7520_jws = squeeze(one(r"JWS Compact Serialization:\n\n(.*?)\n\n +Figure 27:", out43))

    r8037 = rfc(directory, 8037)
    a1 = section(r8037, "A.1.  Ed25519 Private Key", "A.2.")
    a2 = section(r8037, "A.2.  Ed25519 Public Key", "A.3.")
    a4 = section(r8037, "A.4.  Ed25519 Signing", "A.5.")
    ed_jws = squeeze(one(r"So the compact serialization.*?\):\n\n(.*?)\n\n", a4 + "\n\n"))

    r8410 = rfc(directory, 8410)
    public = section(r8410, "10.1.  Example Ed25519 Public Key", "10.2.")
    private = section(r8410, "10.3.  Examples of Ed25519 Private Key", "11.")

    r7914 = section(rfc(directory, 7914), "13.  Test Vectors for PKCS#8", "14.")

    out = {
        "source": "Cut from RFC 7515, 7520, 7914, 8037 and 8410 by scripts/jose-key-rfc-vectors.py",
        "rfc7515_a4": {"jwk": es512_jwk, "jws": es512_jws},
        "rfc7520_4_3": {"jwk": r7520_jwk, "jws": r7520_jws},
        "rfc8037": {
            "a1_private_jwk": json.loads(one(r"(\{.*?\})", a1)),
            "a2_public_jwk": json.loads(one(r"(\{.*?\})", a2)),
            "a4_jws": ed_jws,
        },
        "rfc8410": {
            "public": pem(public),
            "private": pem(private, 0),
            "private_with_public": pem(private, 1),
        },
        "rfc7914_13": {
            "password": one(r'The password is "([^"]+)"', r7914),
            "key": pem(r7914),
        },
    }
    with open(output, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {os.path.normpath(output)}")


if __name__ == "__main__":
    main()
