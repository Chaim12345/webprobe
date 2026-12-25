#!/usr/bin/env python3
"""Test vectors for JSON Web Encryption, taken from the RFCs' own text.

Reads the plain-text RFCs 3394, 7516, 7517, 7518 and 7520 from a directory
and writes app/support/src/jwe_rfc_vectors.json, which the tests of
support/src/jwe.rs read. Nothing here computes a vector: every value is cut
out of an RFC, so the tests check WebProbe against the RFCs and not against
itself.

Usage:
    for n in 3394 7516 7517 7518 7520; do
        curl -sSO https://www.rfc-editor.org/rfc/rfc$n.txt
    done
    python3 scripts/jose-rfc-vectors.py DIR_WITH_THE_RFCS [OUTPUT.json]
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


def figure(text, number):
    """The block above the caption "Figure N:", as written."""
    at = re.search(rf"^ +Figure {number}:", text, re.M)
    if not at:
        raise SystemExit(f"no Figure {number}")
    return text[: at.start()].rstrip().split("\n\n")[-1]


def figure_joined(text, number):
    """A base64url figure. One that a page break cut in two is several
    blocks: go up while the block above is base64url lines of full width."""
    at = re.search(rf"^ +Figure {number}:", text, re.M)
    if not at:
        raise SystemExit(f"no Figure {number}")
    blocks = text[: at.start()].rstrip().split("\n\n")
    out = [blocks.pop()]
    width = max(len(line) for line in out[0].split("\n"))
    while blocks:
        lines = blocks[-1].split("\n")
        whole = all(re.fullmatch(r"   [A-Za-z0-9_.-]+", line) for line in lines)
        if not (whole and len(lines[-1]) == width and width >= 60):
            break
        out.insert(0, blocks.pop())
    return squeeze("".join(out))


def after(text, heading, pattern, flags=re.S):
    """The first match of `pattern` after the line `heading`."""
    at = text.index(heading)
    found = re.search(pattern, text[at:], flags)
    if not found:
        raise SystemExit(f"nothing like {pattern!r} after {heading!r}")
    return found.group(1) if found.groups() else found.group(0)


def json_after(text, heading):
    """The first indented JSON object after the line `heading`. The RFC
    breaks long values over lines; none of them holds white space."""
    return json.loads(squeeze(after(text, heading, r"\n( +\{.*?\})\n\n")))


def compact_after(text, heading):
    """The first compact token (five dotted parts) after `heading`."""
    block = after(text, heading, r"\n\n((?: +[A-Za-z0-9_-]+\.?\n)+)\n")
    token = squeeze(block)
    if token.count(".") != 4:
        raise SystemExit(f"not a compact JWE after {heading!r}")
    return token


def hex_field(section, name):
    found = re.search(rf"^ +{name} = +((?:[0-9a-f]{{2}}[ \n]+)+)", section, re.M)
    if not found:
        raise SystemExit(f"no {name}")
    return squeeze(found.group(1))


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    directory = argv[1]
    output = argv[2] if len(argv) > 2 else os.path.join(
        HERE, "..", "app", "support", "src", "jwe_rfc_vectors.json")
    out = {"source": "RFC 3394, RFC 7516, RFC 7517, RFC 7518, RFC 7520 (scripts/jose-rfc-vectors.py)"}

    # RFC 3394 section 4: AES key wrap.
    t = rfc(directory, 3394)
    wraps = []
    for number in range(1, 7):
        start = t.index(f"\n4.{number} Wrap")
        section = t[start: t.find(f"\n4.{number + 1} Wrap", start)]
        field = lambda name: squeeze(re.search(
            rf"^ +{name}:?\s*((?:[0-9A-F]{{16,}}[ \n]+)+)", section, re.M).group(1)).lower()
        wrap = {"section": f"4.{number}", "kek": field("KEK"),
                "key": field("Key Data"), "wrapped": field("Ciphertext")}
        if len(wrap["wrapped"]) != len(wrap["key"]) + 16:
            raise SystemExit(f"RFC 3394 4.{number}: the ciphertext is not 8 bytes longer than the key")
        wraps.append(wrap)
    out["rfc3394"] = wraps

    # RFC 7518 appendix B: AES-CBC with HMAC-SHA2.
    t = rfc(directory, 7518)
    cbc = []
    for number, enc in ((1, "A128CBC-HS256"), (2, "A192CBC-HS384"), (3, "A256CBC-HS512")):
        start = t.index(f"\nB.{number}.  Test Cases for AES_")
        end = t.index("\nB.%d." % (number + 1), start) if number < 3 else t.index("\nAppendix C.", start)
        section = t[start:end]
        cbc.append({"section": f"B.{number}", "enc": enc,
                    **{name.lower(): hex_field(section, name) for name in ("K", "P", "IV", "A", "E", "T")}})
    out["rfc7518_b"] = cbc

    # RFC 7518 appendix C: ECDH-ES key agreement.
    start = t.index("\nAppendix C.  Example ECDH-ES Key Agreement Computation")
    section = t[start:]
    keys = re.findall(r"\n( +\{\"kty\":\"EC\",.*?\})\n", section, re.S)
    out["rfc7518_c"] = {
        "alice": json.loads(keys[0]), "bob": json.loads(keys[1]),
        "enc": "A128GCM", "apu": "QWxpY2U", "apv": "Qm9i",
        "derived": after(section, "base64url-encoded representation of this derived key is:", r"\n\n +([A-Za-z0-9_-]+)\n"),
    }
    if "\"apu\":\"QWxpY2U\"" not in section or "\"apv\":\"Qm9i\"" not in section:
        raise SystemExit("RFC 7518 appendix C: apu or apv not as expected")

    # RFC 7516 appendix A: three whole tokens with their keys and plaintexts.
    t = rfc(directory, 7516)
    a = []
    for name, key_heading, final_heading, plaintext in (
        ("A.1", "\nA.1.3.  Key Encryption", "\nA.1.7.  Complete Representation",
         "The true sign of intelligence is not knowledge but imagination."),
        ("A.2", "\nA.2.3.  Key Encryption", "\nA.2.7.  Complete Representation",
         "Live long and prosper."),
        ("A.3", "\nA.3.3.  Key Encryption", "\nA.3.7.  Complete Representation",
         "Live long and prosper."),
    ):
        if f'"{plaintext}"' not in " ".join(t.split()):
            raise SystemExit(f"RFC 7516 {name}: plaintext not found")
        a.append({"section": name, "jwk": json_after(t, key_heading),
                  "compact": compact_after(t, final_heading), "plaintext": plaintext})
    out["rfc7516_a"] = a

    # RFC 7517 appendix C: a password-encrypted key.
    t = rfc(directory, 7517)
    password = "Thus from my lips, by yours, my sin is purged."
    if f"\n     {password}\n" not in t:
        raise SystemExit("RFC 7517 appendix C: password not found")
    out["rfc7517_c"] = {"password": password,
                        "compact": compact_after(t, "\nC.9.  Complete Representation")}

    # RFC 7520 section 5: the cookbook.
    t = rfc(directory, 7520)
    dash = "\u2013"
    plaintext = "".join(re.findall(r'"(.*?)"', figure(t, 72))).replace("\\xe2\\x80\\x93", dash)
    password = squeeze(figure(t, 96)).replace("\\xe2\\x80\\x93", dash)
    b64 = lambda n: figure_joined(t, n)

    def jwk(number):
        """A key figure: from its opening brace to the caption. The RFC breaks
        long values over lines, and none of them holds white space."""
        at = re.search(rf"^ +Figure {number}:", t, re.M).start()
        return json.loads(squeeze(t[t.rindex("\n   {\n", 0, at): at]))

    out["rfc7520"] = {
        "plaintext": plaintext,
        "cases": [
            {"section": "5.1", "jwk": jwk(73), "cek": b64(74), "iv": b64(75), "header": b64(78), "compact": b64(81)},
            {"section": "5.2", "jwk": jwk(84), "cek": b64(85), "iv": b64(86), "header": b64(89), "compact": b64(92)},
            {"section": "5.3", "password": password, "cek": b64(97), "iv": b64(98), "header": b64(102), "compact": b64(105)},
            {"section": "5.4", "jwk": jwk(108), "cek": b64(109), "iv": b64(110), "ephemeral": jwk(111), "header": b64(114), "compact": b64(117)},
            {"section": "5.5", "jwk": jwk(120), "iv": b64(121), "ephemeral": jwk(122), "agreed": b64(123), "header": b64(125), "compact": b64(128)},
            {"section": "5.6", "jwk": jwk(130), "iv": b64(131), "header": b64(133), "compact": b64(136)},
            {"section": "5.7", "jwk": jwk(138), "cek": b64(139), "iv": b64(140), "wrap_iv": b64(141), "header": b64(145), "compact": b64(148)},
            {"section": "5.8", "jwk": jwk(151), "cek": b64(152), "iv": b64(153), "header": b64(156), "compact": b64(159)},
            {"section": "5.9", "jwk": jwk(151), "cek": b64(163), "iv": b64(164), "header": b64(167), "compact": b64(170), "compressed": b64(162)},
        ],
    }
    for case in out["rfc7520"]["cases"]:
        if case["compact"].count(".") != 4 or not case["compact"].startswith(case["header"] + "."):
            raise SystemExit(f"RFC 7520 {case['section']}: the token does not start with its header")

    with open(output, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {os.path.normpath(output)}")


if __name__ == "__main__":
    main(sys.argv)
