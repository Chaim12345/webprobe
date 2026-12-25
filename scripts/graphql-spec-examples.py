#!/usr/bin/env python3
"""The schema examples of the GraphQL specification, for the tests of the
schema file reader (app/api_client/src/graphql/sdl.rs).

Reads the specification's HTML (https://spec.graphql.org/October2021/) and
writes app/api_client/src/graphql/sdl_spec_examples.json: every numbered example
that defines or extends a type, a schema or a directive, as the specification
prints it. Nothing here is written by hand, so the tests check the reader
against the specification's own text.

Usage:
    curl -sSo spec.html https://spec.graphql.org/October2021/
    python3 scripts/graphql-spec-examples.py spec.html [OUTPUT.json]
"""
import html, json, os, re, sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
DEFINES = re.compile(r"^(?:extend\s+)?(?:schema|type|interface|union|enum|input|scalar|directive)\b", re.M)


def main(argv):
    if len(argv) < 2:
        raise SystemExit(__doc__)
    page = open(argv[1], encoding="utf-8").read()
    output = argv[2] if len(argv) > 2 else os.path.join(
        HERE, "..", "app", "api_client", "src", "graphql", "sdl_spec_examples.json")
    examples = []
    for block in re.findall(r'<pre id="example-[0-9a-f]+"[^>]*>(.*?)</pre>', page, re.S):
        number = re.search(r"Example № (\d+)", block)
        if not number:
            continue
        code = re.sub(r"<a [^>]*>.*?</a>", "", block, flags=re.S)
        code = html.unescape(re.sub(r"<[^>]+>", "", code))
        if DEFINES.search(code):
            examples.append({"example": int(number.group(1)), "text": code})
    if len(examples) < 40:
        raise SystemExit(f"only {len(examples)} schema examples found: is this the specification?")
    with open(output, "w", encoding="utf-8") as f:
        json.dump({"source": "GraphQL specification, October 2021 (scripts/graphql-spec-examples.py)",
                   "examples": examples}, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {os.path.normpath(output)}: {len(examples)} examples")


if __name__ == "__main__":
    main(sys.argv)
