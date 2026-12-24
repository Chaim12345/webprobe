#!/usr/bin/env python3
"""RV-8: what two Burp builds sent for the same requests (fixtures.py logs).

    payload_diff.py OLD.jsonl NEW.jsonl > diff.md

Requests are grouped by the seed they came from (/rv8/<kind>). Random
numbers and tokens are masked first, so only the shape of a request counts.
A random word of letters only is not masked: read such pairs by eye.
A request without an /rv8/ path (a discovery probe) goes under "other".
"""
import base64, collections, json, re, sys, urllib.parse


def mask(text):
    text = re.sub(r"(?<![A-Za-z0-9])(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{8,}", "{token}", text)
    text = re.sub(r"\d{3,}", "{n}", text)
    return text


def shapes(path):
    out = collections.defaultdict(collections.Counter)
    for line in open(path):
        e = json.loads(line)
        if "line" not in e:
            raw = base64.b64decode(e["partial"]).decode("latin-1")
            text, key = "PARTIAL " + raw, re.search(r"/rv8/([a-z-]+)", raw)
        else:
            headers = [h for h in e["headers"] if not h.lower().startswith("content-length:")]
            body = base64.b64decode(e["body"]).decode("latin-1")
            text = "\n".join([e["line"], *headers, "", body])
            key = re.search(r"/rv8/([a-z-]+)", urllib.parse.unquote(e["line"]))
        out[key[1] if key else "other"][mask(text)] += 1
    return out


def brief(shape, plain):
    """The lines of a request that are not in every plain one."""
    lines = [l for l in shape.split("\n") if l and l not in plain]
    return " / ".join(lines)[:300].replace("|", "\\|").replace("`", "'")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    old, new = shapes(sys.argv[1]), shapes(sys.argv[2])
    print("| seed | requests old | requests new | shapes only old | shapes only new |")
    print("|---|---:|---:|---:|---:|")
    for k in sorted(set(old) | set(new)):
        print(f"| {k} | {sum(old[k].values())} | {sum(new[k].values())} "
              f"| {len(set(old[k]) - set(new[k]))} | {len(set(new[k]) - set(old[k]))} |")
    for k in sorted(set(old) | set(new)):
        plain = {"Accept: text/html,*/*;q=0.8", "Connection: keep-alive", mask("Host: 127.0.0.1:3031")}
        for title, only in (("old", set(old[k]) - set(new[k])), ("new", set(new[k]) - set(old[k]))):
            if only:
                print(f"\n## {k}: only {title}\n")
                for shape in sorted(only):
                    print(f"- `{brief(shape, plain)}`")
