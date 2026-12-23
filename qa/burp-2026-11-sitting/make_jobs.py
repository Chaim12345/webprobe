#!/usr/bin/env python3
"""Write the raw requests SitAudit audits, one directory per job.

    make_jobs.py JOB OUT_DIR [TARGET_LOG]

JOB: rv8, rv24, rv9-freq, rv9-flaky, rv9-ineffective, rv15-cl-te,
rv15-consistent, rv15-te-cl, or rv15-burpsy (needs the target's start-up
listing, for the random ports of its desync listeners).
"""
import os, re, sys

RELAY, FIXTURES, PAIR = 3011, 3031, 3021
# The eight RV-22 URLs and the seven RV-23 dialect rows.
RV22 = ["/ij/vehicles?id=1", "/ij/jobs?queue=seed", "/ij/xss/decode/html?term=seed",
        "/ij/xss/decode/backslash?term=seed", "/ij/xss/decode/overlong?term=seed",
        "/ij/xss/decode/invalid?term=seed", "/nullbyte/img?src=owl.jpg", "/nullbyte/gallery?src=owl.jpg"]
RV23 = ["/ij/dialect/mysql/orders?id=7", "/ij/dialect/mysql-filtered/orders?id=7",
        "/ij/dialect/oracle/staff?name=seed", "/ij/dialect/sqlite/notes?id=7",
        "/ij/dialect/db2/ledger?sort=amount", "/ij/dialect/h2/cars?id=1",
        "/ij/dialect/hsqldb/parts?code=seed"]


def request(port, target, method="GET", headers=(), body=b""):
    head = [f"{method} {target} HTTP/1.1", f"Host: 127.0.0.1:{port}",
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64) rv-sitting",
            "Accept: text/html,*/*;q=0.8", "Connection: keep-alive", *headers]
    if body:
        head.append(f"Content-Length: {len(body)}")
    return "\r\n".join(head).encode() + b"\r\n\r\n" + body


def rv8():
    """One request for each kind of insertion point."""
    def typed(kind, body):
        return [f"Content-Type: {kind}"], body
    cases = {
        "query-text": ("/rv8/query-text?name=alpha", "GET", [], b""),
        "query-int": ("/rv8/query-int?id=7", "GET", [], b""),
        "path": ("/rv8/path/folder/file.txt", "GET", [], b""),
        "cookie": ("/rv8/cookie", "GET", ["Cookie: pref=alpha"], b""),
        "header": ("/rv8/header", "GET", ["Referer: http://127.0.0.1:3031/from", "X-Forwarded-For: 127.0.0.1"], b""),
        "form": ("/rv8/form", "POST", *typed("application/x-www-form-urlencoded", b"name=alpha")),
        "json": ("/rv8/json", "POST", *typed("application/json", b'{"name":"alpha","n":7}')),
        "xml": ("/rv8/xml", "POST", *typed("application/xml", b"<r><name>alpha</name></r>")),
        "multipart": ("/rv8/multipart", "POST", *typed(
            "multipart/form-data; boundary=rvb",
            b'--rvb\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n'
            b"Content-Type: text/plain\r\n\r\nalpha\r\n--rvb--\r\n")),
    }
    return {name: request(FIXTURES, *case) for name, case in cases.items()}


def desync(target_log):
    out = {}
    for line in open(target_log):
        m = re.match(r"\s+(?:VULNERABLE|safe)\s+GET\s+(/desync/\S+).*\(on http://127\.0\.0\.1:(\d+)\)", line)
        if m:
            out[m[1].strip("/").replace("/", "-")] = request(int(m[2]), m[1])
    return out


def jobs(name, target_log=None):
    if name == "rv8":
        return rv8()
    if name == "rv24":
        return {f"{i:02}": request(RELAY, t) for i, t in enumerate(RV22 + RV23)}
    if name == "rv9-freq":
        return {f"{i:02}": request(FIXTURES, f"/freq/{i:02}?q=seed") for i in range(1, 31)}
    if name == "rv9-flaky":
        return {f"{p:03}": request(FIXTURES, f"/flaky/{p}?q=seed") for p in (25, 50, 75, 100)}
    if name == "rv9-ineffective":
        return {how: request(FIXTURES, f"/ineffective/{how}?q=seed")
                for how in ("reflect", "encode", "strip", "fixed")}
    pair = {"rv15-cl-te": PAIR, "rv15-consistent": PAIR + 2, "rv15-te-cl": PAIR + 4}
    if name in pair:
        return {"get": request(pair[name], "/"),
                "post": request(pair[name], "/", "POST",
                                ["Content-Type: application/x-www-form-urlencoded"], b"a=1")}
    if name == "rv15-burpsy" and target_log:
        return desync(target_log)
    raise SystemExit(__doc__)


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        raise SystemExit(__doc__)
    made = jobs(sys.argv[1], sys.argv[3] if len(sys.argv) == 4 else None)
    if not made:
        raise SystemExit("no requests to write")
    os.makedirs(sys.argv[2], exist_ok=True)
    for name, raw in made.items():
        with open(os.path.join(sys.argv[2], name + ".req"), "wb") as f:
            f.write(raw)
    print(len(made), "requests in", sys.argv[2])
