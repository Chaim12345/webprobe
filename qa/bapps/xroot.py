#!/usr/bin/env python3
"""X-root screenshot -> PNG (stdlib only).

MCP shots capture only the egui window; Swing windows shown by the Montoya
bridge (Turbo Intruder, Reshaper, ...) are separate X windows and never
appear in them. This captures the whole X root via xwd and converts with
zlib/struct. Usage: xroot.py OUT.png   (DISPLAY from the environment).
"""
import os
import struct
import subprocess
import sys
import zlib


def main():
    out = sys.argv[1]
    xwd_path = out + ".xwd"
    subprocess.run(["xwd", "-root", "-silent", "-out", xwd_path], check=True)
    with open(xwd_path, "rb") as fh:
        d = fh.read()
    os.remove(xwd_path)
    be = struct.unpack(">25I", d[:100])
    hsize, w, h, bpl = be[0], be[4], be[5], be[12]
    if w == 0 or h == 0 or bpl % w:
        sys.exit(f"unexpected xwd geometry w={w} h={h} bpl={bpl}")
    step = bpl // w
    if step not in (3, 4):
        sys.exit(f"unsupported bytes-per-pixel {step}")
    px = d[hsize:]
    rows = []
    for y in range(h):
        row = bytearray()
        base = y * bpl
        for x in range(w):
            v = int.from_bytes(px[base + x * step:base + (x + 1) * step],
                               "big")
            row += bytes(((v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))
        rows.append(b"\x00" + bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 6))
           + chunk(b"IEND", b""))
    with open(out, "wb") as fh:
        fh.write(png)


if __name__ == "__main__":
    main()
