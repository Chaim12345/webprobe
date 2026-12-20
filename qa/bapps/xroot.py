#!/usr/bin/env python3
"""X-root screenshot -> PNG (stdlib only).

MCP shots capture only the egui window; Swing windows shown by the Montoya
bridge (Turbo Intruder, Reshaper, ...) are separate X windows and never
appear in them. This captures the whole X root via xwd and converts with
zlib/struct. Usage: xroot.py OUT.png [--settle N]   (DISPLAY from the
environment). --settle N dumps the root up to N times, a second apart, and
keeps the first dump that matches the one before it, so a Swing repaint that
lags on Xvfb has finished before the capture (#706 item 15).
"""
import os
import shutil
import struct
import subprocess
import sys
import time
import zlib


def main():
    out = sys.argv[1]
    if not os.environ.get("DISPLAY"):
        sys.exit("HARNESS: DISPLAY is not set; xroot captures the QA display only")
    if shutil.which("xwd") is None:
        sys.exit("HARNESS: xwd not found (Debian/Ubuntu package x11-apps); "
                 "see qa/bapps/README.md dependencies (#706 item 20)")
    settle = 1
    if len(sys.argv) > 3 and sys.argv[2] == "--settle":
        settle = max(1, int(sys.argv[3]))
    xwd_path = out + ".xwd"
    d = None
    for i in range(settle):
        if i:
            time.sleep(1)
        subprocess.run(["xwd", "-root", "-silent", "-out", xwd_path], check=True)
        with open(xwd_path, "rb") as fh:
            prev, d = d, fh.read()
        if prev == d:
            break
    else:
        if settle > 1:
            print(f"xroot: screen still changing after {settle} dumps; "
                  "kept the last", file=sys.stderr)
    os.remove(xwd_path)
    be = struct.unpack(">25I", d[:100])
    hsize, w, h, bpl = be[0], be[4], be[5], be[12]
    byte_order = "little" if be[7] == 0 else "big"  # X LSBFirst/MSBFirst
    ncolors = be[19]
    masks = be[14], be[15], be[16]  # red, green, blue
    # The pixel size is the header's bits_per_pixel. bytes_per_line is
    # padded to the scanline pad, so bpl // w is not the pixel size: a
    # packed 24-bit capture with a padded row would be read 4 bytes at a
    # time and every pixel after the first would get wrong colours.
    bpp = be[11]
    step = bpp // 8
    if w == 0 or h == 0 or bpp % 8 or step == 0 or bpl < w * step:
        sys.exit(f"unexpected xwd geometry w={w} h={h} bpl={bpl} bpp={bpp}")
    # Pixel data starts after the header AND the colormap (ncolors
    # entries, 12 bytes each); starting at hsize shifts every row.
    px = d[hsize + ncolors * 12:]
    if len(px) < h * bpl:
        sys.exit(f"short pixel data: {len(px)} < {h * bpl}")

    def channel(v, mask):
        if mask == 0:
            return 0
        shift = (mask & -mask).bit_length() - 1
        c = (v & mask) >> shift
        return c * 255 // (mask >> shift)

    rows = []
    for y in range(h):
        row = bytearray()
        base = y * bpl
        for x in range(w):
            v = int.from_bytes(px[base + x * step:base + (x + 1) * step],
                               byte_order)
            row += bytes(tuple(channel(v, m) for m in masks))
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
