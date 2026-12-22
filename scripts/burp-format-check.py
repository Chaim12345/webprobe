#!/usr/bin/env python3
"""Check docs/specs/BURP-PROJECT-FORMAT.md against Burp itself.

Our own parser reading a file proves little: the real test is whether Burp
opens a file written from the spec. This takes a project Burp wrote, copies
it and changes the first Proxy history item of the copy using only the layouts
in the spec: it appends a new request byte array (the old request plus one
header), repoints the item at it, sets its highlight to red and moves the
header's next-free pointer.

    python3 -I scripts/burp-format-check.py IN.burp OUT.burp

Then open OUT.burp in Burp. It should load with no error or repair prompt, and
the first Proxy history row should be red with the header X-WebProbe-Check in
its request. Only that result validates the layout. The input is not written.
"""
import struct
import sys


def main(source, target):
    data = bytearray(open(source, "rb").read())
    u = lambda fmt, at: struct.unpack_from(fmt, data, at)[0]
    if data[:4] != bytes.fromhex("66858280"):
        sys.exit("not a Burp project")
    if u(">q", 48) != 2**63 - 1:
        sys.exit("split projects are not handled")

    def record(at):
        while data[at] & 1:
            at = u(">Q", at + 1)
        return {
            data[at + 4 + 3 * i]: at + u(">H", at + 5 + 3 * i)
            for i in range(data[at + 3])
        }

    def slots(array):
        count = u(">i", array + 4)
        return [u(">Q", array + 8 + 8 * i) for i in range(count)]

    proxy = record(u(">Q", record(u(">Q", 64))[1]))
    paged = record(u(">Q", proxy[0]))
    if u(">i", paged[0]) == 0:
        sys.exit("the project has no Proxy history")
    pages = record(u(">Q", paged[2]))
    page = slots(u(">Q", pages[1]))[0]
    item = record(slots(page)[0])

    old = u(">Q", item[15])
    request = bytes(data[old + 8 : old + 8 + u(">i", old + 4)])
    head, separator, body = request.partition(b"\r\n\r\n")
    if not separator:
        sys.exit("the first item's request has no head (an HTTP/2 item?)")
    request = head + b"\r\nX-WebProbe-Check: 1" + separator + body

    at = u(">Q", 56)
    at += at % 2
    array = struct.pack(">ii", 8 + len(request), len(request)) + request
    end = at + len(array)
    if end > len(data):
        # Burp grows a project by doubling, 128 MiB at most at a time; keep
        # the size one it would make.
        size = len(data)
        while size < end:
            size += min(size, 128 << 20)
        data.extend(bytes(size - len(data)))
    data[at:end] = array
    struct.pack_into(">Q", data, item[15], at)
    struct.pack_into(">Q", data, 56, end)
    data[item[13]] = 1  # red

    with open(target, "xb") as out:
        out.write(data)
    print(f"wrote {target}: request {u('>i', old + 4)} -> {len(request)} bytes at {at}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
