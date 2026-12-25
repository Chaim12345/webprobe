#!/usr/bin/env python3
"""Append two Proxy history items to a copy of a Burp project.

Stage 1 of writing Burp projects (docs/specs/BURP-PROJECT-FORMAT.md, section
"Writing"): only Burp opening the result validates the layout.

    python3 -I scripts/burp-append-check.py IN.burp OUT.burp [REPEAT]

With REPEAT the pair is appended that many times (default once): 100 or more
makes the history lists take a new page (200 slots) and the file double.

IN is only read; OUT must not exist. It works on a project written by the
Burp whose schema version is below, with Proxy history already in it, and
refuses anything else.

Item A: GET  http://127.0.0.1:8008/webprobe-added-1, 200, comment
        "from WebProbe" (the plain string field 12, with field 27 null)
Item B: POST http://127.0.0.1:8008/webprobe-added-2 with body a=1, 404,
        empty notes written the way Burp writes them

Copied from the first existing item because a new record has no other source:
  * the proxy listener port (field 14);
  * for item B, the pointer to the shared empty text in its notes record.
Field 127 is not copied: 2048079167 is the constant the schema class itself
gives it. No field whose meaning is unknown is written. The URL record's
field 4 (a lazy cache) and both cached hash fields of new records are left
empty, except the editable string's hash, which is computed.

If IN's service registry has no 127.0.0.1:8008 one is written and registered.
app/project/src/burp_project/write.rs writes the same records.
"""
import struct
import sys
import time

SCHEMA = 231
ITEM_CLASS_CONSTANT = 2048079167
# Field ids of an HTTP history record as Burp writes it, in table order, with
# the width of each value. 12 is added for a plain comment.
ITEM = [(127, 4), (0, 4), (1, 8), (2, 8), (3, 8), (4, 8), (5, 1), (6, 2), (7, 2),
        (8, 4), (9, 8), (10, 8), (11, 8), (13, 1), (14, 4), (15, 8), (16, 8),
        (17, 8), (18, 8), (19, 8), (20, 8), (21, 8), (22, 8), (23, 8), (24, 1),
        (25, 1), (26, 1), (27, 8), (28, 8), (29, 8), (30, 8)]
HTML = 0x0100
# The most Burp adds to a project file at a time.
GROWTH_STEP = 128 << 20


class Project:
    def __init__(self, data):
        self.data = data
        if data[:4] != bytes.fromhex("66858280") or self.i32(4) != 1:
            sys.exit("not a Burp project of a known container format")
        if self.u16(14) != SCHEMA:
            sys.exit(f"schema version {self.u16(14)}: only {SCHEMA} is understood")
        if self.u64(48) != 2**63 - 1:
            sys.exit("split projects (.cont files) are not handled")

    def u16(self, at):
        return struct.unpack_from(">H", self.data, at)[0]

    def i32(self, at):
        return struct.unpack_from(">i", self.data, at)[0]

    def u64(self, at):
        return struct.unpack_from(">Q", self.data, at)[0]

    # Reading.

    def record(self, at):
        """(field id -> value address) of the record at 'at'."""
        hops = 0
        while self.data[at] & 1:
            at = self.u64(at + 1)
            hops += 1
            if hops > 64:
                sys.exit("forward pointers form a loop")
        return {self.data[at + 4 + 3 * i]: at + self.u16(at + 5 + 3 * i)
                for i in range(self.data[at + 3])}

    def child(self, fields, field):
        return self.record(self.u64(fields[field]))

    def capacity(self, array):
        return self.i32(array + 4)

    def plain(self, at):
        fields = self.record(at)
        size = self.i32(fields[0])
        if size == 0:
            return []
        array = self.u64(fields[1])
        return [self.u64(array + 8 + 8 * i) for i in range(size)]

    def paged(self, at):
        fields = self.record(at)
        size, width, start = (self.i32(fields[i]) for i in (0, 1, 3))
        if size == 0:
            return []
        pages = self.plain(self.u64(fields[2]))
        return [self.u64(pages[i // width] + 8 + 8 * (i % width))
                for i in range(start, start + size)]

    def string(self, at):
        if not at:
            return None
        chars = self.u64(self.record(at)[0])
        count = self.i32(chars + 4)
        return self.data[chars + 8 : chars + 8 + 2 * count].decode("utf-16-be")

    def text(self, at):
        fields = self.record(at)
        length = self.i32(fields[0])
        units = b""
        for chunk in self.plain(self.u64(fields[3])):
            units += self.data[chunk + 8 : chunk + 8 + 2 * self.capacity(chunk)]
        return units[: 2 * length].decode("utf-16-be")

    def byte_array(self, at):
        return bytes(self.data[at + 8 : at + 8 + self.i32(at + 4)])

    # Writing. Everything new goes at the header's next-free address.

    def alloc(self, blob):
        at = self.u64(56)
        at += at % 2
        end = at + len(blob)
        if end > len(self.data):
            size = len(self.data)
            while size < end:
                size += min(size, GROWTH_STEP)
            self.data.extend(bytes(size - len(self.data)))
        self.data[at:end] = blob
        struct.pack_into(">Q", self.data, 56, end)
        return at

    def new_record(self, variant, fields):
        """fields: (id, packed value) in table order."""
        offset = 4 + 3 * len(fields)
        table = bytes([0, variant, 0, len(fields)])
        for field, value in fields:
            table += struct.pack(">BH", field, offset)
            offset += len(value)
        return self.alloc(table + b"".join(value for _, value in fields))

    def new_array(self, count, data):
        return self.alloc(struct.pack(">ii", 8 + max(len(data), 1), count)
                          + (data or b"\0"))

    def new_bytes(self, data):
        return self.new_array(len(data), data)

    def new_string(self, text):
        units = text.encode("utf-16-be")
        chars = self.new_array(len(units) // 2, units)
        return self.new_record(0, [(0, ptr(chars)), (1, i32(0))])

    def new_pointers(self, items, capacity):
        slots = items + [0] * (capacity - len(items))
        return self.new_array(capacity, b"".join(map(ptr, slots)))

    def new_text(self, text):
        """An editable string: chunks of 32 characters."""
        units = text.encode("utf-16-be")
        chunks = [self.new_array(32, units[i : i + 64].ljust(64, b"\0"))
                  for i in range(0, len(units), 64)]
        array = self.new_pointers(chunks, max(10, len(chunks)))
        chunk_list = self.new_record(0, [(0, i32(len(chunks))), (1, ptr(array))])
        code = 0
        for i in range(0, len(units), 2):
            code = (31 * code + int.from_bytes(units[i : i + 2], "big")) & 0xFFFFFFFF
        return self.new_record(0, [(0, i32(len(units) // 2)),
                                   (1, struct.pack(">I", code)),
                                   (2, i32(32)), (3, ptr(chunk_list))])

    def set(self, at, value):
        self.data[at : at + len(value)] = value

    def plain_append(self, at, item):
        fields = self.record(at)
        size = self.i32(fields[0])
        array = self.u64(fields[1])
        if size >= self.capacity(array):
            old = [self.u64(array + 8 + 8 * i) for i in range(size)]
            array = self.new_pointers(old, max(10, 2 * size))
            self.set(fields[1], ptr(array))
        self.set(array + 8 + 8 * size, ptr(item))
        self.set(fields[0], i32(size + 1))

    def paged_append(self, at, item):
        fields = self.record(at)
        size, width, start = (self.i32(fields[i]) for i in (0, 1, 3))
        index = start + size
        pages_at = self.u64(fields[2])
        while len(self.plain(pages_at)) <= index // width:
            self.plain_append(pages_at, self.new_pointers([], width))
        page = self.plain(pages_at)[index // width]
        self.set(page + 8 + 8 * (index % width), ptr(item))
        self.set(fields[0], i32(size + 1))


def ptr(value):
    return struct.pack(">Q", value)


def i32(value):
    return struct.pack(">i", value)


def i64(value):
    return struct.pack(">q", value)


def history(project):
    """The proxy record's fields."""
    return project.child(project.record(project.u64(64)), 1)


def service_for(project, host, port):
    """The service from the project's registry (root field 5); a new one is
    written unresolved and registered there."""
    registry = project.u64(project.record(project.u64(64))[5])
    for service in project.plain(registry):
        fields = project.record(service)
        if (project.string(project.u64(fields[0])), project.i32(fields[1]),
                project.data[fields[2]]) == (host, port, 0):
            return service
    name = project.new_string(host)
    service = project.new_record(0, [(0, ptr(name)), (1, i32(port)),
                                     (2, b"\0"), (3, b"\0"), (4, i64(0)),
                                     (5, ptr(0)), (6, i32(0))])
    project.plain_append(registry, service)
    return service


def shared_empty_text(project, template):
    """The text the first item's notes record points at, or 0 when it is not
    empty: a new item pointing at it would show the first item's comment."""
    notes = project.u64(template[27])
    text = project.u64(project.record(notes)[1]) if notes else 0
    if not text:
        return 0
    fields = project.record(text)
    if 1 not in fields:
        return 0
    chunks = project.u64(fields[1])
    return 0 if chunks and project.paged(chunks) else text


def now_ms():
    return int(time.time() * 1000)


def add_item(project, proxy, service, template, spec):
    number = project.i32(proxy[4]) + 1
    path = spec["path"].encode()
    url_path = project.new_bytes(path)
    query = path.find(b"?")
    url = project.new_record(0, [
        (0, ptr(service)), (1, ptr(url_path)),
        (2, i32(query)), (3, i32(len(path) if query >= 0 else -1)),
        (4, ptr(0)), (5, i32(0))])
    request = project.new_bytes(spec["request"])
    response = project.new_bytes(spec["response"])
    sent = now_ms()
    values = {
        127: i32(ITEM_CLASS_CONSTANT), 0: i32(number),
        1: ptr(project.new_string(spec["method"])), 2: ptr(url),
        4: ptr(project.new_string("127.0.0.1")),
        5: bytes([spec["params"]]), 6: struct.pack(">H", spec["status"]),
        7: struct.pack(">H", HTML), 8: i32(len(spec["response"])),
        11: i64(sent), 13: b"\0",
        14: bytes(project.data[template[14] : template[14] + 4]),
        15: ptr(request), 18: ptr(response),
        24: b"\x01", 25: b"\xff", 26: b"\xff",
        28: i64(1), 29: i64(2), 30: i64(sent + 3),
    }
    layout = list(ITEM)
    if spec["comment"]:
        layout.insert(layout.index((13, 1)), (12, 8))
        values[12] = ptr(project.new_text(spec["comment"]))
    else:
        text = shared_empty_text(project, template)
        if text:
            values[27] = ptr(project.new_record(0, [(1, ptr(text)), (2, ptr(0))]))
    item = project.new_record(
        1, [(field, values.get(field, bytes(width))) for field, width in layout])
    # The history, then the filtered view the history table shows.
    for field in (0, 1):
        project.paged_append(project.u64(proxy[field]), item)
    project.set(proxy[4], i32(number))


def message(start, headers, body):
    lines = [start] + headers + (
        [f"Content-Length: {len(body)}"] if body else [])
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


def specs():
    host = ["Host: 127.0.0.1:8008", "User-Agent: webprobe", "Connection: close"]
    html = ["Content-Type: text/html"]
    return [
        {"method": "GET", "path": "/webprobe-added-1", "status": 200,
         "params": 0, "comment": "from WebProbe",
         "request": message("GET /webprobe-added-1 HTTP/1.1", host, b""),
         "response": message("HTTP/1.0 200 OK", html, b"added by webprobe 1")},
        {"method": "POST", "path": "/webprobe-added-2", "status": 404,
         "params": 1, "comment": None,
         "request": message(
             "POST /webprobe-added-2 HTTP/1.1",
             host + ["Content-Type: application/x-www-form-urlencoded"], b"a=1"),
         "response": message("HTTP/1.0 404 Not Found", html,
                             b"added by webprobe 2")},
    ]


def listing(project):
    proxy = history(project)
    for field, name in ((0, "Proxy history"), (1, "filtered view")):
        items = project.paged(project.u64(proxy[field]))
        print(f"{name}: {len(items)} items")
        for at in items:
            item = project.record(at)
            url = project.child(item, 2)
            service = project.child(url, 0)
            comment = ""
            if 12 in item and project.u64(item[12]):
                comment = f"  comment={project.text(project.u64(item[12]))!r}"
            response = project.u64(item[18])
            print(f"  {project.i32(item[0]):>3} "
                  f"{project.string(project.u64(item[1])):<4} "
                  f"http://{project.string(project.u64(service[0]))}:"
                  f"{project.i32(service[1])}"
                  f"{project.byte_array(project.u64(url[1])).decode()} "
                  f"status={project.u16(item[6])} "
                  f"length={len(project.byte_array(response)) if response else 0}"
                  f"{comment}")
    print(f"last item number: {project.i32(proxy[4])}")


def main(source, target, repeat=1):
    with open(source, "rb") as file:
        project = Project(bytearray(file.read()))
    proxy = history(project)
    items = project.paged(project.u64(proxy[0]))
    if not items:
        sys.exit("the project has no Proxy history to work from")
    template = project.record(items[0])
    wanted = {field for field, _ in ITEM}
    if set(template) - {12} != wanted:
        sys.exit("the history record has fields this script does not know")
    service = service_for(project, "127.0.0.1", 8008)
    for _ in range(repeat):
        for spec in specs():
            add_item(project, proxy, service, template, spec)
    with open(target, "xb") as out:
        out.write(project.data)
    with open(target, "rb") as file:
        print(f"wrote {target}")
        listing(Project(bytearray(file.read())))


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2], *map(int, sys.argv[3:]))
