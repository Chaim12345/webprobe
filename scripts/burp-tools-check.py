#!/usr/bin/env python3
"""Write one kind of WebProbe data into a copy of a Burp project.

The other tools beside Proxy history (docs/specs/BURP-PROJECT-FORMAT.md,
section "Writing"): only Burp opening the result validates the layout.

    python3 -I scripts/burp-tools-check.py KIND IN.burp OUT.burp

IN is only read; OUT must not exist. KIND is one of:

  annotate           notes and highlights of existing history items, in place
  annotate-forward   the first item's note and highlight, with its record
                     rewritten elsewhere and reached by a forward pointer
  repeater           two Repeater tabs without a response
  repeater-response  one Repeater tab whose last send had a response
  sitemap            site map entries: a path, folders, a query, a body, and
                     a host the project has never seen
  issue              two issues: one with its own name, one of Burp's types
  organizer          two Organizer items
  all                everything above except annotate-forward

It builds on burp-append-check.py, prints what Burp should show, and checks
every hash index of the result (size, hash, bucket) before it writes OUT.
app/project/src/burp_project/write.rs writes the same records.
"""
import importlib.util
import os
import struct
import sys
import uuid

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "burp_append_check", os.path.join(HERE, "burp-append-check.py"))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
ptr, i32, i64 = base.ptr, base.i32, base.i64

# Site-map node variants, and the class constants of the two that have one.
HOST, FOLDER, PATH, PARAMS = 1, 2, 3, 4
PATH_CONSTANT = 518968532
PARAMS_CONSTANT = 968708621
TAB_CONSTANT = 367242080
# Versions of the two record classes that are past version 0 (a record's third
# byte), as Burp 2026.11.3 writes them. Burp upgrades a record with a lower one.
TAB_VERSION, ITEM_VERSION = 2, 4
# Kinds of a query or body node.
QUERY, BODY, METHOD = 1, 2, 3
# Versions of the hash functions behind the site map's indexes that this
# script reproduces (set field 4).
HASH_VERSION = 3
EXTENSION_TYPE = 0x08000000
NAME, DETAIL, REMEDIATION = 0x0F, 0x26, 0x27
CHUNK = 100
RANK = {(4, 3): 1, (4, 2): 2, (3, 3): 3, (4, 1): 4, (3, 2): 5, (2, 3): 6,
        (3, 1): 7, (2, 2): 8, (2, 1): 9, (1, 3): 10, (1, 2): 11, (1, 1): 12}


def i8(value):
    return struct.pack(">b", value)


def i16(value):
    return struct.pack(">H", value)


def wrap(value):
    """As a signed 32-bit integer."""
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >> 31 else value


def signed(byte):
    return byte - 256 if byte > 127 else byte


def bytes_hash(data, start=0, fold=False):
    value = start
    for byte in data:
        if fold and 65 <= byte <= 90:
            byte += 32
        value = wrap(31 * value + signed(byte))
    return value


def text_hash(text):
    value = 0
    units = text.encode("utf-16-be")
    for i in range(0, len(units), 2):
        value = wrap(31 * value + int.from_bytes(units[i : i + 2], "big"))
    return value


def service_hash(host, port, tls):
    value = wrap(89 * 3 + text_hash(host))
    value = wrap(89 * value + port)
    return wrap(89 * value + tls)


def url_hash(service, path):
    value = wrap(89 * 3 + service)
    return wrap(89 * value + bytes_hash(path, fold=True))


def spread(value):
    """What an index stores for a hash code."""
    value &= 0xFFFFFFFF
    value ^= (value >> 20) ^ (value >> 12)
    return wrap(value ^ (value >> 7) ^ (value >> 4))


def params_of(request, path):
    """(kind, hash, name) of the node for a request's query, body or method,
    or None when the path node itself holds the request."""
    head, _, body = request.partition(b"\r\n\r\n")
    method = head.split(b" ")[0].decode("latin-1")
    query = path.split(b"?", 1)[1] if b"?" in path else None
    query_hash = 0 if query is None else bytes_hash(query, 1)
    shown = (query or b"").decode("latin-1")[:CHUNK]
    if body or (method != "GET" and query is not None):
        value = 1
        for part in (query_hash, text_hash(method), bytes_hash(body)):
            value = wrap(31 * value + part)
        return BODY, value, body.decode("latin-1")[:CHUNK] or shown
    if method != "GET":
        return METHOD, text_hash(method), ""
    if query is not None:
        return QUERY, query_hash, shown
    return None


class Tools(base.Project):
    def __init__(self, data):
        super().__init__(data)
        self.root = self.record(self.u64(64))
        # The project's pool of unused comment chunks: header 40, field 0.
        self.pool = self.u64(self.record(self.u64(40))[0])
        self.site = self.child(self.root, 3)

    def pointer(self, fields, field):
        return self.u64(fields[field]) if field in fields else 0

    def new_list(self, items=(), capacity=10):
        items = list(items)
        array = self.new_pointers(items, max(capacity, len(items)))
        return self.new_record(0, [(0, i32(len(items))), (1, ptr(array))])

    def new_notes(self, text):
        """The comment record of field 27 and its likes."""
        units = text.encode("utf-16-be")
        after = 0
        for start in reversed(range(0, len(units), 2 * CHUNK)):
            part = units[start : start + 2 * CHUNK]
            chars = self.new_array(CHUNK, part.ljust(2 * CHUNK, b"\0"))
            after = self.new_record(0, [(1, ptr(chars)), (2, i32(len(part) // 2)),
                                        (3, ptr(after))])
        return self.new_record(0, [(1, ptr(self.pool)), (2, ptr(after))])

    def new_url(self, service, path):
        query = path.find(b"?")
        return self.new_record(0, [
            (0, ptr(service)), (1, ptr(self.new_bytes(path))), (2, i32(query)),
            (3, i32(len(path) if query >= 0 else -1)), (4, ptr(0)), (5, i32(0))])

    # Hash indexes. A map is a record around its set; a set is
    # {0 load factor, 1 threshold, 2 size, 3 paged list of buckets}.

    def map_set(self, field):
        return self.u64(self.child(self.site, field)[0])

    def buckets(self, at):
        fields = self.record(at)
        return self.paged(self.u64(fields[3]))

    def entries(self, bucket):
        if not bucket:
            return []
        fields = self.record(bucket)
        array = self.u64(fields[1])
        return [struct.unpack_from(">qQQ", self.data, array + 8 + 24 * i)
                for i in range(self.i32(fields[0]))]

    def slot_of(self, at, index):
        """Address of the page slot that holds bucket 'index'."""
        fields = self.record(self.u64(self.record(at)[3]))
        width, start = self.i32(fields[1]), self.i32(fields[3])
        pages = self.plain(self.u64(fields[2]))
        index += start
        return pages[index // width] + 8 + 8 * (index % width)

    def bucket_append(self, at, index, entry):
        slot = self.slot_of(at, index)
        bucket = self.u64(slot)
        packed = struct.pack(">qQq", *entry)
        if not bucket:
            array = self.new_array(2, packed.ljust(48, b"\0"))
            self.set(slot, ptr(self.new_record(0, [(0, i32(1)), (1, ptr(array))])))
            return
        fields = self.record(bucket)
        size, array = self.i32(fields[0]), self.u64(fields[1])
        if size >= self.capacity(array):
            room = max(2 * size, 2)
            old = bytes(self.data[array + 8 : array + 8 + 24 * size])
            array = self.new_array(room, old.ljust(24 * room, b"\0"))
            self.set(fields[1], ptr(array))
        self.set(array + 8 + 24 * size, packed)
        self.set(fields[0], i32(size + 1))

    def set_double(self, at):
        """Twice as many buckets, as Burp does when the size has reached the
        threshold. Entries whose bucket changes move."""
        fields = self.record(at)
        table = self.record(self.u64(fields[3]))
        old = self.i32(table[0])
        new = 2 * old
        width, start = self.i32(table[1]), self.i32(table[3])
        pages_at = self.u64(table[2])
        while len(self.plain(pages_at)) * width < start + new:
            self.plain_append(pages_at, self.new_pointers([], width))
        for index in range(old, new):
            self.set(self.slot_of(at, index), ptr(0))
        self.set(table[0], i32(new))
        for index in range(old):
            bucket = self.u64(self.slot_of(at, index))
            held = self.entries(bucket)
            stay = [e for e in held if e[0] & (new - 1) == index]
            if len(stay) == len(held):
                continue
            fields_of = self.record(bucket)
            array = self.u64(fields_of[1])
            for i, entry in enumerate(stay):
                self.set(array + 8 + 24 * i, struct.pack(">qQQ", *entry))
            self.set(fields_of[0], i32(len(stay)))
            for h, key, value in held:
                if h & (new - 1) != index:
                    self.bucket_append(at, h & (new - 1), (h, key, wrap64(value)))
        load = struct.unpack_from(">f", self.data, fields[0])[0]
        self.set(fields[1], i32(int(new * load)))

    def set_put(self, at, code, key, value):
        fields = self.record(at)
        if self.i32(fields[2]) >= self.i32(fields[1]):
            self.set_double(at)
        size = self.i32(self.record(self.u64(fields[3]))[0])
        self.bucket_append(at, code & (size - 1), (code, key, value))
        self.set(fields[2], i32(self.i32(fields[2]) + 1))

    def new_text_map(self, texts):
        table = self.new_pointers([], 512)
        pages = self.new_list([table])
        buckets = self.new_record(0, [(0, i32(32)), (1, i32(512)), (2, ptr(pages)),
                                      (3, i32(0))])
        at = self.new_record(0, [(0, struct.pack(">f", 0.75)), (2, i32(0)),
                                 (1, i32(24)), (3, ptr(buckets))])
        for key, text in texts:
            self.set_put(at, spread(key), key, self.new_string(text))
        return at

    # Site map.

    def service_key(self, at):
        fields = self.record(at)
        return (self.string(self.u64(fields[0])), self.i32(fields[1]),
                self.data[fields[2]])

    def url_key(self, at):
        fields = self.record(at)
        path = self.byte_array(self.u64(fields[1]))
        return self.service_key(self.u64(fields[0])), path

    def service(self, host, port, tls):
        registry = self.u64(self.root[5])
        for at in self.plain(registry):
            if self.service_key(at) == (host, port, tls):
                return at
        at = self.new_record(0, [
            (0, ptr(self.new_string(host))), (1, i32(port)), (2, i8(tls)),
            (3, i8(0)), (4, i64(0)), (5, ptr(0)), (6, i32(0))])
        self.plain_append(registry, at)
        return at

    def find(self, field, code, same):
        at = self.map_set(field)
        size = len(self.buckets(at))
        bucket = self.u64(self.slot_of(at, code & (size - 1)))
        for h, key, value in self.entries(bucket):
            if h == code and same(key):
                return value
        return 0

    def add_node(self, node, code, flags):
        self.set_put(self.u64(self.site[3]), code, node, flags)

    def flags_slot(self, node):
        """Address of a node's flags in the set of all nodes."""
        at = self.u64(self.site[3])
        for bucket in self.buckets(at):
            if not bucket:
                continue
            array = self.u64(self.record(bucket)[1])
            for i, (_, key, _) in enumerate(self.entries(bucket)):
                if key == node:
                    return array + 8 + 24 * i + 16
        return 0

    def adopt(self, parent, node):
        """Add 'node' to its parent's children."""
        slot = self.record(parent)[3]
        if not self.u64(slot):
            self.set(slot, ptr(self.new_list()))
        self.plain_append(self.u64(slot), node)

    def host_node(self, service):
        key = self.service_key(service)
        code = spread(service_hash(*key))
        found = self.find(0, code, lambda at: self.service_key(at) == key)
        if found:
            return found
        host, port, tls = key
        scheme = "https" if tls else "http"
        name = f"{scheme}://{host}"
        if port != (443 if tls else 80):
            name += f":{port}"
        url = self.new_url(service, b"/")
        node = self.new_record(HOST, [
            (0, ptr(url)), (1, ptr(self.new_string(name))), (2, ptr(0)),
            (3, ptr(0)), (32, ptr(0))])
        self.set_put(self.map_set(0), code, service, node)
        self.add_node(node, spread(url_hash(service_hash(*key), b"/")), 0)
        return node

    def parent_node(self, service, path):
        """The folder that holds 'path', or its host."""
        cut = path.rfind(b"/")
        if cut <= 0:
            return self.host_node(service)
        folder = path[:cut]
        key = self.service_key(service)
        code = spread(url_hash(service_hash(*key), folder))
        found = self.find(1, code, self.same_url(key, folder))
        if found:
            return found
        parent = self.parent_node(service, folder)
        url = self.new_url(service, folder)
        name = folder[folder.rfind(b"/") + 1 :].decode("latin-1")
        node = self.new_record(FOLDER, [
            (0, ptr(url)), (1, ptr(self.new_string(name))), (2, ptr(parent)),
            (3, ptr(0))])
        self.adopt(parent, node)
        self.set_put(self.map_set(1), code, url, node)
        self.add_node(node, code, 0)
        return node

    def same_url(self, key, path):
        """Burp compares the paths of its nodes without regard to case."""
        def same(at):
            held_key, held = self.url_key(at)
            return held_key == key and held.lower() == path.lower()
        return same

    def message_fields(self, entry):
        """Fields 32 to 34 of a path or parameter node."""
        state = self.new_record(0, [
            (0, i8(2 if entry else 0)), (1, i16(0)), (2, ptr(0)),
            (3, ptr(self.new_list())), (4, i16(0)), (5, i8(0))])
        stored = self.new_record(0, self.stored_values(entry))
        notes = self.new_notes("") if entry else 0
        marks = self.new_record(0, [(1, i8(0)), (2, ptr(notes))])
        return [(32, ptr(state)), (33, ptr(stored)), (34, ptr(marks))]

    def stored_values(self, entry):
        if not entry:
            return [(0, ptr(0)), (1, ptr(0)), (2, i32(0)), (3, i64(0)),
                    (4, ptr(0)), (5, i16(0)), (6, i16(0)), (7, ptr(0)), (8, i32(0))]
        response = entry["response"]
        method = entry["request"].split(b" ")[0].decode("latin-1")
        return [(0, ptr(self.new_bytes(entry["request"]))),
                (1, ptr(self.new_bytes(response))), (2, i32(len(response))),
                (3, i64(base.now_ms())), (4, ptr(self.new_text(method))),
                (5, i16(entry["status"])), (6, i16(base.HTML)),
                (7, ptr(self.new_text(entry["title"]))), (8, i32(0))]

    def path_node(self, service, path, entry):
        key = self.service_key(service)
        code = spread(url_hash(service_hash(*key), path))
        found = self.find(2, code, self.same_url(key, path))
        if found:
            stored = self.child(self.record(found), 33)
            if entry and not self.u64(stored[0]):
                # Known from a link only: its message slots are empty.
                for field, value in self.stored_values(entry):
                    self.set(stored[field], value)
                self.set(self.child(self.record(found), 32)[0], i8(2))
            return found
        parent = self.parent_node(service, path)
        cut = path.rfind(b"/")
        if len(path) - cut > 1:
            cut += 1
        url = self.new_url(service, path)
        issues = self.new_record(0, [(0, ptr(self.new_list()))])
        name = self.new_string(path[cut:].decode("latin-1"))
        node = self.new_record(PATH, [(127, i32(PATH_CONSTANT))]
                               + self.message_fields(entry) + [
            (35, ptr(issues)), (36, ptr(0)), (0, ptr(url)), (1, ptr(name)),
            (2, ptr(parent)), (3, ptr(0))])
        self.adopt(parent, node)
        self.set_put(self.map_set(2), code, url, node)
        self.add_node(node, code, 1)
        return node

    def site_entry(self, entry):
        """One request and response under its host, folders and path."""
        service = self.service(entry["host"], entry["port"], entry["tls"])
        full = entry["path"].encode()
        path = full.split(b"?", 1)[0]
        params = params_of(entry["request"], full)
        node = self.path_node(service, path, None if params else entry)
        if params:
            kind, value, name = params
            for child in self.plain(self.pointer(self.record(node), 3)) \
                    if self.pointer(self.record(node), 3) else []:
                fields = self.record(child)
                if (self.data[fields[36]], self.i32(fields[35])) == (kind, value):
                    return child
            url = self.new_url(service, full)
            child = self.new_record(PARAMS, [(127, i32(PARAMS_CONSTANT))]
                                    + self.message_fields(entry) + [
                (35, i32(value)), (36, i8(kind)), (0, ptr(url)),
                (1, ptr(self.new_string(name))), (2, ptr(node)), (3, ptr(0))])
            self.adopt(node, child)
            # The path node's own index of such children: Burp builds it
            # again when it is null.
            self.set(self.record(node)[36], ptr(0))
            code = wrap(89 * url_hash(service_hash(*self.service_key(service)), full))
            code = wrap(31 * wrap(31 * code + value) + kind)
            self.add_node(child, spread(code), 1)
            node = child
        self.mark(node, 2)
        return node

    def mark(self, node, bits, rank=None):
        """Set the requested bit on a node and the nodes above it, and carry
        the most serious issue up. The byte is severity << 5 | confidence <<
        2 | requested << 1 | shown."""
        while node:
            slot = self.flags_slot(node)
            flags = self.u64(slot) & 0xFF
            flags |= bits
            if rank:
                held = (flags >> 5, flags >> 2 & 7)
                if RANK[rank] < RANK.get(held, 99):
                    flags = flags & 3 | rank[0] << 5 | rank[1] << 2
            self.set(slot, i64(signed(flags)))
            node = self.pointer(self.record(node), 2)

    # The tools.

    def tab(self, tab):
        service = self.service(tab["host"], tab["port"], tab["tls"])
        settings = self.new_record(0, [
            (0, i8(1)), (1, i8(1)), (2, i32(0)), (3, i8(0)), (4, i8(1)), (5, i8(0)),
            (6, i8(1)), (7, i8(1)), (8, i8(0)), (9, i8(0)), (10, ptr(0)),
            (11, i32(600000))])
        history = self.new_list()
        response = tab.get("response")
        if response is not None:
            entry = self.new_record(1, [
                (0, ptr(service)), (1, ptr(self.new_url(service, tab["path"].encode()))),
                (2, ptr(self.new_bytes(tab["request"]))),
                (3, ptr(self.new_bytes(response))), (4, i64(base.now_ms())),
                (5, i64(0)), (6, i32(len(response))), (7, i16(200)), (8, i32(0)),
                (9, i32(0)), (10, ptr(0)), (11, i8(1)), (12, ptr(0)), (13, ptr(0)),
                (14, ptr(0)), (15, i64(0))])
            self.plain_append(history, entry)
        actions = self.new_record(0, [(0, ptr(self.new_list()))])
        custom = self.new_record(0, [(0, i32(-1))])
        ident = uuid.uuid4().bytes
        ident = self.new_record(0, [(0, ident[:8]), (1, ident[8:])])
        at = self.new_record(0, [
            (127, i32(TAB_CONSTANT)), (0, ptr(self.new_text(tab["name"]))),
            (1, i32(-1 if response is None else 0)), (32, ptr(0)), (2, ptr(history)),
            (3, ptr(service)), (4, ptr(self.new_bytes(tab["request"]))), (5, ptr(0)),
            (6, i8(1)), (7, ptr(settings)), (8, i8(0)), (9, ptr(self.new_notes(""))),
            (10, ptr(actions)), (11, ptr(custom)), (33, ptr(ident))])
        self.data[at + 2] = TAB_VERSION
        self.plain_append(self.u64(self.child(self.root, 2)[1]), at)

    def issue(self, issue):
        entry = issue["entry"]
        service = self.service(entry["host"], entry["port"], entry["tls"])
        full = entry["path"].encode()
        path = full.split(b"?", 1)[0]
        response = entry["response"]
        message = self.new_record(0, [
            (0, ptr(service)), (1, ptr(self.new_url(service, full))),
            (2, ptr(self.new_bytes(entry["request"]))),
            (3, ptr(self.new_bytes(response))), (4, ptr(self.new_list(capacity=0))),
            (5, ptr(self.new_list(capacity=0))), (6, i16(entry["status"])),
            (7, i32(len(response))), (8, i64(base.now_ms())), (9, i8(0)),
            (10, ptr(0)), (11, i8(1)), (12, ptr(0)), (13, i8(0))])
        evidence = self.new_record(1, [(32, ptr(0)), (33, ptr(message))])
        serial = int.from_bytes(uuid.uuid4().bytes[8:], "big") >> 1
        at = self.new_record(0, [
            (0, i64(serial)), (1, ptr(service)), (2, ptr(self.new_bytes(path))),
            (3, ptr(self.new_string(path.decode()))), (4, ptr(0)), (5, ptr(0)),
            (6, i8(issue["severity"])), (7, i8(issue["confidence"])), (8, i8(0)),
            (9, i8(0)), (10, i32(0)), (11, i8(0)),
            (12, ptr(self.new_list([evidence], 1))), (13, ptr(0)), (14, ptr(0)),
            (15, i32(issue["type"])), (16, ptr(self.new_text_map(issue["texts"]))),
            (17, i8(0))])
        code = spread(url_hash(service_hash(*self.service_key(service)), path))
        if not self.find(2, code, self.same_url(self.service_key(service), path)):
            self.site_entry(entry)
        node = self.path_node(service, path, None)
        self.plain_append(self.u64(self.child(self.record(node), 35)[0]), at)
        self.mark(node, 0, (issue["severity"], issue["confidence"]))
        # The Dashboard's list of issue activity: 1 is "issue found".
        activity = self.u64(self.child(self.root, 7)[3])
        number = self.i32(self.record(activity)[0])
        self.paged_append(activity, self.new_record(0, [
            (0, i32(number)), (1, i8(1)), (2, i64(base.now_ms())), (3, i8(0)),
            (4, ptr(0)), (5, ptr(at)), (6, i32(-1))]))

    def organizer(self, item):
        entry = item["entry"]
        tool = self.child(self.root, 13)
        number = self.i32(tool[3]) + 1
        service = self.service(entry["host"], entry["port"], entry["tls"])
        path = entry["path"].encode()
        method = entry["request"].split(b" ")[0].decode()
        query = path.partition(b"?")[2]
        at = self.new_record(0, [
            (1, ptr(self.new_bytes(entry["request"]))), (2, ptr(0)), (3, i8(1)),
            (4, ptr(self.new_bytes(entry["response"]))), (5, i32(number)),
            (6, ptr(self.new_text("Proxy"))), (7, ptr(self.new_notes(item["note"]))),
            (8, i8(item["highlight"])), (9, ptr(self.new_string(method))),
            (10, ptr(self.new_url(service, path))),
            (11, i32(query.count(b"&") + 1 if query else 0)),
            (12, i16(entry["status"])), (13, i64(base.now_ms())), (14, i8(1)),
            (15, i16(base.HTML)), (16, ptr(self.new_text("DEFAULT"))), (17, i32(0)),
            (18, i32(0))])
        self.data[at + 2] = ITEM_VERSION
        self.paged_append(self.u64(tool[2]), at)
        self.set(tool[3], i32(number))

    def annotate(self, number, note=None, highlight=None):
        item = self.history_item(number)
        if note is not None:
            self.set(item[27], ptr(self.new_notes(note)))
        if highlight is not None:
            self.data[item[13]] = highlight

    def history_item(self, number):
        for at in self.paged(self.u64(base.history(self)[0])):
            item = self.record(at)
            if self.i32(item[0]) == number:
                return item
        sys.exit(f"there is no history item {number}")

    def forward(self, at):
        """Rewrite the record at 'at' elsewhere and leave a pointer to it.
        Burp follows one pointer, so a record that has moved already gets a
        new address in its first place."""
        fields = self.record(at)
        ends = sorted(fields.values())
        source = self.u64(at + 1) if self.data[at] & 1 else at
        values = []
        for field, start in fields.items():
            later = [e for e in ends if e > start]
            width = later[0] - start if later else dict(base.ITEM)[field]
            values.append((field, bytes(self.data[start : start + width])))
        new = self.new_record(self.data[source + 1], values)
        self.data[new + 2] = self.data[source + 2]
        self.data[at] |= 1
        self.set(at + 1, ptr(new))
        return new

    def check(self):
        """Every entry of the site map's indexes: hash, bucket and count."""
        def of_service(at):
            return service_hash(*self.service_key(at))

        def of_url(at):
            key, path = self.url_key(at)
            return url_hash(service_hash(*key), path)

        def of_node(at):
            fields = self.record(at)
            value = of_url(self.u64(fields[0]))
            if self.data[(self.u64(at + 1) if self.data[at] & 1 else at) + 1] == PARAMS:
                value = wrap(31 * wrap(89 * value) + self.i32(fields[35]))
                value = wrap(31 * value + self.data[fields[36]])
            return value

        sets = [(self.map_set(0), of_service), (self.map_set(1), of_url),
                (self.map_set(2), of_url), (self.u64(self.site[3]), of_node)]
        for number, (at, code_of) in enumerate(sets):
            fields = self.record(at)
            version = self.u16(fields[4])
            if version != HASH_VERSION:
                sys.exit(f"site map index {number} has hash version {version}")
            buckets = self.buckets(at)
            count = 0
            for index, bucket in enumerate(buckets):
                for code, key, _ in self.entries(bucket):
                    count += 1
                    if spread(code_of(key)) != code or code & (len(buckets) - 1) != index:
                        sys.exit(f"site map index {number}: a wrong entry in bucket {index}")
            if count != self.i32(fields[2]):
                sys.exit(f"site map index {number}: {count} entries, not its size")


def wrap64(value):
    return value - (1 << 64) if value >> 63 else value


def entry(line, body=b"", host="127.0.0.1", port=8018, tls=0, status=200):
    method, path = line.split(" ")
    headers = [f"Host: {host}:{port}", "User-Agent: webprobe"]
    if body:
        headers.append("Content-Type: application/x-www-form-urlencoded")
    title = f"WebProbe {method} {path}"
    page = f"<html><title>{title}</title>{title}</html>".encode()
    return {"host": host, "port": port, "tls": tls, "path": path, "status": status,
            "title": title,
            "request": base.message(f"{line} HTTP/1.1", headers, body),
            "response": base.message(f"HTTP/1.1 {status} OK",
                                     ["Content-Type: text/html"], page)}


LONG_NOTE = " ".join(f"word{i}" for i in range(1, 41))


def annotate(project):
    project.annotate(1, "note from WebProbe", 3)
    project.annotate(2, "changed by WebProbe", 4)
    project.annotate(4, None, 0)
    project.annotate(5, LONG_NOTE, 6)
    project.annotate(11, "", 0)
    return ["Proxy > HTTP history:",
            "  1  yellow, note 'note from WebProbe' (had neither)",
            "  2  green, note 'changed by WebProbe' (was red, 'needs a second look')",
            "  4  no highlight (was blue)",
            f"  5  blue, a note of {len(LONG_NOTE)} characters, word1 to word40",
            "  11 no highlight and no note (was red, 'needs a second look')",
            "  Then edit the note of 1, 5 and 11 in Burp, save, reopen: the edits stay."]


def annotate_forward(project):
    at = project.paged(project.u64(base.history(project)[0]))[0]
    project.forward(at)
    project.annotate(1, "reached by a forward pointer", 7)
    return ["Proxy > HTTP history: 1 is pink with the note 'reached by a forward",
            "  pointer'; its method, URL, request and response are unchanged."]


def repeater(project):
    project.tab({**entry("GET /search?q=webprobe"), "name": "WebProbe GET"})
    project.tab({**entry("POST /login", b"username=bob&password=x"), "name": "WebProbe POST"})
    return ["Repeater: tabs 'WebProbe GET' and 'WebProbe POST' after the ones there were,",
            "  each with its request, target http://127.0.0.1:8018 and no response.",
            "  Send works and Content-Length is updated."]


def repeater_response(project):
    tab = entry("GET /webprobe-sent")
    project.tab({**tab, "name": "WebProbe sent"})
    return ["Repeater: tab 'WebProbe sent' shows its request and a 200 response with",
            "  the text 'WebProbe GET /webprobe-sent'; '<' and '>' are greyed out."]


def sitemap(project):
    for item in (entry("GET /webprobe-new"), entry("GET /webprobe/deep/page?x=1"),
                 entry("POST /login", b"user=bob"), entry("GET /search?q=webprobe"),
                 entry("GET /", host="webprobe.test", port=8443, tls=1)):
        project.site_entry(item)
    return ["Target > Site map:",
            "  http://127.0.0.1:8018 > webprobe-new, with request and response",
            "  http://127.0.0.1:8018 > webprobe > deep > page > x=1, with both",
            "  http://127.0.0.1:8018 > login has user=bob beside what it had",
            "  http://127.0.0.1:8018 > search has q=webprobe beside q=burp",
            "  https://webprobe.test:8443 > /, a new host",
            "  Then browse a new page of the demo target: it joins the same tree,",
            "  and /webprobe-new requested again makes no second node."]


def issue(project):
    project.issue({"entry": entry("GET /webprobe-issue"), "severity": 4, "confidence": 3,
                   "type": EXTENSION_TYPE, "texts": [
                       (NAME, "WebProbe: named issue"),
                       (DETAIL, "Detail <b>from WebProbe</b>."),
                       (REMEDIATION, "Remediation from WebProbe.")]})
    project.issue({"entry": entry("GET /search?q=webprobe"), "severity": 3, "confidence": 2,
                   "type": 0x00100200, "texts": [
                       (DETAIL, "The <b>q</b> parameter, as WebProbe saw it.")]})
    return ["Target > Site map > Issues, and Dashboard > Issue activity:",
            "  'WebProbe: named issue', high, certain, at /webprobe-issue, with its",
            "  detail, remediation, request and response",
            "  'SQL injection', medium, firm, at /search, with the detail 'The q",
            "  parameter, as WebProbe saw it.' and Burp's own background text",
            "  The host's icon in the tree is the one of a high issue.",
            "  Unsure: whether Burp keeps the given detail for a type of its own."]


def organizer(project):
    project.organizer({"entry": entry("GET /webprobe-organizer?a=1&b=2"),
                       "note": "organizer note", "highlight": 1})
    project.organizer({"entry": entry("POST /login", b"user=bob"),
                       "note": "", "highlight": 0})
    return ["Organizer: two items after the three there were, numbered 4 and 5:",
            "  GET /webprobe-organizer?a=1&b=2, red, note 'organizer note', tool Proxy",
            "  POST /login with no note. An item sent there from Burp becomes 6."]


KINDS = {"annotate": [annotate], "annotate-forward": [annotate_forward],
         "repeater": [repeater], "repeater-response": [repeater_response],
         "sitemap": [sitemap], "issue": [issue], "organizer": [organizer],
         "all": [annotate, repeater, repeater_response, sitemap, issue, organizer]}


def main(kind, source, target):
    if kind not in KINDS:
        sys.exit(__doc__)
    with open(source, "rb") as file:
        project = Tools(bytearray(file.read()))
    project.check()
    expected = [line for step in KINDS[kind] for line in step(project)]
    project.check()
    with open(target, "xb") as out:
        out.write(project.data)
    print(f"wrote {target}\nBurp should show no error or repair prompt, and:")
    print("\n".join(expected))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
