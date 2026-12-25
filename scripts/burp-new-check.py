#!/usr/bin/env python3
"""Write a Burp project from nothing: no project Burp wrote is read.

docs/specs/BURP-PROJECT-FORMAT.md, section "A project with no base", is what
this follows; only Burp opening the result validates it.

    python3 -I scripts/burp-new-check.py KIND OUT.burp [--crawl-task]

OUT must not exist. KIND is one of:

  empty       the smallest project: every record Burp needs, nothing in it
  history     two Proxy history items
  everything  history, site map, Repeater tabs, issues, Organizer items

--crawl-task adds the "Live passive crawl" task that Burp gives a project it
makes itself, and that fills the site map from proxied traffic. Without it the
Dashboard has no task.

The contents go through the code of burp-append-check.py and
burp-tools-check.py. The project options (root field 4) are left null: Burp
makes its defaults then. app/project/src/burp_project/write/fresh.rs writes the
same records.
"""
import importlib.util
import os
import random
import string
import struct
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "burp_tools_check", os.path.join(HERE, "burp-tools-check.py"))
tools = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tools)
base = tools.base
ptr, i32, i64, i8, i16 = base.ptr, base.i32, base.i64, tools.i8, tools.i16

FIRST_LENGTH = 32 << 10
TASK_CONSTANT = 0x66A20378


def flag(value):
    return i8(1 if value else 0)


def random_text(length):
    alphabet = string.ascii_lowercase + string.digits
    return "".join(random.SystemRandom().choice(alphabet) for _ in range(length))


def header():
    """The 72 bytes, with no root yet, in a file of Burp's first length."""
    data = bytearray(FIRST_LENGTH)
    struct.pack_into(">IIIHHI", data, 0, 0x66858280, 1, 0x80527974, base.SCHEMA,
                     base.SCHEMA, random.SystemRandom().randrange(1, 1 << 31))
    struct.pack_into(">QQQ", data, 48, 2**63 - 1, 72, 0)
    return data


class New(tools.Tools):
    def __init__(self, name, crawl_task):
        base.Project.__init__(self, header())
        pool = self.new_record(0, [(1, ptr(self.new_paged(10)))])
        self.set(40, ptr(self.new_record(0, [(0, ptr(pool))])))
        self.set(64, ptr(self.new_root(name, crawl_task)))
        tools.Tools.__init__(self, self.data)

    def new_versioned(self, version, fields):
        at = self.new_record(0, fields)
        self.data[at + 2] = version
        return at

    def new_paged(self, width):
        """An empty paged list. It gets its first page with its first item."""
        return self.new_record(0, [(0, i32(0)), (1, i32(width)),
                                   (2, ptr(self.new_list())), (3, i32(0))])

    def new_set(self, order, buckets=32):
        """An empty hash set, its fields in the order Burp's class has."""
        page = self.new_pointers([], 16 * buckets)
        table = self.new_record(0, [(0, i32(buckets)), (1, i32(16 * buckets)),
                                    (2, ptr(self.new_list([page]))), (3, i32(0))])
        values = {0: struct.pack(">f", 0.75), 1: i32(buckets * 3 // 4), 2: i32(0),
                  3: ptr(table), 4: i16(tools.HASH_VERSION)}
        return self.new_record(0, [(field, values[field]) for field in order])

    def new_keyed_set(self):
        return self.new_set((0, 2, 1, 3, 4))

    def new_number_set(self):
        return self.new_set((0, 2, 1, 3))

    def new_member_set(self):
        """A set with no values."""
        return self.new_set((0, 1, 2, 3, 4))

    def new_map(self):
        return self.new_record(0, [(0, ptr(self.new_keyed_set()))])

    def new_root(self, name, crawl_task):
        values = {
            0: ptr(0),
            1: ptr(self.new_proxy()),
            2: ptr(self.new_repeater()),
            3: ptr(self.new_versioned(2, [
                (0, ptr(self.new_map())), (1, ptr(self.new_map())),
                (2, ptr(self.new_map())), (3, ptr(self.new_keyed_set())),
                (4, ptr(self.new_list()))])),
            4: ptr(0),
            5: ptr(self.new_list()),
            6: ptr(self.new_string(name)),
            7: ptr(self.new_tasks(crawl_task)),
            8: ptr(self.new_record(0, [(0, ptr(0))])),
            9: ptr(self.new_paged(50)),
            10: ptr(self.new_record(0, [
                (0, ptr(self.new_record(0, [(0, ptr(0))]))), (1, i32(0)),
                (2, i32(0)), (3, ptr(self.new_list())), (4, flag(False))])),
            11: ptr(self.new_record(0, [(1, ptr(self.new_map())),
                                        (2, ptr(self.new_map()))])),
            12: ptr(self.new_crawl()),
            13: ptr(self.new_organizer()),
            15: ptr(self.new_string(random_text(20))),
            16: ptr(self.new_record(0, [
                (0, ptr(self.new_map())), (1, ptr(self.new_map())),
                (2, ptr(self.new_map())), (3, ptr(self.new_map())),
                (4, ptr(0)), (7, ptr(0))])),
        }
        return self.new_versioned(7, sorted(values.items()))

    def new_proxy(self):
        lists = [(field, ptr(self.new_paged(200))) for field in range(4)]
        return self.new_record(0, lists + [(4, i32(0)), (5, i32(0))])

    def new_repeater(self):
        scripts = self.new_record(0, [(0, ptr(self.new_list())), (1, i32(0))])
        return self.new_versioned(2, [
            (0, i32(0)), (1, ptr(self.new_list())), (2, i32(0)),
            (4, ptr(self.new_list())), (5, ptr(scripts))])

    def new_tasks(self, crawl_task):
        pool = self.new_record(0, [
            (1, i32(0)), (2, flag(True)),
            (3, ptr(self.new_string("Default resource pool"))), (4, flag(True)),
            (5, i32(10)), (6, flag(False)), (7, i32(500)), (12, flag(True)),
            (13, flag(True)), (14, flag(False)), (15, flag(False)), (16, ptr(0)),
            (8, flag(False)), (9, flag(False)), (10, i32(0)), (11, i32(0))])
        engine = self.new_record(0, [(1, i8(2)), (2, i32(3))])
        held = [self.new_crawl_task()] if crawl_task else []
        return self.new_record(0, [
            (1, ptr(self.new_list(held))), (2, ptr(self.new_list([pool]))),
            (3, ptr(self.new_paged(200))), (4, ptr(engine)), (5, flag(False)),
            (6, i32(-1)), (7, i32(-1)), (8, i32(len(held))), (9, i32(len(held)))])

    def new_scope(self, first):
        return self.new_record(0, [
            (0, flag(first)), (1, ptr(self.new_list())), (2, ptr(self.new_list())),
            (3, flag(True))])

    def new_crawl_task(self):
        what = self.new_record(0, [
            (1, flag(True)), (2, flag(True)), (3, flag(False)), (4, flag(True)),
            (5, flag(True)), (6, flag(True)), (7, i8(2)),
            (8, ptr(self.new_scope(True))), (9, ptr(self.new_scope(False)))])
        state = self.new_versioned(1, [
            (2, ptr(self.new_paged(1024))), (1, ptr(self.new_paged(1024))),
            (6, ptr(what)), (3, ptr(self.new_paged(100))), (4, i32(0)), (5, i32(0))])
        return self.new_record(4, [
            (127, i32(TASK_CONSTANT)), (1, i32(1)),
            (7, ptr(self.new_string(random_text(8)))),
            (2, ptr(self.new_text("Proxy (all traffic)"))),
            (3, ptr(self.new_text("Add links. Add item itself, same domain and "
                                  "URLs in suite scope."))),
            (4, flag(False)), (5, i32(0)), (6, ptr(0)), (8, ptr(0)),
            (16, flag(True)), (17, ptr(self.new_set((0, 1, 2, 3), 1024))),
            (18, flag(True)), (19, flag(False)), (20, flag(False)), (21, i8(1)),
            (22, ptr(self.new_scope(True))), (23, ptr(self.new_scope(False))),
            (24, flag(False)), (64, ptr(state)), (12, i64(0))])

    def new_crawl(self):
        """What the crawler shares between tasks."""
        parts = [self.new_record(variant, [(1, ptr(self.new_number_set()))])
                 for variant in (1, 2)]
        joined = self.new_record(3, [(1, ptr(self.new_list(parts, 2))),
                                     (2, ptr(self.new_member_set()))])
        counted = self.new_versioned(1, [
            (1, ptr(self.new_map())), (2, ptr(self.new_record(0, [(1, i32(1))])))])
        return self.new_record(0, [
            (1, ptr(joined)), (2, ptr(counted)), (3, ptr(self.new_number_set())),
            (4, ptr(self.new_number_set())), (5, ptr(0)),
            (6, ptr(self.new_number_set())), (7, ptr(0)), (8, flag(True))])

    def new_organizer(self):
        collection = self.new_record(0, [
            (1, ptr(self.new_string("DEFAULT"))), (2, ptr(self.new_string("default"))),
            (3, ptr(0)), (4, ptr(0)), (6, i64(0)), (5, ptr(0)), (7, ptr(0))])
        collections = self.new_paged(10)
        self.paged_append(collections, collection)
        # The table's display filter: nothing hidden by type or status, the
        # texts Burp suggests for its extension filters, both off.
        texts = {23: "", 28: "asp,aspx,jsp,php",
                 30: "js,gif,jpg,png,ico,css,woff,woff2,ttf,svg"}
        shown = {4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 33, 34, 35, 36, 37}
        fields = [(field, ptr(self.new_text(texts[field])) if field in texts
                   else flag(field in shown))
                  for field in [*range(1, 16), *range(23, 38)]]
        fields.append((40, ptr(self.new_member_set())))
        return self.new_versioned(1, [
            (1, ptr(collections)), (2, ptr(self.new_paged(10))), (3, i32(0)),
            (4, ptr(self.new_versioned(1, fields)))])

    def add_history(self):
        # burp-append-check.py takes the listener port and the comment pool
        # from the first item: a record with both stands in for one.
        first = self.record(self.new_record(0, [
            (14, i32(8080)), (27, ptr(self.new_notes("")))]))
        proxy = base.history(self)
        service = self.service("127.0.0.1", 8008, 0)
        for spec in base.specs():
            base.add_item(self, proxy, service, first, spec)
        return ["Proxy > HTTP history: 1 GET /webprobe-added-1, 200, note 'from WebProbe'",
                "  and 2 POST /webprobe-added-2 with body a=1, 404, both at 127.0.0.1:8008.",
                "  A request proxied through Burp becomes item 3."]

    def add_everything(self):
        shown = self.add_history()
        self.annotate(2, "second note", 1)
        shown.append("  2 is red with the note 'second note'.")
        for step in (tools.repeater, tools.repeater_response, tools.sitemap,
                     tools.issue, tools.organizer):
            step(self)
        return shown + [
            "Repeater: tabs 'WebProbe GET', 'WebProbe POST', 'WebProbe sent', only the",
            "  last with a response.",
            "Target > Site map: http://127.0.0.1:8018 with login > user=bob, search >",
            "  q=webprobe, webprobe > deep > page > x=1, webprobe-new, webprobe-issue;",
            "  https://webprobe.test:8443 with /.",
            "Issues: 'WebProbe: named issue' (high) and 'SQL injection' (medium), in the",
            "  site map and on the Dashboard.",
            "Organizer: items 1 (red, 'organizer note') and 2. The next one is 3."]


def main(kind, target, crawl_task):
    project = New(os.path.basename(target), crawl_task)
    project.check()
    shown = {
        "empty": lambda: [
            "Every tool is empty: no Proxy history, no site map, no issue, no",
            "  Organizer item, and the one blank Repeater tab Burp opens itself.",
            "A request proxied through Burp becomes item 1. Save, close, open again:",
            "  it is still there."],
        "history": project.add_history,
        "everything": project.add_everything,
    }[kind]()
    project.check()
    with open(target, "xb") as out:
        out.write(project.data)
    print(f"wrote {target}: {len(project.data)} bytes, {project.u64(56)} used")
    print("Burp should first ask whether to trust a project from another installation,")
    print("may log that project options were set to defaults, and then show:")
    print("\n".join(shown))
    print("Dashboard: " + (
        "the task 'Live passive crawl from Proxy (all traffic)', running; the\n"
        "  proxied request appears in the site map." if crawl_task else
        "no task. The proxied request is not added to the site map."))


if __name__ == "__main__":
    arguments = [a for a in sys.argv[1:] if a != "--crawl-task"]
    if len(arguments) != 2 or arguments[0] not in ("empty", "history", "everything"):
        sys.exit(__doc__)
    main(*arguments, "--crawl-task" in sys.argv)
