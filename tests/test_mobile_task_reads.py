"""Release A phone reads. Use the local HTTP hub and its temporary database."""
import hashlib
import json
import unittest
import urllib.parse
from unittest.mock import patch

import hidden
import hub
import test_mobile
import test_ui_api
from leftovers import scratch_home

DB = "test-generation"
MAX_ID = 2**63 - 1
ENDED = "/ui/mobile/ended"
LISTS = ("notes", "holds", "outcomes", "permissions", "steers", "subtasks")


def setUpModule():
    scratch_home()


def size(value):
    """Measure the compact JSON as a JSON string, including both sets of escapes."""
    for _ in range(2):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        value = value.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return len(value.encode())


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


class MobileTaskReads(unittest.TestCase):
    connect, request, tearDown = test_ui_api.OwnerAPI.connect, test_ui_api.OwnerAPI.request, test_ui_api.OwnerAPI.tearDown
    raw, task = test_mobile.Devices.raw, test_mobile.Devices.task

    def setUp(self):
        test_ui_api.OwnerAPI.setUp(self)
        self.parent = self.task("First")
        self.work = self.task("Next")
        hub.q("UPDATE tasks SET parent=? WHERE id=?", (self.parent, self.work))
        self.path_task = f"/ui/mobile/task/{self.work}"

    def get(self, path=None, status=200, **query):
        code, data = self.request((path or self.path_task) + "?" + urllib.parse.urlencode(query))
        self.assertEqual(code, status, (query, str(data)[:150]))
        if status == 200 and query.get("clean_hidden") == 1:
            self.assertLessEqual(size(data), 44000)
            self.assertEqual(data["_mcp_meta"]["boot"], hub.CHANGE["boot"])
            self.assertEqual(set(data["applied"]), query.keys() - {"db"})
        return data

    def note(self, text):
        return hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,'manager',1,?)", (self.work, text))

    def add_rows(self, text):
        self.note(text)
        hold = hub.ins("INSERT INTO holds(task,kind,by,note,state,created,attempt) "
                       "VALUES(?,'owner','manager',?,'released',1,1)", (self.work, text))
        hub.ins("INSERT INTO outcomes(task,attempt,hold,tool_call_id,note,state,created) "
                "VALUES(?,1,?,?,?,'done',2)", (self.work, hold, str(hold), text))
        for decision in ("allow", "deny"):
            hub.ins("INSERT INTO prompts(task,tool,input,created,decision) VALUES(?,'read',?,1,?)",
                    (self.work, text, decision))
        event = hub.ins("INSERT INTO events(task,kind,read_at) VALUES(?,'steer',2)", (self.work,))
        hub.ins("INSERT INTO steers(task,attempt,text,event_id,request_id,client,created) VALUES(?,1,?,?,?,'test',1)",
                (self.work, text, event, str(event)))
        child = self.task(text)
        hub.q("UPDATE tasks SET parent=? WHERE id=?", (self.work, child))

    def test_legacy_bytes_and_connected_app_since_survive_paged_reads(self):
        self.add_rows("a\u200bb" * 10000)
        self.add_rows("last")
        self.task("done", "completed")
        self.task("also done", "failed")
        ended = ENDED + "?db=" + DB
        paths = [self.path_task + s for s in ("", "?since=0", "?since=-1", "?since=1", "?since=bad")]
        paths += [ended + s for s in ("", "&chat=manager&from=1", "&window=1", "&blocks=1", "&block=0")]
        before = {path: self.raw(path)[::2] for path in paths}
        plain = json.loads(before[self.path_task][1])
        self.assertEqual(list(plain), ["db", "task", *LISTS, "parent_task", "cursor"])
        self.assertEqual(plain["notes"][0]["text"], "a\u200bb" * 10000)
        self.assertEqual(before[self.path_task], before[self.path_task + "?since=-1"])
        self.assertEqual(before[self.path_task + "?since=bad"][0], 400)
        self.assertEqual(list(json.loads(before[ended][1])), ["db", "mark", "tasks", "asked"])
        for since in (0, 1):
            status, data = hub.capp_read("read_task", {"task": self.work, "since": since})
            self.assertEqual((status, json.dumps(data).encode()), before[self.path_task + f"?since={since}"])
        self.get(clean_hidden=1)
        self.get(ENDED, clean_hidden=1)
        for path, old in before.items():
            self.assertEqual(self.raw(path)[::2], old, path)
            self.assertEqual(self.raw(path + ("&" if "?" in path else "?") + "clean_hidden=0")[::2], old, path)

    def test_every_list_has_its_own_cursor_and_zero_limit(self):
        for i in range(3):
            self.add_rows(str(i))
        legacy = self.get()
        limits = {name + "_limit": 1 for name in LISTS}
        cursors = {}
        for i in range(3):
            page = self.get(clean_hidden=1, db=DB, include_task=int(i == 0), **limits, **cursors)
            self.assertEqual(bool(page.get("task")), i == 0)
            self.assertEqual(bool(page.get("parent_task")), i == 0)
            for name in LISTS:
                self.assertEqual(page[name], legacy[name][i:i+1], name)
                self.assertEqual(page[name + "_more"], i < 2)
                cursor = page["cursor" if name == "notes" else name + "_next"]
                self.assertEqual(cursor, page[name][0]["id"])
                cursors["since" if name == "notes" else name + "_after"] = cursor
        zero = self.get(clean_hidden=1, **{key: 0 for key in limits})
        for name in LISTS:
            self.assertEqual(zero[name], [])
            self.assertTrue(zero[name + "_more"])
        empty = self.get(db=DB, clean_hidden=1, **cursors)
        for name in LISTS:
            self.assertFalse(empty[name + "_more"])
            self.assertEqual(empty[name], [])

    def test_defaults_and_unpacked_shell(self):
        for _ in range(31):
            self.note("short")
        for _ in range(21):
            hub.ins("INSERT INTO prompts(task,input) VALUES(?, 'waiting')", (self.work,))
        page = self.get(clean_hidden=1)
        self.assertEqual([r["id"] for r in page["notes"]], list(range(1, 31)))
        self.assertEqual(len(page["permissions"]), 20)
        text = "\x01\u200b" * 16000
        self.note(text)
        hub.q("UPDATE tasks SET details=? WHERE id=?", (text, self.work))
        shell = self.get(notes_limit=100)
        self.assertEqual(shell["applied"], ["notes_limit"])
        self.assertEqual(shell["_mcp_meta"], {})
        self.assertEqual(shell["notes"][-1]["text"], text)
        self.assertEqual(shell["task"]["details"], text)

    def test_ranges_and_generation_before_reads(self):
        for key in ("since", *(name + "_after" for name in LISTS[1:])):
            for value in (0, MAX_ID):
                for db in ({}, {"db": "old"}):
                    self.assertEqual(self.get(status=409, clean_hidden=1, **db, **{key: value})["code"], "hub_changed")
                self.get(db=DB, clean_hidden=1, **{key: value})
            for value in (-1, MAX_ID + 1, "1.5", "1_0", ""):
                self.get(status=400, db=DB, clean_hidden=1, **{key: value})
        for name in LISTS:
            for value in (-1, 101 if name == "notes" else 51):
                self.get(status=400, **{name + "_limit": value})
        self.get(status=400, include_task=2)
        for value in (0, MAX_ID + 1):
            self.get(f"/ui/mobile/task/{value}", status=400, clean_hidden=1)
        self.get(f"/ui/mobile/task/{MAX_ID}", status=404, clean_hidden=1)

    def test_bad_path_and_non_boolean_switches_are_refused_only_on_the_new_read(self):
        for path_id in ("-1", "3.5", "1" * 4500):
            self.get("/ui/mobile/task/" + path_id, status=400, clean_hidden=1)
        for value in ("01", "00", "true", 2):
            self.get(status=400, include_task=value)
            self.get(status=400, clean_hidden=value)
            self.get(ENDED, status=400, clean_hidden=value)

    def test_small_final_preview_counts_its_cursor_and_hidden_metadata(self):
        for n in (15200, 15200, 12400, 13000):
            self.note("n" * n + "\u200b")
        page = self.get(clean_hidden=1, include_task=0)
        self.assertEqual(len(page["notes"]), 4)
        self.assertEqual(page["_mcp_meta"]["hidden_removed"], 4)
        self.assertEqual(page["cursor"], 4)
        self.assertFalse(page["notes_more"])
        self.assertTrue(0 < len(page["notes"][-1]["text_preview"]) < 1500)
        self.assertEqual(size(page), 44000)

    def test_multiple_large_texts_in_one_item_recover_as_one_public_row(self):
        hub.ins("INSERT INTO prompts(task,tool,input,key,decision,reason) VALUES(?,'read',?,'private','deny',?)",
                (self.work, "a" * 17000, "b" * 18000))
        public = self.get()["permissions"][0]
        self.assertNotIn("key", public)
        encoded = json.dumps(public, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        row = self.get(clean_hidden=1)["permissions"][0]
        self.assertEqual(row["item_encoding"], "canonical_json")
        self.assertEqual(row["item_sha256"], digest(encoded))
        self.slices(encoded, item_collection="permissions", item_id=row["id"], item_sha256=row["item_sha256"])

    def slices(self, expected, **params):
        field = "field_sha256" in params
        key, limit = ("field_offset", "field_limit_chars") if field else ("char_offset", "char_limit")
        self.assertEqual(self.get(status=409, clean_hidden=1, **params)["code"], "hub_changed")
        for change in ({key: -1}, {key: MAX_ID + 1}, {limit: 0}, {limit: 8001}):
            self.get(status=400, db=DB, **params, **change)
        offset = 0
        while offset < len(expected):
            page = self.get(clean_hidden=1, db=DB, **params, **{key: offset, limit: 8000})
            self.assertEqual(page[key], offset)
            count = page["chars_returned"]
            self.assertTrue(0 < count <= 8000)
            self.assertEqual(page["text"], expected[offset:offset+count])
            self.assertEqual(page["total_chars"], len(expected))
            offset += count
            self.assertEqual(page["more"], offset < len(expected))
            if page["more"]:
                self.assertEqual(page["next_" + key], offset)
        self.assertEqual(offset, len(expected))

    def test_largest_first_across_task_and_parent_and_dynamic_field_slices(self):
        details, goal = "\x01" * 14400, "\u2028\u2029" * 4800
        hub.q("UPDATE tasks SET details=?, why=? WHERE id=?", (details, "w" * 12000, self.work))
        hub.q("UPDATE tasks SET goal=? WHERE id=?", (goal, self.parent))
        self.note("\x02" * 14400)
        page = self.get(clean_hidden=1)
        self.assertLessEqual(size({k: page[k] for k in ("task", "parent_task", "omitted_task_fields",
                                                       "omitted_parent_fields")}), 24000)
        self.assertEqual(page["task"]["why"], "w" * 12000)
        self.assertEqual(page["cursor"], 1)
        for which, name, value, row in (("task", "details", details, self.work), ("parent", "goal", goal, self.parent)):
            info = page[f"omitted_{which}_fields"]
            self.assertEqual(info, [dict(field=name, field_encoding="string", chars=len(value), field_sha256=digest(value))])
            params = {which + "_field": name, "field_sha256": digest(value)}
            self.slices(value, **params)
            hub.q(f"UPDATE tasks SET {name}='new' WHERE id=?", (row,))
            self.assertEqual(self.get(status=409, db=DB, **params)["code"], "task_changed")

    def test_all_text_columns_can_be_withheld(self):
        names = [r["name"] for r in hub.q("PRAGMA table_info(tasks)") if r["type"] == "TEXT"]
        text = "abc" * 9000
        hub.q("UPDATE tasks SET " + ",".join(name + "=?" for name in names), [text] * len(names))
        page = self.get(clean_hidden=1)
        for which in ("task", "parent"):
            fields = page[f"omitted_{which}_fields"]
            self.assertEqual({f["field"] for f in fields}, set(names))
            self.assertEqual({f["field_sha256"] for f in fields}, {digest(text)})

    def test_item_recovery_priority_and_progress(self):
        text = "\x01" * 14400 + "tail"
        self.add_rows(text)
        first = self.get(clean_hidden=1)
        for name in LISTS[:-1]:
            row = first[name][0]
            self.assertTrue(row["text_truncated"])
            self.assertLessEqual(size(row["text_preview"]), 1500)
            self.assertTrue(text.startswith(row["text_preview"]))
            self.assertEqual(row["item_sha256"], digest(text))
            params = dict(item_collection=name, item_id=row["id"], item_sha256=row["item_sha256"])
            self.slices(text, **params)
            table, field = {"holds": ("holds", "note"), "outcomes": ("outcomes", "note"),
                            "permissions": ("prompts", "input")}.get(name, (name, "text"))
            hub.q(f"UPDATE {table} SET {field}='edited' WHERE id=?", (row["id"],))
            self.assertEqual(self.get(status=409, clean_hidden=1, db=DB, **params)["code"], "item_changed")
        child = first["subtasks"][0]
        self.assertIn("title", child["fields_truncated"])
        self.assertLessEqual(size(child["title"]), 1500)
        self.assertEqual(self.get(f"/ui/mobile/task/{child['id']}", clean_hidden=1)["omitted_task_fields"][0]["field"],
                         "title")

    def test_one_budget_stops_at_the_first_pending_list_and_never_skips_a_row(self):
        for _ in range(8):
            self.add_rows('"\U0001f600\\' * 1700)
        legacy = self.get()
        cursors, seen = {}, {name: [] for name in LISTS}
        for _ in range(50):
            page = self.get(db=DB, clean_hidden=1, **cursors)
            blocked = False
            for name in LISTS:
                if blocked:
                    self.assertEqual(page[name], [])
                seen[name].extend(r["id"] for r in page[name])
                if page[name]:
                    cursors["since" if name == "notes" else name + "_after"] = page[name][-1]["id"]
                blocked |= page[name + "_more"]
            self.assertTrue(any(page[name] for name in LISTS))
            if not blocked:
                break
        for name in LISTS:
            self.assertEqual(seen[name], [r["id"] for r in legacy[name]])

    def test_slice_validation_and_public_item_scope(self):
        self.add_rows("short")
        valid = dict(item_collection="permissions", item_id=2, item_sha256=digest("short"))
        for bad in (dict(task_field="title"), dict(parent_field="title", task_field="title", field_sha256=digest("a")),
                    dict(field_offset=0), dict(char_limit=1), dict(item_id=1), dict(item_collection="notes", item_id=1),
                    dict(valid, item_id=0), dict(valid, item_id=MAX_ID+1), dict(valid, item_collection="prompts")):
            self.get(status=400, db=DB, **bad)
        self.get(status=404, db=DB, **dict(valid, item_id=1))  # allowed permission
        self.get(f"/ui/mobile/task/{self.parent}", status=404, db=DB, **valid)

    def test_scrub_and_hidden_filter_precede_digest_and_clipping(self):
        login = "login-for-tests-2026"
        test_mobile.register(login, "abc")
        self.note("x" * 1590 + login + "x" * 20000)
        self.note("hi\u200bthere")
        page = self.get(clean_hidden=1)
        self.assertEqual([r["text"] for r in page["notes"]], [hub.MASK, "hithere"])
        self.assertTrue(page["_mcp_meta"]["masked"])
        self.assertEqual(page["_mcp_meta"]["hidden_removed"], 1)
        with patch.object(hidden, "strip_hidden", side_effect=ValueError):
            failed = self.get(clean_hidden=1)
        self.assertTrue(failed["_mcp_meta"]["hidden_withheld"])
        self.assertEqual(failed["notes"][1]["text"], hidden.WITHHELD)

    def test_slices_count_display_characters_and_check_the_generation_first(self):
        text = "a\u200b\U0001f600" + "z" * 17000
        self.note(text)
        item = self.get(clean_hidden=1)["notes"][0]
        self.assertEqual(item["item_sha256"], digest(text.replace("\u200b", "")))
        params = dict(item_collection="notes", item_id=item["id"], item_sha256=item["item_sha256"],
                      clean_hidden=1, char_offset=1, char_limit=1)
        chunk = self.get(db=DB, **params)
        self.assertEqual((chunk["text"], chunk["next_char_offset"]), ("\U0001f600", 2))
        end = self.get(db=DB, **dict(params, char_offset=MAX_ID))
        self.assertEqual((end["text"], end["more"], end["next_char_offset"]), ("", False, None))
        hub.kv_set("db_id", "replaced")
        hub.q("UPDATE notes SET text='different'")
        self.assertEqual(self.get(status=409, db=DB, **params)["code"], "hub_changed")

    def test_shell_slices_preserve_hidden_text_and_do_not_apply_byte_clamps(self):
        text = "\u200b" + "\x01" * 8000
        self.note(text)
        hub.q("UPDATE tasks SET details=? WHERE id=?", (text, self.parent))
        field = self.get(db=DB, parent_field="details", field_sha256=digest(text), field_offset=0, field_limit_chars=8000)
        item = self.get(db=DB, item_collection="notes", item_id=1, item_sha256=digest(text), char_offset=0, char_limit=8000)
        for page in (field, item):
            self.assertEqual(page["text"], text[:8000])
            self.assertGreater(size(page), 44000)
            self.assertTrue(page["more"])

    def test_ended_newest_first_complete_row_floor_and_generation(self):
        ids = [self.task("ended", "completed") for _ in range(21)]
        title = "\u2028\x01\U0001f600" * 6000
        last = self.task(title, "failed")
        hub.q("UPDATE tasks SET id=?, goal=? WHERE id=?", (MAX_ID, title, last))
        self.assertEqual(self.get(ENDED, limit=1)["tasks"][0]["title"], title)
        page = self.get(ENDED, clean_hidden=1)
        self.assertEqual(len(page["tasks"]), 20)
        row = page["tasks"][0]
        self.assertEqual(row["id"], MAX_ID)
        self.assertEqual(set(row["fields_truncated"]), {"title", "goal"})
        for key in row["fields_truncated"]:
            self.assertLessEqual(size(row[key]), 1500)
        self.assertTrue(page["more"])
        self.assertEqual(page["next_before"], page["tasks"][-1]["id"])
        rest = self.get(ENDED, clean_hidden=1, db=DB, before=page["next_before"])
        self.assertEqual([r["id"] for r in page["tasks"] + rest["tasks"]], [MAX_ID, *reversed(ids)])
        self.assertFalse(rest["more"])
        self.assertIsNone(rest["next_before"])
        for db in ({}, {"db": "old"}):
            self.assertEqual(self.get(ENDED, status=409, before=MAX_ID, **db)["code"], "hub_changed")
        for key in ("chat", "from", "window", "blocks", "block"):
            for cursor in (dict(limit=1), dict(before=1)):
                self.get(ENDED, status=400, db=DB, **cursor, **{key: 1})
        for bad in (dict(before=0), dict(before=MAX_ID+1), dict(limit=0), dict(limit=51), dict(limit="1.5")):
            self.get(ENDED, status=400, db=DB, **bad)

    def test_ended_pages_only_clamp_rows_that_cannot_fit_alone(self):
        ids = [self.task("\x01" * 4000, "completed") for _ in range(3)]
        for expected in reversed(ids):
            page = self.get(ENDED, db=DB, clean_hidden=1, **({} if expected == ids[-1] else {"before": expected+1}))
            self.assertEqual([r["id"] for r in page["tasks"]], [expected])
            self.assertNotIn("fields_truncated", page["tasks"][0])
            self.assertEqual(page["more"], expected != ids[0])
        empty = self.get(ENDED, db=DB, clean_hidden=1, before=ids[0])
        self.assertEqual(empty["tasks"], [])
        self.assertFalse(empty["more"])


if __name__ == "__main__":
    unittest.main()
