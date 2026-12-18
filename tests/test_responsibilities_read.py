"""Owner duty reads over HTTP. Use the same records, clock and handlers as the native app tests."""
import base64
import hashlib
import json
import unittest
import urllib.parse
import urllib.request
from unittest.mock import patch

import hidden
import hub
import test_responsibilities
from test_login_cuts import register

DB = "test-generation"
MAX = 2**63 - 1
CONTROL = "\x01" * 8000
HEAD = {"id", "ref", "duty", "state", "step_count", "task_count"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def size(value):
    inner = canonical(value).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return len(canonical(inner).encode())


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def token(value):
    return base64.urlsafe_b64encode(canonical(value).encode()).decode().rstrip("=")


def load_tests(loader, tests, pattern):
    return unittest.TestSuite(Reads(name) for name in Reads.__dict__ if name.startswith("test_"))


class Reads(test_responsibilities.Base):
    def setUp(self):
        super().setUp()
        self.rid = self.duty()["id"]
        self.trigger = self.watches(self.rid)[0]["id"]
        self.path = "/ui/responsibilities"
        self.one = f"{self.path}/{self.rid}"

    def get(self, plural=False, status=200, **args):
        path = self.path if plural else self.one
        code, data = self.request(path + "?" + urllib.parse.urlencode(dict({"db": DB}, **args)))
        self.assertEqual(code, status, (path, args, data.get("error")))
        if status == 200:
            self.assertTrue(args.keys() - {"db"} <= set(data["applied"]))
            if args.get("clean_hidden") == 1:
                self.assertEqual(data["_mcp_meta"]["boot"], hub.CHANGE["boot"])
                if not plural or args.get("summary"):
                    self.assertLessEqual(size(data), 44000)
                if "responsibility" in data:
                    self.assertLessEqual(size(data["responsibility"]), 16000)
            else:
                self.assertNotIn("_mcp_meta", data)
        return data

    def add_case(self, cid, closed=None, note=None, duty=None):
        hub.q("INSERT INTO duty_cases(id,responsibility,key,title,source,state,opened,by,closed,note) "
              "VALUES(?,?,?,'Case','owner',?,?,'vps',?,?)",
              (cid, duty or self.rid, str(cid), "closed" if closed else "open", self.clock, closed, note))

    def watches_deleted(self, count):
        for i in range(count):
            hub.q("INSERT INTO triggers(agent,state,revision,schedule,task,late_minutes,max_tasks_per_day,anchor,"
                  "created,updated,request_id,responsibility) SELECT agent,'deleted',revision,schedule,task,"
                  "late_minutes,max_tasks_per_day,anchor,created,updated,?,responsibility FROM triggers WHERE id=?",
                  (f"old-{i}", self.trigger))

    def reason(self, text):
        hub.q("INSERT INTO trigger_runs(trigger_id,revision,due,state,reason,created,manual) VALUES(?,1,?,'ok',?,?,1)",
              (self.trigger, self.clock, text, self.clock))

    def test_native_bytes(self):
        for cid in range(1, 53):
            self.add_case(cid, self.clock if cid % 2 else None)
        self.reason("unchanged\u200b" * 500)
        self.duty(agent="studio")
        limits = dict(duties_per_agent=hub.DUTY_MAX, watches_per_duty=hub.DUTY_WATCH_MAX,
                      repeat_days=hub.DUTY_REPEAT_DAYS)
        rows = [hub.duty_view(r, self.clock) for r in hub.q("SELECT * FROM responsibilities ORDER BY id")]
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def compare(path, expected):
            request = urllib.request.Request(self.base + path, headers={"X-Fleet-Client": "founderizer-swift/1/test"})
            with opener.open(request) as response:
                self.assertEqual(response.read(), json.dumps(hub.scrub(expected)).encode())

        compare(self.path + "?db=" + DB, dict(db=DB, limits=limits, responsibilities=rows))
        history = [dict(x) for x in hub.q("SELECT id,ts,by,kind,detail FROM duty_history WHERE responsibility=? "
                                         "ORDER BY id DESC LIMIT 50", (self.rid,))]
        for query, limit, before in (("", 50, 0), ("&limit=200&before=0", 200, 0),
                                     ("&limit=1&before=42", 1, 42), (f"&before={2**53-1}", 50, 2**53-1)):
            cases = [hub.duty_case_view(c) for c in hub.q("SELECT * FROM duty_cases ORDER BY id DESC")
                     if not before or c["id"] < before]
            compare(self.one + "?db=" + DB + query, dict(db=DB, responsibility=rows[0], cases=cases[:limit],
                    next=cases[limit]["id"] + 1 if len(cases) > limit else None, history=history))
        for query in ("limit=0", "limit=201", "before=-1", f"before={2**53}"):
            self.assertEqual(self.request(self.one + "?db=" + DB + "&" + query)[0], 400)

    def test_summary_filters_first_and_never_loads_watches_or_case_parts(self):
        self.add_case(2)
        self.watches_deleted(3)
        self.duty(agent="studio")
        paused = self.duty()["id"]
        hub.q("UPDATE responsibilities SET state='paused' WHERE id=?", (paused,))
        self.duty()
        with patch.object(hub, "duty_watch_view", side_effect=AssertionError), \
                patch.object(hub, "duty_case_parts", side_effect=AssertionError), \
                patch.object(hub, "duty_view", wraps=hub.duty_view) as view:
            page = self.get(True, agent="vps", state="active", before=paused, limit=1, summary=1)
        self.assertEqual([c.args[0]["id"] for c in view.call_args_list], [self.rid])
        self.assertEqual(page["limits"]["repeat_days"], hub.DUTY_REPEAT_DAYS)
        row, = page["responsibilities"]
        self.assertFalse({"cases", "recent", "last_case", "joined", "watch"} & row.keys())
        self.assertEqual((row["watch_count"], row["open_cases"]), (4, 1))

    def test_summary_packs_only_clean_reads_and_advances_by_last_sent_id(self):
        for _ in range(3):
            self.duty()
        hub.q("UPDATE responsibilities SET text=?", ("\u2028\u2029" * 2000,))
        hub.q("UPDATE responsibilities SET text=? WHERE id=?", (CONTROL, self.rid))
        plain = self.get(True, summary=1, limit=100)
        self.assertEqual(plain["responsibilities"][-1]["text"], CONTROL)
        self.assertGreater(size(plain), 44000)
        more, seen, args = True, [], {}
        while more:
            page = self.get(True, summary=1, clean_hidden=1, **args)
            self.assertTrue(page["responsibilities"])
            for row in page["responsibilities"]:
                self.assertNotIn(row["id"], seen)
                seen.append(row["id"])
            more = page["more"]
            args = {"before": page["next_before"]}
        self.assertEqual(seen, [4, 3, 2, 1])
        self.assertTrue(row["text_truncated"])
        self.assertNotIn("text", row)
        self.assertLessEqual(size(row["text_preview"]), 1500)

    def test_cleaning_masks_before_clipping_and_counts_hidden_characters(self):
        secret = "Owner-login-1234567"
        hub.q("UPDATE responsibilities SET text=?", ("Check. " + "x" * 6000 + " " + secret,))
        register(secret)
        page = self.get(True, summary=1, clean_hidden=1)
        self.assertTrue(page["_mcp_meta"]["masked"])
        self.assertEqual(page["responsibilities"][0]["text"], hub.MASK)
        hub.q("UPDATE responsibilities SET text='Check. a\u200bb'")
        self.assertIn("\u200b", self.get(True, summary=1)["responsibilities"][0]["text"])
        page = self.get(True, summary=1, clean_hidden=1)
        self.assertEqual(page["responsibilities"][0]["text"], "Check. ab")
        self.assertEqual(page["_mcp_meta"]["hidden_removed"], 1)
        with patch.object(hub, "hidden_counted", return_value=("bad", 0, 0, "failed")):
            page = self.get(True, summary=1, clean_hidden=1)
        self.assertEqual(page["responsibilities"][0]["text"], hidden.WITHHELD)
        self.assertTrue(page["_mcp_meta"]["hidden_withheld"])

    def test_watch_reason_compaction_is_opt_in_on_the_list_and_implicit_on_clean_detail(self):
        self.reason("\x01" * 600)
        raw = self.get(section="watch")["watch"][0]
        self.assertEqual(raw, self.get(True, clean_hidden=1)["responsibilities"][0]["watch"][0])
        for item in (self.get(True, compact_reasons=1)["responsibilities"][0]["watch"][0],
                     self.get(compact_reasons=1)["responsibility"]["watch"][0],
                     self.get(clean_hidden=1)["responsibility"]["watch"][0],
                     self.get(section="watch", compact_reasons=1)["watch"][0]):
            run = item["last_run"]
            self.assertNotIn("reason", run)
            self.assertTrue(run["reason_truncated"])
            self.assertEqual(run["reason_chars"], 600)
            self.assertEqual(run["reason_sha256"], sha(raw["last_run"]["reason"]))
            self.assertLessEqual(size(run["reason_preview"]), 1500)
            self.assertEqual(item["item_sha256"], sha(canonical(raw)))

    def test_large_watch_still_provides_the_exact_shell_item(self):
        reason = "a" * 8418058
        self.reason(reason)
        watch = self.get(section="watch", watch_limit=1, compact_reasons=1)
        self.assertLess(size(watch), 44000)
        item, = watch["watch"]
        self.assertEqual(item["last_run"]["reason_sha256"], sha(reason))
        expected = canonical(hub.duty_watch_view(self.watches(self.rid)[0], self.clock))
        self.assertEqual(item["item_sha256"], sha(expected))
        part = self.get(section="watch_item", item_id=self.trigger, item_sha256=item["item_sha256"],
                        char_offset=len(expected)-123)
        self.assertEqual(part["text"], expected[-123:])

    def test_detail_and_deleted_watches_are_bounded_and_all_pages_advance(self):
        self.watches_deleted(250)
        for cid in range(1, 51):
            self.add_case(cid)
        for i in range(675):
            hub.q("INSERT INTO duty_steps(duty_case,key,text,by,ts) VALUES(50,?,?,'vps',?)",
                  (str(i), "\x01" * 500, self.clock))
        hub.q("UPDATE responsibilities SET text=?", (CONTROL,))
        page = self.get(clean_hidden=1, limit=50, steps_limit=100, watch_limit=50)
        self.assertEqual(page["cases"][0]["id"], 50)
        self.assertTrue(page["cases"][0]["steps"])
        self.assertTrue(page["cases"][0]["steps_more"])
        header = page["responsibility"]
        self.assertTrue(header["watch_more"])
        self.assertEqual(set(header["last_case"]), HEAD)
        self.assertEqual(header["last_case"]["step_count"], 675)
        self.assertTrue(all(set(c) == HEAD for c in header["cases"]))
        info = next(x for x in header["omitted_duty_fields"] if x["field"] == "text")
        self.assertEqual(info, dict(field="text", chars=8000, field_encoding="string", field_sha256=sha(CONTROL)))
        seen = [w["trigger"] for w in header["watch"]]
        after = header["next_watch_after"] or 0
        while True:
            page = self.get(section="watch", watch_after=after, watch_limit=50, clean_hidden=1)
            self.assertNotIn("responsibility", page)
            self.assertTrue(page["watch"])
            self.assertGreater(page["watch"][0]["trigger"], after)
            seen.extend(w["trigger"] for w in page["watch"])
            if not page["watch_more"]:
                break
            after = page["next_watch_after"]
        self.assertEqual(seen, [w["id"] for w in self.watches(self.rid)])

    def test_recent_cursor_keeps_ties_and_rejects_bad_tokens_before_sql(self):
        for cid in (1, 2, MAX):
            self.add_case(cid, self.clock if cid > 1 else self.clock-1, "cause=ours, resolution=drafted")
        head = self.get(clean_hidden=1, recent_limit=1)["responsibility"]
        item, = head["recent"]
        self.assertEqual(set(item), HEAD | {"facts"})
        self.assertEqual(item["facts"]["cause"], "Ours")
        self.assertEqual(item["id"], MAX)
        self.assertTrue(head["recent_more"])
        cursor = head["next_recent_after"]
        self.assertEqual(json.loads(base64.urlsafe_b64decode(cursor + "===")), [DB, self.clock, MAX])
        second = self.get(section="recent", recent_after=cursor)
        self.assertEqual([x["id"] for x in second["recent"]], [2, 1])
        self.assertFalse(second["recent_more"])
        self.assertEqual(self.get(section="recent", recent_after=token(["old", self.clock, 2]), status=409)["code"],
                         "hub_changed")
        for bad in ([DB, 1], [1, 1, 1], [DB, True, 1], [DB, float("nan"), 1], [DB, float("inf"), 1],
                    [DB, MAX+1, 1], [DB, "2", 1], [DB, 2, True], [DB, 2, 1.5], [DB, 2, MAX+1], [DB, 2, 0]):
            self.get(section="recent", recent_after=token(bad), status=400)
        for bad in ("?", "abc", "", cursor + "!"):
            self.get(section="recent", recent_after=bad, status=400)

    def test_sections_limits_and_64_bit_case_continuation(self):
        for cid in (1, 2**53, MAX):
            self.add_case(cid, self.clock if cid == 2**53 else None)
        other = self.duty(agent="studio")["id"]
        for cid in (2, 3):
            self.add_case(cid, duty=other)
            hub.q("INSERT INTO duty_joins(duty_case, responsibility, ts) VALUES(?,?,?)", (cid, self.rid, self.clock))
        for i in range(3):
            hub.q("INSERT INTO duty_steps(duty_case,key,text,by,ts) VALUES(?,?,'done','vps',?)",
                  (MAX, str(i), self.clock))
            hub.q("INSERT INTO tasks(id,state,duty_case) VALUES(?,'working',?)", (i+10, MAX))
        self.assertEqual(self.get(section="cases", before=0, limit=1)["next"], MAX)
        page = self.get(section="cases", before_case=MAX, state="open", clean_hidden=1)
        self.assertEqual([x["id"] for x in page["cases"]], [1])
        self.assertNotIn("history", page)
        case, = self.get(case_id=MAX, steps_limit=1, tasks_limit=2)["cases"]
        self.assertEqual([x["key"] for x in case["steps"]], ["0"])
        self.assertEqual([x["id"] for x in case["tasks"]], [10, 11])
        last, = self.get(case_id=MAX, steps_after=case["next_steps_after"],
                         tasks_after=case["next_tasks_after"])["cases"]
        self.assertEqual([x["key"] for x in last["steps"]], ["1", "2"])
        self.assertEqual([x["id"] for x in last["tasks"]], [12])
        self.assertFalse(last["tasks_more"] or last["steps_more"])
        first = self.get(clean_hidden=1, joined_limit=1)["responsibility"]
        self.assertEqual(set(first["joined"][0]), HEAD)
        self.assertTrue(first["joined_more"])
        joined = self.get(section="joined", joined_after=first["next_joined_after"])
        self.assertEqual([x["id"] for x in joined["joined"]], [3])
        self.get(case_id=3, status=404)
        for key in ("cases", "recent", "watch", "history", "joined"):
            limit = "limit" if key == "cases" else key + "_limit"
            data = self.get(section=key, clean_hidden=1, **{limit: 0})
            self.assertEqual(data[key], [])
            self.assertTrue(data[key + "_more"])

    def check_slice(self, expected, digest, **args):
        field = "duty_field" in args
        offset = "field_offset" if field else "char_offset"
        key = "field_sha256" if field else "step_sha256" if "step_index" in args else \
            "history_sha256" if "history_id" in args else "item_sha256"
        self.assertEqual(digest, sha(expected))
        self.get(**args, status=400)
        self.assertEqual(self.get(**args, **{key: "0" * 64}, status=409)["code"], "duty_changed")
        args[key] = digest
        whole = ""
        while True:
            page = self.get(clean_hidden=1, **args, **{offset: len(whole)})
            self.assertTrue(page["text"])
            self.assertEqual(page["total_chars"], len(expected))
            self.assertEqual(page["chars_returned"], len(page["text"]))
            whole += page["text"]
            if not page["more"]:
                break
            self.assertEqual(page["next_" + offset], len(whole))
        self.assertEqual(whole, expected)

    def test_each_large_value_can_be_read_back_and_a_stale_digest_is_refused(self):
        self.add_case(7)
        self.add_case(8, self.clock, CONTROL)
        hub.q("UPDATE responsibilities SET text=?", (CONTROL,))
        hub.q("UPDATE triggers SET paused_reason=?", (CONTROL,))
        hid = hub.ins("INSERT INTO duty_history(responsibility,ts,by,kind,detail) VALUES(?,?,'vps','edit',?)",
                      (self.rid, self.clock, CONTROL))
        hub.q("INSERT INTO duty_steps(duty_case,key,text,by,ts) VALUES(7,'step',?,'vps',?)", (CONTROL, self.clock))
        page = self.get(clean_hidden=1)
        info = next(x for x in page["responsibility"]["omitted_duty_fields"] if x["field"] == "text")
        self.check_slice(CONTROL, info["field_sha256"], duty_field="text")
        for section, item_id in (("watch", self.trigger), ("recent", 8)):
            raw = self.get(section=section)[section][0]
            item = self.get(section=section, clean_hidden=1)[section][0]
            self.assertLessEqual(size(item["item_preview"]), 1500)
            self.check_slice(canonical(raw), item["item_sha256"], section=section + "_item", item_id=item_id)
        step = self.get(case_id=7, clean_hidden=1)["cases"][0]["steps"][0]
        self.assertEqual(step["step_index"], 0)
        self.check_slice(canonical(self.get(case_id=7)["cases"][0]["steps"][0]), step["step_sha256"],
                         case_id=7, step_index=0)
        history = self.get(section="history", clean_hidden=1, history_limit=1)
        self.assertEqual(history["next_history_before"], hid)
        record = self.get(section="history")["history"][0]
        self.check_slice(canonical(record), history["history"][0]["history_sha256"], history_id=hid)
        self.assertLess(self.get(section="history", history_before=hid)["history"][0]["id"], hid)
        hub.q("UPDATE responsibilities SET text='changed'")
        self.assertEqual(self.get(duty_field="text", field_sha256=info["field_sha256"], status=409)["code"],
                         "duty_changed")

    def test_invalid_queries_and_missing_generation(self):
        for args in (dict(limit=0), dict(limit=101), dict(before=0), dict(before=MAX+1), dict(summary=2),
                     dict(state="open"), dict(clean_hidden="True")):
            self.get(True, status=400, **args)
        for args in (dict(before=0, before_case=1), dict(before_case=0), dict(history_before=0), dict(limit=51),
                     dict(before=2**53), dict(state="closed"), dict(watch_limit=-1), dict(steps_limit=101),
                     dict(history_limit=51), dict(recent_limit=51), dict(tasks_limit=51), dict(joined_limit=51),
                     dict(section="invalid"), dict(item_id=1), dict(step_index=0), dict(field_offset=0),
                     dict(char_offset=0), dict(history_sha256="a"*64), dict(section="watch_item", item_id=1),
                     dict(duty_field="text", field_sha256="xyz"), dict(steps_after=1), dict(case_id=0)):
            self.get(clean_hidden=1, status=400, **args)
        for key in ("watch_after", "steps_after", "tasks_after", "joined_after", "history_before",
                    "before_case", "case_id", "step_index", "history_id", "item_id", "field_offset", "char_offset"):
            self.get(status=400, **{key: MAX+1})
        for key in ("before", "before_case", "watch_after", "joined_after", "steps_after", "tasks_after",
                    "history_before", "duty_field", "step_index", "item_id", "history_id"):
            self.assertEqual(self.request(self.one + "?clean_hidden=1&" + key + "=1")[0], 409)
        self.assertEqual(self.request(self.path + "?summary=1&before=1")[0], 409)
        self.assertEqual(self.request(self.path + f"/{MAX+1}?db={DB}&clean_hidden=1")[0], 400)

    def test_summary_counters_and_markers_match_the_native_view_at_each_boundary(self):
        for cid, days in enumerate((0, 29, 30, 31, 59, 60), 1):
            self.add_case(cid, self.clock if cid % 2 else None)
            hub.q("UPDATE duty_cases SET opened=?, repeated=? WHERE id=?", (self.clock-86400*days, cid % 2, cid))
        hub.q("UPDATE responsibilities SET marker_kind='warning', marker_since=?, marker_detail='Attention'",
              (self.clock,))
        full = hub.duty_view(hub.duty_row(self.rid), self.clock)
        summary = self.get(True, summary=1)["responsibilities"][0]
        self.assertEqual(summary.pop("watch_count"), len(full["watch"]))
        self.assertEqual(summary, {k: v for k, v in full.items()
                                   if k not in {"watch", "last_case", "cases", "recent", "joined"}})

    def test_remaining_bytes_and_oversized_task_have_a_path_to_the_original(self):
        self.add_case(7)
        for key, text in (("first", "a" * 42500), ("next", CONTROL)):
            hub.q("INSERT INTO duty_steps(duty_case,key,text,by,ts) VALUES(7,?,?,'vps',?)", (key, text, self.clock))
        hub.q("INSERT INTO tasks(id,state,duty_case) VALUES(101,?,7)", (CONTROL,))
        case = self.get(clean_hidden=1, case_id=7)["cases"][0]
        self.assertEqual(len(case["steps"]), 2)
        step = case["steps"][1]
        self.assertTrue(step["step_truncated"])
        self.assertLess(size(step["step_preview"]), 1500)
        self.assertTrue(case["tasks_more"])
        task, = self.get(clean_hidden=1, case_id=7, steps_limit=0)["cases"][0]["tasks"]
        self.check_slice(canonical(dict(id=101, state=CONTROL)), task["step_sha256"],
                         case_id=7, step_index=task["step_index"])

    def test_no_duty_can_read_another_dutys_items_and_malformed_slices_fail(self):
        other = self.duty(agent="studio")["id"]
        self.add_case(8, self.clock, duty=other)
        for args in (dict(section="watch_item", item_id=self.watches(other)[0]["id"], item_sha256="a"*64),
                     dict(section="recent_item", item_id=8, item_sha256="a"*64),
                     dict(history_id=hub.q1("SELECT MAX(id) FROM duty_history WHERE responsibility=?", (other,))[0],
                          history_sha256="a"*64),
                     dict(case_id=8, step_index=0, step_sha256="a"*64)):
            self.get(status=404, **args)
        for args in (dict(duty_field="text", field_limit_chars=0), dict(duty_field="text", field_offset=MAX+1),
                     dict(duty_field="text", field_limit_chars=8001), dict(duty_field="lists")):
            self.get(status=400, field_sha256="a"*64, **args)
        for args in (dict(char_limit=8001), dict(char_offset=-1), dict(char_offset=MAX+1), dict(char_limit=0)):
            self.get(status=400, section="watch_item", item_id=self.trigger, item_sha256="a"*64, **args)

    def test_header_never_counts_hidden_text_in_dropped_watches(self):
        self.watches_deleted(5)
        hub.q("UPDATE triggers SET paused_reason=? WHERE state='deleted'", ("x\u200by" + CONTROL,))
        page = self.get(clean_hidden=1)
        self.assertEqual(len(page["responsibility"]["watch"]), 1)
        self.assertTrue(page["responsibility"]["watch_more"])
        self.assertNotIn("hidden_removed", page["_mcp_meta"])

    def test_case_steps_have_priority_over_watch_heads_and_history(self):
        self.add_case(7)
        self.watches_deleted(49)
        hub.q("INSERT INTO duty_steps(duty_case,key,text,by,ts) VALUES(7,'large',?,'vps',?)",
              ("\x01" * 5500, self.clock))
        hub.q("UPDATE duty_history SET detail=?", (CONTROL,))
        page = self.get(clean_hidden=1, watch_limit=50)
        self.assertIn("text", page["cases"][0]["steps"][0])
        self.assertTrue(page["responsibility"]["watch_more"])
        self.assertTrue(page["history_more"] or page["history"][0]["history_truncated"])
