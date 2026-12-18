"""The owner's bounded reads of triggers, goals and profiles (SPEC-V34 3.A4.2 and 3.A4.4, Release A piece H6):
GET /ui/triggers, GET /ui/triggers/<id> (with its run_id reason slice), GET /ui/goals/<id> and GET /ui/profiles with
their Release A parameters, and 409 masked_profile_protected on POST /ui/profiles/<agent>. A call with none of the new
parameters and without clean_hidden=1 gets the answer of before, byte for byte.
In-process hub, temporary database and Git repositories, a set clock; no fleet or AI calls."""
import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import urllib.request
import uuid
from zoneinfo import ZoneInfo

import hub
from test_ui_api import OwnerAPI
from leftovers import ROOT, scratch_home

MADRID = ZoneInfo("Europe/Madrid")
TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3", "mac-studio": "127.0.0.4"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]},
                   "studio": {"role": "worker", "runtime": "claude", "machine": "mac-studio", "can": ["shell"]}},
        "goals": {"timezone": "Europe/Madrid"}}
WEEKLY = {"kind": "daily", "time": "09:00", "days": ["thu", "mon"], "timezone": "Europe/Madrid"}
TASK = {"title": "Write the weekly sales summary", "details": "Use the shop export in outputs/sales.csv.",
        "done_when": "outputs/sales-summary.md is pushed.", "needs": "none", "goal_id": None}
SECRET = "Pr4ct!ce-Login#2026"
DB = "db=test-generation"
BIG = 2 ** 63
APP = {"Content-Type": "application/json", "X-Fleet-Client": "founderizer-swift/1/test"}
TOOL = {"Content-Type": "application/json", "X-Fleet-Client": "founderizer-mcp/1/test"}


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: the fixture that it borrows carries its own tests."""
    suite = unittest.TestSuite()
    for cls in (Measure, TriggerList, TriggerDetail, ReasonSlice, GoalRead, ProfileRead):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def double(value):
    """The test's own measure of SPEC-V34 3.A1.1: compact sorted UTF-8 JSON, U+2028/U+2029 escaped, inside a JSON
    string, in UTF-8 bytes."""
    inner = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    inner = inner.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return len(json.dumps(inner, ensure_ascii=False).encode("utf-8"))


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def register(text, salt="h6"):
    hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
            ("h6-login", salt, hashlib.sha256((salt + text).encode()).hexdigest(), len(text), "u"))


class Measure(unittest.TestCase):
    """The hub's double-encoded measure and its cut agree with the test's own encoding, character by character."""

    SAMPLES = ['a', '"', '\\', '\n', '\t', '\x01', '\x7f', '\u00e9', '\u2028', '\u2029', '\u20ac', '\U0001F600',
               '\u200b', '\U000E0041']

    def test_each_character_costs_what_the_double_encoding_spends_on_it(self):
        self.assertEqual(hub.owner_read_bytes(""), double(""))
        for ch in self.SAMPLES:
            self.assertEqual(hub.owner_read_bytes(ch * 5), double(ch * 5), repr(ch))
            self.assertEqual(hub.owner_read_char(ch), (double(ch * 5) - double("")) // 5, repr(ch))
        value = {"b": ["x\u2028", {"a": "\"\\\x02"}], "a": 1.5, "c": None}
        self.assertEqual(hub.owner_read_bytes(value), double(value))

    def test_the_cut_is_the_longest_start_that_fits(self):
        text = "".join(self.SAMPLES) * 40
        for most in (6, 7, 50, 333, 1500):
            cut = hub.owner_read_cut(text, most)
            self.assertTrue(text.startswith(cut))
            self.assertLessEqual(double(cut), most, most)
            self.assertGreater(double(text[:len(cut) + 1]), most, most)
        self.assertEqual(hub.owner_read_cut("short", 1500), "short")
        self.assertEqual(hub.owner_read_cut("x", 6), "")


class Readers(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(TEAM))
        self.clock = datetime.datetime(2026, 10, 10, 21, 10, tzinfo=MADRID).timestamp()
        clock = patch.object(hub, "now", lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)

    def raw(self, path, headers=None):
        req = urllib.request.Request(self.base + path, headers=dict(headers or {}, **{
            "Accept-Encoding": "identity", "X-Fleet-Client": "founderizer-swift/1/test"}))
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as response:
            with response:
                return response.code, response.read()

    def trigger(self, title=TASK["title"], agent="vps"):
        body = dict(hub.trigger_fields({"agent": agent, "schedule": WEEKLY, "task": dict(TASK, title=title)},
                                       create=True), request_id=str(uuid.uuid4()))
        with hub.LOCK:
            return hub.trigger_create(body, "owner", self.clock, created_by="owner")["id"]

    def add_run(self, tid, reason, state="quiet"):
        """A run of rule `tid`, each with a due time of its own (a rule has one run for each due time)."""
        self.dues = getattr(self, "dues", 0) + 1
        return hub.ins("INSERT INTO trigger_runs(trigger_id,revision,due,manual,state,reason,created) "
                       "VALUES(?,1,?,0,?,?,?)", (tid, self.clock - 86400 + self.dues, state, reason, self.clock))

    def edit(self, tid, detail, revision=2):
        return hub.ins("INSERT INTO trigger_history(trigger_id,revision,ts,by,action,detail) VALUES(?,?,?,?,?,?)",
                       (tid, revision, self.clock, "owner", "edit", json.dumps(detail)))


# ---------------------------------------------------------------- GET /ui/triggers

class TriggerList(Readers):
    def listing(self, query=""):
        return self.request("/ui/triggers?" + DB + query)

    def legacy(self):
        """The answer of before, from the expression that Handler.ui_triggers had (owner API 1.7)."""
        with hub.LOCK:
            rows = hub.q("SELECT * FROM triggers WHERE state<>'deleted' ORDER BY id")
            return json.dumps(hub.scrub({"db": "test-generation",
                                         "triggers": [hub.owner_trigger_view(t, hub.now()) for t in rows]})).encode()

    def test_a_call_without_the_new_parameters_is_byte_identical(self):
        for n in range(3):
            tid = self.trigger(title=f"Rule {n} \u200b")
            self.add_run(tid, "r" * 5000)
        expected = self.legacy()
        for query in ("", "&clean_hidden=0", "&unknown=1"):
            self.assertEqual(self.raw("/ui/triggers?" + DB + query), (200, expected), query)
        data = json.loads(expected)
        self.assertNotIn("applied", data)
        self.assertEqual(data["triggers"][0]["last_run"]["reason"], "r" * 5000)        # never clamped

    def test_summary_drops_task_and_check_and_echoes_what_it_applied(self):
        tid = self.trigger()
        code, data = self.listing("&summary=1")
        self.assertEqual(code, 200, data)
        self.assertEqual(data["applied"], ["summary"])
        item = data["triggers"][0]
        self.assertEqual(item["id"], tid)
        self.assertNotIn("task", item)
        self.assertNotIn("check", item)
        self.assertIn("schedule", item)
        self.assertNotIn("_mcp_meta", data)
        self.assertNotIn("more", data)              # no page: no cursor
        code, data = self.listing("&summary=0&agent=vps&limit=5")
        self.assertEqual(data["applied"], ["agent", "limit", "summary"])
        self.assertIn("task", data["triggers"][0])
        self.assertEqual((data["more"], data["next_before"]), (False, None))

    def test_filters_read_the_effective_state_before_the_page_is_cut(self):
        ids = [self.trigger(title=f"Rule {n}") for n in range(5)]
        self.trigger(agent="studio")
        held = set(ids[3:])            # two watches whose holder's runtime holds them read as paused (W1 2.1)
        real = hub.w1_held_view

        def w1_held_view(t, view, duty=None):
            if t["id"] in held and t["state"] == "active":
                return dict(view, state="paused", paused_reason=None, next_due=None, last_run=None)
            return real(t, view, duty)
        with patch.object(hub, "w1_held_view", w1_held_view):
            code, data = self.listing("&state=active&agent=vps&limit=2")
            self.assertEqual(code, 200, data)
            self.assertEqual([t["id"] for t in data["triggers"]], [ids[2], ids[1]])
            self.assertEqual((data["more"], data["next_before"]), (True, ids[1]))
            data = self.listing(f"&state=active&agent=vps&limit=2&before={data['next_before']}")[1]
            self.assertEqual([t["id"] for t in data["triggers"]], [ids[0]])
            self.assertEqual((data["more"], data["next_before"]), (False, None))
            data = self.listing("&state=paused&limit=1")[1]
            self.assertEqual(([t["id"] for t in data["triggers"]], data["more"]), ([ids[4]], True))
            self.assertEqual(data["triggers"][0]["state"], "paused")
        self.assertEqual([t["id"] for t in self.listing("&state=active&agent=vps")[1]["triggers"]], ids)

    def test_compact_reasons_clamps_a_reason_above_4000_bytes_only(self):
        whole, long_ = self.trigger(title="Whole"), self.trigger(title="Long")
        self.add_run(whole, "w" * 3994)                     # 4,000 B double-encoded: kept whole
        reason = "k" * 3995 + "\u20ac" * 3000            # above it
        self.add_run(long_, reason)
        code, data = self.listing("&compact_reasons=1")
        self.assertEqual(code, 200, data)
        by = {t["id"]: t["last_run"] for t in data["triggers"]}
        self.assertEqual(double(by[whole]["reason"]), 4000)
        run = by[long_]
        self.assertNotIn("reason", run)
        self.assertEqual((run["reason_chars"], run["reason_sha256"], run["reason_truncated"]),
                         (len(reason), digest(reason), True))
        self.assertTrue(reason.startswith(run["reason_preview"]))
        self.assertLessEqual(double(run["reason_preview"]), 1500)
        self.assertGreater(double(reason[:len(run["reason_preview"]) + 1]), 1500)
        # without it a shell gets the reason whole, and summary=1 alone does not clamp either
        self.assertEqual(self.listing("&summary=1")[1]["triggers"][1]["last_run"]["reason"], reason)

    def test_summary_with_clean_hidden_packs_44000_bytes_and_the_cursor_walks_every_rule_once(self):
        ids = [self.trigger(title=f"Rule {n}") for n in range(40)]
        for tid in ids:
            self.add_run(tid, "\u2028" * 2000)        # 14,006 B whole: each clamped to its 1,500 B start
        seen, query, pages = [], "&summary=1&clean_hidden=1", 0
        while True:
            code, data = self.listing(query)
            self.assertEqual(code, 200, data)
            self.assertLessEqual(double(data), 44000)
            self.assertGreaterEqual(len(data["triggers"]), 1)
            self.assertEqual(data["applied"], sorted(["summary", "clean_hidden"] + (["before"] if pages else [])))
            self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"]})
            for item in data["triggers"]:
                self.assertTrue(item["last_run"]["reason_truncated"])         # implicit compact_reasons
                self.assertNotIn("task", item)
            seen += [t["id"] for t in data["triggers"]]
            pages += 1
            if not data["more"]:
                self.assertIsNone(data["next_before"])
                break
            self.assertEqual(data["next_before"], data["triggers"][-1]["id"])
            query = f"&summary=1&clean_hidden=1&before={data['next_before']}"
        self.assertEqual(seen, sorted(ids, reverse=True))
        self.assertGreater(pages, 1)
        # the same list without clean_hidden=1 is not packed: one page of all 40, the limit's default 50
        data = self.listing("&summary=1&compact_reasons=1&limit=50")[1]
        self.assertEqual((len(data["triggers"]), data["more"]), (40, False))
        self.assertGreater(double(data), 44000)

    def test_a_page_keeps_one_rule_whose_reason_is_cut_to_the_room_left(self):
        tid = self.trigger()
        self.trigger()
        self.add_run(tid, "y" * 9000)
        with patch.object(hub, "OWNER_PACK_MOST", 2600):
            code, data = self.listing(f"&summary=1&clean_hidden=1&before={tid + 1}")
        self.assertEqual(code, 200, data)
        self.assertEqual([t["id"] for t in data["triggers"]], [tid])
        self.assertLessEqual(double(data), 2600)
        preview = data["triggers"][0]["last_run"]["reason_preview"]
        self.assertTrue(0 < len(preview) < 1494, len(preview))
        self.assertEqual(data["triggers"][0]["last_run"]["reason_sha256"], digest("y" * 9000))

    def test_clean_hidden_strips_hidden_characters_from_what_it_shows(self):
        self.trigger(title="Weekly\u200b sales")
        code, data = self.listing("&clean_hidden=1")
        self.assertEqual(code, 200, data)
        self.assertEqual(data["triggers"][0]["task"]["title"], "Weekly sales")
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"], "hidden_removed": 1})
        self.assertEqual(data["applied"], ["clean_hidden"])
        self.assertNotIn("more", data)
        register(SECRET)
        self.trigger(title="Uses " + SECRET)
        data = self.listing("&clean_hidden=1")[1]
        self.assertTrue(data["_mcp_meta"]["masked"])
        self.assertNotIn(SECRET, json.dumps(data))

    def test_bad_values_are_refused_before_any_read(self):
        for query in ("&summary=2", "&compact_reasons=yes", "&clean_hidden=2", "&limit=0", "&limit=101",
                      "&before=0", f"&before={BIG}", "&before=-1", "&state=deleted", "&agent=Not%20A%20Name"):
            code, data = self.listing(query)
            self.assertEqual(code, 400, query)
            self.assertIn("error", data)
        self.assertEqual(self.request("/ui/triggers?db=old&summary=1")[0], 409)


# ---------------------------------------------------------------- GET /ui/triggers/<id>

class TriggerDetail(Readers):
    def detail(self, tid, query=""):
        return self.request(f"/ui/triggers/{tid}?" + DB + query)

    def legacy(self, tid, before=0, limit=50):
        """The answer of before, from the expressions that Handler.ui_trigger had."""
        with hub.LOCK:
            t = hub.trigger_row(tid)
            rows = hub.q("SELECT * FROM trigger_runs WHERE trigger_id=? AND (?=0 OR id<?) ORDER BY id DESC LIMIT ?",
                         (tid, before, before, limit + 1))
            spec = json.loads(t["check_spec"]) if t["check_spec"] else {}
            code = hub.q1("SELECT source FROM trigger_code WHERE sha256=?", (spec.get("sha256"),)) \
                if spec.get("code") == "saved" else None
            result = {"db": "test-generation", "trigger": hub.owner_trigger_view(t, hub.now()),
                      "upcoming": hub.trigger_upcoming(t), "runs": [hub.run_view(r) for r in rows[:limit]],
                      "next": rows[limit - 1]["id"] if len(rows) > limit else None,
                      "history": [dict(h, detail=json.loads(h["detail"])) for h in hub.q(
                          "SELECT revision, ts, by, action, detail FROM trigger_history WHERE trigger_id=? ORDER BY id "
                          "DESC LIMIT 50", (tid,))],
                      "source": code["source"] if code else None}
        return json.dumps(hub.scrub(result)).encode()

    def seeded(self, runs=3, edits=3, reason="a reason"):
        tid = self.trigger()
        run_ids = [self.add_run(tid, reason) for _ in range(runs)]
        edit_ids = [self.edit(tid, {"field": "task", "n": n}) for n in range(edits)]
        return tid, run_ids, edit_ids

    def test_a_call_without_the_new_parameters_is_byte_identical(self):
        tid, run_ids, _ = self.seeded(runs=5, reason="z" * 6000)
        for query, args in (("", {}), ("&clean_hidden=0", {}), ("&limit=2", {"limit": 2}),
                            (f"&limit=2&before={run_ids[3]}", {"limit": 2, "before": run_ids[3]}),
                            ("&before=0", {})):
            self.assertEqual(self.raw(f"/ui/triggers/{tid}?" + DB + query), (200, self.legacy(tid, **args)), query)
        data = json.loads(self.legacy(tid))
        self.assertTrue(all("id" not in h for h in data["history"]))
        for key in ("applied", "_mcp_meta", "runs_count", "runs_more", "history_count", "history_more"):
            self.assertNotIn(key, data)
        # the legacy ranges stay: limit 1 to 200, 0 <= before < 2**53
        for query in ("&limit=201", f"&before={2 ** 53}"):
            self.assertEqual(self.detail(tid, query)[0], 400, query)
        self.assertEqual(self.detail(tid, f"&before={2 ** 53 - 1}")[0], 200)

    def test_clean_hidden_alone_leaves_history_and_runs_out_and_counts_them(self):
        tid, run_ids, _ = self.seeded()
        code, data = self.detail(tid, "&clean_hidden=1")
        self.assertEqual(code, 200, data)
        self.assertEqual((data["history"], data["history_count"], data["history_more"], data["next_history_before"]),
                         ([], 4, True, None))
        self.assertEqual((data["runs"], data["next"], data["runs_count"], data["runs_more"]), ([], None, 3, True))
        self.assertEqual(data["trigger"]["task"]["title"], TASK["title"])          # the rule itself stays whole
        self.assertEqual(data["applied"], ["clean_hidden"])
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"]})
        self.assertEqual(data["trigger"]["last_run"]["id"], run_ids[-1])
        # limit (or before, or before_run) asks for runs: 10 by default under clean_hidden=1
        for n in range(9):
            self.add_run(tid, "more")
        data = self.detail(tid, "&clean_hidden=1&limit=200")[1]
        self.assertEqual((len(data["runs"]), data["runs_more"]), (12, False))
        data = self.detail(tid, "&clean_hidden=1&before=0")[1]
        self.assertEqual((len(data["runs"]), data["runs_more"], data["next"]), (10, True, data["runs"][-1]["id"]))
        self.assertEqual(self.detail(tid, "&clean_hidden=1&history_before=99")[1]["applied"],
                         ["clean_hidden", "history_before"])

    def test_history_pages_with_ids_and_ends_without_a_false_continuation(self):
        tid, _, edit_ids = self.seeded(runs=0, edits=4)            # and its create row: 5 rows
        code, data = self.detail(tid, "&history_limit=2")
        self.assertEqual(code, 200, data)
        self.assertEqual([h["id"] for h in data["history"]], [edit_ids[3], edit_ids[2]])
        self.assertEqual((data["history_count"], data["history_more"], data["next_history_before"]),
                         (5, True, edit_ids[2]))
        self.assertEqual(data["applied"], ["history_limit"])
        self.assertEqual((data["runs"], data["runs_count"], data["runs_more"]), ([], 0, False))   # runs on: none
        seen = [h["id"] for h in data["history"]]
        while data["history_more"]:
            data = self.detail(tid, f"&history_limit=2&history_before={data['next_history_before']}")[1]
            seen += [h["id"] for h in data["history"]]
        self.assertEqual(len(seen), 5)
        self.assertEqual(seen, sorted(seen, reverse=True))
        self.assertIsNone(data["next_history_before"])
        self.assertEqual(data["history"][-1]["action"], "create")
        # the shell's default is 50 rows, all with ids
        data = self.detail(tid, "&include_runs=0")[1]
        self.assertEqual((len(data["history"]), data["history_more"]), (5, False))
        self.assertTrue(all("id" in h for h in data["history"]))

    def test_one_oversized_edit_is_given_whole_and_alone(self):
        tid = self.trigger()
        big = self.edit(tid, {"before": "\x01" * 8000, "after": "\x02" * 8000})         # 112,000 B double-encoded
        newest = self.edit(tid, {"field": "title"})
        code, data = self.detail(tid, "&clean_hidden=1&history_limit=5")
        self.assertEqual(code, 200, data)
        self.assertEqual([h["id"] for h in data["history"]], [newest])          # the large row does not join it
        self.assertEqual((data["history_more"], data["next_history_before"]), (True, newest))
        data = self.detail(tid, f"&clean_hidden=1&history_limit=5&history_before={newest}")[1]
        self.assertEqual([h["id"] for h in data["history"]], [big])             # alone on its page, and whole
        self.assertEqual(data["history"][0]["detail"]["before"], "\x01" * 8000)
        self.assertEqual((data["history_more"], data["next_history_before"]), (True, big))
        data = self.detail(tid, f"&clean_hidden=1&history_limit=5&history_before={big}")[1]
        self.assertEqual([h["action"] for h in data["history"]], ["create"])
        self.assertEqual((data["history_more"], data["next_history_before"]), (False, None))
        # a rule whose only history row is the oversized one: no false continuation
        lone = self.trigger()
        hub.q("UPDATE trigger_history SET detail=? WHERE trigger_id=?", (json.dumps({"x": "\x01" * 9000}), lone))
        data = self.detail(lone, "&clean_hidden=1&history_limit=50")[1]
        self.assertEqual((len(data["history"]), data["history_more"], data["next_history_before"]), (1, False, None))
        self.assertGreater(double(data["history"]), 44000)

    def test_history_rows_pack_into_44000_bytes(self):
        tid = self.trigger()
        for n in range(12):
            self.edit(tid, {"after": "\u00e9" * 4000})                  # about 8 KB each
        code, data = self.detail(tid, "&clean_hidden=1&history_limit=12")
        self.assertEqual(code, 200, data)
        self.assertLessEqual(double(data["history"]), 44000)
        self.assertGreater(double(data["history"] + data["history"][:1]), 44000)
        self.assertTrue(data["history_more"])
        self.assertEqual(data["next_history_before"], data["history"][-1]["id"])
        # a shell gets the 12 it asked for, not packed
        self.assertEqual(len(self.detail(tid, "&history_limit=12")[1]["history"]), 12)

    def test_runs_pack_into_44000_bytes_and_before_run_continues(self):
        tid = self.trigger()
        ids = [self.add_run(tid, "\u20ac" * 1300) for _ in range(30)]      # 3,906 B each: whole
        code, data = self.detail(tid, "&clean_hidden=1&include_runs=1&limit=30")
        self.assertEqual(code, 200, data)
        self.assertLessEqual(double(data["runs"]), 44000)
        self.assertGreater(double(data["runs"] + data["runs"][:1]), 44000)
        self.assertTrue(all(r["reason"] == "\u20ac" * 1300 for r in data["runs"]))
        self.assertEqual((data["runs_more"], data["next"], data["runs_count"]), (True, data["runs"][-1]["id"], 30))
        seen = [r["id"] for r in data["runs"]]
        while data["runs_more"]:
            data = self.detail(tid, f"&clean_hidden=1&before_run={data['next']}&limit=30")[1]
            self.assertLessEqual(double(data["runs"]), 44000)
            seen += [r["id"] for r in data["runs"]]
        self.assertEqual(seen, sorted(ids, reverse=True))
        self.assertEqual(self.detail(tid, f"&before_run={ids[2]}&limit=5")[1]["runs"][0]["id"], ids[1])

    def test_reasons_clamp_under_clean_hidden_and_for_a_shell_that_asks(self):
        tid = self.trigger()
        reason = "metric missing: kpi-" + "x" * 9000
        run_id = self.add_run(tid, reason)
        for query in ("&clean_hidden=1&include_runs=1", "&compact_reasons=1", "&history_limit=0&include_runs=0"
                      "&compact_reasons=1"):
            code, data = self.detail(tid, query)
            self.assertEqual(code, 200, data)
            last = data["trigger"]["last_run"]
            self.assertNotIn("reason", last, query)
            self.assertEqual((last["id"], last["reason_chars"], last["reason_sha256"], last["reason_truncated"]),
                             (run_id, len(reason), digest(reason), True), query)
            self.assertLessEqual(double(last["reason_preview"]), 1500)
            for run in data["runs"]:
                self.assertEqual(run["reason_sha256"], digest(reason))
        data = self.detail(tid, "&history_limit=0")[1]          # a shell's call that does not ask: whole
        self.assertEqual((data["trigger"]["last_run"]["reason"], data["runs"][0]["reason"]), (reason, reason))
        self.assertTrue(all(key in data for key in ("runs_count", "history_count", "applied")))

    def test_pairs_that_exclude_each_other_and_values_out_of_range_are_refused(self):
        tid, run_ids, _ = self.seeded()
        sha = "0" * 64
        for query in ("&history_limit=0&history_before=5", "&include_runs=0&limit=3", "&include_runs=0&before=0",
                      "&include_runs=0&before_run=4", "&before_run=4&before=3", f"&run_id=1&reason_sha256={sha}"
                      "&history_limit=1", f"&run_id=1&reason_sha256={sha}&before_run=2",
                      f"&run_id=1&reason_sha256={sha}&include_runs=1", f"&run_id=1&reason_sha256={sha}&limit=2",
                      f"&run_id=1&reason_sha256={sha}&compact_reasons=1", "&run_id=1", "&run_id=1&reason_sha256=AB",
                      f"&reason_sha256={sha}", "&char_offset=0", "&char_limit=5", "&history_limit=51",
                      "&history_limit=-1", "&history_before=0", f"&history_before={BIG}", "&before_run=0",
                      f"&before_run={BIG}", f"&run_id=0&reason_sha256={sha}", f"&run_id={BIG}&reason_sha256={sha}",
                      f"&run_id=1&reason_sha256={sha}&char_limit=8001", f"&run_id=1&reason_sha256={sha}&char_limit=0",
                      f"&run_id=1&reason_sha256={sha}&char_offset={BIG}", "&include_runs=2", "&compact_reasons=2",
                      "&clean_hidden=2", "&history_limit=1&limit=0", "&history_limit=1&before=-1"):
            code, data = self.detail(tid, query)
            self.assertEqual(code, 400, (query, data))
        self.assertEqual(self.request(f"/ui/triggers/{BIG}?{DB}&clean_hidden=1")[0], 400)
        self.assertEqual(self.detail(9999, "&clean_hidden=1")[0], 404)
        self.assertEqual(self.request(f"/ui/triggers/{tid}?db=old&clean_hidden=1")[0], 409)
        # before_run implies the runs; 2**63 - 1 is in range
        self.assertEqual(self.detail(tid, f"&before_run={BIG - 1}&clean_hidden=1")[1]["runs_count"], 3)

    def test_the_rule_and_its_code_are_never_cut(self):
        tid = self.trigger(title="T" * 200)
        hub.q("UPDATE triggers SET task=? WHERE id=?", (json.dumps(dict(TASK, details="\u00e9" * 30000)), tid))
        code, data = self.detail(tid, "&clean_hidden=1")
        self.assertEqual(code, 200, data)
        self.assertEqual(data["trigger"]["task"]["details"], "\u00e9" * 30000)
        self.assertGreater(double(data), 56320)                  # passes whole; the adapter marks it oversized


class ReasonSlice(Readers):
    def slice(self, tid, run_id, sha, query=""):
        return self.request(f"/ui/triggers/{tid}?{DB}&run_id={run_id}&reason_sha256={sha}" + query)

    def test_slices_give_back_the_whole_reason_within_44000_bytes(self):
        tid = self.trigger()
        reason = "".join(f"kpi-{n:05d} missing\n" for n in range(1200)) + "\x01" * 7000
        run_id = self.add_run(tid, reason)
        sha = digest(reason)
        got, offset = "", 0
        while True:
            code, data = self.slice(tid, run_id, sha, f"&char_offset={offset}")
            self.assertEqual(code, 200, data)
            self.assertLessEqual(double(data), 44000)
            self.assertGreaterEqual(data["chars_returned"], 1)
            self.assertLessEqual(data["chars_returned"], 8000)
            self.assertEqual(sorted(data), sorted(["db", "trigger_id", "run_id", "reason_sha256", "char_offset",
                                                   "chars_returned", "total_chars", "next_char_offset", "more",
                                                   "text", "applied"]))
            self.assertEqual((data["trigger_id"], data["run_id"], data["reason_sha256"], data["total_chars"]),
                             (tid, run_id, sha, len(reason)))
            self.assertEqual(data["applied"], ["char_offset", "reason_sha256", "run_id"])
            self.assertEqual(len(data["text"]), data["chars_returned"])
            got += data["text"]
            if not data["more"]:
                self.assertIsNone(data["next_char_offset"])
                break
            offset = data["next_char_offset"]
            self.assertEqual(offset, data["char_offset"] + data["chars_returned"])
        self.assertEqual(got, reason)
        # the control characters cost 7 bytes each: 8,000 of them would be 56,000 B, so a page holds fewer
        data = self.slice(tid, run_id, sha, f"&char_offset={len(reason) - 7000}")[1]
        self.assertTrue(5000 < data["chars_returned"] < 7000, data["chars_returned"])
        data = self.slice(tid, run_id, sha, "&char_limit=10")[1]
        self.assertEqual((data["text"], data["more"], data["next_char_offset"]), (reason[:10], True, 10))
        data = self.slice(tid, run_id, sha, f"&char_offset={len(reason) + 5}")[1]
        self.assertEqual((data["text"], data["chars_returned"], data["more"]), ("", 0, False))

    def test_a_changed_reason_is_409_run_changed_and_a_missing_run_404(self):
        tid = self.trigger()
        run_id = self.add_run(tid, "old reason")
        hub.q("UPDATE trigger_runs SET reason='new reason' WHERE id=?", (run_id,))
        code, data = self.slice(tid, run_id, digest("old reason"))
        self.assertEqual((code, data.get("code")), (409, "run_changed"), data)
        self.assertNotIn("sha256", json.dumps(data).replace("reason_sha256", ""))
        self.assertEqual(self.slice(tid, run_id, digest("new reason"))[1]["text"], "new reason")
        self.assertEqual(self.slice(tid, run_id + 1, digest("x"))[0], 404)
        other = self.trigger()
        self.assertEqual(self.slice(other, run_id, digest("new reason"))[0], 404)        # a run of another rule
        self.assertEqual(self.slice(9999, run_id, digest("new reason"))[0], 404)

    def test_the_digest_and_the_slice_are_of_the_reason_after_scrub(self):
        tid = self.trigger()
        reason = "the login " + SECRET + " failed"
        run_id = self.add_run(tid, reason)
        register(SECRET)
        self.assertEqual(self.slice(tid, run_id, digest(reason))[0], 409)
        code, data = self.slice(tid, run_id, digest(hub.MASK), "&clean_hidden=1")
        self.assertEqual(code, 200, data)
        self.assertEqual(data["text"], hub.MASK)
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"], "masked": True})
        self.assertEqual(data["applied"], ["clean_hidden", "reason_sha256", "run_id"])

    def test_clean_hidden_strips_the_slice_and_the_digest_matches_the_detail(self):
        tid = self.trigger()
        reason = ("a\u200bb" * 3000)
        run_id = self.add_run(tid, reason)
        last = self.request(f"/ui/triggers/{tid}?{DB}&clean_hidden=1")[1]["trigger"]["last_run"]
        self.assertEqual(last["reason_sha256"], digest(reason))               # the digest before step 2
        self.assertTrue(last["reason_preview"].startswith("abab"))
        code, data = self.slice(tid, run_id, last["reason_sha256"], "&clean_hidden=1&char_limit=9")
        self.assertEqual(code, 200, data)
        self.assertEqual((data["text"], data["chars_returned"]), ("ababab", 9))
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"], "hidden_removed": 3})


# ---------------------------------------------------------------- GET /ui/goals/<id>

class GoalRead(Readers):
    def setUp(self):
        super().setUp()
        t0 = hub.now()
        self.gid = hub.ins("INSERT INTO goals(title,text,state,revision,limits,created,updated,request_id) "
                           "VALUES(?,?,'active',3,?,?,?,?)",
                           ("Launch the spring sale", "Sell the spring range.\u200b",
                            json.dumps({"money": None, "tokens": None, "deadline": None, "not_to_do": []}), t0, t0,
                            str(uuid.uuid4())))
        hub.goal_history(self.gid, "owner", "created", "Launch the spring sale")
        hub.goal_history(self.gid, "manager", "note", "n" * 2000)
        hub.ins("INSERT INTO spends(goal,cents,currency,what,task,by,created) VALUES(?,?,?,?,?,?,?)",
                (self.gid, 1250, "EUR", "ads", None, "manager", t0))
        for n in (1, 2):
            step = hub.ins("INSERT INTO goal_steps(goal,n,text,state,created,updated) VALUES(?,?,?,?,?,?)",
                           (self.gid, n, f"Step {n}", "doing", t0, t0))
            for part in range(n):
                hub.ins("INSERT INTO tasks(title,owner,state,created,step) VALUES(?,?,?,?,?)",
                        (f"Part {part}", "vps", "submitted", t0, step))

    def goal(self, query=""):
        return self.request(f"/ui/goals/{self.gid}?" + DB + query)

    def legacy(self):
        """The answer of before, from the expressions that Handler.ui_goal had (owner API 1.3)."""
        with hub.LOCK:
            g = hub.goal_row(self.gid)
            spends = [{"id": r["id"], "amount": r["cents"] / 100, "currency": r["currency"], "what": r["what"],
                       "task": r["task"], "by": r["by"], "created": r["created"]}
                      for r in hub.q("SELECT * FROM spends WHERE goal=? ORDER BY id", (self.gid,))]
            history = [dict(r) for r in hub.q("SELECT id, ts, by, kind, detail FROM goal_history WHERE goal=? "
                                              "ORDER BY id", (self.gid,))]
            result = dict(db="test-generation", goal=hub.goal_view(g), spends=spends, history=history)
        return json.dumps(hub.scrub(result)).encode()

    def statements(self, query):
        said = []
        hub.DB.set_trace_callback(said.append)
        try:
            code, data = self.goal(query)
        finally:
            hub.DB.set_trace_callback(None)
        self.assertEqual(code, 200, data)
        return data, said

    def test_a_call_without_the_new_parameters_is_byte_identical(self):
        expected = self.legacy()
        for query in ("", "&clean_hidden=0"):
            self.assertEqual(self.raw(f"/ui/goals/{self.gid}?" + DB + query), (200, expected), query)
        data = json.loads(expected)
        self.assertEqual(len(data["goal"]["plan"]), 2)
        for key in ("applied", "_mcp_meta", "plan_count", "spends_count", "history_count"):
            self.assertNotIn(key, data)

    def test_revision_only_reads_the_goals_row_alone_and_stays_under_1_kib(self):
        data, said = self.statements("&revision_only=1")
        self.assertEqual(data, {"db": "test-generation",
                                "goal": {"id": self.gid, "state": "active", "paused_by": None, "revision": 3,
                                         "updated": hub.goal_row(self.gid)["updated"]},
                                "spends": [], "history": [], "applied": ["revision_only"]})
        self.assertLessEqual(len(json.dumps(data)), 1024)
        tables = re.compile(r"\b(spends|goal_history|goal_steps|tasks|events|thread_events|session_tokens|"
                            r"goal_token_sums)\b")
        self.assertEqual([s for s in said if tables.search(s)], [])
        self.assertEqual(sum(bool(re.search(r"\bFROM goals\b", s)) for s in said), 1, said)
        # the trace sees those tables when a read does touch them
        _, said = self.statements("")
        self.assertTrue([s for s in said if tables.search(s)])
        data, _ = self.statements("&revision_only=1&clean_hidden=1")
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"]})
        self.assertEqual(data["applied"], ["clean_hidden", "revision_only"])
        self.assertLessEqual(len(json.dumps(data)), 1024)

    def test_each_left_out_list_gives_its_count(self):
        code, data = self.goal("&include_plan=0&include_spends=0&include_history=0")
        self.assertEqual(code, 200, data)
        self.assertEqual((data["goal"]["plan"], data["plan_count"], data["plan_parts_count"]), ([], 2, 3))
        self.assertEqual((data["spends"], data["spends_count"]), ([], 1))
        self.assertEqual((data["history"], data["history_count"]), ([], 2))
        self.assertEqual(data["applied"], ["include_history", "include_plan", "include_spends"])
        self.assertEqual(data["goal"]["title"], "Launch the spring sale")
        self.assertEqual(data["goal"]["spent"], 12.5)
        data = self.goal("&include_plan=1&include_spends=1&include_history=1")[1]
        self.assertEqual((len(data["goal"]["plan"]), data["plan_count"], data["plan_parts_count"]), (2, 2, 3))
        self.assertEqual((len(data["spends"]), data["spends_count"], len(data["history"]), data["history_count"]),
                         (1, 1, 2, 2))
        data = self.goal("&include_spends=0")[1]
        self.assertNotIn("plan_count", data)
        self.assertNotIn("history_count", data)
        self.assertEqual(len(data["history"]), 2)
        data = self.goal("&revision_only=0")[1]
        self.assertEqual((len(data["goal"]["plan"]), data["applied"]), (2, ["revision_only"]))

    def test_clean_hidden_strips_what_it_shows(self):
        plain = self.goal("&include_history=1")[1]
        self.assertEqual(plain["goal"]["text"], "Sell the spring range.\u200b")
        code, data = self.goal("&clean_hidden=1")
        self.assertEqual(code, 200, data)
        self.assertEqual(data["goal"]["text"], "Sell the spring range.")
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"], "hidden_removed": 1})
        self.assertEqual(data["applied"], ["clean_hidden"])
        self.assertEqual(len(data["goal"]["plan"]), 2)

    def test_refusals(self):
        for query in ("&revision_only=1&include_plan=1", "&revision_only=1&include_spends=0",
                      "&revision_only=1&include_history=1", "&revision_only=2", "&include_plan=yes",
                      "&clean_hidden=2"):
            self.assertEqual(self.goal(query)[0], 400, query)
        self.assertEqual(self.request(f"/ui/goals/999?{DB}&revision_only=1")[0], 404)
        self.assertEqual(self.request(f"/ui/goals/999?{DB}&include_plan=0")[0], 404)
        self.assertEqual(self.request(f"/ui/goals/{BIG}?{DB}&revision_only=1")[0], 400)
        self.assertEqual(self.request(f"/ui/goals/{self.gid}?db=old&revision_only=1")[0], 409)


# ---------------------------------------------------------------- GET /ui/profiles and POST /ui/profiles/<agent>

class ProfileRead(Readers):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fleet-h6-profiles-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        seed = self.root / "seed"
        (seed / "profiles").mkdir(parents=True)
        (seed / "team.json").write_text(json.dumps(TEAM, indent=2) + "\n")
        for agent in ("manager", "vps"):
            shutil.copy(Path(ROOT) / "profiles" / f"{agent}.md", seed / "profiles" / f"{agent}.md")
        git("init", "-q", str(seed))
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "seed", cwd=seed)
        git("clone", "-q", "--bare", str(seed), str(self.root / "origin.git"))
        git("clone", "-q", str(self.root / "origin.git"), str(self.root / "kit"))
        self.kit = self.root / "kit"
        hub.CFG["team_path"] = str(self.kit / "team.json")
        hub._revision_cache.update(at=0.0, value=None)

    def tearDown(self):
        super().tearDown()
        hub.CFG.pop("team_path", None)
        hub._revision_cache.update(at=0.0, value=None)

    def profiles(self, query=""):
        return self.request("/ui/profiles?" + DB + query)

    def write_profile(self, agent, text):
        (self.kit / "profiles" / f"{agent}.md").write_text(text)
        git("commit", "-q", "-am", f"{agent} profile", cwd=self.kit)
        git("push", "-q", "origin", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)

    def save(self, agent, base, sections, headers=APP):
        return self.request(f"/ui/profiles/{agent}", dict(request_id=str(uuid.uuid4()), db="test-generation",
                                                          base_sha256=base, sections=sections), headers=headers)

    def legacy(self):
        """The answer of before, from the expressions that Handler.ui_profiles had (owner API 1.3)."""
        with hub.LOCK:
            rev = hub.kit_revision(fresh=True)
            profiles = [hub.profile_view(name, rev, strict=True) for name in hub.agents()]
        return json.dumps(hub.scrub(dict(db="test-generation", revision=rev, profiles=profiles))).encode()

    def test_a_call_without_the_new_parameters_is_byte_identical(self):
        expected = self.legacy()
        for query in ("", "&clean_hidden=0"):
            self.assertEqual(self.raw("/ui/profiles?" + DB + query), (200, expected), query)
        self.assertNotIn("applied", json.loads(expected))

    def test_one_agent_is_read_alone_with_or_without_its_text(self):
        asked = []
        real = hub.kit_reads_ahead
        with patch.object(hub, "kit_reads_ahead", lambda paths=(), starts=None: (asked.append(list(paths)),
                                                                                  real(paths, starts))[1]):
            code, data = self.profiles("&agent=vps&include_text=0")
        self.assertEqual(code, 200, data)
        self.assertEqual(asked, [["profiles/vps.md"]])
        whole = {p["agent"]: p for p in json.loads(self.legacy())["profiles"]}["vps"]
        self.assertEqual([p["agent"] for p in data["profiles"]], ["vps"])
        self.assertEqual(data["profiles"][0], {k: v for k, v in whole.items() if k != "text"})
        self.assertEqual(data["applied"], ["agent", "include_text"])
        data = self.profiles("&agent=vps&include_text=1")[1]
        self.assertEqual(data["profiles"][0], whole)
        data = self.profiles("&agent=vps")[1]
        self.assertEqual((data["profiles"][0], data["applied"]), (whole, ["agent"]))
        self.assertEqual(len(self.profiles("&include_text=0")[1]["profiles"]), 3)     # studio has none
        self.assertIsNone(self.profiles("&agent=studio")[1]["profiles"][0]["sha256"])

    def test_a_large_profile_is_never_cut(self):
        text = (self.kit / "profiles" / "vps.md").read_text() + "\n**Notes.** " + "\u00e9\"" * 20000 + "\n"
        self.write_profile("vps", text)
        for query in ("&agent=vps&include_text=1&clean_hidden=1", "&agent=vps&include_text=0&clean_hidden=1"):
            code, data = self.profiles(query)
            self.assertEqual(code, 200, data)
            profile = data["profiles"][0]
            self.assertEqual(profile["sections"][-1]["text"], "\u00e9\"" * 20000)
            self.assertEqual(profile.get("text", text), text)
            self.assertEqual(profile["sha256"], digest(text))
            self.assertGreater(double(data), 56320)

    def test_clean_hidden_withholds_the_base_of_a_masked_profile_and_counts_hidden_characters(self):
        text = (self.kit / "profiles" / "vps.md").read_text() + "\n**Notes.** Use " + SECRET + " and\u200b more.\n"
        self.write_profile("vps", text)
        code, data = self.profiles("&clean_hidden=1&include_text=0")
        self.assertEqual(code, 200, data)
        by = {p["agent"]: p for p in data["profiles"]}
        self.assertEqual((by["vps"]["sha256"], by["vps"]["masked"]), (digest(text), False))
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"], "hidden_detected": 1})
        self.assertIn("and\u200b more.", by["vps"]["sections"][-1]["text"])          # counted, never removed
        register(SECRET)
        data = self.profiles("&clean_hidden=1&include_text=0")[1]
        by = {p["agent"]: p for p in data["profiles"]}
        self.assertEqual((by["vps"]["sha256"], by["vps"]["masked"]), (None, True))
        self.assertEqual((by["manager"]["masked"], by["manager"]["sha256"] is not None), (False, True))
        self.assertTrue(data["_mcp_meta"]["masked"])
        self.assertNotIn(SECRET, json.dumps(data))
        # without clean_hidden=1 a shell's read keeps the sha256, as before; the write refuses it below
        self.assertEqual(self.profiles("&agent=vps")[1]["profiles"][0]["sha256"], digest(text))

    def test_refusals(self):
        self.assertEqual(self.profiles("&agent=nobody")[0], 404)
        self.assertEqual(self.profiles("&agent=nobody")[1].get("code"), "no_such_agent")
        for query in ("&agent=Bad%20Name", "&include_text=2", "&clean_hidden=2"):
            self.assertEqual(self.profiles(query)[0], 400, query)
        self.assertEqual(self.request("/ui/profiles?db=old&agent=vps")[0], 409)

    def masked(self):
        text = (self.kit / "profiles" / "vps.md").read_text() + "\n**Notes.** Use " + SECRET + " here.\n"
        self.write_profile("vps", text)
        sections = self.profiles("&agent=vps")[1]["profiles"][0]["sections"]
        register(SECRET)
        head = git("rev-parse", "HEAD", cwd=self.kit)
        return digest(text), [s for s in sections if s["key"] != "other"], head

    def test_a_tool_cannot_replace_a_masked_profile_and_leaves_no_receipt(self):
        base, sections, head = self.masked()
        claims = []
        real = hub.command_run
        with patch.object(hub, "command_run", lambda *a, **k: (claims.append(a[0]), real(*a, **k))[1]):
            code, data = self.save("vps", base, sections, headers=TOOL)
        self.assertEqual(claims, [])            # refused before the command's claim: no ui_controls row at any moment
        self.assertEqual((code, data.get("code")), (409, "masked_profile_protected"), data)
        self.assertNotIn("sha256", data)
        self.assertNotIn(SECRET, json.dumps(data))
        self.assertNotIn(base, json.dumps(data))
        self.assertEqual(self.count("ui_controls"), 0)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), head)
        # a stale base too: the 409 of a stale base would give the masked profile's sha256
        code, data = self.save("vps", "0" * 64, sections, headers=TOOL)
        self.assertEqual((code, data.get("code"), "sha256" in data), (409, "masked_profile_protected", False))
        # the owner's own app writes it as before
        code, data = self.save("vps", base, sections)
        self.assertEqual(code, 200, data)
        self.assertNotEqual(git("rev-parse", "HEAD", cwd=self.kit), head)
        # and a tool may write a profile that is not masked
        manager = self.profiles("&agent=manager")[1]["profiles"][0]
        code, data = self.save("manager", manager["sha256"], manager["sections"], headers=TOOL)
        self.assertEqual(code, 200, data)

    def test_the_write_checks_again_in_its_turn(self):
        base, sections, head = self.masked()
        with patch.object(hub, "profile_guard", lambda agent: None):        # masked between the read and the write
            code, data = self.save("vps", base, sections, headers=TOOL)
            self.assertEqual((code, data.get("code"), "sha256" in data), (409, "masked_profile_protected", False),
                             data)
            # before the base check: a stale base's 409 would carry the masked profile's sha256
            code, data = self.save("vps", "0" * 64, sections, headers=TOOL)
            self.assertEqual((code, data.get("code"), "sha256" in data), (409, "masked_profile_protected", False),
                             data)
        self.assertEqual(self.count("ui_controls"), 0)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), head)


if __name__ == "__main__":
    unittest.main()
