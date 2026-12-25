"""The backlog pack (spec A-204, with the builder's notes of A-205): backlog_list, backlog_get and backlog_save, who
reads and writes which board, the live evaluation of blockers, the keeper's move when an agent goes, the quiet sweep
with its 24-hour due_soon, the keeper's start line and the fault of one bad row kept to its item. In-process hub; no
helper, runtime or AI call. Example names and data only."""
import json
import os
import re
import unittest
import uuid
from unittest.mock import patch

import hub
import test_ui_api

from leftovers import ROOT
SHELL = ["shell"]
TEAM_AGENTS = {
    "manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
    "lena": {"role": "lead", "runtime": "claude", "machine": "m1", "can": SHELL},
    "wes": {"role": "worker", "runtime": "claude", "machine": "m2", "can": SHELL, "reports_to": "lena"},
    "ana": {"role": "worker", "runtime": "claude", "machine": "m3", "can": SHELL, "reports_to": "lena"},
    "otto": {"role": "lead", "runtime": "claude", "machine": "m4", "can": SHELL},
    "kai": {"role": "worker", "runtime": "claude", "machine": "m5", "can": SHELL, "reports_to": "otto"},
    "rex": {"role": "worker", "runtime": "claude", "machine": "m6", "can": SHELL, "reviewer": True},
}


def load_tests(loader, _tests, _pattern):
    """This module's own tests, without those that Backlog inherits from OwnerAPI."""
    return unittest.TestSuite(Backlog(name) for name in Backlog.__dict__ if name.startswith("test_"))


class Backlog(test_ui_api.OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2"},
                    "agents": json.loads(json.dumps(TEAM_AGENTS))}
        self.contexts = {}

    # ---- helpers

    def task(self, owner, requester="manager", state="working", **cols):
        fields = dict({"title": f"Example work of {owner}", "owner": owner, "requester": requester, "state": state,
                       "attempt": 1, "created": hub.now()}, **cols)
        tid = hub.ins(f"INSERT INTO tasks({','.join(fields)}) VALUES({','.join('?' * len(fields))})",
                      tuple(fields.values()))
        return tid

    def ctx(self, agent):
        if agent not in self.contexts:
            tid = self.task(agent)
            self.contexts[agent] = ("test-generation", f"T-{tid}", 1)
        return self.contexts[agent]

    def call(self, agent, name, args):
        return hub.call_tool(agent, name, args, self.ctx(agent))

    def ok(self, agent, name, args):
        text, error = self.call(agent, name, args)
        self.assertFalse(error, text)
        return text

    def refused(self, agent, name, args, words):
        text, error = self.call(agent, name, args)
        self.assertTrue(error, text)
        self.assertIn(words, text)
        return text

    def save(self, agent, **fields):
        return self.ok(agent, "backlog_save", dict(fields, request_id=str(uuid.uuid4())))

    def new(self, agent, title, **fields):
        text = self.save(agent, title=title, **fields)
        return int(re.search(r"B-(\d+)", text).group(1))

    def item(self, item_id):
        return hub.q1("SELECT * FROM backlog_items WHERE id=?", (item_id,))

    # ---- the pack itself

    def test_the_pack_its_rules_and_its_tables(self):
        """The three tools are one pack with its own rules file, and the hub's schema holds the four tables. Bug: the
        pack has no rules, a tool is outside every pack, or the schema lacks a table."""
        self.assertEqual(tuple(hub.CAPABILITY_PACKS["backlog"][1]), ("backlog_list", "backlog_get", "backlog_save"))
        with open(os.path.join(ROOT, "rules", "backlog.md"), encoding="utf-8") as f:
            words = f.read()
        self.assertTrue(words.startswith("# Rules of the pack backlog\n"))
        self.assertIn("no customer", words)
        for table in ("backlog_items", "backlog_links", "backlog_notices", "backlog_events"):
            self.assertIsNotNone(hub.q1("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)))
        self.assertIn("backlog_list", {t["name"] for t in hub.tools_for("wes", self.ctx("wes"))})
        self.assertNotIn("backlog_save", {t["name"] for t in hub.tools_for("rex", self.ctx("rex"))})

    def test_the_pack_comes_with_an_open_item(self):
        """auto_packs: the manager's sessions while any item is open, a keeper's while it keeps one."""
        self.assertNotIn("backlog", hub.auto_packs("manager"))
        self.assertNotIn("backlog", hub.auto_packs("wes", self.ctx("wes")))
        self.new("wes", "Example cache warmer")
        self.assertIn("backlog", hub.auto_packs("manager"))
        self.assertIn("backlog", hub.auto_packs("wes", self.ctx("wes")))
        self.assertNotIn("backlog", hub.auto_packs("ana", self.ctx("ana")))

    # ---- writes

    def test_create_change_and_repeat(self):
        rid = str(uuid.uuid4())
        first = self.ok("wes", "backlog_save", {"request_id": rid, "title": "Example cache warmer", "slug": "warmer"})
        self.assertIn("Created B-1 (queued, revision 1).", first)
        self.assertEqual(self.ok("wes", "backlog_save", {"request_id": rid, "title": "Example cache warmer",
                                                         "slug": "warmer"}), first)
        self.refused("wes", "backlog_save", {"request_id": rid, "title": "Other"}, "already used")
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM backlog_items")["n"], 1)
        self.save("wes", id="warmer", priority="p1", base_revision=1)
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": "B-1", "title": "x",
                                             "base_revision": 1}, "revision 2")
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "title": "Again", "slug": "warmer"},
                     "slug warmer")
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": "B-1", "state": "dropped"},
                     "decision_reason")
        got = self.ok("wes", "backlog_get", {"id": "warmer"})
        self.assertIn("B-1 revision 2 [p1 queued] Example cache warmer", got)
        self.assertIn("record (2):", got)

    def test_active_needs_an_open_task_and_one_per_wip_group(self):
        a = self.new("wes", "Example first", wip_group="deploy")
        b = self.new("wes", "Example second", wip_group="deploy")
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{a}", "state": "active"},
                     "worked_by")
        t1, t2 = self.task("wes"), self.task("wes")
        self.assertIn("(active,", self.save("wes", id=f"B-{a}", worked_by=f"T-{t1}"))
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{b}", "worked_by": f"T-{t2}"},
                     "wip_group deploy")
        self.assertEqual(self.item(b)["state"], "queued")

    # ---- who reads and writes which board

    def test_boards_follow_the_reporting_line(self):
        b = self.new("wes", "Example board item")
        self.ok("lena", "backlog_get", {"id": f"B-{b}"})          # the lead of wes
        self.ok("manager", "backlog_get", {"id": f"B-{b}"})
        for other in ("ana", "otto", "kai"):                      # a peer, another lead, another team
            self.refused(other, "backlog_get", {"id": f"B-{b}"}, f"No such item B-{b}")
            self.refused(other, "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{b}", "title": "x"},
                         f"No such item B-{b}")
            self.assertNotIn(f"B-{b}", self.ok(other, "backlog_list", {"view": "all"}))
        self.save("lena", id=f"B-{b}", assignee="ana")
        self.ok("ana", "backlog_get", {"id": f"B-{b}"})           # the assignee reads it
        self.refused("ana", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{b}", "title": "x"},
                     "on a board that you do not change")

    def test_a_fleet_veto_shows_four_fields_and_only_the_manager_changes_it(self):
        b = self.new("manager", "Example dark mode", state="do_not_build", scope="fleet",
                     decision_reason="Example: not this year", summary="Example private notes")
        got = self.ok("kai", "backlog_get", {"id": f"B-{b}"})
        self.assertIn("Example dark mode", got)
        self.assertIn("not this year", got)
        self.assertNotIn("private notes", got)
        self.assertIn(f"B-{b} [do_not_build fleet]", self.ok("kai", "backlog_list", {"view": "do_not_build"}))
        self.refused("kai", "backlog_save", {"request_id": str(uuid.uuid4()), "title": "Example x", "scope": "fleet",
                                             "state": "do_not_build", "decision_reason": "x"}, "Only the manager")
        w = self.new("wes", "Example own veto", state="do_not_build", decision_reason="Example: no")
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{w}", "state": "queued"},
                     "Only the manager")
        self.save("wes", id=f"B-{w}", ack_notices=True)

    def test_a_link_target_that_the_caller_does_not_see_is_no_such_target(self):
        b = self.new("wes", "Example item")
        hidden = self.task("kai", requester="otto")
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{b}", "add_links": [
            {"relation": "blocked_by", "kind": "task", "ref": f"T-{hidden}"}]}, f"No such task T-{hidden}")
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{b}", "add_links": [
            {"relation": "serves", "kind": "goal", "ref": "G-1"}]}, "Only the manager")
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{b}", "add_links": [
            {"relation": "worked_by", "kind": "need", "ref": "N-1"}]}, "A worked_by link takes task")

    # ---- blockers

    def test_blockers_ready_cycles_and_unblocked(self):
        gate = self.new("wes", "Example gate", state="parked")
        down = self.new("wes", "Example downstream", add_links=[{"relation": "blocked_by", "kind": "item",
                                                                 "ref": f"B-{gate}"}])
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{gate}", "add_links": [
            {"relation": "blocked_by", "kind": "item", "ref": f"B-{down}"}]},
            f"Refused: adding blocked_by B-{down} creates a dependency cycle.")
        self.assertIn(f"B-{down}", self.ok("wes", "backlog_list", {"view": "blocked"}))
        self.assertNotIn(f"B-{down}", self.ok("wes", "backlog_list", {}))
        self.assertIn(f"Unblocked (now ready): B-{down}.", self.save("wes", id=f"B-{gate}", state="done"))
        self.assertIn(f"B-{down}", self.ok("wes", "backlog_list", {"view": "ready"}))

    def test_a_task_blocker_fails_before_it_clears(self):
        t = self.task("ana", requester="wes")
        b = self.new("wes", "Example waits", add_links=[{"relation": "blocked_by", "kind": "task", "ref": f"T-{t}"}])
        evaluate = lambda: hub.backlog_eval(self.item(b), hub.now())     # noqa: E731
        self.assertEqual(evaluate()["blocking"], 1)
        hub.q("UPDATE tasks SET state='completed', delivered=?, accepted=0 WHERE id=?", (hub.now(), t))
        self.assertIn(f"blocker_failed:task:T-{t}:not_accepted", [k for k, _ in evaluate()["conds"]])
        hub.q("UPDATE tasks SET accepted=1 WHERE id=?", (t,))
        self.assertEqual((evaluate()["blocking"], evaluate()["broken"]), (0, 0))
        hub.q("DELETE FROM tasks WHERE id=?", (t,))
        self.assertIn(f"blocker_gone:task:T-{t}", [k for k, _ in evaluate()["conds"]])

    # ---- the keeper's hand-over

    def test_an_upward_hand_over_is_one_sentence_and_clears_the_caller(self):
        b = self.new("wes", "Example up", slug="up")
        self.save("wes", id=f"B-{b}", assignee="wes")
        self.new("lena", "Example lead item", slug="up")
        text = self.save("wes", id=f"B-{b}", keeper="lena")
        self.assertEqual(text, f"Transferred B-{b} to lena.")
        row = self.item(b)
        self.assertEqual((row["keeper"], row["assignee"], row["slug"]), ("lena", None, f"up-{b}"))
        self.refused("wes", "backlog_get", {"id": f"B-{b}"}, "No such item")
        self.refused("wes", "backlog_save", {"request_id": str(uuid.uuid4()), "id": f"B-{b}", "keeper": "kai"},
                     "No such item")

    def test_a_removed_agent_s_items_go_up_its_line(self):
        t1, t2 = self.task("wes"), self.task("lena")
        a = self.new("wes", "Example removed active", slug="same", wip_group="ship")
        self.save("wes", id=f"B-{a}", worked_by=f"T-{t1}")
        self.new("lena", "Example lead active", slug="same", wip_group="ship", worked_by=f"T-{t2}")
        assigned = self.new("lena", "Example assigned", assignee="wes")
        with hub.LOCK, hub.transaction():
            hub.remove_rows("wes", hub.now(), above="lena")
        row = self.item(a)
        self.assertEqual((row["keeper"], row["slug"], row["state"]), ("lena", f"same-{a}", "queued"))
        kinds = {n["kind"] for n in hub.q("SELECT kind FROM backlog_notices WHERE item_id=?", (a,))}
        self.assertEqual(kinds, {"keeper_changed", "wip_conflict"})
        self.assertIsNone(self.item(assigned)["assignee"])
        self.assertIsNotNone(hub.q1("SELECT 1 FROM backlog_notices WHERE item_id=? AND kind='assignee_gone'",
                                    (assigned,)))

    # ---- the sweep, the start line and a bad row

    def test_the_sweep_tells_the_manager_once_and_due_soon_is_a_day(self):
        t0 = hub.now()
        soon = self.new("wes", "Example soon", due_at=t0 + 20 * 3600)
        later = self.new("wes", "Example later", due_at=t0 + 30 * 3600)
        with patch.object(hub, "emit") as emit:
            hub.backlog_sweep(t0)
            hub.backlog_sweep(t0 + 1)                   # throttled
            hub.q("DELETE FROM kv WHERE k='backlog_sweep_at'")
            hub.backlog_sweep(t0 + 2)                   # nothing new
        self.assertEqual(emit.call_count, 1)
        agent, kind, text = emit.call_args[0]
        self.assertEqual((agent, kind), ("manager", "say"))
        self.assertIn(f"B-{soon} due_soon", text)
        self.assertNotIn(f"B-{later}", text)
        self.assertIn("backlog_list(view='attention')", text)
        self.assertTrue(emit.call_args[1]["extra"]["quiet"])
        # B3: a day later the same item is overdue, once, and its due_soon is not said again
        with patch.object(hub, "emit") as emit:
            hub.backlog_sweep(t0 + 21 * 3600)
            hub.q("DELETE FROM kv WHERE k='backlog_sweep_at'")
            hub.backlog_sweep(t0 + 21 * 3600 + 5)
        self.assertEqual(emit.call_count, 1)
        text = emit.call_args[0][2]
        self.assertIn(f"B-{soon} overdue", text)
        self.assertNotIn(f"B-{soon} due_soon", text)
        self.assertIn(f"B-{later} due_soon", text)

    def test_a_seed_after_a_restore_is_silent(self):
        self.new("wes", "Example overdue", due_at=hub.now() - 60)
        hub.backlog_restored()
        with patch.object(hub, "emit") as emit:
            hub.backlog_sweep(hub.now())
        emit.assert_not_called()
        self.assertIsNone(hub.kv_get("backlog_sweep_seed"))

    def test_one_bad_row_stays_its_own_item(self):
        """A stored ref of no form: the sweep says sweep_fault for that item alone and goes on, the start line and the
        list keep it, and its keeper can still unlink and drop it (A-205 notes 2 and 5)."""
        good = self.new("wes", "Example overdue", due_at=hub.now() - 60)
        bad = self.new("wes", "Example broken")
        hub.q("INSERT INTO backlog_links(item_id,relation,target_kind,target_ref,created,created_by) "
              "VALUES(?,?,?,?,?,?)", (bad, "blocked_by", "task", "T-x", hub.now(), "wes"))
        with patch.object(hub, "emit") as emit, patch.object(hub, "print_fault"):
            hub.backlog_sweep(hub.now())
            said = hub.backlog_start_text("wes")
            listed = self.ok("wes", "backlog_list", {"view": "attention"})
        text = emit.call_args[0][2]
        self.assertIn(f"B-{bad} sweep_fault:BacklogFault", text)
        self.assertIn(f"B-{good} overdue", text)
        self.assertIn(f"B-{bad} sweep_fault:BacklogFault", said)
        self.assertIn("BACKLOG ATTENTION (2)", said)
        self.assertLessEqual(len(said.strip()), 360)
        self.assertIn("[⚠️sweep_fault:BacklogFault]", listed)
        with patch.object(hub, "print_fault"):
            self.save("wes", id=f"B-{bad}", remove_links=[{"relation": "blocked_by", "kind": "task", "ref": "T-x"}])
            self.assertIsNone(hub.q1("SELECT 1 FROM backlog_links WHERE item_id=?", (bad,)))
            self.save("wes", id=f"B-{bad}", state="dropped", decision_reason="Example: broken link")
        self.assertEqual(self.item(bad)["state"], "dropped")

    def test_the_start_block_names_the_keeper_s_items(self):
        b = self.new("wes", "Example overdue", due_at=hub.now() - 60)
        self.assertIn(f"BACKLOG ATTENTION (1): B-{b} overdue. Call backlog_list(view='attention').",
                      hub.backlog_start_text("wes"))
        self.assertEqual(hub.backlog_start_text("ana"), "")

    # ---- round 1 of the readers (T-7594): each finding, and the spec 7.1 cases that had no test

    def rid(self):
        return str(uuid.uuid4())

    def need(self, **cols):
        fields = dict({"title": "Example card", "raised": hub.now(), "by": "wes"}, **cols)
        return hub.ins(f"INSERT INTO needs({','.join(fields)}) VALUES({','.join('?' * len(fields))})",
                       tuple(fields.values()))

    def goal(self, state="active"):
        t0 = hub.now()
        return hub.ins("INSERT INTO goals(title,text,state,revision,limits,created,updated,request_id) "
                       "VALUES(?,?,?,?,?,?,?,?)", ("Example goal", "Example", state, 1, "{}", t0, t0, self.rid()))

    def standing(self, agent, scope="agent", author_kind="owner"):
        return hub.ins("INSERT INTO standing(agent,scope,kind,words,author_kind,author,created) VALUES(?,?,?,?,?,?,?)",
                       (agent, scope, "instruction", "Example standing words", author_kind, "owner", hub.now()))

    def link(self, item_id, relation, kind, ref):
        hub.q("INSERT INTO backlog_links(item_id,relation,target_kind,target_ref,created,created_by) "
              "VALUES(?,?,?,?,?,?)", (item_id, relation, kind, ref, hub.now(), "wes"))

    def keys(self, item_id, t0=None):
        return [k for k, _ in hub.backlog_eval(self.item(item_id), t0 or hub.now())["conds"]]

    def sweep_text(self, t0):
        hub.q("DELETE FROM kv WHERE k='backlog_sweep_at'")
        with patch.object(hub, "emit") as emit:
            hub.backlog_sweep(t0)
        return emit.call_args[0][2] if emit.called else None

    def test_a1_a_time_out_of_range_is_refused_and_a_stored_one_still_lists(self):
        """A1: backlog_time took any time, and goal_time raised on it in every list of the board. Bug: the save takes
        year 9999, 1e20, year 1 or inf, or a row stored before the bound breaks backlog_list and backlog_get."""
        b = self.new("wes", "Example clock")
        for bad in ("9999-12-31T23:00-05:00", 1e20, "0001-01-01T00:00+01:00", float("inf"), float("nan"),
                    "1999-12-31T23:00Z", "2200-01-01"):
            self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "due_at": bad},
                         "between the years 2000 and 2199")
        self.save("wes", id=f"B-{b}", due_at="2026-12-20T09:00Z", recheck_at=1797000000)
        hub.q("UPDATE backlog_items SET due_at=?, recheck_at=? WHERE id=?", (253402300800.0, 1e300, b))
        for reader in ("wes", "lena", "manager"):
            self.assertIn(f"B-{b} ", self.ok(reader, "backlog_list", {"view": "all"}))
            got = self.ok(reader, "backlog_get", {"id": f"B-{b}"})
            self.assertIn("due_at: epoch 253402300800.0", got)
            self.assertIn("recheck_at: epoch 1e+300", got)

    def test_a2_a_number_too_big_is_a_tool_error(self):
        """A2: int(inf) raised OverflowError out of the tool. Bug: limit, offset or base_revision 1e999 is a raw
        error and not a refusal."""
        b = self.new("wes", "Example numbers")
        self.refused("wes", "backlog_list", {"limit": float("inf")}, "limit and offset are numbers")
        self.refused("wes", "backlog_list", {"offset": float("inf")}, "limit and offset are numbers")
        self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "base_revision": float("inf")},
                     "base_revision is a whole number")

    def test_a3_one_form_of_time_on_every_python(self):
        """A3: fromisoformat reads more forms on 3.11 than on 3.10. Bug: "20261220" or a week date is taken on one
        Python and refused on the other, or a date with no dashes is midnight and not the review hour."""
        b = self.new("wes", "Example forms")
        for bad in ("20261220", "2026-W51-1", "2026-12-20T0900", "2026-12-20T09", "2026-12-20T09:00:00+0100",
                    "2026-12-20T24:00", "2026-12-20 24:00:00Z", "2026-12-20T09:60", "2026-12-20T09:00:60",
                    "2026-12-20T09:00+24:00", "2026-12-20T09:00+01:60", "\uff12\uff10\uff12\uff16-12-20"):
            self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "due_at": bad},
                         "ISO date or time")
        for good, epoch in (("2026-12-20T09:00Z", 1797757200.0), ("2026-12-20 09:00:30+01:00", 1797753630.0),
                            ("1797757200", 1797757200.0)):
            self.save("wes", id=f"B-{b}", due_at=good)
            self.assertEqual(self.item(b)["due_at"], epoch)

    def test_r2_1_a_link_of_no_word_is_a_tool_error(self):
        """Round 2, finding 1: BACKLOG_RELATIONS.get(["x"]) raised TypeError, a fault (-32603) and not a refusal. Bug:
        a relation or kind that is a list or an object ends the call with a raw error."""
        b = self.new("wes", "Example odd links")
        for k in ("add_links", "remove_links"):
            for link in ({"relation": ["x"], "kind": "task", "ref": "T-1"}, {"relation": {}, "kind": "task", "ref": "T-1"},
                         {"relation": "ref", "kind": ["task"], "ref": "T-1"}, {"relation": "ref", "kind": {}, "ref": "T-1"},
                         {"relation": 1, "kind": "task", "ref": "T-1"}, {"kind": "task", "ref": "T-1"}):
                self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", k: [link]},
                             "relation and kind are words")
        self.refused("wes", "backlog_save", {"request_id": self.rid(), "title": "Example new",
                                             "add_links": [{"relation": ["x"], "kind": "task", "ref": "T-1"}]},
                     "relation and kind are words")

    def test_r2_1_no_caller_field_of_another_type_is_a_raw_error(self):
        """Round 2, finding 1, the rest of the pack: every field that a caller gives, as a list, an object, a bool or a
        fraction, is a refusal or is read as text, never an exception out of call_tool."""
        b = self.new("wes", "Example odd fields")
        fields = {"backlog_list": ("view", "query", "limit", "offset", "keeper", "assignee", "lane", "wave",
                                   "wip_group", "unassigned", "affects", "exclude_wip_busy"),
                  "backlog_get": ("id",),
                  "backlog_save": ("title", "summary", "done_when", "decision_reason", "lane", "wave", "wip_group",
                                   "slug", "state", "priority", "scope", "keeper", "assignee", "due_at", "recheck_at",
                                   "worked_by", "add_links", "remove_links", "base_revision", "ack_notices", "id")}
        for value in (["x"], {"a": 1}, {}, [None], True, 1.5, float("nan"), "\ud800", "B-1\udfff"):
            for name, keys in fields.items():
                for key in keys:
                    args = {key: value}
                    if name == "backlog_save":
                        args = dict({"request_id": self.rid(), "id": f"B-{b}"}, **args)
                    self.call("wes", name, args)        # raises on a raw error
            for link in ({"relation": "ref", "kind": "task", "ref": value},
                         {"relation": "ref", "kind": "task", "ref": "T-1", "label": value},
                         {"relation": value, "kind": "task", "ref": "T-1"},
                         {"relation": "ref", "kind": value, "ref": "T-1"}):
                for k in ("add_links", "remove_links"):
                    self.call("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", k: [link]})

    def test_r2_3_base_revision_is_a_whole_number(self):
        """Round 2, finding 3: int(1.9) == 1, so base_revision 1.9 passed as revision 1. Bug: a fraction, a bool or a
        list is taken as a revision."""
        b = self.new("wes", "Example revision")
        for bad in (1.9, 0.5, True, False, "1.9", [1], {}, float("nan"), -1, 2 ** 63):
            self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "base_revision": bad,
                                                 "summary": "Example"}, "base_revision is a whole number")
        self.assertEqual(self.item(b)["revision"], 1)
        self.assertIn("revision 2", self.save("wes", id=f"B-{b}", base_revision=1.0, summary="Example one"))
        self.assertIn("revision 3", self.save("wes", id=f"B-{b}", base_revision="2", summary="Example two"))
        self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "base_revision": 2,
                                             "summary": "Example"}, "is at revision 3, not 2")
        # Round 3, finding 2: the digit form took 18 digits, so "1000000000000000000" was refused while 10**18 passed.
        for bad in ("9223372036854775808", "10000000000000000000", 2 ** 63):
            self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "base_revision": bad,
                                                 "summary": "Example"}, "base_revision is a whole number")
        for good in ("1000000000000000000", 10 ** 18, "9223372036854775807"):
            self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "base_revision": good,
                                                 "summary": "Example"}, "is at revision 3, not ")

    def test_r3_1_a_lone_surrogate_is_a_refusal_or_cleaned(self):
        """Round 3, finding 1: a lone surrogate ("\\ud800", which JSON can carry) in keeper, assignee, id or a link's
        ref was stored as given, and command_digest raised UnicodeEncodeError. Bug: an exception out of call_tool, or
        the value saved."""
        b = self.new("wes", "Example surrogate")
        for key in ("keeper", "assignee", "id", "slug", "state", "worked_by", "due_at", "request_id"):
            self.refused("wes", "backlog_save", dict({"request_id": self.rid(), "id": f"B-{b}"}, **{key: "wes\ud800"}),
                         f"{key} holds a character that is not text")
        for k in ("add_links", "remove_links"):
            for link in ({"relation": "ref", "kind": "task", "ref": "T-1\udfff"},
                         {"relation": "ref\ud800", "kind": "task", "ref": "T-1"}):
                self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", k: [link]},
                             f"{k} holds a character that is not text")
        self.refused("wes", "backlog_get", {"id": "\ud800"}, "id holds a character that is not text")
        for key in ("keeper", "affects", "view"):
            self.refused("wes", "backlog_list", {key: "a\ud800"}, f"{key} holds a character that is not text")
        self.ok("wes", "backlog_list", {"query": "a\ud800"})        # round 5: the query is cleaned, as a title is
        self.assertEqual(self.item(b)["revision"], 1)
        self.save("wes", id=f"B-{b}", title="Example \ud800 cleaned", summary="\udfff")    # text fields: cleaned
        self.assertEqual((self.item(b)["title"], self.item(b)["summary"]), ("Example \ufffd cleaned", "\ufffd"))

    def test_r4_1_stored_text_is_the_cleaned_text_alone(self):
        """Round 4, finding 1: backlog_save cleaned the text fields and a link's label with hidden_gone's told=True, so
        the hub's "The hub removed N hidden character(s)" line was stored with the text, and the length limit was
        checked before cleaning. Bug: a stored value that is not exactly the cleaned text, or a limit on the raw text."""
        t = self.task("wes")
        for raw, clean, summary in (("Example \u200b zw", "Example zw", "Example  zw"),     # summary keeps its spaces
                                    ("Example \ud800 lone", "Example \ufffd lone", "Example \ufffd lone")):
            b = self.new("wes", raw, summary=raw, done_when=raw, decision_reason=raw, lane=raw, wave=raw,
                         wip_group=raw, add_links=[{"relation": "ref", "kind": "task", "ref": f"T-{t}", "label": raw}])
            row = self.item(b)
            self.assertEqual(row["summary"], summary)
            for k in ("title", "done_when", "decision_reason", "lane", "wave", "wip_group"):
                self.assertEqual(row[k], clean, k)
            self.assertEqual(hub.q1("SELECT label FROM backlog_links WHERE item_id=?", (b,))["label"], clean)
            for text in (self.ok("wes", "backlog_get", {"id": f"B-{b}"}),
                         self.ok("wes", "backlog_list", {"query": clean.split()[-1]})):
                self.assertNotIn("hidden character", text)
        b = self.new("wes", "x" * 160 + "\u200b")           # the limit is on the cleaned value
        self.assertEqual(self.item(b)["title"], "x" * 160)
        self.refused("wes", "backlog_save", {"request_id": self.rid(), "title": "y" * 161}, "at most 160")
        self.refused("wes", "backlog_save", {"request_id": self.rid(), "title": "\u200b"}, "title cannot be empty")

    def test_r5_1_the_list_cleans_its_query_and_filters_as_the_save_does(self):
        """Round 5, nit 1: backlog_list matched its query and its lane, wave and wip_group filters on the raw value,
        and refused a lone surrogate, while backlog_save stores each cleaned and folded. Bug: the same raw text that
        saved an item does not find it."""
        for raw in ("Example \u200b  five", "Example \ud800 five"):
            b = self.new("wes", raw, lane=raw, wave=raw, wip_group=raw)
            for args in ({"query": raw}, {"lane": raw, "view": "all"}, {"wave": raw, "view": "all"},
                         {"wip_group": raw, "view": "all"}):
                text = self.ok("wes", "backlog_list", args)
                self.assertIn(f"B-{b} ", text, args)
                self.assertNotIn("hidden character", text)
            hub.q("UPDATE backlog_items SET state='done' WHERE id=?", (b,))

    def test_r5_2_an_empty_board_forgets_the_seen_keys(self):
        """Round 5, nit 2: the sweep runs only while an item is open, so the save that closed the last open item left
        the seen keys (and a restore's seed). Bug: an item reopened with the same condition is never told."""
        b = self.new("wes", "Example overdue", due_at=hub.now() - 60)
        self.assertIn(f"B-{b} overdue", self.sweep_text(hub.now()))
        hub.backlog_restored()
        self.assertIsNotNone(hub.kv_get("backlog_sweep_seed"))      # round 6: both are there before the save
        self.assertIsNotNone(hub.kv_get("backlog_sweep_seen"))
        self.save("wes", id=f"B-{b}", state="dropped", decision_reason="Example: not now")
        self.assertIsNone(hub.kv_get("backlog_sweep_seen"))
        self.assertIsNone(hub.kv_get("backlog_sweep_seed"))
        self.save("wes", id=f"B-{b}", state="queued")
        self.assertIn(f"B-{b} overdue", self.sweep_text(hub.now()))
        self.new("wes", "Example still open")
        hub.backlog_restored()
        self.save("wes", id=f"B-{b}", state="dropped", decision_reason="Example: not now")    # one stays open
        self.assertIsNotNone(hub.kv_get("backlog_sweep_seen"))
        self.assertIsNotNone(hub.kv_get("backlog_sweep_seed"))

    def test_r6_1_a_filter_that_cleans_to_nothing_matches_the_empty_value(self):
        """Round 6, reader B's nit 3: no test covered a lane, wave or wip_group filter whose raw value cleans to "".
        Bug: such a filter is dropped (every item lists) or matches nothing, where it matches the items stored with ""
        and no other. The three columns are NOT NULL DEFAULT '', so no row holds NULL there."""
        empty = self.new("wes", "Example empty", lane="\u200b", wave="\u200b", wip_group="\u200b")
        unset = self.new("wes", "Example unset")
        other = self.new("wes", "Example other", lane="x", wave="x", wip_group="x")
        for b, value in ((empty, ""), (unset, ""), (other, "x")):
            self.assertEqual(tuple(self.item(b)[k] for k in ("lane", "wave", "wip_group")), (value,) * 3)
        for k in ("lane", "wave", "wip_group"):
            text = self.ok("wes", "backlog_list", {k: "\u200b", "view": "all"})
            self.assertIn(f"B-{empty} ", text, k)
            self.assertIn(f"B-{unset} ", text, k)
            self.assertNotIn(f"B-{other} ", text, k)

    def test_r6_2_a_transfer_that_closes_the_last_open_item_forgets_the_seen_keys(self):
        """Round 6, reader B's nit 3: no test covered the save that hands the last open item over and closes it in
        one call. Bug: that path keeps the seen keys and the seed, so a reopened item is never told."""
        b = self.new("wes", "Example overdue", due_at=hub.now() - 60)
        self.assertIn(f"B-{b} overdue", self.sweep_text(hub.now()))
        hub.backlog_restored()
        self.assertIsNotNone(hub.kv_get("backlog_sweep_seed"))
        self.assertIsNotNone(hub.kv_get("backlog_sweep_seen"))
        text = self.save("wes", id=f"B-{b}", keeper="lena", state="dropped", decision_reason="Example: not now")
        self.assertEqual(text, f"Transferred B-{b} to lena.")
        self.assertEqual((self.item(b)["keeper"], self.item(b)["state"]), ("lena", "dropped"))
        self.assertIsNone(hub.kv_get("backlog_sweep_seen"))
        self.assertIsNone(hub.kv_get("backlog_sweep_seed"))

    def test_r7_1_a_raw_empty_filter_is_no_filter(self):
        """Round 7, reader B: a raw "" lane, wave or wip_group is dropped before cleaning, so it is no filter, while a
        non-empty value that cleans to "" matches only the items stored with "". Bug: the two cases swap or merge."""
        empty = self.new("wes", "Example empty")
        other = self.new("wes", "Example other", lane="x", wave="x", wip_group="x")
        for k in ("lane", "wave", "wip_group"):
            for args in ({k: "", "view": "all"}, {"view": "all"}):
                text = self.ok("wes", "backlog_list", args)
                self.assertIn(f"B-{empty} ", text, args)
                self.assertIn(f"B-{other} ", text, args)
            text = self.ok("wes", "backlog_list", {k: "\u200b", "view": "all"})
            self.assertIn(f"B-{empty} ", text, k)
            self.assertNotIn(f"B-{other} ", text, k)

    def test_r7_2_a_query_that_cleans_to_nothing_keeps_the_ready_view(self):
        """Round 7, reader B: a query that cleans to "" is no query, so with no view the view is ready and a done item
        is hidden. Bug: the raw query picks view=all and lists the done item."""
        b = self.new("wes", "Example done")
        hub.q("UPDATE backlog_items SET state='done' WHERE id=?", (b,))
        for query in ("\u200b", " \u200b "):
            text = self.ok("wes", "backlog_list", {"query": query})
            self.assertTrue(text.startswith("Backlog view=ready:"), text)
            self.assertNotIn(f"B-{b} ", text, query)
        self.assertIn(f"B-{b} ", self.ok("wes", "backlog_list", {"query": "\u200b", "view": "all"}))

    def test_r7_3_a_transfer_that_leaves_the_item_open_keeps_the_seen_keys(self):
        """Round 7, reader B: only the save that leaves no item open forgets the sweep's state. Bug: a hand-over that
        keeps the item open forgets the seen keys and the seed, so the sweep tells the same condition again."""
        b = self.new("wes", "Example overdue", due_at=hub.now() - 60)
        self.assertIn(f"B-{b} overdue", self.sweep_text(hub.now()))
        hub.backlog_restored()
        seen, seed = hub.kv_get("backlog_sweep_seen"), hub.kv_get("backlog_sweep_seed")
        self.assertIsNotNone(seen)
        self.assertIsNotNone(seed)
        self.assertEqual(self.save("wes", id=f"B-{b}", keeper="lena"), f"Transferred B-{b} to lena.")
        self.assertEqual((self.item(b)["keeper"], self.item(b)["state"]), ("lena", "queued"))
        self.assertEqual(hub.kv_get("backlog_sweep_seen"), seen)
        self.assertEqual(hub.kv_get("backlog_sweep_seed"), seed)

    def test_r8_1_a_keeper_or_assignee_of_only_spaces_lists_nothing(self):
        """Round 8, readers A and B: a keeper or assignee of only spaces is kept as a filter and trimmed to "", which no
        item holds (an unassigned item holds NULL), so the view lists nothing. Bug: it is dropped and lists all."""
        b = self.new("wes", "Example mine")
        self.assertIn(f"B-{b} ", self.ok("wes", "backlog_list", {"view": "all"}))
        for k in ("keeper", "assignee"):
            for spaces in (" ", "  "):
                self.assertNotIn(f"B-{b} ", self.ok("wes", "backlog_list", {k: spaces, "view": "all"}), (k, spaces))

    def test_r2_handing_over_an_item_whose_task_ended_says_how(self):
        """Reader B, optional: a hand-over of an active item whose task ended is refused unless state changes in the
        same call. Bug: the refusal does not say that state=queued in the same call is the way."""
        t = self.task("lena")
        b = self.new("lena", "Example hand-over", worked_by=f"T-{t}")
        hub.q("UPDATE tasks SET state='completed', delivered=? WHERE id=?", (hub.now(), t))
        self.refused("lena", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "keeper": "wes"},
                     "give state=\"queued\" in the same call")
        self.assertNotIn("same call", self.refused("lena", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}",
                                                                            "summary": "Example", "wip_group": "g"},
                                                   "state active needs"))
        self.save("lena", id=f"B-{b}", keeper="wes", state="queued")
        self.assertEqual((self.item(b)["keeper"], self.item(b)["state"]), ("wes", "queued"))

    def test_a4_titles_of_no_latin_letter_are_not_similar(self):
        """A4: the similarity key of a title of no a-z0-9 is "", so all such titles matched each other. Bug: a new
        item says Similar: an unrelated item of the board."""
        self.new("wes", "Примерная задача")
        self.assertNotIn("Similar", self.save("wes", title="例のタスク"))
        first = self.new("wes", "Example same", slug="same-one")
        self.assertIn(f"Similar: B-{first}", self.save("wes", title="Example same"))

    def test_b1_a_keeper_change_never_raises(self):
        """B1: a keeper change wrote the new slug and state on the OLD board before the move, so a clash there was a
        raw IntegrityError. Bug: any of the three cases ends with an error that is not a ToolError."""
        t1, t2 = self.task("lena"), self.task("wes")
        self.new("lena", "Example lead slug", slug="up")
        created = self.new("lena", "Example for wes", slug="up", keeper="wes")       # create with keeper=
        self.assertEqual((self.item(created)["keeper"], self.item(created)["slug"]), ("wes", "up"))
        self.new("lena", "Example lead active", wip_group="ship", worked_by=f"T-{t1}")
        b = self.new("lena", "Example active for wes", wip_group="ship", keeper="wes", worked_by=f"T-{t2}")
        self.assertEqual((self.item(b)["keeper"], self.item(b)["state"]), ("wes", "active"))
        mine = self.new("wes", "Example to move up")
        self.new("wes", "Example holds y", slug="y")
        self.new("lena", "Example lead holds y", slug="y")
        text = self.save("wes", id=f"B-{mine}", keeper="lena", slug="y")             # upward, slug of both boards
        self.assertEqual(text, f"Transferred B-{mine} to lena.")
        self.assertEqual((self.item(mine)["keeper"], self.item(mine)["slug"]), ("lena", f"y-{mine}"))
        moved = self.new("wes", "Example change of keeper", slug="z")
        self.new("wes", "Example wes z2", slug="z2")
        self.save("lena", id=f"B-{moved}", keeper="ana", slug="z2")                  # change of keeper, downward
        self.assertEqual((self.item(moved)["keeper"], self.item(moved)["slug"]), ("ana", "z2"))
        self.new("ana", "Example ana q", slug="q")
        self.refused("lena", "backlog_save", {"request_id": self.rid(), "id": f"B-{moved}", "keeper": "wes",
                                              "slug": "y"}, "slug y already")

    def test_b4_a_four_field_reader_is_not_told_the_keeper(self):
        """B4: the refusal named the keeper of a fleet veto to an agent that reads four fields of it. Bug: kai learns
        that the manager keeps it."""
        b = self.new("lena", "Example veto", state="do_not_build", decision_reason="Example: no")
        self.save("manager", id=f"B-{b}", scope="fleet")
        text = self.refused("kai", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "title": "x"},
                            "on a board that you do not change")
        self.assertNotIn("lena", text)

    def test_b5_exclude_wip_busy_reveals_nothing_to_an_assignee(self):
        """B5: exclude_wip_busy hid an assignee's item because of an active item that it cannot read. Bug: ana
        learns that lena's wip group is busy."""
        t = self.task("lena")
        self.new("lena", "Example hidden active", wip_group="ship", worked_by=f"T-{t}")
        b = self.new("lena", "Example for ana", wip_group="ship", assignee="ana")
        self.assertIn(f"B-{b}", self.ok("ana", "backlog_list", {"view": "queued", "exclude_wip_busy": True}))
        self.assertNotIn(f"B-{b}", self.ok("lena", "backlog_list", {"view": "queued", "exclude_wip_busy": True}))

    def test_b6_had_blocker_goes_when_the_item_leaves_queued(self):
        """B6: had_blocker stayed 1 when the item went active, so a later return to queued said now_ready for a
        blocker of long ago. Bug: a false now_ready notice."""
        gate = self.new("wes", "Example gate", state="parked")
        b = self.new("wes", "Example waits", add_links=[{"relation": "blocked_by", "kind": "item", "ref": f"B-{gate}"}])
        self.sweep_text(hub.now())
        self.assertEqual(self.item(b)["had_blocker"], 1)
        t = self.task("wes")
        self.save("wes", id=f"B-{b}", worked_by=f"T-{t}")
        self.assertEqual(self.item(b)["had_blocker"], 0)
        self.save("wes", id=f"B-{b}", remove_links=[{"relation": "blocked_by", "kind": "item", "ref": f"B-{gate}"}])
        self.save("wes", id=f"B-{b}", state="queued")
        self.sweep_text(hub.now())
        self.assertIsNone(hub.q1("SELECT 1 FROM backlog_notices WHERE item_id=? AND kind='now_ready'", (b,)))

    def test_b7_the_manager_s_message_is_in_the_sweep_s_transaction(self):
        """B7: the message went after the commit of the seen keys, so a stop between them lost it for good. Bug: a
        failed message leaves the keys seen and the next pass says nothing."""
        b = self.new("wes", "Example overdue", due_at=hub.now() - 60)
        with patch.object(hub, "emit", side_effect=RuntimeError("stop")):
            with self.assertRaises(RuntimeError):
                hub.backlog_sweep(hub.now())
        self.assertIsNone(hub.kv_get("backlog_sweep_seen"))
        self.assertIn(f"B-{b} overdue", self.sweep_text(hub.now()))

    def test_b8_no_start_line_in_a_session_without_the_pack(self):
        """B8: the start line's gate did not read W1 or a contact's session, so it could name a tool that the session
        lacks. Bug: a run of a duty with a person, or a task that a conversation opened, gets BACKLOG ATTENTION."""
        self.new("wes", "Example overdue", due_at=hub.now() - 60)
        own = self.task("wes")
        self.assertIn("BACKLOG ATTENTION", hub.start_text("wes", own))
        run = self.task("wes", trigger_id=1, source_conversation=1)
        with patch.object(hub, "contact_session", return_value=False):
            self.assertNotIn("BACKLOG ATTENTION", hub.start_text("wes", run))
        with patch.object(hub, "contact_session", return_value=True):
            self.assertNotIn("BACKLOG ATTENTION", hub.start_text("wes", own))

    def test_rename_rows_moves_all_six_columns(self):
        """Spec 7.1: rename_rows takes every column of AGENT_COLUMNS. Bug: one of the six keeps the old name."""
        t = self.task("wes")
        b = self.new("wes", "Example renamed", assignee="wes", worked_by=f"T-{t}")
        with hub.LOCK, hub.transaction():
            hub.rename_rows("wes", "wesley", hub.now())
        row = self.item(b)
        self.assertEqual([row[k] for k in ("keeper", "assignee", "created_by", "updated_by")], ["wesley"] * 4)
        self.assertEqual({r["created_by"] for r in hub.q("SELECT created_by FROM backlog_links")}, {"wesley"})
        self.assertEqual({r["by"] for r in hub.q("SELECT by FROM backlog_events")}, {"wesley"})

    def test_no_receiver_leaves_the_spent_name_with_no_slug_and_parked(self):
        """Spec 4.3: with nobody to receive them, the items stay under the spent name, slug NULL, the open ones
        parked. Bug: they keep the name that free_name gives to a new agent."""
        t = self.task("manager")
        b = self.new("manager", "Example of the manager", slug="m", worked_by=f"T-{t}")
        d = self.new("manager", "Example closed", slug="d", state="dropped", decision_reason="Example")
        with hub.LOCK, hub.transaction():
            hub.backlog_move_keeper("manager", None, hub.now())
        for item_id, state in ((b, "parked"), (d, "dropped")):
            row = self.item(item_id)
            self.assertNotEqual(row["keeper"], "manager")
            self.assertIsNone(row["slug"])
            self.assertEqual(row["state"], state)

    def test_a_shell_off_or_reviewer_agent_receives_no_items(self):
        """Spec 4.3: the receiver walk skips a Shell-off and a reviewer agent. Bug: lena gets the items anyway."""
        for change in ({"can": []}, {"reviewer": True}):
            self.setUp()
            b = self.new("wes", "Example handed on")
            hub.TEAM["agents"]["lena"].update(change)
            with hub.LOCK, hub.transaction():
                hub.remove_rows("wes", hub.now(), above="lena")
            self.assertEqual(self.item(b)["keeper"], "manager")

    def test_a_reload_that_drops_an_agent_says_keeper_or_assignee_missing(self):
        """Spec 4.3: a team.json reload moves no rows; the sweep says keeper_missing and assignee_missing."""
        b = self.new("wes", "Example kept")
        c = self.new("lena", "Example assigned", assignee="ana")
        del hub.TEAM["agents"]["wes"], hub.TEAM["agents"]["ana"]
        self.assertIn("keeper_missing", self.keys(b))
        self.assertIn("assignee_missing", self.keys(c))

    def test_a_need_blocker_walks_replaced_by_and_ends_three_ways(self):
        """Spec 4.1: a card's chain to its last card; open blocks, the owner or a deputy clears, Fleet or an agent
        is gone, a deleted card is gone, a loop fails."""
        t0 = hub.now()
        last = self.need()
        first = self.need(replaced_by=last)
        state = lambda: hub.backlog_blocker("need", first, t0)       # noqa: E731
        self.assertEqual(state(), ("blocking", None))
        for by, want in ((None, "cleared"), ("P-3", "cleared"), ("Fleet", "blocker_gone"), ("wes", "blocker_gone")):
            hub.q("UPDATE needs SET answered=?, answered_by=? WHERE id=?", (t0, by, last))
            self.assertEqual(state()[0], want, by)
        hub.q("DELETE FROM needs WHERE id=?", (last,))
        self.assertEqual(state()[0], "blocker_gone")
        hub.q("UPDATE needs SET replaced_by=? WHERE id=?", (first, first))
        self.assertEqual(state(), ("blocker_failed", "replaced_loop"))

    def test_a_task_blocker_of_no_delivery_and_an_hour_unchecked(self):
        """Spec 4.1: delivered NULL falls back to last_activity; a completed task that its agent requester has not
        checked for an hour says blocker_unchecked, not before."""
        t0 = hub.now()
        t = self.task("ana", requester="lena", state="completed", last_activity=t0 - 600)
        b = self.new("lena", "Example waits", add_links=[{"relation": "blocked_by", "kind": "task", "ref": f"T-{t}"}])
        self.assertEqual(hub.backlog_eval(self.item(b), t0)["blocking"], 1)
        self.assertNotIn(f"blocker_unchecked:{t}", self.keys(b, t0))
        hub.q("UPDATE tasks SET last_activity=? WHERE id=?", (t0 - 3700, t))
        self.assertIn(f"blocker_unchecked:{t}", self.keys(b, t0))

    def test_task_ended_after_15_minutes_and_once_through_its_check(self):
        """Spec 4.1/4.4: an active item whose last task completed says task_ended after 900 s, not before, and the
        task's check (accepted 1) does not say it again."""
        t0 = hub.now()
        t = self.task("wes")
        b = self.new("wes", "Example worked", worked_by=f"T-{t}")
        hub.q("UPDATE tasks SET state='completed', delivered=? WHERE id=?", (t0 - 600, t))
        self.assertNotIn(f"task_ended:{t}", self.keys(b, t0))
        self.assertIn(f"task_ended:{t}", self.keys(b, t0 + 400))
        self.assertIn(f"task_ended:{t}", self.sweep_text(t0 + 400))
        hub.q("UPDATE tasks SET accepted=1 WHERE id=?", (t,))
        self.assertIsNone(self.sweep_text(t0 + 800))

    def test_goal_changed_only_when_the_goal_is_not_active(self):
        g = self.goal()
        b = self.new("manager", "Example serves", add_links=[{"relation": "serves", "kind": "goal", "ref": f"G-{g}"}])
        self.assertFalse([k for k in self.keys(b) if k.startswith("goal_changed")])
        for state in ("paused", "done", "dropped"):
            hub.q("UPDATE goals SET state=? WHERE id=?", (state, g))
            self.assertIn(f"goal_changed:{g}:{state}", self.keys(b))

    def test_affects_is_no_oracle(self):
        """Spec 5: affects= on a target that the caller cannot see answers as for one that does not exist."""
        hidden = self.task("kai", requester="otto")
        b = self.new("manager", "Example for wes", keeper="wes",
                     add_links=[{"relation": "blocked_by", "kind": "task", "ref": f"T-{hidden}"}])
        self.assertEqual(self.ok("wes", "backlog_list", {"view": "all", "affects": f"T-{hidden}"}),
                         self.ok("wes", "backlog_list", {"view": "all", "affects": "T-999999"}))
        self.assertIn(f"B-{b}", self.ok("manager", "backlog_list", {"view": "all", "affects": f"T-{hidden}"}))

    def test_a_standing_link_follows_scope_team_and_author_kind(self):
        """Spec 6.2: a team item of a lead is linkable below it only, and one that names agents by these alone. A
        person's item never."""
        team = self.standing("otto", scope="team")
        mine_person = self.standing("wes", author_kind="person")
        mine = self.standing("wes")
        k = self.new("kai", "Example kai")
        w = self.new("wes", "Example wes")
        add = lambda ref: [{"relation": "governed_by", "kind": "standing", "ref": ref}]  # noqa: E731
        self.save("kai", id=f"B-{k}", add_links=add(f"I-{team}"))
        self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{w}", "add_links": add(f"I-{team}")},
                     f"No such standing I-{team}")
        self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{w}",
                                             "add_links": add(f"I-{mine_person}")}, f"No such standing I-{mine_person}")
        named = self.standing("otto", scope="team")
        hub.q("UPDATE standing SET only_for='[\"kai\"]' WHERE id=?", (named,))
        self.save("kai", id=f"B-{k}", add_links=add(f"I-{named}"))
        hub.q("UPDATE standing SET only_for='[\"otto\"]' WHERE id=?", (named,))
        self.assertIn(f"governed_by I-{named} [redacted]", self.ok("kai", "backlog_get", {"id": f"B-{k}"}))
        self.save("wes", id=f"B-{w}", add_links=add(f"I-{mine}"))
        self.link(w, "governed_by", "standing", f"I-{team}")
        got = self.ok("wes", "backlog_get", {"id": f"B-{w}"})
        self.assertIn(f"governed_by I-{team} [redacted]", got)
        self.assertIn(f"governed_by I-{mine} [active] Example standing words", got)

    def test_knowledge_unread_refuses_a_link_and_reads_unverified(self):
        b = self.new("wes", "Example knows")
        self.link(b, "ref", "knowledge", "knowledge/example.md")
        with patch.object(hub, "knowledge_usable", side_effect=hub.KnowledgeUnread("unread")):
            self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "add_links": [
                {"relation": "ref", "kind": "knowledge", "ref": "knowledge/other.md"}]}, "temporarily unreadable")
            self.assertIn("ref knowledge/example.md [unverified]", self.ok("wes", "backlog_get", {"id": f"B-{b}"}))

    def test_the_manager_s_message_says_plus_n_more(self):
        ids = [self.new("wes", f"Example overdue {n}", due_at=hub.now() - 60) for n in range(22)]
        text = self.sweep_text(hub.now())
        self.assertIn("+2 more", text)
        self.assertEqual(len(re.findall(r"B-\d+ overdue", text)), 20)
        self.assertIn(f"B-{ids[0]} overdue", text)

    def test_guard_refuses_a_login_in_any_text(self):
        hit = lambda *texts: any("EXAMPLE-LOGIN" in str(t) for t in texts)        # noqa: E731
        b = self.new("wes", "Example guarded")
        with patch.object(hub, "secret_hit", side_effect=hit):
            self.refused("wes", "backlog_save", {"request_id": self.rid(), "title": "Example EXAMPLE-LOGIN"},
                         "Blocked: this text contains a login")
            self.refused("wes", "backlog_save", {"request_id": self.rid(), "id": f"B-{b}", "add_links": [
                {"relation": "ref", "kind": "knowledge", "ref": "knowledge/x.md", "label": "EXAMPLE-LOGIN"}]},
                "Blocked: this text contains a login")
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM backlog_items")["n"], 1)

    def test_nit1_a_fault_keeps_the_reader_s_tier(self):
        """A-205 nit 1: on a fault, get and list give a board reader the raw row and a fleet-veto reader its four
        fields, each with the fault's tag. Bug: kai reads the summary, or sees no tag."""
        b = self.new("manager", "Example dark mode", state="do_not_build", scope="fleet",
                     decision_reason="Example: not this year", summary="Example private notes")
        with patch.object(hub, "backlog_eval", side_effect=RuntimeError("bad")), patch.object(hub, "print_fault"):
            full = self.ok("manager", "backlog_get", {"id": f"B-{b}"})
            four = self.ok("kai", "backlog_get", {"id": f"B-{b}"})
            listed = self.ok("kai", "backlog_list", {"view": "do_not_build"})
            listed_full = self.ok("manager", "backlog_list", {"view": "do_not_build"})
        self.assertIn("summary: Example private notes", full)
        self.assertIn("Condition: sweep_fault:RuntimeError", full)
        self.assertIn("Condition: sweep_fault:RuntimeError", four)
        self.assertNotIn("private notes", four)
        self.assertNotIn("manager", four)
        self.assertIn(f"B-{b} [do_not_build fleet] Example dark mode", listed)
        self.assertIn("[⚠️sweep_fault:RuntimeError]", listed)
        self.assertIn("[⚠️sweep_fault:RuntimeError]", listed_full)

    def test_nit2_closing_an_upstream_while_a_downstream_faults(self):
        gate = self.new("wes", "Example gate", state="parked")
        add = [{"relation": "blocked_by", "kind": "item", "ref": f"B-{gate}"}]
        bad = self.new("wes", "Example faulted", add_links=add)
        good = self.new("wes", "Example clean", add_links=add)
        self.link(bad, "blocked_by", "task", "T-x")
        with patch.object(hub, "print_fault") as fault:
            text = self.save("wes", id=f"B-{gate}", state="done")
        self.assertIn(f"Unblocked (now ready): B-{good}.", text)
        self.assertNotIn(f"B-{bad}", text)
        self.assertTrue(fault.called)
        self.assertEqual(self.item(gate)["state"], "done")

    def test_nit4_the_start_after_a_restore_guards_the_seed(self):
        """A-205 nit 4: main calls backlog_restored inside `if restored:` and inside a try, so a damaged table never
        stops the start; and the call itself with no table raises only into that try."""
        import ast
        from test_connected_apps import hub_source
        main = next(f for f in ast.parse(hub_source()).body if isinstance(f, ast.FunctionDef) and f.name == "main")
        restored = [n for n in ast.walk(main) if isinstance(n, ast.If) and isinstance(n.test, ast.Name)
                    and n.test.id == "restored"]
        guarded = [c for n in restored for t in ast.walk(n) if isinstance(t, ast.Try) for b in t.body
                   for c in ast.walk(b) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "backlog_restored"]
        self.assertEqual(len(guarded), 1)
        hub.q("DROP TABLE backlog_items")
        with self.assertRaises(Exception):
            hub.backlog_restored()

    def test_nit5_a_faulted_item_gives_its_fault_key_alone(self):
        b = self.new("wes", "Example half", due_at=hub.now() - 60)
        self.link(b, "blocked_by", "task", "T-999999")       # blocker_gone, read before the bad link
        self.link(b, "blocked_by", "task", "T-x")
        with patch.object(hub, "print_fault"):
            text = self.sweep_text(hub.now())
        self.assertIn(f"B-{b} sweep_fault:BacklogFault", text)
        self.assertNotIn("blocker_gone", text)
        self.assertNotIn("overdue", text)


    # ---- the owner's read (GET /ui/backlog)

    def snapshot(self):
        return [tuple(r) for table in ("backlog_items", "backlog_links", "backlog_notices", "backlog_events", "kv")
                for r in hub.q(f"SELECT * FROM {table} ORDER BY rowid")]

    def test_ui1_the_owner_reads_every_board_live_and_writes_nothing(self):
        """GET /ui/backlog: every board, newest first, open items by default, each with its live conditions, blocked
        or ready, and its links as refs. Bug: the route is missing, hides a board, or writes a row."""
        gate = self.new("wes", "Example gate", state="parked")
        child = self.new("wes", "Example child", add_links=[{"relation": "blocked_by", "kind": "item",
                                                             "ref": f"B-{gate}"}])
        late = self.new("kai", "Example late", due_at=hub.now() - 60)
        done = self.new("kai", "Example finished")
        self.save("kai", id=f"B-{done}", state="done")
        before = self.snapshot()
        code, data = self.request("/ui/backlog?db=test-generation")
        self.assertEqual(code, 200, data)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual([i["id"] for i in data["items"]], [f"B-{late}", f"B-{child}", f"B-{gate}"])
        self.assertEqual((data["state"], data["agent"], data["next"]), ("open", None, None))
        self.assertEqual(data["counts"], {"queued": 2, "active": 0, "parked": 1, "done": 1, "dropped": 0,
                                          "do_not_build": 0})
        got = {i["id"]: i for i in data["items"]}
        self.assertEqual((got[f"B-{child}"]["blocked"], got[f"B-{child}"]["ready"]), (True, False))
        self.assertEqual(got[f"B-{child}"]["links"], [{"relation": "blocked_by", "kind": "item", "ref": f"B-{gate}",
                                                       "label": ""}])
        self.assertEqual((got[f"B-{late}"]["ready"], got[f"B-{late}"]["conditions"]), (True, ["overdue"]))
        self.assertIsNone(got[f"B-{late}"]["fault"])
        code, data = self.request("/ui/backlog?db=test-generation&agent=kai&state=done")
        self.assertEqual(([i["id"] for i in data["items"]], data["counts"]["queued"]), ([f"B-{done}"], 1))
        code, data = self.request("/ui/backlog?db=test-generation&limit=2")
        self.assertEqual(([i["id"] for i in data["items"]], data["next"]), ([f"B-{late}", f"B-{child}"], child))
        code, data = self.request(f"/ui/backlog?db=test-generation&before={data['next']}")
        self.assertEqual([i["id"] for i in data["items"]], [f"B-{gate}"])
        self.assertEqual(self.request("/ui/backlog?db=old")[0], 409)
        self.assertEqual(self.request("/ui/backlog")[0], 409)
        self.assertEqual(self.request("/ui/backlog?db=test-generation&agent=nobody")[0], 404)
        self.assertEqual(self.request("/ui/backlog?db=test-generation&state=blocked")[0], 400)
        self.assertEqual(self.request("/ui/backlog?db=test-generation&limit=0")[0], 400)
        self.assertEqual(self.request("/ui/backlog?db=test-generation&limit=abc")[0], 400)
        self.assertEqual(self.snapshot(), before)

    def test_ui2_a_faulted_item_keeps_its_columns_and_names_its_fault(self):
        """A stored ref of no form: the read still answers, the item keeps its columns and links, and fault names the
        exception (spec 4.2). Bug: one bad row breaks the owner's read."""
        good = self.new("wes", "Example good", due_at=hub.now() - 60)
        bad = self.new("wes", "Example broken")
        hub.q("INSERT INTO backlog_links(item_id,relation,target_kind,target_ref,created,created_by) "
              "VALUES(?,?,?,?,?,?)", (bad, "blocked_by", "task", "T-x", hub.now(), "wes"))
        with patch.object(hub, "print_fault") as fault:
            code, data = self.request("/ui/backlog?db=test-generation")
        self.assertEqual(code, 200, data)
        self.assertTrue(fault.called)
        got = {i["id"]: i for i in data["items"]}
        self.assertEqual((got[f"B-{bad}"]["fault"], got[f"B-{bad}"]["conditions"], got[f"B-{bad}"]["title"]),
                         ("BacklogFault", [], "Example broken"))
        self.assertEqual(got[f"B-{bad}"]["links"][0]["ref"], "T-x")
        self.assertEqual((got[f"B-{good}"]["fault"], got[f"B-{good}"]["conditions"]), (None, ["overdue"]))

    def test_ui3_the_route_is_typed_and_draws_nothing_new(self):
        """The route is an owner route of its own with no feature name, so no app draws a new element, and owner_mcp
        says why it is no tool. Bug: an untyped route, or a ui_features name that an app would draw."""
        def text(*path):
            with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
                return f.read()
        routes = text("api", "owner_routes.py")         # read as text: no import of a module that keeps a HOME
        self.assertIn('    Route("GET", "/ui/backlog"),\n', routes)
        self.assertNotIn('"backlog"', routes)
        self.assertIn('\n    "/ui/backlog": ', text("owner_mcp.py"))
        with open(os.path.join(ROOT, "api", "changes", "backlog.md"), encoding="utf-8") as f:
            words = f.read()
        self.assertIn("Features: none\nRoutes: `GET /ui/backlog?db=<generation>`", words)


if __name__ == "__main__":
    unittest.main()
