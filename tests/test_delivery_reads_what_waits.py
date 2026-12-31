"""A round of a helper's delivery reads the events that wait and no others (hub/connect.py: EVENT_WAITS, delivery_rows).
The round runs again at each change of the fleet's state, so a row that can never go out again costs each round of its
agent for as long as the fleet lives. An in-process hub; no fleet, no network and no AI call."""
import contextlib
import json
import unittest
import uuid
from unittest.mock import patch

import hub
import query_plans
from test_ui_api import OwnerAPI

T0 = 1_000_000.0            # the time of every event here, long ago
LATER = 10 ** 12            # a wake_after that has not come
# With these words in place of the read's own, the read gives every event that its own row does not end, and the poll's
# rule (Handler.events) alone decides which of them go out.
RULE_ALONE = {
    "EVENT_WAITS": "(kind IN ('task','say') AND read_at IS NULL) OR kind IN ('chat','conversation') OR "
                   "(kind NOT IN ('task','say','chat','conversation') AND helper_ack IS NULL)",
    "CHAT_OPEN": "1", "CONVERSATION_WAITS": "? IS NOT NULL", "TASK_WAITS": "1"}      # the ? takes the agent's name
# what a message can hold beside its words, as far as the read or the rule looks at it
SAYS = (None, "", {}, {"standing": 3}, {"quiet": False}, {"quiet": 1}, {"quiet": True},
        {"quiet": True, "wake_after": None},
        {"quiet": True, "wake_after": 0}, {"quiet": True, "wake_after": 0.5}, {"quiet": True, "wake_after": LATER},
        {"steer": True, "attempt": 1}, {"steer": True, "attempt": 2})


def load_tests(_loader, _tests, _pattern):
    return unittest.TestSuite(WhatWaits(n) for n in WhatWaits.__dict__ if n.startswith("test_"))


class WhatWaits(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM["addresses"].update({"worker-host": "127.0.0.3", "lead-host": "127.0.0.4"})
        for name in ("worker", "lead"):
            hub.TEAM["agents"][name] = dict(role=name, runtime="claude", machine=name + "-host")
        self.server.machines = True             # each request comes from the machine that its route names

    def event(self, agent, kind, task=None, extra=None, read=None, ack=None):
        extra = json.dumps(extra) if isinstance(extra, dict) else extra
        return hub.ins("INSERT INTO events(agent,kind,task,text,created,extra,read_at,helper_ack) "
                       "VALUES(?,?,?,?,?,?,?,?)", (agent, kind, task, "Words.", T0, extra, read, ack))

    def task(self, agent, state):
        return hub.ins("INSERT INTO tasks(title,owner,requester,state,created,started,attempt) "
                       "VALUES('Work',?,'manager',?,?,?,2)", (agent, state, T0, T0))

    def fill(self, agent):
        """One event of this agent in each state that its read or the poll's rule tells apart."""
        peers = self.task("worker" if agent == "lead" else "lead", "working")    # news of it can be filed under it
        tasks = [self.task(agent, state) for state in ("submitted", "working", "input-required", *hub.TERMINAL)]
        for task in (peers, *tasks, None, LATER):       # and of no task, and of one that is gone
            for read in (None, T0, 0):
                for extra in SAYS:
                    if extra != "" or agent != "manager":    # manager_flag_update reads each of the manager's as JSON
                        self.event(agent, "say", task, extra, read)
                for attempt in (1, 2):                  # the task runs its second attempt
                    for ack in (None, T0):
                        self.event(agent, "task", task, {"attempt": attempt}, read, ack)
        for read in (None, T0):
            for flag in (*hub.CHAT_FLAGS, *hub.CHAT_STOPPED):
                self.event(agent, "chat", None, {flag: 7}, read)
            for answered in (False, True):              # a message of the owner's, which waits for its reply
                request = str(uuid.uuid4())
                hub.q("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                      "VALUES(?,'message','Words.',?,?,'mac-app',?)",
                      (request, self.event(agent, "chat", None, {"generation": "test-generation"}, read), T0, agent))
                if answered:
                    hub.q("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) "
                          "VALUES('Done.','Words',?,?,?)", (T0, agent, request))
        for person, state in ((1, "open"), (2, "closed")):
            talk = hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) "
                           "VALUES(?,?,'account','chat',?,?,?)", (person, agent, state, T0, T0))
            for read in (None, T0):
                for ack in (None, T0):
                    self.event(agent, "conversation", None, {"conversation": talk}, read, ack)
        for ack in (None, T0):
            self.event(agent, "stop", tasks[-1], {}, None, ack)
            self.event(agent, "a_kind_of_tomorrow", None, {}, None, ack)

    def helper(self, agent, *features):
        hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES(?,?,?)",
              (agent, json.dumps({"features": features}), hub.now()))

    def given(self, agent, **words):
        """The (kind, id) of each event that one poll of this agent's helper gets, with these words in its read."""
        hub.q("UPDATE events SET handed=NULL, signalled=NULL")          # what an earlier poll of the test marked
        windows = ",".join(hub.tref(t["id"]) for t in hub.q("SELECT id FROM tasks WHERE owner=?", (agent,)))
        with patch.multiple(hub, **words) if words else contextlib.nullcontext():
            status, body = self.request(f"/events/{agent}?delivery=1&wait=0&alive=owner-chat,{windows}",
                                        source=hub.address_of(agent))
        self.assertEqual(status, 200, body)
        return [(e["kind"], e["id"]) for e in body["events"]]

    def test_the_read_leaves_out_no_event_that_the_polls_own_rule_gives(self):
        """For a worker, a lead and the manager, with a helper of today and with one from before conversation_reads. The
        bug: a message that never reaches its agent, because the read takes it for one that is over."""
        for agent in ("worker", "lead", "manager"):
            self.fill(agent)
            for features in ((), ("conversation_reads",)):
                self.helper(agent, *features)
                with self.subTest(agent=agent, features=features):
                    given = self.given(agent)
                    self.assertEqual(given, self.given(agent, **RULE_ALONE))
                    self.assertEqual({kind for kind, _ in given},
                                     {"task", "say", "chat", "conversation", "stop", "a_kind_of_tomorrow"})

    def test_the_read_gives_no_row_that_is_over(self):
        """The rows of the read that do not go out are few, and each waits for a reason that only the rule knows. The
        bug: each round read every unread message and start of the agent's ended tasks with its whole text."""
        self.fill("worker")
        self.helper("worker", "conversation_reads")
        given = {i for _, i in self.given("worker")}
        kept = [(r["kind"], r["extra"], hub.q1("SELECT state FROM tasks WHERE id=?", (r["task"],)))
                for r in hub.delivery_rows("worker", True)[0] if r["id"] not in given]
        self.assertEqual({state["state"] for kind, _, state in kept if kind in ("task", "say")},
                         {"submitted", "working", "input-required"})
        self.assertEqual({(kind, extra) for kind, extra, _ in kept if kind != "conversation"},
                         {("say", json.dumps(extra)) for extra in (
                             {"quiet": 1}, {"quiet": True, "wake_after": LATER}, {"steer": True, "attempt": 1})} |
                         {("task", '{"attempt": 1}')})
        self.assertEqual([kind for kind, _, _ in kept].count("conversation"), 2)        # unread, of the closed one

    def test_a_longer_history_costs_a_round_nothing(self):
        """The read goes through the index of the events that wait, with no sort, for each role: 1,500 events more that
        are over, and 300 tasks more that ended, cost it no step more. Through event_agent it went through every event
        that the agent ever got, and by the state of the tasks alone through every task that the fleet ever had."""
        def read(agent):
            """The steps of SQLite's machine that one read of this agent's rows takes, and its rows."""
            steps = [0]
            hub.DB.set_progress_handler(lambda: steps.__setitem__(0, steps[0] + 1), 1)
            try:
                return [r["id"] for r in hub.delivery_rows(agent, agent != "manager")[0]], steps[0]
            finally:
                hub.DB.set_progress_handler(None, 1)

        for agent in ("worker", "manager"):
            with self.subTest(agent=agent):
                self.fill(agent)
                kept = query_plans.Kept(hub.DB)
                with patch.object(hub, "DB", kept):
                    hub.delivery_rows(agent, agent != "manager")
                sql, args = next((sql, args) for sql, args in kept.ran if "FROM events WHERE agent=" in sql)
                plan = " | ".join(query_plans.plan_lines(hub.DB, sql, args))
                self.assertIn("SEARCH events USING INDEX event_waits (agent=?)", plan)
                self.assertNotIn("TEMP B-TREE FOR ORDER BY", plan)
                self.assertNotIn("SCAN tasks", plan)
                rows, few = read(agent)
                task = hub.q1("SELECT id FROM tasks WHERE owner=? AND state='working'", (agent,))["id"]
                with hub.transaction():
                    for _ in range(300):
                        self.event(agent, "say", task, {}, T0)                      # it was read
                        self.event(agent, "say", task, {"quiet": True})             # it comes with the next read
                        self.event(agent, "task", task, {"attempt": 2}, T0, T0)
                        self.event(agent, "stop", task, {}, None, T0)               # its helper took it
                        self.event(agent, "chat", None, {"task_result": 7}, T0)
                        self.task(agent, "completed")
                again, many = read(agent)
                self.assertEqual(again, rows)
                self.assertLess(many - few, 50)

    def test_a_message_whose_extra_is_no_json_is_written_all_the_same(self):
        """The index reads `extra` at each write of a message. The bug: SQLite refuses the write of a message whose
        extra it cannot parse, and the message is lost."""
        for kind in ("say", "chat"):
            self.assertTrue(self.event("worker", kind, None, "{"))


if __name__ == "__main__":
    unittest.main()
