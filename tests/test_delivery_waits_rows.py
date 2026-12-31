"""No row that the delivery poll's rule gives is missing from its read of the events that wait (hub/connect.py:
EVENT_WAITS, delivery_rows): each kind with each extra, a row that changes after it was written, a row under a hold, and
a database from before the index. The other side of each comparison is the read of before that index, word for word
(read_before). An in-process hub; no fleet, no network and no AI call."""
import json
import sqlite3
import unittest
import uuid
from unittest.mock import patch

import hub
import query_plans
from test_delivery_reads_what_waits import LATER, T0, WhatWaits

VALUES = ("null", "true", "false", "0", "1", "0.0", "0.5", '""', '"yes"', "[]", "{}", str(LATER))
# what a say can hold: nothing, each value of the keys that the read or the rule looks at, and other spellings of them
SAYS = (None, "", "{}", ' {"quiet" : true } ', '{"qu\\u0069et": true}', '{"Quiet": true}', '{"a": {"quiet": true}}',
        *(f'{{"quiet": {v}}}' for v in VALUES),
        *(f'{{"quiet": {q}, "wake_after": {v}}}' for q in ("true", "1", '"yes"', "false") for v in VALUES),
        *(f'{{"steer": {v}, "attempt": {n}}}' for v in ("true", "false") for n in (1, 2)))
BROKEN = ("{", "nope", "[1]", "5", '"x"', "null", "true", "{'quiet': true}", '{"quiet": true,}', '{"quiet": NaN}',
          "[" * 1100 + "]" * 1100, b"\xff\x00")         # no JSON, JSON that is no object, and no text at all
KINDS = ("task", "say", "chat", "conversation", "stop", "a_kind_of_tomorrow")
# The words of the poll's two indexes together, as a database has them today. Who changes one of them writes both new
# ones here, once the test below is green with the old ones.
PAIR = ("CREATE INDEX event_agent ON events(agent, id, kind, read_at, helper_ack)",
        "CREATE INDEX event_waits ON events(agent, id, kind, task, read_at) WHERE " + getattr(hub, "EVENT_WAITS", "1"))


def load_tests(_loader, _tests, _pattern):
    return unittest.TestSuite(EveryRow(n) for n in EveryRow.__dict__ if n.startswith("test_"))


def read_before(agent, worker):
    """delivery_rows as it was before the index of the events that wait."""
    with hub.state_moment():
        rows = hub.read_rows(f"SELECT events.*, {hub.DELIVERY_MATCH} AS delivery_match, {hub.DELIVERY_TAKEOVER} AS "
                             "delivery_takeover FROM events WHERE agent=? AND "
                             "((kind IN ('task','say') AND read_at IS NULL) OR (kind='chat' AND " + hub.CHAT_OPEN +
                             ") OR (kind='conversation' AND (read_at IS NULL OR helper_ack IS NULL)) OR "
                             "(kind NOT IN ('task','say','chat','conversation') AND helper_ack IS NULL)) ORDER BY id",
                             (agent,))
        answer = f"EXISTS (SELECT 1 FROM kv WHERE k='{hub.ANSWER_KEY}'||tasks.id)"
        held = "EXISTS (SELECT 1 FROM holds WHERE task=tasks.id AND state<>'released')"
        held = held if worker else f"({answer} AND {held})"
        tasks = hub.rows_in(f"SELECT tasks.*, {held} AS delivery_hold, {answer} AS delivery_answer FROM tasks WHERE id "
                            "IN ({})", (r["task"] for r in rows))
    return rows, {t["id"]: t for t in tasks}, {t["id"] for t in tasks if t["delivery_answer"]}


class EveryRow(WhatWaits):
    def both(self, agent):
        """The ids that one poll gives, which are those that it gives with the read of before."""
        given = self.given(agent)
        self.assertEqual(given, self.given(agent, delivery_rows=read_before))
        return [i for _, i in given]

    def chat(self, agent, extra, read=None, replied=None):
        """A chat event; replied: None for one of no request of the owner's, else whether its reply is there."""
        event = self.event(agent, "chat", None, extra, read)
        if replied is not None:
            request = str(uuid.uuid4())
            hub.q("INSERT INTO ui_requests(request_id,kind,text,event_id,created,client,recipient) "
                  "VALUES(?,'message','Words.',?,?,'mac-app',?)", (request, event, T0, agent))
            if replied:
                self.reply(agent, request)
        return event

    def reply(self, agent, request):
        hub.q("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) VALUES('Done.','Words',?,?,?)",
              (T0, agent, request))

    def talk(self, agent, person=1, state="open"):
        return hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) "
                       "VALUES(?,?,'account','chat',?,?,?)", (person, agent, state, T0, T0))

    def answer_task(self, state):
        """A task of the manager's that answers a person's question: its session is a window, as a worker's."""
        task = self.task("manager", state)
        hub.kv_set(hub.ANSWER_KEY + str(task), "1")
        return task

    def test_each_extra_of_each_kind_goes_out_as_by_the_read_before(self):
        """The bug: a start or a message whose extra SQL reads in another way than the rule, which never comes."""
        for agent in ("worker", "lead", "manager"):
            tasks = [self.task(agent, state) for state in ("submitted", "working", "input-required", "completed")]
            tasks += [None, LATER, self.task("worker" if agent == "lead" else "lead", "working")]
            if agent == "manager":
                tasks += [self.answer_task(state) for state in ("working", "completed")]
            want = set()                # a few that must come, by hand: two reads that give nothing are equal too
            for task in tasks:
                for extra in SAYS:
                    if extra != "" or agent != "manager":       # manager_flag_update reads each of these as JSON
                        for read in (None, T0):
                            event = self.event(agent, "say", task, extra, read)
                            if task == tasks[1] and read is None and extra in (
                                    None, "{}", '{"quiet": false}', '{"quiet": true, "wake_after": 0}',
                                    '{"quiet": true, "wake_after": 0.5}'):
                                want.add(event)
                for extra in (None, '{"attempt": 1}', '{"attempt": 2}', '{"attempt": 2, "quiet": true}'):
                    for ack in (None, T0):
                        event = self.event(agent, "task", task, extra, None, ack)
                        if task == tasks[1] and extra and "2" in extra:
                            want.add(event)
            for extra in SAYS:                                  # quiet says nothing of any other kind
                want.add(self.event(agent, "stop", tasks[1], extra))
                want.add(self.event(agent, "a_kind_of_tomorrow", None, extra, T0))
                self.event(agent, "stop", tasks[1], extra, None, T0)
            for state in ("open", "closed"):
                talk = self.talk(agent, 1 if state == "open" else 2, state)
                for read, ack in ((None, None), (None, T0), (T0, None), (T0, T0)):
                    event = self.event(agent, "conversation", None, {"conversation": talk, "quiet": True}, read, ack)
                    if state == "open" and read is None and ack is None:
                        want.add(event)
            for features in ((), ("conversation_reads",)):
                self.helper(agent, *features)
                with self.subTest(agent=agent, features=features):
                    self.assertLessEqual(want, set(self.both(agent)))

    def test_a_chat_flag_that_is_there_but_false_counts_as_the_rule_counts_it(self):
        """A flag of the hub's own that is there and false: an unread chat with it comes, one that was read with no
        reply comes too, and a false `stopped` or `stop` ends it, as the rule says for every value but null."""
        for agent in ("worker", "manager"):
            chats = {}
            for flag in (*hub.CHAT_FLAGS, *hub.CHAT_STOPPED):
                for value in VALUES:
                    for read in (None, T0):
                        for replied in (None, False, True):
                            chats[flag, value, read, replied] = self.chat(agent, f'{{"{flag}": {value}}}', read, replied)
            for one in hub.CHAT_FLAGS:                          # two of them in one chat
                for other in hub.CHAT_STOPPED:
                    for a in ("null", "false", "7"):
                        for b in ("null", "false", "7"):
                            chats[one, other, a, b] = self.chat(agent, f'{{"{one}": {a}, "{other}": {b}}}')
            given = set(self.both(agent))
            for flag in hub.CHAT_FLAGS:
                for value in ("false", "0", '""'):
                    self.assertIn(chats[flag, value, None, None], given)
                    self.assertIn(chats[flag, value, T0, False], given)
                    self.assertNotIn(chats[flag, value, T0, True], given)
            for flag in hub.CHAT_STOPPED:
                for value in ("false", "0", '""', "1"):
                    self.assertNotIn(chats[flag, value, None, None], given)
                self.assertIn(chats[flag, "null", None, None], given)

    def test_a_row_that_changes_after_it_was_written_comes_and_goes_with_each_change(self):
        """SQLite takes a row into a partial index, and out of it, at each write. The bug: a message that a later write
        opens again (its read taken back, its quiet taken away, its task taken up again) and that no round sees."""
        def step(says, comes, sql, *values):
            hub.q(sql, values)
            with self.subTest(agent=agent, says=says):
                self.assertEqual(event in self.both(agent), comes)

        row = "UPDATE events SET {}=? WHERE id=?".format
        for agent in ("worker", "manager"):
            self.helper(agent, "conversation_reads")
            task = self.task(agent, "working") if agent == "worker" else self.answer_task("working")
            state, attempt = (f"UPDATE tasks SET {column}=? WHERE id=?" for column in ("state", "attempt"))
            for kind, extra in (("say", {}), ("task", {"attempt": 2})):
                event = self.event(agent, kind, task, extra)
                step(kind + " read", False, row("read_at"), T0, event)
                step(kind + " not read after all", True, row("read_at"), None, event)
                step(kind + " of a task that ended", False, state, "completed", task)
                step(kind + " of a task that is taken up again", True, state, "submitted", task)
            step("a start of an attempt that is over", False, attempt, 3, task)
            step("a start of the attempt that runs", True, attempt, 2, task)
            event = self.event(agent, "say", task, {"steer": True, "attempt": 2})
            step("a steer of an attempt that is over", False, attempt, 3, task)
            step("a steer of the attempt that runs", True, attempt, 2, task)
            step("quiet", False, row("extra"), '{"quiet": true}', event)
            step("quiet goes", True, "UPDATE events SET extra=json_remove(extra,'$.quiet') WHERE id=?", event)
            step("quiet up to a time", False, row("extra"), json.dumps({"quiet": True, "wake_after": LATER}), event)
            step("its time came", True, row("extra"), '{"quiet": true, "wake_after": 0.5}', event)
            step("filed under a task that ended", False, row("task"), self.task(agent, "completed")
                 if agent == "worker" else self.answer_task("completed"), event)
            step("filed under the open one again", True, row("task"), task, event)

            event = self.chat(agent, {"generation": "test-generation"}, None, False)
            request = hub.q1("SELECT request_id FROM ui_requests WHERE event_id=?", (event,))["request_id"]
            step("the owner's message is read", True, row("read_at"), T0, event)
            self.reply(agent, request)
            step("its reply came", False, "SELECT 1")
            step("its reply is gone", True, "DELETE FROM owner_reports WHERE in_reply_to=?", request)
            step("stopped", False, row("extra"), '{"stopped": 7}', event)
            step("stopped goes", True, row("extra"), "{}", event)
            event = self.chat(agent, {"agent_message": 7})
            step("an agent's message is read", False, row("read_at"), T0, event)
            step("an agent's message is not read after all", True, row("read_at"), None, event)

            talk = self.talk(agent)
            event = self.event(agent, "conversation", None, {"conversation": talk})
            step("a person's message is taken", True, row("helper_ack"), T0, event)
            step("a person's message is read", False, row("read_at"), T0, event)
            step("a person's message is taken back", False, row("helper_ack"), None, event)
            self.helper(agent)
            step("its helper is an older one now", True, "SELECT 1")
            step("which took it", False, row("helper_ack"), T0, event)
            step("it is not read after all, for the older one", False, row("read_at"), None, event)
            self.helper(agent, "conversation_reads")
            step("its helper waits for the read again", True, "SELECT 1")
            step("its conversation is closed", False, "UPDATE conversations SET state='closed' WHERE id=?", talk)
            step("its conversation is open again", True, "UPDATE conversations SET state='open' WHERE id=?", talk)

            event = self.event(agent, "stop", task, {})
            step("a stop is taken", False, row("helper_ack"), T0, event)
            step("a stop is not taken after all", True, row("helper_ack"), None, event)

    def test_a_row_under_a_hold_stays_in_the_read_and_comes_at_its_end(self):
        """Each hold of the poll keeps an event in the hub that its read gives at each round. The bug: a read that takes
        a held event for one that is over, so that the end of the hold brings nothing."""
        said = {}
        for agent in ("worker", "manager"):
            self.helper(agent, "conversation_reads")
            task = self.task(agent, "working") if agent == "worker" else self.answer_task("working")
            said[agent] = {"task": self.event(agent, "task", task, {"attempt": 2}),
                           "say": self.event(agent, "say", task, {}),
                           "timed": self.event(agent, "say", task, {"quiet": True, "wake_after": 5}),
                           "chat": self.chat(agent, {"generation": "test-generation"}, None, False),
                           "conversation": self.event(agent, "conversation", None, {"conversation": self.talk(agent)})}
            limit = ("INSERT INTO agent_limits(agent,since,until,reset_known,route,account) VALUES(?,?,?,0,?,'a')",
                     (agent, T0, LATER, "primary"), "UPDATE agent_limits SET ended=1 WHERE agent=?", (agent,))
            pause = ("INSERT INTO holds(task,kind,by,state,created,attempt) VALUES(?,'pause','owner','active',?,2)",
                     (task, T0), "UPDATE holds SET state='released' WHERE task=?", (task,))
            window = {"task", "say", "timed"}
            for hold, start, held in (
                    ("the usage limit", limit, {*window, "chat", "conversation"}),
                    ("a task that the owner paused", pause, window),
                    ("the new settings", {"settings_pending": True, "runtime_pending": True},
                     {"task", "chat", "conversation"}),
                    ("a release", {"release_holds_sessions": True}, {*window, "conversation"}),
                    ("a licence of no users", {"licence_held_signals": {said[agent]["conversation"]}},
                     {"conversation"}),
                    ("the manager's runtime switch", {"manager_held": True}, window),
                    ("an OS user that two agents share", {"os_user_held": True},
                     {name for name in said[agent] if name.replace("timed", "say") in hub.OS_USER_HELD_EVENTS})):
                with self.subTest(agent=agent, hold=hold):
                    self.assertEqual(set(self.both(agent)), set(said[agent].values()))
                    if isinstance(start, tuple):
                        hub.q(*start[:2])
                        given, read = self.both(agent), hub.delivery_rows(agent, agent == "worker")[0]
                        hub.q(*start[2:])
                    else:
                        with patch.multiple(hub, **{name: lambda *_, says=says: says for name, says in start.items()}):
                            given, read = self.both(agent), hub.delivery_rows(agent, agent == "worker")[0]
                    self.assertEqual({name for name, event in said[agent].items() if event not in given}, held)
                    self.assertEqual({r["id"] for r in read}, set(said[agent].values()))        # held, and in the read
                    self.assertEqual(set(self.both(agent)), set(said[agent].values()))          # and out at its end

    def test_no_write_of_an_event_fails_for_the_words_of_its_extra(self):
        """The index reads `extra` at each write of a say or a chat. The bug: SQLite refuses the insert, the change or
        the read mark of a row whose extra it cannot parse, and the message is lost."""
        def outcome(read):
            """The ids of the worker's read, or what it raises: a round fails for some of these texts, as before."""
            try:
                return [r["id"] for r in read("worker", True)[0]]
            except sqlite3.OperationalError as e:
                return str(e)

        task = self.task("worker", "working")
        for kind in KINDS:
            for extra in BROKEN:
                with self.subTest(kind=kind, extra=str(extra)[:20]):
                    event = self.event("worker", kind, task, extra)                             # written
                    for column, value in (("read_at", T0), ("read_at", None), ("helper_ack", T0), ("helper_ack", None),
                                          ("extra", "{}"), ("extra", extra), ("text", "Other words.")):
                        hub.q(f"UPDATE events SET {column}=? WHERE id=?", (value, event))       # and changed
                    self.assertEqual(hub.q1("SELECT extra FROM events WHERE id=?", (event,))["extra"], extra)
                    self.assertEqual(outcome(hub.delivery_rows), outcome(read_before))
                    hub.q("DELETE FROM events WHERE id=?", (event,))

    def test_a_key_that_stands_twice_is_read_by_its_first_value(self):
        """Known and chosen, no fault: of a key that stands twice in one extra SQLite reads the first value and Python
        the last. So with a doubled quiet or a doubled wake_after the read of before gives the row to the rule, which
        lets it out, and this read leaves it out. No writer of events.extra makes such a text: each one goes through
        json.dumps or SQLite's own json functions. If a writer ever puts JSON together by hand, or keeps a text of a
        request, SAY_WAITS must first let such a row through."""
        task = self.task("worker", "working")
        doubled = [self.event("worker", "say", task, extra) for extra in (
            '{"quiet": true, "quiet": false}', '{"quiet": true, "wake_after": null, "wake_after": 5}')]
        plain = [self.event("worker", "say", task, extra) for extra in (
            '{"quiet": false}', '{"quiet": true, "wake_after": 5}')]
        self.assertEqual([i for _, i in self.given("worker", delivery_rows=read_before)], doubled + plain)
        self.assertEqual([i for _, i in self.given("worker")], plain)

    def plan(self, agent):
        """How SQLite reads the events of one round of this agent."""
        kept = query_plans.Kept(hub.DB)
        with patch.object(hub, "DB", kept):
            hub.delivery_rows(agent, agent != "manager")
        sql, args = next((sql, args) for sql, args in kept.ran if "FROM events WHERE agent=" in sql)
        return " | ".join(query_plans.plan_lines(hub.DB, sql, args))

    def indexes(self):
        return {r["name"]: r["sql"] for r in hub.q("SELECT name, sql FROM sqlite_master WHERE type='index' AND name IN "
                                                   "('event_agent','event_waits')")}

    def test_a_database_from_before_the_index_takes_it_at_its_first_start(self):
        """With rows of every kind in it: the index is made, a round goes through it and gives what it gave before, and
        the code of before reads the same database as it did."""
        hub.q("DROP INDEX event_waits")
        for agent in ("worker", "lead", "manager"):
            self.fill(agent)
            self.helper(agent, "conversation_reads")
        for extra in BROKEN:                    # an old row can hold anything: it must not refuse the index
            self.event("nobody", "say", None, extra)
            self.event("nobody", "chat", None, extra)
        before = {agent: self.given(agent, delivery_rows=read_before) for agent in ("worker", "lead", "manager")}
        self.assertEqual(hub.build_schema(), [])
        self.assertEqual(set(self.indexes()), {"event_agent", "event_waits"})
        for agent, given in before.items():
            with self.subTest(agent=agent):
                self.assertTrue(given)
                self.assertIn("USING INDEX event_waits (agent=?)", self.plan(agent))
                self.assertEqual(self.given(agent), given)
                self.assertEqual(self.given(agent, delivery_rows=read_before), given)       # the way back
        self.assertEqual(hub.build_schema(), [])                                            # and a second start

    def test_who_changes_the_index_of_all_events_changes_that_of_the_events_that_wait(self):
        """Of two indexes that cost a read the same, SQLite takes the one that was made last, and a start makes an index
        again when its words changed. The bug: a change of the words of event_agent alone moves the poll of each
        database that is there back to it, and through the agent's whole history, with no other test red."""
        for name, sql in zip(("event_agent", "event_waits"), PAIR):     # a database of before the change
            hub.q(f"DROP INDEX {name}")
            hub.q(sql)
        self.task("worker", "working")
        self.assertIn("USING INDEX event_waits (agent=?)", self.plan("worker"))
        self.assertEqual(hub.build_schema(), [])                        # its first start with the code of now
        self.assertIn("USING INDEX event_waits (agent=?)", self.plan("worker"),
                      "the words of event_agent changed alone: change those of event_waits too (hub/schema.py), "
                      "then write both new ones in PAIR")


if __name__ == "__main__":
    unittest.main()
