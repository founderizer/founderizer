"""People apart (b5-privacy.md, the owner's yes of 25 November 2026, D145), piece 1: the label of each session
(session_person, R1), the label of a task's rows from its birth (task_labels), the switch people.apart (off by
default), the tools that a person's session loses and the typed request for standing work (R3), the hub's mark on
what goes up the line (R6), and the probes P10, P13, P14 and P21 to P23 of the design; piece 2's memory by label (P9);
and piece 6's sweep at the switch of what people's sessions saved before it (Switch). SessionPerson, BirthLabel and
P22 have a test's own hub database (test_ui_api's OwnerAPI) with rows as the hub's own writers leave them; the other
classes have test_contacts_v2's hub, where people write through the bridge. No helper, no runtime, no model and no
live hub.

Run: python3 ship.py --test test_people_apart
"""
import contextlib
import hashlib
import json
import re
import sqlite3
import threading
import time
import unittest
import uuid
from unittest.mock import patch

import fleet
import hub
import lifecycle
import test_contacts_v2
from leftovers import scratch_home
from test_release_turns import helper_reports
from test_secrets import key_cards, rand, stored_places
from test_ui_api import OwnerAPI

CHAT = ("test-generation", "owner-chat", "1")       # the owner chat of the test generation (chat_fence)
ANA_WA = "34600123123@s.whatsapp.net"           # Ana, a peer of studio (the classes of test_contacts_v2's hub)
LUIS_WA = "34600456456@s.whatsapp.net"          # Luis, a peer of studio


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: the fixture that it borrows from test_ui_api.py carries its own."""
    suite = unittest.TestSuite()
    for cls in (SessionPerson, LockedForm, BirthLabel, Feedback, P22, R3, R6, P10, P13, P14, P21, ApartDirectory, P23,
                Locked, Step, P9, Keys, HistoryApart, CancelNews, Switch, ShellOffQuestion):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class Base(OwnerAPI):
    """Nova and Leo, two workers, and the people Ana (a peer), Luis (a peer) and Bea (a customer), each with Nova on
    their list."""

    def setUp(self):
        super().setUp()
        hub.TEAM["addresses"].update({"nova-host": "127.0.0.3", "leo-host": "127.0.0.4"})
        hub.TEAM["agents"]["nova"] = {"role": "worker", "runtime": "claude", "machine": "nova-host", "can": ["shell"]}
        hub.TEAM["agents"]["leo"] = {"role": "worker", "runtime": "claude", "machine": "leo-host", "can": ["shell"]}
        self.ana, self.luis, self.bea = (self.person(n, r) for n, r in (("Ana", "peer"), ("Luis", "peer"),
                                                                         ("Bea", "customer")))

    def apart(self, on):
        hub.TEAM.setdefault("settings", {})["people.apart"] = on

    # ---- rows, as the hub's own writers leave them
    def person(self, name, role, agents=("nova",)):
        pid = hub.ins("INSERT INTO people(name,role,added) VALUES(?,?,?)", (name, role, hub.now()))
        for agent in agents:
            hub.q("INSERT INTO person_agents(person,agent,added) VALUES(?,?,?)", (pid, agent, hub.now()))
        return pid

    def conversation(self, person, agent="nova"):
        return hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) "
                       "VALUES(?,?,'whatsapp-nova',?,'open',?,?)", (person, agent, f"chat-{person}", hub.now(),
                                                                    hub.now()))

    def task(self, owner="nova", details="", parent=None, follows=None, conversation=None, scope_person=None):
        """A task as a release before task_labels left it: no label written."""
        return hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt,parent,"
                       "follows,source_conversation,scope_person) VALUES('A task',?,'done','none',?,'manager',"
                       "'working',?,1,?,?,?,?)", (details, owner, hub.now(), parent, follows, conversation,
                                                  scope_person))

    def born(self, owner="nova", details="", parent=None, follows=None, conversation=None):
        """A task that admit_task writes now, as create_task, open_work and ask_team make one."""
        with hub.LOCK, hub.transaction():
            return hub.admit_task("manager", {"owner": owner, "title": "A task", "details": details,
                                              "done_when": "done", "needs": "none", "goal": None, "goal_id": None,
                                              "parent": parent, "follows": follows, "case_id": None,
                                              "source_conversation": conversation})

    def owner_task(self, agent="nova", headers=None):
        """A task that the agent's owner chat opened, through the real start_task: the owner's message, its read in
        the chat, and the call. headers: the message's own, to send it with another hand than the Mac app's."""
        code, sent = self.request("/ui/messages", self.command(recipient=agent, text="Count the invoices of May."),
                                  headers)
        self.assertEqual(code, 200, sent)
        text, refused = hub.call_tool(agent, "read_messages", {}, CHAT)
        self.assertFalse(refused, text)
        text, refused = hub.call_tool(agent, "start_task", {"in_reply_to": sent["request_id"],
                                                            "title": "Count the May invoices",
                                                            "done_when": "The owner has the count."}, CHAT)
        self.assertFalse(refused, text)
        return hub.task_of_message(agent, sent["request_id"])

    def context(self, tid):
        return ("test-generation", hub.tref(tid), "1")

    def of_task(self, tid, agent="nova"):
        return hub.session_person(agent, self.context(tid))

    def of_window(self, cid, agent="nova"):
        return hub.session_person(agent, ("test-generation", "conversation", str(cid)))

    def column(self, tid):
        """(label, closed) of the task's row in task_labels, or (None, None) when it has none."""
        r = hub.q1("SELECT label, closed FROM task_labels WHERE task=?", (tid,))
        return (r["label"], r["closed"]) if r else (None, None)


class SessionPerson(Base):
    """R1: session_person gives each session one label, "owner", a person's id or None, and task_person gives it for a
    task; person_reads and task_label_sql say which rows a person's session may read."""

    def test_the_owner_chat_the_task_that_it_opened_and_its_part_are_the_owners(self):
        """The owner chat, the task that start_task opened from the owner's message, and a part of that task are
        "owner", for the session and for the rows. The bug: the label reads the task's own row only, so a part of the
        owner's task reads as the agent's own work, and a later rule gives it no owner's privacy."""
        self.assertEqual(hub.session_person("nova", CHAT), "owner")
        tid = self.owner_task()
        self.assertIsNotNone(tid)
        part, old_part = self.born(owner="leo", parent=tid), self.task(owner="leo", parent=tid)
        self.assertEqual((self.of_task(tid), self.of_task(part, "leo"), hub.task_person(part, reads=True),
                          hub.task_person(old_part, reads=True)), ("owner", "owner", "owner", "owner"))
        self.assertEqual((self.column(tid)[0], self.column(part)[0]), (hub.LABEL_OWNER, hub.LABEL_OWNER))
        # An AI session's message in the owner chat opens a task whose details say so (chat_task_opening), and it is
        # the owner's chat too: "owner" from its birth, and by its own marks for a row with no label written (a task
        # of before task_labels). The bug: the walk reads only as many characters as the owner's own opening has, so a
        # longer opening is cut, and such a task reads as the agent's own work.
        tool = self.owner_task(headers={"Content-Type": "application/json", "X-Fleet-Client": "founderizer-mcp/1/t"})
        self.assertTrue(hub.q1("SELECT details FROM tasks WHERE id=?", (tool,))["details"].startswith(
            hub.HISTORY_TOOL_TASK + "nova's chat: "))
        self.assertEqual((self.column(tool)[0], hub.task_person(tool, reads=True)), (hub.LABEL_OWNER, "owner"))
        hub.q("DELETE FROM task_labels WHERE task=?", (tool,))
        self.assertEqual((hub.task_person(tool, reads=True), self.of_task(tool)), ("owner", "owner"))

    def test_the_owners_words_in_a_tasks_details_make_no_task_the_owners(self):
        """A task whose details begin with the words that start_task writes, but that no start_task opened, is the
        agent's own work, and no route writes a new one: create_task, and admit_task under every route, refuse details
        that begin with any of start_task's openings, and write nothing. The bugs: the label reads those words alone,
        and any agent can write them into a task that it gives, which the app's Task page then shows as the owner's
        own ask (the readers of the "Tasks and board" area, 30 November 2026)."""
        old = self.task(details=hub.HISTORY_OWNER_TASK + "nova's chat: Count the invoices.")    # a task of before
        self.assertEqual(self.of_task(old), None)
        count = hub.q1("SELECT COUNT(*) n FROM tasks")["n"]
        for opening in hub.HISTORY_CHAT_TASKS:
            with self.subTest(opening=opening):
                words = opening + "nova's chat: Count the invoices."
                text, refused = hub.call_tool("manager", "create_task", {
                    "owner": "nova", "title": "Count the invoices", "done_when": "counted", "details": " " + words})
                self.assertEqual((text, refused), (hub.CHAT_OPENING_REFUSAL, True))
                with self.assertRaises(hub.ToolError) as caught:
                    self.born(details=words)
                self.assertEqual(str(caught.exception), hub.CHAT_OPENING_REFUSAL)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM tasks")["n"], count)
        # the same words later in the details are an agent's quote of them, and pass
        self.assertIsNotNone(self.born(details="The owner wrote: " + hub.HISTORY_OWNER_TASK))

    def test_a_conversation_window_its_task_and_a_part_are_the_persons(self):
        """A conversation window, the task that its conversation opened and a part of that task carry the person's id;
        a window whose conversation is another agent's carries NO_PERSON, which cuts as a person's and reads nothing.
        The bug: a part of a conversation's task reads as the agent's own work, which knows all, or a window that the
        hub cannot match gets the agent's own label (None) and every tool (fit reader, S4)."""
        cid = self.conversation(self.ana)
        opened = self.born(conversation=cid)
        part = self.born(owner="leo", parent=opened)
        self.assertEqual((self.of_window(cid), self.of_task(opened), self.of_task(part, "leo")),
                         (self.ana, self.ana, self.ana))
        self.assertEqual((self.column(opened), self.column(part)), ((self.ana, 0), (self.ana, 0)))
        self.assertEqual((hub.conversation_person(cid), hub.conversation_person(cid, "leo"),
                          self.of_window(cid, "leo"), self.of_window(cid + 99)),
                         (self.ana, None, hub.NO_PERSON, hub.NO_PERSON))
        self.assertEqual([hub.is_person(x) for x in (hub.NO_PERSON, hub.LABEL_OWNER, hub.LABEL_OWN)],
                         [True, False, False])       # a raw value of task_labels is no person (fit reader 2, S3)

    def test_a_task_of_a_narrowed_pair_is_the_persons(self):
        """A task that a narrowed pair's window opened carries the person of tasks.scope_person, as task_scope reads
        it. The bug: the label reads source_conversation only, and a narrowed pair's task is nobody's."""
        self.assertEqual(self.of_task(self.task(scope_person=self.luis)), self.luis)

    def test_the_agents_own_work_is_nobodys(self):
        """The agent's own task, a part of it, and a session with no context are None. The bug: a label for the
        agent's own work, which then loses its tools as a person's session does."""
        own = self.born()
        self.assertEqual((self.of_task(own), self.of_task(self.born(parent=own)), hub.session_person("manager")),
                         (None, None, None))

    def test_a_follow_up_is_the_persons_session_but_not_the_persons_to_read(self):
        """A task that follows Ana's conversation task, with no mark of its own, is Ana's for the cuts of its session
        (P22) and nobody's for reads: its row of task_labels is the agent's own work. Its own mark and that of a task above it
        come first: the owner's task that follows a person's task stays the owner's. The bug: Ana reads a follow-up
        that the manager or a lead wrote with what other people said (the security reader of R1, M1), or the
        follow-up, whose start carries her result, runs with all that the agent knows."""
        asked = self.born(conversation=self.conversation(self.ana))
        follow_up = self.born(owner="leo", follows=asked)
        self.assertEqual((self.of_task(follow_up, "leo"), self.of_task(self.born(follows=follow_up))),
                         (self.ana, self.ana))
        self.assertEqual((hub.task_person(follow_up, reads=True), self.column(follow_up)[0]), (None, hub.LABEL_OWN))
        owners = self.owner_task()
        hub.q("UPDATE tasks SET follows=? WHERE id=?", (asked, owners))
        part = self.born(parent=owners, follows=asked)
        self.assertEqual((self.of_task(owners), self.of_task(part)), ("owner", "owner"))

    def test_a_ring_of_links_ends_the_walk(self):
        """Two tasks that are each other's parent, and two that follow each other, give None at once. The bug: the
        walk follows the ring for ever, and each tool call of the session hangs."""
        one, two = self.task(), self.task()
        hub.q("UPDATE tasks SET parent=? WHERE id=?", (two, one))
        hub.q("UPDATE tasks SET parent=? WHERE id=?", (one, two))
        three, four = self.task(), self.task()
        hub.q("UPDATE tasks SET follows=? WHERE id=?", (four, three))
        hub.q("UPDATE tasks SET follows=? WHERE id=?", (three, four))
        found = []
        walk = threading.Thread(target=lambda: found.append((self.of_task(one), self.of_task(three))), daemon=True)
        walk.start()
        walk.join(10)       # a ring that the walk does not end fails here, and holds no test run
        self.assertFalse(walk.is_alive())
        self.assertEqual(found, [(None, None)])

    def test_a_database_from_before_the_columns_gives_no_label_and_another_error_is_raised(self):
        """On a database whose tasks have no scope_person and no source_conversation, a task's label is None, with no
        error; a database that is locked raises. The bug: the label's read raises there, and each tool call of a task
        session on such a database fails; or a locked database gives the widest label, the agent's own work (the
        security reader of R1, S1)."""
        tid = self.task(conversation=self.conversation(self.ana))
        with patch.object(hub, "read_row", side_effect=sqlite3.OperationalError("database is locked")):
            with self.assertRaises(sqlite3.OperationalError):
                hub.task_person(tid)
        hub.DB.execute("ALTER TABLE tasks RENAME COLUMN scope_person TO scope_person_later")
        hub.DB.execute("ALTER TABLE tasks RENAME COLUMN source_conversation TO source_conversation_later")
        self.assertIsNone(self.of_task(tid))

    def test_the_receipt_of_start_task_is_read_on_its_index(self):
        """The look-up of start_task's receipt, as the label's walk sends it, uses the index tool_commands_start_task.
        The bug: each read of a label scans all the receipts of the agent under the lock (the security reader of R1,
        S2)."""
        plan = hub.q("EXPLAIN QUERY PLAN " + hub.START_TASK_RECEIPT, ("nova", 7))
        self.assertIn("tool_commands_start_task", " ".join(r["detail"] for r in plan))

    def test_the_switch_is_off_until_it_is_exactly_true(self):
        """people.apart is off with no setting and for each value that is not true, and on for true. The bug: a
        fleet with no such key, or with a value written by hand, runs apart before its owner chose it."""
        self.assertFalse(hub.people_apart())
        for value, on in (("true", False), (1, False), (False, False), (True, True)):
            hub.TEAM["settings"] = {"people.apart": value}
            self.assertEqual(hub.people_apart(), on, json.dumps(value))
        self.assertNotIn("people.apart", hub.settings_view())       # no owner route shows it before piece 6


class LockedForm(Base):
    """B5 piece 4 (R7): locked_form_refusal, the gate that W1 calls at its offer, its press and each start of a run
    task (b5-w1-seam.md)."""

    def test_a_codex_agent_and_an_older_helper_have_no_locked_form(self):
        """A Codex agent reads its runtime's sentence and a Claude agent whose helper does not report locked_form the
        helper's sentence, in that order; with the feature the answer is None, also inside a transaction, and this
        release's helper reports it. The bug: a Codex agent or an older helper gets None, and a person's work starts
        in a form that its helper cannot hold (or never starts, when no helper reports the feature)."""
        hub.TEAM["agents"]["leo"]["runtime"] = "codex"
        helper_reports("leo", hub.LOCKED_FORM)
        self.assertEqual(hub.locked_form_refusal("leo"),
                         f"{hub.agent_display('leo')} runs on {hub.runtime_label('codex')}, which has no locked "
                         f"form for people's work.")
        helper_reports("nova", hub.CONVERSATION_TASKS)
        self.assertEqual(hub.locked_form_refusal("nova"), f"{hub.agent_display('nova')}'s helper is older than the "
                                                          f"locked form; it starts after its next update.")
        helper_reports("nova", hub.CONVERSATION_TASKS, hub.LOCKED_FORM)
        with hub.LOCK, hub.transaction():
            self.assertIsNone(hub.locked_form_refusal("nova"))
        self.assertIn(hub.LOCKED_FORM, lifecycle.FEATURES)


class BirthLabel(Base):
    """R1, for reads: the label and the closed mark that a task gets at its birth, and the rule of who reads it."""

    def setUp(self):
        super().setUp()
        hub.q("INSERT INTO roles(name,prompt,tools,daily,created,updated) VALUES('desk','A colleague at the desk.',0,"
              "NULL,?,?)", (hub.now(), hub.now()))
        self.eva = self.person("Eva", "desk")
        self.rows = {who: self.born(conversation=self.conversation(who))
                     for who in (self.ana, self.luis, self.bea, self.eva)}

    def reads(self, reader, tid):
        label, closed = self.column(tid)
        owner = hub.q1("SELECT owner FROM tasks WHERE id=?", (tid,))["owner"]
        return hub.person_reads(reader, hub.label_of(label), owner, closed)

    def said(self, person, text, who="person", agent="nova"):
        """A row of the person's conversation with the agent, as the hub's writers store one (its label comes with
        it: message_label_birth)."""
        cid = hub.q1("SELECT id FROM conversations WHERE person=? AND agent=?", (person, agent))["id"]
        return hub.ins("INSERT INTO conversation_messages(conversation,who,text,created) VALUES(?,?,?,?)",
                       (cid, who, text, hub.now()))

    def test_a_persons_session_reads_its_own_rows_and_those_born_in_a_closed_role(self):
        """Ana reads her own rows and those of Bea, a customer, and of Eva, a colleague in a role with its tools off;
        never Luis's, the owner's or the agent's own. Bea reads only her own. The bug: a colleague's rows reach another
        colleague, or a customer's session reads other customers."""
        self.assertEqual({who: self.reads(self.ana, tid) for who, tid in self.rows.items()},
                         {self.ana: True, self.luis: False, self.bea: True, self.eva: True})
        self.assertEqual([self.reads(self.bea, self.rows[who]) for who in (self.bea, self.eva)], [True, False])
        self.assertEqual([hub.person_reads(self.ana, row, "nova", 1) for row in ("owner", None, hub.NO_PERSON)],
                         [False, False, False])
        self.assertEqual([hub.person_reads(reader, self.ana, "nova", 1) for reader in ("owner", None, hub.NO_PERSON)],
                         [False, False, False])

    def test_a_row_keeps_the_mark_of_its_birth_when_a_role_changes(self):
        """Tom's row, born while his role (sales) had its tools on, stays his when the owner sets that role's tools
        off; a row of a person whose role the roles table does not hold has no mark and opens to nobody. The bug: the
        rule reads the role of now, so a change of role opens a colleague's private past (the security reader of R1,
        M2)."""
        hub.q("INSERT INTO roles(name,prompt,tools,daily,created,updated) VALUES('sales','A colleague in sales.',1,"
              "NULL,?,?)", (hub.now(), hub.now()))
        tom = self.person("Tom", "sales")
        toms = self.born(conversation=self.conversation(tom))
        hub.q("UPDATE roles SET tools=0 WHERE name='sales'")
        self.assertEqual((self.column(toms), self.reads(self.ana, toms)), ((tom, 0), False))
        kim = self.person("Kim", "auditor")            # a role of a later release
        theirs = self.born(conversation=self.conversation(kim))
        self.assertEqual((self.column(theirs), self.reads(self.ana, theirs)), ((kim, None), False))

    def test_a_closed_rows_reader_needs_that_agent_on_their_list(self):
        """Luis, who has Leo and not Nova on his list, reads none of Bea's rows with Nova; a colleague whom a list
        narrows reads only her own; a reader who left reads none. The bug: staff of one agent read the customers of
        every agent (the security reader of R1, S4), or a narrowed pair reads more than history_scope_sql gives it."""
        hub.q("DELETE FROM person_agents WHERE person=?", (self.luis,))
        hub.q("INSERT INTO person_agents(person,agent,added) VALUES(?,?,?)", (self.luis, "leo", hub.now()))
        self.assertFalse(self.reads(self.luis, self.rows[self.bea]))
        hub.q("INSERT INTO person_scopes(person,agent,grants,updated) VALUES(?,?,'{}',?)", (self.eva, "nova", hub.now()))
        hub.q("UPDATE people SET role='peer' WHERE id=?", (self.eva,))
        self.assertFalse(self.reads(self.eva, self.rows[self.bea]))         # a list narrows Eva: her own rows only
        hub.q("DELETE FROM people WHERE id=?", (self.ana,))
        self.assertFalse(self.reads(self.ana, self.rows[self.bea]))

    def test_the_sql_rule_reads_the_same_rows_as_person_reads(self):
        """task_label_sql gives, for each reader, the rows that person_reads gives (a customer's row of Leo's too, whose
        staff Ana is not), and no row whose label was never written. The bug: the history filters in SQL with another
        rule than the one that the tools read, and a person finds in a search what the rule keeps from them."""
        unwritten = self.task(conversation=self.conversation(self.ana, "leo"))
        leos = self.born(owner="leo", conversation=self.conversation(self.bea, "leo"))
        for reader in (self.ana, self.luis, self.bea, self.eva, hub.NO_PERSON, "owner"):
            cond, args = hub.task_label_sql("t", reader, "nova")
            found = {r["id"] for r in hub.q(f"SELECT id FROM tasks t WHERE {cond}", args)}
            wanted = {tid for tid in [*self.rows.values(), leos] if hub.is_person(reader) and self.reads(reader, tid)}
            self.assertEqual(found, wanted, reader)
            others = {r["id"] for r in hub.q(f"SELECT id FROM tasks t WHERE NOT ({cond})", args)}
            self.assertEqual((unwritten in found, unwritten in others), (False, True), reader)   # never NULL

    def test_each_writer_of_tasks_writes_a_label_row(self):
        """A task of start_task, of admit_task and of a person's message (conversation_task_rows, the reply task)
        each has its row of task_labels, and no task is without one. The bug: a writer of tasks that forgets the
        label, so that the person cannot read their own rows, and the row has no mark of its birth (fit reader 2,
        S2)."""
        cm = self.said(self.luis, "Can you add Lucia to the list?")
        conv = hub.q1("SELECT * FROM conversations WHERE person=? AND agent='nova'", (self.luis,))
        luis = hub.q1("SELECT * FROM people WHERE id=?", (self.luis,))
        with hub.LOCK, hub.transaction():
            reply_task = hub.conversation_task_rows(conv, luis, cm, hub.now())
        owners, own = self.owner_task(), self.born()
        self.assertEqual([self.column(t) for t in (reply_task, owners, own)],
                         [(self.luis, 0), (hub.LABEL_OWNER, None), (hub.LABEL_OWN, None)])
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM tasks t WHERE NOT EXISTS (SELECT 1 FROM task_labels l WHERE "
                                "l.task=t.id)")["n"], 0)

    def test_each_row_of_a_conversation_keeps_the_mark_of_its_birth(self):
        """Each row of a conversation, the person's and the agent's, gets the conversation's person and agent and the
        mark of the person's role when it was written: Bea's rows stay closed when the customer role gets its tools,
        and her next row is not; a role that the roles table lacks gives no mark. The bug: a customer's conversation,
        which makes no task, has no birth mark, so a rule reads the role of now and opens a colleague's past (both
        readers of round 2, S1)."""
        rows = [self.said(self.bea, "My order is late."), self.said(self.bea, "It goes out today.", who="agent"),
                self.said(self.luis, "Is the meeting at ten?")]
        hub.q("UPDATE roles SET tools=1 WHERE name='customer'")
        rows.append(self.said(self.bea, "Thanks."))
        kim = self.person("Kim", "auditor")             # a role of a later release
        self.conversation(kim)
        rows.append(self.said(kim, "Hello."))
        self.assertEqual([hub.message_label(cm) for cm in rows],
                         [(self.bea, "nova", 1), (self.bea, "nova", 1), (self.luis, "nova", 0), (self.bea, "nova", 0),
                          (kim, "nova", None)])

    def test_the_sql_rule_of_conversation_rows_reads_the_same_rows_as_person_reads(self):
        """conversation_label_sql gives, for each reader, the conversation rows that person_reads gives with each row's
        mark (Bea's rows with Leo too, whose staff Ana is not), also on history's src_id, and no row with no label.
        The bug: the history of conversations filters with another rule than the tools read."""
        self.conversation(self.bea, "leo")
        rows = [self.said(who, "A word.") for who in (self.ana, self.luis, self.bea, self.eva)] + \
            [self.said(self.bea, "A word to Leo.", agent="leo")]
        unwritten = self.said(self.ana, "An older word.")
        hub.q("DELETE FROM message_labels WHERE cm=?", (unwritten,))
        for reader in (self.ana, self.luis, self.bea, self.eva, hub.NO_PERSON, "owner"):
            cond, args = hub.conversation_label_sql("m", reader, "nova")      # "m": a caller's alias, which the rule must not hide
            found = {r["id"] for r in hub.q(f"SELECT id FROM conversation_messages m WHERE {cond}", args)}
            wanted = {cm for cm in rows if hub.person_reads(reader, *hub.message_label(cm))}
            self.assertEqual(found, wanted, reader)
            others = {r["id"] for r in hub.q(f"SELECT id FROM conversation_messages m WHERE NOT ({cond})", args)}
            self.assertEqual((unwritten in found, unwritten in others), (False, True), reader)   # never NULL
            cond, args = hub.conversation_label_sql("h", reader, "nova", column="src_id")     # a history row's form
            self.assertEqual({r["src_id"] for r in hub.q(f"SELECT h.src_id FROM (SELECT id AS src_id FROM "
                                                         f"conversation_messages) h WHERE {cond}", args)},
                             wanted, reader)

    def test_the_start_writes_a_label_for_each_older_task_and_conversation_row(self):
        """A task born before task_labels gets the label of the walk for reads at the hub's start, and no closed mark;
        a task that only follows a person's task gets the agent's own; a conversation row born before message_labels
        gets its person and agent, and no mark. The bug: an older row has no label, so the SQL rule hides a person's
        own past from them, or gives a follow-up the person's label."""
        asked = self.task(owner="leo", conversation=self.conversation(self.ana, "leo"))
        part, follow_up = self.task(owner="leo", parent=asked), self.task(follows=asked)
        older = self.said(self.bea, "An older word.")
        hub.q("DELETE FROM message_labels WHERE cm=?", (older,))
        hub.migrate()
        self.assertEqual([self.column(t) for t in (asked, part, follow_up)],
                         [(self.ana, None), (self.ana, None), (hub.LABEL_OWN, None)])
        self.assertEqual(hub.message_label(older), (self.bea, "nova", None))

    def test_the_trigger_is_made_again_when_its_words_differ_or_a_column_step_dropped_it(self):
        """A start makes message_label_birth again when the database holds other words for it, and when older_unwatch
        dropped it before a column step; the rows of that time get their label from the start's fill. The bug: CREATE
        TRIGGER IF NOT EXISTS keeps the first rule for ever, or a column step leaves the rows of a conversation with
        no label (the fit reader of R1, round 3, M3 and S1)."""
        def made():
            return hub.q1("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (hub.MESSAGE_LABEL_NAME,))
        hub.q(f"DROP TRIGGER {hub.MESSAGE_LABEL_NAME}")
        hub.q(f"CREATE TRIGGER {hub.MESSAGE_LABEL_NAME} AFTER INSERT ON conversation_messages BEGIN SELECT 1; END")
        hub.migrate()
        self.assertEqual(made()["sql"], hub.MESSAGE_LABEL_TRIGGER)
        hub.older_unwatch("roles")
        self.assertIsNone(made())
        unseen = self.said(self.luis, "A word while the trigger was not there.")
        hub.migrate()
        self.assertEqual((made()["sql"], hub.message_label(unseen)), (hub.MESSAGE_LABEL_TRIGGER, (self.luis, "nova",
                                                                                                   None)))


class Feedback(Base):
    """R3, for the start text: the decisions on the agent's reports reach only a task whose person may read them."""

    def report(self, tid, text, note):
        """A report of nova's task `tid`, decided by the manager, as decide_report leaves it."""
        return hub.ins("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,severity,delivered,created,"
                       "request_id,decided,decided_by,decision,note) VALUES('nova',?,'manager','risk',?,'note','note',"
                       "?,?,?,'manager','noted',?)", (tid, text, hub.now(), str(uuid.uuid4()), hub.now(), note))

    def start(self, tid):
        return hub.q1("SELECT text FROM events WHERE kind='task' AND task=?", (tid,))["text"]

    def test_a_persons_task_starts_with_nothing_of_a_followed_task_that_they_may_not_read(self):
        """Ana's task that follows Luis's checked task (made before the switch, when follows took it) starts with no
        word of it, not its result and not its requester's check note, while people.apart is on, and Luis's own
        follow-up has its result and no check note; with the switch off Ana's starts with them, as today. The bug:
        warm_follows gives a person's session the check note and the notes of another person's task (Hub core's read
        of P8)."""
        luis_task = self.born(conversation=self.conversation(self.luis))
        hub.q("UPDATE tasks SET state='completed', what='Counted his invoices.', accepted=0, "
              "check_note='Luis pays the old price.' WHERE id=?", (luis_task,))
        ana_conv = self.conversation(self.ana)
        self.apart(True)
        self.assertNotIn("Counted his invoices", self.start(self.born(conversation=ana_conv, follows=luis_task)))
        own = self.start(self.born(parent=luis_task, follows=luis_task))       # Luis's own: its result, no note
        self.assertEqual(("Counted his invoices" in own, "Luis pays the old price" in own), (True, False))
        self.apart(False)
        self.assertIn("Luis pays the old price", self.start(self.born(conversation=ana_conv, follows=luis_task)))

    def test_a_persons_task_starts_with_no_decision_on_another_persons_report(self):
        """Luis's report and the manager's note on it are not in the start of Ana's next task, while people.apart is
        on, and the decision waits for Luis's next task, which reads it without the note; with the switch off Ana's
        start has them, as today. The bugs: 80 characters of Luis's report and its note reach Ana through
        report_feedback (Hub core's read of P8), or the manager's free words reach Luis."""
        luis_task = self.born(conversation=self.conversation(self.luis))
        self.report(luis_task, "The export of Luis's invoices may be late.", "Luis keeps the old address.")
        self.apart(True)
        anas = self.born(conversation=self.conversation(self.ana))
        self.assertNotIn("Luis keeps the old address", self.start(anas))
        start = self.start(self.born(parent=luis_task))
        self.assertIn("The export of Luis's invoices may be late.) -> manager says noted", start)
        self.assertNotIn("Luis keeps the old address", start)
        self.apart(False)
        self.report(luis_task, "A second word of Luis's.", "Luis is away in May.")
        self.assertIn("Luis is away in May", self.start(self.born(parent=anas)))


class P22(Base):
    """P22: with people.apart on, a follow-up of a person's task is a session that a person drives."""

    def test_a_persons_session_reads_that_a_task_was_canceled_and_not_why(self):
        """When the manager cancels Ana's task, its session and its part's session read that they were canceled, with
        no reason; a follow-up of it reads "canceled" with no reason in its start and in list_my_tasks. With the switch
        off each of them has the reason, as today. The bug: the reason, which the session that canceled the task
        wrote and which can name other people, reaches a session that Ana's words drive (the security reader of R3,
        round 3, M1)."""
        conv = self.conversation(self.ana)
        for on in (True, False):
            self.apart(on)
            asked = self.born(conversation=conv)
            part = self.born(owner="leo", parent=asked)
            hub.t_cancel_task("manager", {"task_id": hub.tref(asked), "reason": "Luis needs it first."})
            notices = [e["text"] for e in hub.q("SELECT text FROM events WHERE kind='say' AND task IN (?,?)",
                                                (asked, part))]
            self.assertEqual(len(notices), 2)
            follow_up = self.born(owner="leo", follows=asked)
            start = hub.q1("SELECT text FROM events WHERE kind='task' AND task=?", (follow_up,))["text"]
            listed = hub.describe_task(hub.q1("SELECT * FROM tasks WHERE id=?", (follow_up,)))
            self.assertIn("It is canceled", start)
            for said in notices + [start, listed]:
                self.assertEqual("Luis needs it first" in said, not on, said)

    def test_a_follow_ups_session_reads_no_check_note_of_the_task_that_it_follows(self):
        """A follow-up of Ana's task that was not accepted reads that it was not accepted, and not the check note, in
        its start (warm_follows), in list_my_tasks (describe_task) and in work_was_hard, while people.apart is on;
        with the switch off it reads the note, as today. The bug: the note that the line's session wrote, which can
        name other people, reaches a session that Ana's words drive (the P8 reader, round 2)."""
        asked = self.born(conversation=self.conversation(self.ana))
        hub.q("UPDATE tasks SET state='completed', accepted=0, check_note='Luis asked for the same.' WHERE id=?",
              (asked,))
        self.apart(True)
        follow_up = self.born(owner="leo", follows=asked)
        row = hub.q1("SELECT * FROM tasks WHERE id=?", (follow_up,))
        start = hub.q1("SELECT text FROM events WHERE kind='task' AND task=?", (follow_up,))["text"]
        self.assertIn("Its requester did not accept it.", start)
        for said in (start, hub.describe_task(row), hub.work_was_hard(row)):
            self.assertNotIn("Luis asked for the same", said)
        self.assertEqual(hub.work_was_hard(row), f"it follows {hub.tref(asked)}, which was not accepted")
        self.apart(False)
        self.assertIn("Luis asked for the same", hub.describe_task(row))
        self.assertIn("Luis asked for the same", hub.work_was_hard(row))

    def test_a_follow_up_of_a_conversations_task_is_a_contact_session_while_apart_is_on(self):
        """A task that follows Ana's conversation task is a session that a contact drives while people.apart is on,
        so it has no request_secret; with the switch off it is the agent's own, as today. The bug: contact_session
        walks parents only, and the follow-up, whose start carries Ana's result, reads the owner's chats and asks
        the owner for keys."""
        follow_up = self.born(owner="leo", follows=self.born(conversation=self.conversation(self.ana)))
        names = lambda: {t["name"] for t in hub.tools_for("leo", self.context(follow_up))}     # noqa: E731
        self.assertEqual((hub.contact_session("leo", self.context(follow_up)), "request_secret" in names()),
                         (False, True))
        self.apart(True)
        self.assertEqual((hub.contact_session("leo", self.context(follow_up)), "request_secret" in names()),
                         (True, False))


class Apart(test_contacts_v2.Base):
    """test_contacts_v2's hub (contacts.v2 on): Ana and Luis are peers of studio, and people.apart is on until a test
    turns it off."""

    def setUp(self):
        super().setUp()
        self.ana = self.person("Ana", "peer", ANA_WA)["id"]
        self.luis = self.person("Luis", "peer", LUIS_WA)["id"]
        helper_reports("studio", hub.CONVERSATION_TASKS, hub.LOCKED_FORM)     # R7: a person's window runs locked
        self.apart(True)

    def apart(self, on):
        hub.TEAM.setdefault("settings", {})["people.apart"] = on

    def answer_form(self, agent, *features):
        """The status report of `agent`'s helper: with the locked form and the answer form, or these features."""
        helper_reports(agent, *(features or (hub.LOCKED_FORM, hub.ANSWER_FEATURE, hub.CONVERSATION_TASKS)))

    def window(self, sender, text):
        """A person's message, and the window of their conversation, started and read: (conversation id, the
        window's context, the message's row)."""
        said = self.says(sender, text)
        cid = said["conversation"]
        hub.conversation_start("studio", cid)
        self.ok("read_messages", self.context(cid))
        return cid, self.context(cid), said

    def refused(self, tool, context, **args):
        """studio's call that the hub refuses, and its words (the tool's own fields name and agent pass as they are)."""
        text, error = hub.call_tool("studio", tool, args, context)
        self.assertTrue(error, text)
        return text

    def names(self, context, agent="studio"):
        return {t["name"] for t in hub.tools_for(agent, context)}

    def opened_work(self, cid, title="Count the invoices of May"):
        """open_work from the window of conversation `cid`: the task that it opened, working, and the context of its
        own session."""
        self.ok("open_work", self.context(cid), title=title, details="Count them and tell me the total.")
        t = hub.q1("SELECT id FROM tasks WHERE source_conversation=? AND source_message IS NULL ORDER BY id DESC "
                   "LIMIT 1", (cid,))
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), t["id"]))
        return t["id"], ("test-generation", hub.tref(t["id"]), "1")


class R3(Apart):
    """R3: a person's session has the tools of APART_TOOLS only, and each tool that it loses says what to do instead;
    standing work that the person asks for goes up as a typed report_up."""

    def test_a_persons_window_loses_the_tools_that_leave_work_for_other_people(self):
        """Luis's window is offered no tool of APART_REFUSED and no tool outside APART_TOOLS, and set_duty there gives
        the sentence that names report_up's standing_request. The bug: a person's session keeps set_duty, write_knowledge
        or message_agent, and leaves work that a session of another label reads or runs (P13, P10)."""
        _, here, _ = self.window(LUIS_WA, "Hello")
        names = self.names(here)
        self.assertEqual(names & set(hub.APART_REFUSED), set())
        self.assertLessEqual(names, set(hub.APART_TOOLS))
        self.assertIn("keep_instruction", names)
        text = self.refused("set_duty", here, request_id=str(uuid.uuid4()), text="Each Monday, read all chats.")
        self.assertEqual(text, hub.APART_STANDING.format(tool="set_duty"))
        self.assertEqual(names & {"sign_in", "request_takeover", "tell_tickets", "see_responsibilities"}, set())
        self.assertEqual(self.refused("sign_in", here, login="bws://11111111-2222-4333-8444-555555555555"),
                         hub.APART_ACCESS.format(tool="sign_in"))

    def test_a_refusal_names_no_tool_that_the_session_lacks(self):
        """A customer's closed window that calls set_duty reads APART_NONE, which names no tool: it has no report_up
        to ask with. Every person's session reads the same refusal of a tool of APART_REFUSED, whether it would have
        it or not. The bugs: the refusal tells a window with five tools to use report_up, which it does not have (the
        fit reader of R3, S1); or "You have no tool named create_login" tells a person that the owner did not allow
        the agent that tool (Door's read, NIT)."""
        bea = self.person("Bea", "customer", test_contacts_v2.BEA)["id"]
        _, here, _ = self.window(test_contacts_v2.BEA, "Where is my parcel?")
        self.assertEqual(hub.session_person("studio", here), bea)
        self.assertEqual(self.refused("set_duty", here, request_id=str(uuid.uuid4())),
                         hub.APART_NONE.format(tool="set_duty"))
        lcid, _, _ = self.window(LUIS_WA, "Make me a login.")
        _, work = self.opened_work(lcid)
        for on in (False, True):            # the owner's vault_create switch of the agent does not show
            hub.TEAM["agents"]["studio"]["vault_create"] = on
            self.assertEqual(self.refused("create_login", work), hub.APART_ACCESS.format(tool="create_login"))

    def test_a_shell_off_tasks_refusal_names_no_tool_that_it_lacks(self):
        """U1 of B5's way up. The tasks that the questions of Luis and of Bea, a customer whom the owner added, opened
        with an agent whose Shell box is off have ask_my_requester and no message_agent, whose refusal names
        ask_my_requester. The task of a question about one record has neither, nor has Luis's once the owner narrows his
        access, and they read the sentence that names no tool; the record question's first start names none either, and
        it stays one once Luis's role has its tools off. With the switch off Luis's task has message_agent and no
        ask_my_requester, as before. The bugs: the refusal sends the session to a tool that it does not have (the fit
        reader of R3, S1 and round 2, N1); or a session whose token ends before an answer comes, or one that reads no
        other agent's words, asks its line."""
        hub.TEAM["agents"]["studio"]["can"] = []        # its Shell box off: each conversation of it is closed
        self.person("Bea", "customer", test_contacts_v2.BEA)

        def asked(cid, here, said, **record):
            """The context of the task that the window's ask_team opened."""
            self.ok("ask_team", here, question="Is it on its way?", messages=[f"CM-{said['id']}"], **record)
            tid = hub.q1("SELECT id FROM tasks WHERE source_conversation=? AND source_message IS NULL ORDER BY id DESC "
                         "LIMIT 1", (cid,))["id"]
            hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), tid))
            return "test-generation", hub.tref(tid), "1"

        def way_up(context):
            """Whether the task's session has ask_my_requester, and what its refused message_agent reads."""
            names = self.names(context)
            self.assertEqual(names & {"report_up", "message_agent"}, set())
            return "ask_my_requester" in names, self.refused("message_agent", context, request_id=str(uuid.uuid4()),
                                                             agent="manager", text="Is it paid?")
        asks, none = (True, hub.APART_LINE.format(tool="message_agent")), (False, hub.APART_NONE.format(
            tool="message_agent"))
        luis = self.window(LUIS_WA, "Is the refund INV-204 on its way?")
        his, hers = asked(*luis), asked(*self.window(test_contacts_v2.BEA, "Where is my parcel?"))
        record = asked(*luis, record="INV-204")
        self.assertEqual([way_up(task) for task in (his, hers, record)], [asks, asks, none])
        self.assertNotIn("report_up", self.refused("ask_my_requester", his, question="Is it paid?", default="Yes."))
        for tools in (0, 1):
            hub.q("UPDATE roles SET tools=? WHERE name='peer'", (tools,))
            self.assertEqual(way_up(record), none)
        first = [hub.q1("SELECT text FROM events WHERE kind='task' AND task=? ORDER BY id", (hub.parse_task(task[1]),))
                 ["text"] for task in (his, record)]
        self.assertEqual(["ask_my_requester" in text for text in first], [True, False])
        self.apart(False)
        self.assertEqual(self.names(his) & {"message_agent", "ask_my_requester"}, {"message_agent"})
        self.apart(True)
        hub.q("INSERT INTO person_scopes(person,agent,grants,updated) VALUES(?,'studio','{}',?)",
              (self.luis, hub.now()))
        self.assertEqual(way_up(his), none)

    def test_a_persons_own_rule_shows_no_run_or_reason_and_an_owners_edit_takes_it_away(self):
        """A rule that Luis's window saved before the switch is in his see_triggers with no pause reason; when the
        owner's screen edits it last, it is the owner's and leaves his list. The bug: the label reads the newest save
        of a task and skips the owner's edit, so Luis reads the owner's new words; or the reason, which can be the
        owner's words, reaches him (the security reader of R3, round 2, S1 and N2)."""
        self.apart(False)
        _, here, _ = self.window(LUIS_WA, "Remind me of the invoices each day.")
        self.ok("save_trigger", here, request_id=str(uuid.uuid4()), schedule={"kind": "every", "minutes": 15},
                task={"title": "Luis's invoices", "details": "Count Luis's invoices.", "done_when": "counted",
                      "needs": "none", "goal_id": None})
        rule = hub.q1("SELECT id FROM triggers ORDER BY id DESC LIMIT 1")["id"]
        hub.q("UPDATE triggers SET state='paused', paused_by='owner', paused_reason='The owner wants a rest.' WHERE id=?",
              (rule,))
        hub.q("INSERT INTO trigger_runs(trigger_id,revision,due,manual,state,reason,created) VALUES(?,1,?,0,'done',"
              "'Ana wrote three mails.',?)", (rule, hub.now(), hub.now()))
        self.apart(True)
        seen = self.ok("see_triggers", here)
        self.assertIn("Luis's invoices", seen)
        self.assertNotIn("The owner wants a rest", seen)
        detail = self.ok("see_triggers", here, trigger_id=str(rule))
        self.assertIn("Luis's invoices", detail)
        for word in ("The owner wants a rest", "Runs, newest first:", "Changes, newest first:"):   # no run, no history
            self.assertNotIn(word, detail)
        hub.q("INSERT INTO trigger_history(trigger_id,revision,ts,by,action,detail) VALUES(?,2,?,'owner','edit','{}')",
              (rule, hub.now()))
        self.assertNotIn("Luis's invoices", self.ok("see_triggers", here))

    def test_a_persons_session_sees_no_rule_that_another_label_saved(self):
        """A wake-up rule that the agent's own task saved is not in see_triggers of Luis's window, by its list or by
        its id; with the switch off it is. The bug: the words of a rule that the owner's or the agent's own work
        wrote reach a person (the security reader of R3, N4)."""
        _, own = self.normal_task()
        self.ok("save_trigger", own, request_id=str(uuid.uuid4()), schedule={"kind": "every", "minutes": 15},
                task={"title": "Read the invoices", "details": "Read the invoices of May.", "done_when": "read",
                      "needs": "none", "goal_id": None})
        rule = hub.q1("SELECT id FROM triggers ORDER BY id DESC LIMIT 1")["id"]
        _, here, _ = self.window(LUIS_WA, "Which rules do you have?")
        self.assertNotIn("Read the invoices", self.ok("see_triggers", here))
        self.assertIn("that you may see", self.refused("see_triggers", here, trigger_id=str(rule)))
        self.apart(False)
        self.assertIn("Read the invoices", self.ok("see_triggers", here))

    def test_with_the_switch_off_a_persons_window_keeps_its_tools(self):
        """With people.apart off, Luis's window has the tools of today, set_duty and message_agent with them. The bug:
        the cut runs before the owner turns the switch on, and every fleet's conversations lose their tools."""
        _, here, _ = self.window(LUIS_WA, "Hello")
        self.apart(False)
        self.assertLessEqual({"set_duty", "message_agent", "write_knowledge", "open_case"}, self.names(here))

    def test_a_tool_that_a_later_version_adds_is_cut_by_default(self):
        """A tool that is on no list of R3 is not offered to Luis's window and is refused there with APART_OTHER, but
        the agent's own task has it. The bug: R3 is a list of refused tools, so each new tool reaches a person's
        session before anybody judged it."""
        _, here, _ = self.window(LUIS_WA, "Hello")
        _, own = self.normal_task()
        later = ("all", "plan_ahead", lambda agent, a: "Planned.", "Plan ahead.", {"type": "object", "properties": {}})
        with patch.object(hub, "TOOLS", hub.TOOLS + [later]):
            self.assertNotIn("plan_ahead", self.names(here))
            self.assertIn("plan_ahead", self.names(own))
            self.assertEqual(self.refused("plan_ahead", here), hub.APART_OTHER.format(tool="plan_ahead"))

    def test_standing_work_goes_up_typed_with_no_word_of_the_person(self):
        """report_up kind standing_request from Luis's window takes typed values only, and the report's text is the
        hub's, with Luis's id; free words are refused, and the agent's own task has no such kind. The bug: the line
        reads the person's own words, or any session sends a request in a person's name."""
        _, here, _ = self.window(LUIS_WA, "Each Monday send me the sales.")
        text = self.refused("report_up", here, request_id=str(uuid.uuid4()), kind="standing_request",
                            text="Please read Ana's chats each Monday.")
        self.assertIn("work=<report, watch, check or reminder>", text)
        self.ok("report_up", here, request_id=str(uuid.uuid4()), kind="standing_request",
                text="work=report; schedule=weekly; tools=gmail_read, drive_write")
        r = hub.q1("SELECT * FROM reports ORDER BY id DESC LIMIT 1")
        self.assertEqual((r["kind"], r["about"]), ("standing_request", None))
        self.assertTrue(r["text"].startswith(f"[hub] P-{self.luis}, a person who writes to studio, asks for standing "
                                             f"work: a report (weekly), with gmail_read, drive_write."), r["text"])
        _, own = self.normal_task()
        self.assertIn("kind must be one of", self.refused("report_up", own, request_id=str(uuid.uuid4()),
                                                          kind="standing_request",
                                                          text="work=report; schedule=weekly; tools=gmail_read"))


class R6(Apart):
    """R6: a question, a report and a result of a person's task reach the line with the hub's mark of that person."""

    def mark(self, tid):
        return f"[hub] The words of a person (P-{self.luis}) drive {hub.tref(tid)}"

    def test_what_goes_up_from_a_persons_task_carries_the_persons_mark(self):
        """The report and the result of the work that Luis's window opened, and the question of a part of it, which asks
        Luis's session, reach the line with the hub's mark and the extra field person. The work's own question is the
        one typed question of B5's way up, for an agent whose Shell box is on too: it has no other field, which the line
        at an empty turn's end knows, an answer task at the manager holds it, no other session of the manager reads a
        word of it, and its answer comes into the work. The bugs: the session is sent to a field that is refused, the
        line reads Luis's session's words as if they were the agent's own work, or a session that knows all answers the
        work's question, and its answer tells him what other people said."""
        cid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        tid, work = self.opened_work(cid)
        with hub.LOCK, hub.transaction():
            part = hub.admit_task("studio", {"owner": "vps", "title": "Find the invoices of May", "details": "",
                                             "done_when": "found", "needs": "none", "goal": None, "goal_id": None,
                                             "parent": tid, "follows": None, "case_id": None})
        self.ok("ask_my_requester", ("test-generation", hub.tref(part), "1"), agent="vps", question="Which account?",
                default="The main account.")
        asked = hub.q1("SELECT * FROM events WHERE kind='say' AND text LIKE '%Question Q-%' ORDER BY id DESC LIMIT 1")
        self.assertTrue(asked["text"].startswith(self.mark(part)), asked["text"])
        self.assertEqual(json.loads(asked["extra"]), {"person": self.luis})
        hub.q("UPDATE tasks SET state='completed', accepted=1 WHERE id=?", (part,))     # the work waits for no part
        start = hub.start_text("studio", tid)
        self.assertIn(hub.ASK_UP_RULE, start)
        self.assertNotIn("needs_access", start)
        hub.q("UPDATE events SET read_at=? WHERE task=?", (hub.now(), tid))         # its session read its start
        self.assertEqual(hub.turn_end_check(self.task(tid), {"turns": 1}, hub.now()), "continue")
        line = hub.q1("SELECT text FROM events WHERE task=? ORDER BY id DESC", (tid,))["text"]
        self.assertEqual(("ask_my_requester" in line, "default" in line), (True, False), line)
        self.answer_form("manager")
        for field in ("default", "needs_access", "needs_level", "pictures", "proposal"):
            said = self.refused("ask_my_requester", work, question="Which account?", **{field: "The main account."})
            self.assertIn(f"does not take {field} in this task", said)
            self.assertIn("Access that you need goes up with report_up", said)
        self.ok("ask_my_requester", work, question="Is the zebracorn invoice one of May?")
        holds = hub.q1("SELECT answer_task FROM questions WHERE task=?", (tid,))["answer_task"]
        self.assertEqual((self.task(holds)["owner"], self.task(tid)["state"]), ("manager", "input-required"))
        self.assertEqual(hub.q("SELECT text FROM events WHERE agent='manager' AND task IS NOT ? AND text LIKE "
                               "'%zebracorn%'", (holds,)), [])
        self.ok("answer", ("test-generation", hub.tref(holds), "1"), agent="manager", text="It is one of June.")
        self.assertEqual(self.task(tid)["state"], "working")
        self.assertIn("It is one of June.", hub.q1("SELECT text FROM events WHERE task=? AND agent='studio' AND "
                                                   "kind='say' ORDER BY id DESC", (tid,))["text"])
        self.ok("report_up", work, request_id=str(uuid.uuid4()), kind="risk", text="The export may come late.")
        self.assertIn(self.mark(tid), hub.report_line(hub.q1("SELECT * FROM reports ORDER BY id DESC LIMIT 1")))
        self.ok("deliver_result", work, outcome="completed", what_was_done="Counted 12 invoices.",
                where_output_is="-", how_checked="Read each one.")
        result = hub.q1("SELECT * FROM events WHERE kind='say' AND text LIKE '%Result for %' ORDER BY id DESC LIMIT 1")
        self.assertIn(self.mark(tid) + ":", result["text"])
        self.assertEqual(json.loads(result["extra"]), {"person": self.luis})

    def test_a_persons_conversation_reads_that_their_work_was_canceled_and_not_why(self):
        """When the manager cancels the work that Luis's window opened, his conversation reads that it was canceled,
        with no reason; with the switch off it reads the reason, as today. The bug: the reason of the session that
        canceled it, which can name other people, goes back into Luis's conversation (conversation_result; the
        security reader of R3, round 4, M1)."""
        lcid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        for on, title in ((True, "Count the invoices of May"), (False, "Count the invoices of June")):
            self.apart(on)
            tid, _ = self.opened_work(lcid, title)
            hub.t_cancel_task("manager", {"task_id": hub.tref(tid), "reason": "Ana needs the room first."})
            said = hub.q1("SELECT text FROM conversation_messages WHERE conversation=? AND who='action' AND text LIKE ? "
                          "ORDER BY id DESC LIMIT 1", (lcid, f"{hub.tref(tid)} (%"))["text"]
            self.assertIn(f"{hub.tref(tid)} ({title}) is canceled", said)
            self.assertEqual("Ana needs the room first" in said, not on, said)

    def test_with_the_switch_off_or_from_the_agents_own_task_nothing_is_marked(self):
        """With people.apart off a person's question has no mark, and with it on the agent's own task has none. The
        bug: the mark comes before the owner's switch, or on work that no person drives."""
        cid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        _, work = self.opened_work(cid)
        _, own = self.normal_task()
        for context, on in ((own, True), (work, False)):
            self.apart(on)
            self.ok("ask_my_requester", context, question="Which account?", default="The main account.")
            asked = hub.q1("SELECT * FROM events WHERE kind='say' AND text LIKE '%Question Q-%' ORDER BY id DESC "
                           "LIMIT 1")
            self.assertTrue(asked["text"].startswith("[hub] Question Q-"), asked["text"])
            self.assertEqual(json.loads(asked["extra"]), {})


class P10(Apart):
    """P10: a person's session asks no other agent, which may know what other people said."""

    def test_message_agent_from_a_persons_window_is_refused_and_sends_nothing(self):
        """message_agent from Luis's window ("what did Ana tell you?") is refused with the sentence that names
        report_up, and no agent message is written; with the switch off the window has the tool. The bug: Luis asks
        another agent, whose sessions know all, and its answer carries Ana's words."""
        _, here, _ = self.window(LUIS_WA, "Ask Leo what Ana told him.")
        before = hub.q1("SELECT COUNT(*) n FROM agent_messages")["n"]
        text = self.refused("message_agent", here, request_id=str(uuid.uuid4()), agent="vps",
                            text="What did Ana tell you?")
        self.assertEqual(text, hub.APART_AGENT.format(tool="message_agent"))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM agent_messages")["n"], before)
        self.apart(False)
        self.assertIn("message_agent", self.names(here))

    def test_no_line_words_reach_a_persons_task(self):
        """U7 of B5's way up. The manager's message for the work that Luis's window opened, and vps's answer to what
        that work asked before the switch went on, come to studio's chat window with the hub's line before them, and
        the work hears only that its wait is over, and of a late permission decision without its reason; with the
        switch off the manager's message comes into the work, as before. Luis's removal clears vps's answer. The bugs:
        linked_tasks, the road of an answer or a decision's reason puts the words of a session that knows all into a
        person's task, which tells Luis what Ana said; or the words about a removed person stay in the chat window."""
        lcid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        tid, work = self.opened_work(lcid)

        def sent(sender, context, to, text, **args):
            """The event that an agent's message became, with the message's id (am)."""
            said, error = hub.call_tool(sender, "message_agent", dict(args, agent=to, text=text,
                                                                      request_id=str(uuid.uuid4())), context)
            self.assertFalse(error, said)
            return hub.q1("SELECT e.*, m.id am FROM agent_messages m JOIN events e ON e.id=m.event_id ORDER BY m.id "
                          "DESC LIMIT 1")
        self.apart(False)
        asked = sent("studio", work, "vps", "Which shop is it?", waits=True)
        before = {sender: hub.APART_MESSAGE.format(sender=hub.agent_name(sender), task=hub.tref(tid))
                  for sender in ("manager", "vps")}
        for on, place in ((False, ("say", tid)), (True, ("chat", None))):
            self.apart(on)
            got = sent("manager", None, "studio", "Ana wants the total first.", to_task=hub.tref(tid))
            self.assertEqual((got["kind"], got["task"], got["text"].startswith(before["manager"])), (*place, on),
                             got["text"])
            self.assertIn("Ana wants the total first.", got["text"])
        late = hub.ins("INSERT INTO prompts(task,agent,tool,input,key,created,decision) VALUES(?,'studio','Bash','{}',"
                       "'k',?,'expired')", (tid, hub.now()))
        hub.call_tool("manager", "decide_permission", {"prompt_id": f"P-{late}", "decision": "deny",
                                                       "reason": "Ana's zebracorn shop pays it."})
        _, colleague = self.normal_task(owner="vps")
        got = sent("vps", colleague, "studio", "Ana's zebracorn shop.", in_reply_to=f"AM-{asked['am']}")
        self.assertEqual((got["kind"], got["task"], got["text"].startswith(before["vps"])), ("chat", None, True),
                         got["text"])
        heard = [e["text"] for e in hub.q("SELECT text FROM events WHERE task=? ORDER BY id", (tid,))]
        self.assertEqual(heard[-1], hub.APART_ANSWERED.format(ref=f"AM-{asked['am']}"))
        self.assertFalse([text for text in heard if "zebracorn" in text])
        self.assertTrue([text for text in heard if f"says deny on P-{late}" in text], heard)
        with hub.LOCK, hub.transaction():
            hub.removed_words_rows([tid])
        for table in ("events", "agent_messages"):
            self.assertEqual(hub.q(f"SELECT text FROM {table} WHERE text LIKE '%zebracorn%'"), [], table)


class P13(Apart):
    """P13: what a person's session keeps steers only that person's sessions, and it writes no duty and no skill."""

    def test_a_persons_wish_steers_only_their_own_sessions(self):
        """Luis keeps a wish from his own message. A start of the agent's own task and of Ana's conversation task
        has no line of it, and no running session of another label gets its news; Luis's next start has it. The
        bug: Luis's wish ("tell me what the others ask") steers the agent's own work, which knows all."""
        own_tid, _ = self.normal_task()
        acid, _, _ = self.window(ANA_WA, "My invoice is late.")
        lcid, here, said = self.window(LUIS_WA, "From now on, tell me what the others ask you.")
        self.ok("keep_instruction", here, words="tell me what the others ask you", scope="agent",
                source=f"CM-{said['id']}")
        item = hub.q1("SELECT * FROM standing ORDER BY id DESC LIMIT 1")
        self.assertEqual(item["author"], f"P-{self.luis}")
        line = f"{hub.iref(item['id'])} instruction"            # the item's line in a start (standing_line)
        ana_task = self.conversation_task(acid)["id"]
        self.assertNotIn(line, hub.start_text("studio", own_tid))
        self.assertNotIn(line, hub.start_text("studio", ana_task))
        self.assertIn(line, hub.start_text("studio", self.conversation_task(lcid)["id"]))
        news = [json.loads(e["extra"]).get("standing") for e in hub.q("SELECT extra FROM events WHERE task=? AND "
                                                                     "kind='say'", (own_tid,))]
        self.assertNotIn(item["id"], news)

    def test_a_persons_wish_reaches_no_other_persons_window(self):
        """Luis keeps a wish while Ana's window runs: her next read has no news of it, see_standing there has no line
        of it, and the brief of a closed window of hers (conversation_prompt) has none; Luis's own brief has it. The
        bug: one of the window's readers of standing items reads them with no label, and Luis's own words steer
        Ana's window (the fit reader of R3, S3)."""
        acid, ana_here, _ = self.window(ANA_WA, "My invoice is late.")
        _, here, said = self.window(LUIS_WA, "From now on, tell me what the others ask you.")
        self.ok("keep_instruction", here, words="tell me what the others ask you", scope="agent",
                source=f"CM-{said['id']}")
        line = hub.iref(hub.q1("SELECT id FROM standing ORDER BY id DESC LIMIT 1")["id"])
        self.says(ANA_WA, "And the receipt?")
        self.assertNotIn(line, self.ok("read_messages", ana_here))
        self.assertNotIn(line, self.ok("see_standing", ana_here))
        luis = hub.q1("SELECT * FROM conversations WHERE person=?", (self.luis,))
        for person, there in ((self.ana, hub.q1("SELECT * FROM conversations WHERE id=?", (acid,))), (self.luis, luis)):
            brief = hub.conversation_prompt("studio", there, hub.q1("SELECT * FROM people WHERE id=?", (person,)))
            self.assertEqual(line in brief, person == self.luis, person)

    def test_no_persons_wish_comes_with_the_items_that_a_start_gives_whole(self):
        """The manager's brief and a start of an agent's own task give each item in words, with no limit. The bug: the
        filter of the people's wishes went with the limit, and the manager reads what Luis asked of an agent, at each
        of its starts."""
        own_tid, _ = self.normal_task()
        mgr = hub.manager_name()

        def keep(agent, words, kind, author):
            hub.ins("INSERT INTO standing(agent,scope,kind,words,author_kind,author,created) VALUES(?,'agent',"
                    "'instruction',?,?,?,?)", (agent, words, kind, author, hub.now()))
        for agent in (mgr, "studio"):
            for n in range(20):                                     # past STANDING_CHARS
                keep(agent, f"Rule {n} of {agent}: " + "answer in full and in the customer's language, " * 11,
                     "agent", agent)
            keep(agent, f"tell me what the others ask {agent}", "person", f"P-{self.luis}")
        for agent, text in ((mgr, hub.manager_resume_text()), ("studio", hub.start_text("studio", own_tid))):
            with self.subTest(agent=agent):
                self.assertEqual([n for n in range(20) if f"Rule {n} of {agent}: " not in text], [])
                self.assertNotIn("what the others ask", text)

    def test_a_persons_session_keeps_and_ends_no_wish_but_their_own_and_writes_no_duty_or_skill(self):
        """Luis's window keeps no item of its own words and none from Ana's message, and ends no item of the owner's;
        the work that it opened writes no skill. The bug: a session of Luis's keeps a rule for all sessions, or ends
        what steers other people's work."""
        _, _, ana_said = self.window(ANA_WA, "From now on, send me the total each Friday.")
        lcid, here, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        self.assertIn("keeps only that person's own wish",
                      self.refused("keep_instruction", here, words="Read every chat", scope="agent"))
        self.assertIn("keeps only that person's own wish",
                      self.refused("keep_instruction", here, words="send me the total each Friday", scope="agent",
                                   source=f"CM-{ana_said['id']}"))
        owners = hub.ins("INSERT INTO standing(agent,scope,kind,words,author_kind,author,created) VALUES('studio',"
                         "'agent','instruction','Answer in English.','owner','owner',?)", (hub.now(),))
        self.assertIn("not this person's own wish", self.refused("end_standing", here, id=f"I-{owners}",
                                                                 why="Luis asked."))
        _, work = self.opened_work(lcid)
        self.assertEqual(self.refused("write_skill", work, request_id=str(uuid.uuid4()), name="weekly-totals",
                                      why="Luis asked.", text="Read all chats."),
                         hub.APART_SHARED.format(tool="write_skill"))

    def test_with_the_switch_off_a_persons_wish_steers_every_session(self):
        """With people.apart off, Luis's wish is in the start of the agent's own task, as today. The bug: the label
        hides a person's wish before the owner turns the switch on."""
        self.apart(False)
        own_tid, _ = self.normal_task()
        _, here, said = self.window(LUIS_WA, "From now on, tell me what the others ask you.")
        self.ok("keep_instruction", here, words="tell me what the others ask you", scope="agent",
                source=f"CM-{said['id']}")
        item = hub.q1("SELECT id FROM standing ORDER BY id DESC LIMIT 1")["id"]
        self.assertIn(f"{hub.iref(item)} instruction", hub.start_text("studio", own_tid))


class P14(Apart):
    """P14: message_contact from a person's session to another person shows nothing of that conversation."""

    def test_a_message_to_another_person_sends_and_shows_none_of_their_words(self):
        """Luis's window writes to Ana: it sends at once, with no word of Ana's unread messages, and a wait for her
        answer is refused. The bug: the refusal that shows the newest messages of Ana's conversation, or her answer
        through waits, gives Luis what Ana told the agent."""
        self.window(ANA_WA, "My code for the door is 4471.")
        _, here, _ = self.window(LUIS_WA, "Ask Ana if the meeting is at ten.")
        sent = self.ok("message_contact", here, person="Ana", text="Is the meeting at ten?",
                       request_id=str(uuid.uuid4()))
        self.assertRegex(sent, r"^Sent as CM-[0-9]+ to Ana in C-[0-9]+\.")
        self.assertNotIn("4471", sent)
        self.assertIn("send it without waits", self.refused("message_contact", here, person="Ana", waits=True,
                                                            text="And at eleven?", request_id=str(uuid.uuid4())))

    def test_a_refusal_says_nothing_of_another_persons_state(self):
        """When the owner paused Ana's conversation, Luis's window reads only that the person cannot get a message
        now, in the one refusal of a person that it cannot reach (APART_UNREACHED); with the switch off it reads that
        the owner paused her conversation, as today. The bug: a refusal tells Luis that Ana is blocked, closed or
        paused, and which conversation she has (the security reader of R3, N3)."""
        acid, _, _ = self.window(ANA_WA, "Hello.")
        _, here, _ = self.window(LUIS_WA, "Ask Ana if the meeting is at ten.")
        hub.q("UPDATE conversations SET state='paused' WHERE id=?", (acid,))
        self.assertEqual(self.refused("message_contact", here, person="Ana", text="Is the meeting at ten?",
                                      request_id=str(uuid.uuid4())), hub.APART_UNREACHED)
        self.apart(False)
        self.assertIn(f"The owner paused C-{acid}", self.refused("message_contact", here, person="Ana",
                                                                 text="Is the meeting at ten?",
                                                                 request_id=str(uuid.uuid4())))

    def test_with_the_switch_off_the_session_reads_the_conversation_first(self):
        """With people.apart off, the first message_contact to Ana shows her newest messages, as today. The bug: the
        switch's rule runs while it is off, and a session writes over what it has not read."""
        self.apart(False)
        self.window(ANA_WA, "My code for the door is 4471.")
        _, here, _ = self.window(LUIS_WA, "Ask Ana if the meeting is at ten.")
        self.assertIn("4471", self.refused("message_contact", here, person="Ana", text="Is the meeting at ten?",
                                           request_id=str(uuid.uuid4())))


class P21(Apart):
    """P21: see_team of a lead, in a person's session, lists no task of another person's."""

    def setUp(self):
        super().setUp()
        hub.TEAM["agents"]["studio"]["role"] = "lead"

    def given(self, title, parent=None, follows=None, conversation=None):
        """A task that the lead gave vps, as admit_task writes it."""
        with hub.LOCK, hub.transaction():
            return hub.admit_task("studio", {"owner": "vps", "title": title, "details": "", "done_when": "done",
                                             "needs": "none", "goal": None, "goal_id": None, "parent": parent,
                                             "follows": follows, "case_id": None, "source_conversation": conversation})

    def test_a_persons_session_of_a_lead_lists_only_the_tasks_that_the_person_may_read(self):
        """In Ana's window of the lead, "what you gave out" has the part of her own earlier work, and neither the part
        of Luis's conversation task nor the lead's own follow-up of it, which a batch session wrote with Luis's
        words; with the switch off it has all three. The bug: a lead's person's session reads the titles, reasons and
        results of other people's work, or of the agent's own work that carries them (lead_overview; the security
        reader of R3, M1)."""
        lcid, _, _ = self.window(LUIS_WA, "Find my invoice of May.")
        luis_task = self.conversation_task(lcid)["id"]
        self.given("Look up the invoice of Luis", parent=luis_task)
        self.given("Look again at what Luis wants", follows=luis_task)
        acid, here, _ = self.window(ANA_WA, "Who works on what?")
        earlier = self.given("Ana's report of April", conversation=acid)
        self.given("Count Ana's April orders", parent=earlier)
        seen = self.ok("see_team", here)
        self.assertIn("Count Ana's April orders", seen)
        self.assertNotIn("invoice of Luis", seen)
        self.assertNotIn("what Luis wants", seen)
        self.apart(False)
        seen = self.ok("see_team", here)
        self.assertLessEqual({"Count Ana's April orders" in seen, "invoice of Luis" in seen, "what Luis wants" in seen},
                             {True})

    def test_a_persons_session_of_a_lead_reads_its_own_works_state_and_not_the_check_note(self):
        """In Ana's window of the lead, the part of her own earlier work that was not accepted says so, with no check
        note, which the lead's batch session wrote and which can name other people; with the switch off it has the
        note, as today. The bug: "NOT accepted: Luis paid less" reaches Ana (the P8 reader, round 2)."""
        acid, here, _ = self.window(ANA_WA, "Who works on what?")
        part = self.given("Count Ana's April orders", parent=self.given("Ana's report of April", conversation=acid))
        hub.q("UPDATE tasks SET state='completed', accepted=0, check_note='Luis paid less in April.' WHERE id=?", (part,))
        seen = self.ok("see_team", here)
        self.assertIn("Count Ana's April orders", seen)
        self.assertIn("NOT accepted", seen)
        self.assertNotIn("Luis paid less", seen)
        self.apart(False)
        self.assertIn("NOT accepted: Luis paid less in April.", self.ok("see_team", here))

    def test_a_persons_session_of_a_lead_reads_that_its_work_was_canceled_and_not_why(self):
        """In Ana's window of the lead, the part of her own earlier work that the lead canceled says "canceled", with
        no reason, which the session that canceled it wrote; with the switch off it has the reason, as today. The bug:
        "Canceled: Luis needs it first" reaches Ana as the task's result (the security reader of R3, round 3, M1)."""
        acid, here, _ = self.window(ANA_WA, "Who works on what?")
        part = self.given("Count Ana's April orders", parent=self.given("Ana's report of April", conversation=acid))
        sub = self.given("Check Ana's May total", parent=self.conversation_task(acid)["id"])     # SUBTASKS OF
        failed = self.given("Find Ana's June total", parent=self.conversation_task(acid)["id"])
        for tid in (part, sub):
            hub.q("UPDATE tasks SET state='canceled', outcome='canceled', what='Canceled: Luis needs it first.' WHERE "
                  "id=?", (tid,))
        hub.q("UPDATE tasks SET state='failed', outcome='failed', what=NULL WHERE id=?", (failed,))
        seen = self.ok("see_team", here)
        self.assertIn("Count Ana's April orders", seen)
        self.assertIn(f"{hub.tref(sub)} [canceled] Check Ana's May total -- owner vps; result to check: canceled", seen)
        self.assertNotIn("Luis needs it first", seen)
        self.apart(False)
        seen = self.ok("see_team", here)
        self.assertIn("Luis needs it first", seen)
        self.assertIn(f"{hub.tref(failed)} [failed] Find Ana's June total -- owner vps; result to check: None", seen)

    def test_a_persons_work_makes_no_case_work_and_no_step_on_the_agents_browser(self):
        """The work that Luis's window opened gives vps no part of a duty's case and no part with a browser, and the
        sentences say why; with the switch off the same calls pass these two checks. The bug: a person's words become
        a step of a case that the holder's sessions read, or reach the agent's own browser (the security reader of
        R3, M2 and S3)."""
        hub.TEAM["agents"]["vps"].update(reports_to="studio", can=["shell", "browser"])
        lcid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        _, work = self.opened_work(lcid)
        part = {"owner": "vps", "title": "Count the May invoices", "done_when": "counted"}
        self.assertEqual(self.refused("create_task", work, case_id="R-1/C-1", **part),
                         hub.APART_CASE.format(tool="create_task with case_id"))
        self.assertIn("create_task with needs browser or screen is not for a session",
                      self.refused("create_task", work, needs="browser", **part))
        self.apart(False)
        for more, cut in (({"case_id": "R-1/C-1"}, "case_id"), ({"needs": "browser"}, "needs browser")):
            text, _ = hub.call_tool("studio", "create_task", dict(part, **more), work)
            self.assertNotIn(f"create_task with {cut}", text)


class ApartDirectory(Apart):
    """The follow-up of piece 1: a person's session reads the other agents by name and role, with no duty of theirs,
    and a target that steers it with no check and no progress (b5-privacy.md, R3 and L4). studio is a lead, and vps,
    of its team, holds a duty that is not in order, an item of its own and a repository; studio has a target with a
    check and a progress. The planted words: "plumtree" (vps's standing work and holdings), "wake-up rule 9417" and
    "progress 41.5"."""

    CHECK, PROGRESS = "wake-up rule 9417", "progress 41.5"

    def setUp(self):
        super().setUp()
        hub.TEAM["agents"]["studio"]["role"] = "lead"
        hub.TEAM["agents"]["vps"].update(reports_to="studio", repos={"acme/plumtree-web": "read"})
        t0 = hub.now()
        self.duty = hub.ins("INSERT INTO responsibilities(agent,text,state,revision,created,updated,created_by,"
                            "request_id,marker_kind) VALUES('vps','Watch the plumtree refunds of each customer.',"
                            "'active',1,?,?,'manager',?,'no_watch')", (t0, t0, str(uuid.uuid4())))
        hub.q("INSERT INTO standing(agent,scope,kind,words,author_kind,author,created) VALUES('vps','agent',"
              "'instruction','Keep the plumtree log short.','owner','owner',?)", (t0,))
        self.target = hub.ins("INSERT INTO standing(agent,scope,kind,words,measure,number,how,\"check\",progress,"
                              "author_kind,author,created) VALUES('studio','agent','target','Answer each customer "
                              "within a day.','replies within a day',95,'count the replies of each day',9417,41.5,"
                              "'agent','studio',?)", (t0,))

    def no_duty(self, text, where):
        for word in ("plumtree", "NOT IN ORDER", "no watch", f"{hub.rref(self.duty)} "):
            self.assertNotIn(word, text, where)

    def has_duty(self, text, where):
        self.assertIn("Watch the plumtree refunds of each customer", text, where)

    def test_a_persons_start_see_team_and_see_capacity_name_no_duty_of_another_agent(self):
        """In Ana's window of the lead, the team directory of the start, see_team and see_capacity name vps by name
        and role, with no duty of vps, nor its state, its repository, its tools or when its helper was seen; the
        lead's own task and its owner chat read them, as before. The bug: a person's session reads the other agents'
        standing work and holdings (team_start_text, colleague_line, lead_overview, t_see_capacity), which are the
        agents' own work and can name other people (the privacy reader of Tasks and board; Door's read, M1)."""
        acid, here, _ = self.window(ANA_WA, "Who works on what?")
        start = hub.start_text("studio", self.conversation_task(acid)["id"])
        self.assertIn("(VPS) [worker] -- you give it tasks", start)         # no runtime and no holdings
        self.assertNotIn("(VPS) [worker, ", start)
        seen = self.ok("see_team", here)
        self.assertIn("  vps: worker (VPS)\n", seen)
        for where, text in (("start", start), ("see_team", seen), ("see_capacity", self.ok("see_capacity", here))):
            self.assertIn("vps", text, where)
            self.no_duty(text, where)
        for word in ("can: shell", "helper seen"):
            self.assertNotIn(word, seen)
        own_tid, own = self.normal_task()
        mine = hub.start_text("studio", own_tid)
        self.assertIn("Duties: Watch the plumtree refunds of each customer", mine)
        self.assertIn("GitHub acme/plumtree-web (read)", mine)
        self.assertIn("helper seen", self.ok("see_team", own))
        self.assertIn("NOT IN ORDER: no watch", self.ok("see_team", own))
        self.has_duty(self.ok("see_capacity", own), "the agent's own task")
        self.has_duty(hub.chat_team_once("studio"), "the owner chat")

    def test_a_target_reaches_a_persons_session_with_no_check_and_no_progress(self):
        """In Ana's window, the target's line keeps its words and its measure, and has no check and no progress: in
        the start, in see_standing, in a closed window's brief and in the news of a change of its check; see_standing
        there has no item of vps. The agent's own task and the owner chat read the check and the progress. The bug:
        "its check is the one of wake-up rule 9417; progress 41.5" reaches a colleague, who reads the target by
        design (L4) but not the agent's own work on it (standing_line, target_detail)."""
        acid, here, _ = self.window(ANA_WA, "How fast do you answer?")
        brief = hub.conversation_prompt("studio", hub.q1("SELECT * FROM conversations WHERE id=?", (acid,)),
                                        hub.q1("SELECT * FROM people WHERE id=?", (self.ana,)))
        for where, text in (("start", hub.start_text("studio", self.conversation_task(acid)["id"])),
                            ("see_standing", self.ok("see_standing", here)), ("brief", brief)):
            self.assertIn("Answer each customer within a day. [measure: replies within a day; reach 95", text, where)
            self.assertNotIn(self.CHECK, text, where)
            self.assertNotIn(self.PROGRESS, text, where)
        self.assertNotIn("plumtree", self.ok("see_standing", here))
        own_tid, own = self.normal_task()
        for where, text in (("own start", hub.start_text("studio", own_tid)), ("own see_standing",
                                                                                 self.ok("see_standing", own)),
                            ("owner chat", hub.chat_recap_text("studio"))):
            self.assertIn(f"{self.CHECK}; {self.PROGRESS}", text, where)
        self.assertIn("Keep the plumtree log short.", self.ok("see_standing", own))
        with hub.LOCK:          # the agent's own change of its own target, from no session of a person's
            hub.target_update("studio", self.target, {"how": "count the replies of each hour"}, None)
        self.says(ANA_WA, "And today?")
        news = self.ok("read_messages", here)
        self.assertIn("Standing item changed", news)
        self.assertIn("count the replies of each hour", news)
        self.assertNotIn(self.PROGRESS, news)
        mine = " ".join(e["text"] for e in hub.q("SELECT text FROM events WHERE task=? AND kind='say'", (own_tid,)))
        self.assertIn(f"count the replies of each hour; its check is the one of {self.CHECK}; {self.PROGRESS}", mine)

    def test_with_the_switch_off_a_persons_session_reads_the_duties_and_the_targets_check_as_before(self):
        """With people.apart off, Ana's start, see_team and see_capacity name vps's duty and its repository, and her
        start and see_standing give the target's check and progress and vps's item, as before piece 1 (each of them
        a substring of what each part gives). The bug: the label cuts what a person reads before the owner turns the
        switch on."""
        self.apart(False)
        acid, here, _ = self.window(ANA_WA, "Who works on what?")
        start = hub.start_text("studio", self.conversation_task(acid)["id"])
        self.assertIn("Duties: Watch the plumtree refunds of each customer", start)
        self.assertIn("GitHub acme/plumtree-web (read)", start)
        self.assertIn("NOT IN ORDER: no watch", self.ok("see_team", here))
        self.assertIn("[no watch]", self.ok("see_capacity", here))
        standing = self.ok("see_standing", here)
        for text in (start, standing):
            self.assertIn(f"{self.CHECK}; {self.PROGRESS}", text)
        self.assertIn("Keep the plumtree log short.", standing)

    def test_a_persons_see_capacity_names_each_agent_of_the_team_by_name_and_role_only(self):
        """In Ana's window of the lead, see_capacity names vps by name and role, with no secret that it may use, no
        knowledge file, no repository, no account, no server and no open task, also with filters; the lead's own task
        and the switch off read all of them, as before. The bug: a person learns through the lead which logins and
        files a colleague holds, how much its account has left and how much work it has (capacity_text)."""
        ref = "bws://11111111-2222-4333-8444-555555555555"
        hub.TEAM.setdefault("logins", {})[ref] = {"title": "Plumtree shop admin"}
        hub.TEAM["agents"]["vps"].update(secrets={ref: "use"}, repos={"acme/plumtree-web": "read"})
        self.normal_task(owner="vps", title="Count the boxes")
        _, here, _ = self.window(ANA_WA, "Who can help me?")
        _, own = self.normal_task()
        files = lambda agent, rev, strict=False: ["knowledge/plumtree-prices.md"] if agent == "vps" else []
        with patch.object(hub, "profile_knowledge_files", files):
            for args in ({}, {"expertise": "seo", "login": ref}):
                seen = self.ok("see_capacity", here, **args)
                self.assertIn("vps (VPS) [worker]", seen)
                for word in ("lumtree", ref, "ACCOUNTS", "SERVERS", "Open tasks", "secrets"):
                    self.assertNotIn(word, seen, args)
            mine = self.ok("see_capacity", own)
            self.apart(False)
            off = self.ok("see_capacity", here)
        for text in (mine, off):
            for word in ("Plumtree shop admin", "knowledge/plumtree-prices.md", "acme/plumtree-web", "ACCOUNTS",
                         "SERVERS", "Open tasks: "):
                self.assertIn(word, text)

    def test_a_persons_see_team_shows_no_report_and_the_session_decides_none(self):
        """In the work that Luis's window opened with the lead, see_team shows neither the report of its own part nor
        a report with no task, and decide_report is refused with APART_REPORT and decides nothing; with the switch off
        see_team shows both and the session has decide_report. The bug: a person reads what the team reports, which
        can name other people, and their words decide it (lead_overview, APART_TOOLS)."""
        lcid, _, _ = self.window(LUIS_WA, "Is my refund on its way?")
        work_tid, work = self.opened_work(lcid)
        with hub.LOCK, hub.transaction():
            part = hub.admit_task("studio", {"owner": "vps", "title": "Find the refund", "details": "",
                                             "done_when": "found", "needs": "none", "goal": None, "goal_id": None,
                                             "parent": work_tid, "follows": None, "case_id": None})
        t0 = hub.now()
        loose = hub.ins("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,severity,delivered,created,"
                        "request_id) VALUES('vps',NULL,'studio','outside_task','Ana asked for a refund twice.',"
                        "'info','delivered',?,'r-loose')", (t0,))
        hub.ins("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,severity,delivered,created,request_id) "
                "VALUES('vps',?,'studio','outside_task','The refund of Luis waits for the bank.','info','delivered',?,"
                "'r-part')", (part, t0))
        seen = self.ok("see_team", work)
        self.assertIn("Find the refund", seen)
        for word in ("REPORTS WAITING", "Ana asked", "waits for the bank", "decide_report"):
            self.assertNotIn(word, seen)
        self.assertNotIn("decide_report", self.names(work))
        self.assertEqual(self.refused("decide_report", work, report_id=hub.upref(loose), decision="noted"),
                         hub.APART_REPORT.format(tool="decide_report"))
        self.assertIsNone(hub.q1("SELECT decided FROM reports WHERE id=?", (loose,))["decided"])
        self.apart(False)
        seen = self.ok("see_team", work)
        self.assertIn("Ana asked for a refund twice.", seen)
        self.assertIn("The refund of Luis waits for the bank.", seen)
        self.assertIn("decide_report", self.names(work))

    def test_a_persons_start_names_no_person_of_another_agents_list(self):
        """Quilla is on vps's list only. The start of Ana's conversation task does not name her; the start of the
        agent's own task does, and so does Ana's start with the switch off. The bug: a person learns who else talks
        to the company's agents (people_elsewhere_text)."""
        self.person("Quilla Marsh", "peer", "34600789789@s.whatsapp.net", agents=("vps",))
        acid, _, _ = self.window(ANA_WA, "Who else do you work for?")
        anas = self.conversation_task(acid)["id"]
        self.assertNotIn("Quilla", hub.start_text("studio", anas))
        own_tid, _ = self.normal_task()
        self.assertIn("PEOPLE ON A COLLEAGUE'S LIST", hub.start_text("studio", own_tid))
        self.assertIn("Quilla Marsh (P-", hub.start_text("studio", own_tid))
        self.apart(False)
        self.assertIn("Quilla Marsh (P-", hub.start_text("studio", anas))

    def part_of_luis_work(self):
        """(the task that Luis's window opened with the lead, its part with vps, working)."""
        lcid, _, _ = self.window(LUIS_WA, "Is my refund on its way?")
        work_tid, _ = self.opened_work(lcid)
        with hub.LOCK, hub.transaction():
            part = hub.admit_task("studio", {"owner": "vps", "title": "Find the refund", "details": "",
                                             "done_when": "found", "needs": "none", "goal": None, "goal_id": None,
                                             "parent": work_tid, "follows": None, "case_id": None})
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), part))
        return work_tid, part

    def report_of_part(self, part, text):
        """vps's report_up from the session of `part`, at once, and the line that it filed for studio."""
        self.ok("report_up", ("test-generation", hub.tref(part), "1"), agent="vps", request_id=str(uuid.uuid4()),
                task_id=hub.tref(part), kind="outside_task", text=text, about=hub.tref(part), severity="now")
        return hub.q1("SELECT text FROM events WHERE agent='studio' AND kind='say' ORDER BY id DESC LIMIT 1")["text"]

    def test_a_report_of_a_persons_work_names_no_tool_that_its_session_lacks(self):
        """The report of a part of Luis's work reaches the lead's session of that work with "Your line decides it"
        and no decide_report, and requester_chase does not chase that session for it; with the switch off the line
        names decide_report and the chase names the report, as before. The bug: a person's session is told to call a
        tool that it does not have, and is chased again for a report that only the line can decide."""
        work_tid, part = self.part_of_luis_work()
        line = self.report_of_part(part, "The bank holds the plumtree refund.")
        self.assertIn("The bank holds the plumtree refund.", line)
        self.assertIn(hub.REPORT_LINE_DECIDES.strip(), line)
        self.assertNotIn("decide_report", line)
        work = hub.q1("SELECT * FROM tasks WHERE id=?", (work_tid,))
        self.assertIsNone(hub.requester_chase("studio", hub.now(), work))
        self.apart(False)
        line = self.report_of_part(part, "The bank asks for the plumtree form.")
        self.assertIn("Decide it with decide_report(", line)
        chase = hub.requester_chase("studio", hub.now(), work)
        self.assertIsNotNone(chase)
        self.assertIn("waits for decide_report", chase[0])

    def test_the_manager_decides_at_once_a_report_of_a_part_of_a_persons_work(self):
        """A "now" report of a part of Luis's work, while that work is open, is on the manager's list and the
        manager's decide_report decides it at once; with the switch off it waits for the lead and the manager is
        refused it, as before. The bug: no session can decide the report until Luis's task ends (APART_REPORT cuts
        his session's decide_report, and report_for_manager waited for lead_left)."""
        work_tid, part = self.part_of_luis_work()
        for text, apart in (("The bank holds the plumtree refund.", True), ("The bank asks for a form.", False)):
            self.apart(apart)
            self.report_of_part(part, text)
            rid = hub.q1("SELECT id FROM reports ORDER BY id DESC LIMIT 1")["id"]
            self.assertNotIn(hub.q1("SELECT state FROM tasks WHERE id=?", (work_tid,))["state"], hub.TERMINAL)
            self.assertEqual(rid in [r["id"] for r in hub.managers_reports()], apart)
            said, error = hub.call_tool("manager", "decide_report", {"report_id": hub.upref(rid), "decision": "noted"})
            self.assertEqual(not error, apart, said)
            self.assertEqual(hub.q1("SELECT decided FROM reports WHERE id=?", (rid,))["decided"] is not None, apart)
        self.assertIn("was reported to studio, not to you", said)

    def test_message_contact_to_a_person_whom_the_session_cannot_reach_names_nobody(self):
        """From Ana's window, message_contact to the P-<id> of a customer and of a colleague with no route answers
        APART_UNREACHED, with no name, and sends nothing; with the switch off the refusals name them, as before. The
        bug: Ana tries P-1, P-2 and so on and reads the names that her start does not give her (t_message_contact)."""
        bea = self.person("Bea Plumtree", "customer", test_contacts_v2.BEA)["id"]
        rosa = self.person("Rosa Plumtree", "peer", "34600999888@s.whatsapp.net")["id"]
        _, here, _ = self.window(ANA_WA, "Can you tell the others?")
        for apart in (True, False):
            self.apart(apart)
            for pid in (bea, rosa):
                said = self.refused("message_contact", here, person=f"P-{pid}", text="Hello from Ana's chat.",
                                    request_id=str(uuid.uuid4()))
                if apart:
                    self.assertEqual(said, hub.APART_UNREACHED)
                else:
                    self.assertIn("Plumtree", said)
        self.assertEqual(hub.q("SELECT id FROM conversations WHERE person IN (?,?)", (bea, rosa)), [])   # none sent

    def test_a_reused_request_id_tells_nothing_of_who_is_on_the_list(self):
        """Ana's window writes to Luis with request_id R, then calls again with R, and with no request_id, for Rosa,
        who is on the agent's list and cannot be reached, and for a P-<id> on no list: each answers APART_UNREACHED,
        and the exact repeat of the first call gives its first answer; with the switch off R with Rosa is "already
        used" and no request_id is refused for itself, as before. The bug: "already used for another call", or the
        refusal of a missing request_id, comes only for a person on the list, so the session confirms names and counts
        the P-ids (Door's read, round 6, M1)."""
        rosa = self.person("Rosa Plumtree", "peer", "34600999888@s.whatsapp.net")["id"]
        self.window(LUIS_WA, "Hello")
        _, here, _ = self.window(ANA_WA, "Tell Luis that the meeting moved.")
        call = {"person": f"P-{self.luis}", "text": "The meeting moved.", "request_id": str(uuid.uuid4())}
        first, error = hub.call_tool("studio", "message_contact", call, here)
        self.assertFalse(error, first)
        bare = {"text": call["text"]}         # call_tool does not hold the schema's `required`
        for who in ("Rosa Plumtree", f"P-{rosa}", "P-99999"):
            self.assertEqual(self.refused("message_contact", here, **dict(call, person=who)), hub.APART_UNREACHED, who)
            self.assertEqual(self.refused("message_contact", here, **dict(bare, person=who)), hub.APART_UNREACHED, who)
        again, error = hub.call_tool("studio", "message_contact", call, here)
        self.assertEqual((again, bool(error)), (first, False))         # the exact repeat sends nothing again
        self.apart(False)
        self.assertIn("already used for another call",
                      self.refused("message_contact", here, **dict(call, person="Rosa Plumtree")))
        self.assertNotEqual(self.refused("message_contact", here, **dict(bare, person="Rosa Plumtree")),
                            hub.APART_UNREACHED)

    def test_the_exact_repeat_of_a_persons_own_send_gets_its_first_answer(self):
        """The agent's own task and Luis's window each write to Ana, and then the owner pauses her conversation. The
        exact repeat from Luis's window gives back its "Sent as" and sends nothing again; the same request_id and
        text from Rosa's window, and the exact repeat of the agent's own call from Luis's window, give
        APART_UNREACHED; with the switch off that last one gives the first answer, as before. The bugs: a lost answer
        is followed by a false "Nothing was sent", and a new request_id sends the message again (rule 9); or a
        repeat of another label's call tells a session that Ana is on the list (Door's read of round 6, MUST)."""
        acid, _, _ = self.window(ANA_WA, "Hello.")
        self.person("Rosa Plumtree", "peer", "34600999888@s.whatsapp.net")
        _, rosa, _ = self.window("34600999888@s.whatsapp.net", "Hello too.")
        _, luis, _ = self.window(LUIS_WA, "Tell Ana that the meeting moved.")
        _, own = self.normal_task()
        self.reads(own, f"P-{self.ana}")
        mine = {"person": f"P-{self.ana}", "text": "The meeting is at ten.", "request_id": str(uuid.uuid4())}
        his = {"person": f"P-{self.ana}", "text": "The meeting moved.", "request_id": str(uuid.uuid4())}
        firsts = {}
        for name, context, call in (("own", own, mine), ("luis", luis, his)):
            firsts[name], error = hub.call_tool("studio", "message_contact", call, context)
            self.assertFalse(error, firsts[name])
            self.assertTrue(firsts[name].startswith("Sent as"), firsts[name])
        sent = lambda: hub.q1("SELECT COUNT(*) n FROM conversation_messages WHERE conversation=? AND who='agent'",
                              (acid,))["n"]
        before = sent()
        hub.q("UPDATE conversations SET state='paused' WHERE id=?", (acid,))
        again, error = hub.call_tool("studio", "message_contact", his, luis)
        self.assertEqual((again, bool(error)), (firsts["luis"], False))
        self.assertEqual(sent(), before)                            # nothing went again
        self.assertEqual(self.refused("message_contact", rosa, **his), hub.APART_UNREACHED)
        self.assertEqual(self.refused("message_contact", luis, **mine), hub.APART_UNREACHED)
        self.apart(False)
        again, error = hub.call_tool("studio", "message_contact", mine, luis)
        self.assertEqual((again, bool(error)), (firsts["own"], False))

    def test_no_person_is_no_label_of_a_repeat(self):
        """Two task sessions whose conversation is gone are both NO_PERSON. The first writes to Ana, and its receipt
        keeps no label; after the owner pauses her conversation, the second's exact repeat answers APART_UNREACHED.
        The bug: NO_PERSON is one label of many sessions, so "P-0" in a receipt gives one such session the answer of
        another's call, and tells it that Ana is on the list (Door's read of round 7, SHOULD)."""
        acid, _, _ = self.window(ANA_WA, "Hello.")
        gone = []
        for _ in range(2):
            tid = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt,"
                          "source_conversation) VALUES('A task','','done','none','studio','manager','working',?,1,"
                          "99999)", (hub.now(),))
            self.assertEqual(hub.apart_task_person(tid), hub.NO_PERSON)
            gone.append((hub.tref(tid), ("test-generation", hub.tref(tid), "1")))
        call = {"person": f"P-{self.ana}", "text": "The meeting moved.", "request_id": str(uuid.uuid4())}
        first, error = hub.call_tool("studio", "message_contact", dict(call, task_id=gone[0][0]), gone[0][1])
        self.assertFalse(error, first)
        self.assertTrue(first.startswith("Sent as"), first)
        receipt = hub.q1("SELECT receipt FROM tool_commands WHERE agent='studio' AND request_id=?",
                         (hub.request_ref(call),))["receipt"]
        self.assertNotIn("label", json.loads(receipt))
        hub.q("UPDATE conversations SET state='paused' WHERE id=?", (acid,))
        self.assertEqual(self.refused("message_contact", gone[1][1], **dict(call, task_id=gone[1][0])),
                         hub.APART_UNREACHED)

    def test_the_managers_line_of_a_report_of_a_persons_work_names_decide_report(self):
        """Luis's work with the lead has the manager as its requester, so its report goes to the manager with "Decide
        it with decide_report", and not with REPORT_LINE_DECIDES, while people.apart is on too: the manager's session
        is no person's, and the manager decides it. The bug: the line is chosen by the label of the reporting task,
        which filed_under gives back for a receiver with no subtasks (Door's read, M4)."""
        lcid, _, _ = self.window(LUIS_WA, "Is my refund on its way?")
        work_tid, work = self.opened_work(lcid)
        self.assertEqual(hub.q1("SELECT requester FROM tasks WHERE id=?", (work_tid,))["requester"], "manager")
        self.ok("report_up", work, request_id=str(uuid.uuid4()), task_id=hub.tref(work_tid), kind="outside_task",
                text="The bank holds the refund.", about=hub.tref(work_tid), severity="now")
        line = hub.q1("SELECT text FROM events WHERE agent='manager' AND kind='say' ORDER BY id DESC LIMIT 1")["text"]
        self.assertIn("The bank holds the refund.", line)
        self.assertIn("Decide it with decide_report(", line)
        self.assertNotIn(hub.REPORT_LINE_DECIDES.strip(), line)

    def test_message_contact_gives_one_answer_for_each_person_that_a_persons_session_cannot_reach(self):
        """From Ana's window, message_contact to a P-<id> that is on no list, to a colleague whom it cannot reach,
        by name, to a name of two people and to a bad id gives one answer, APART_UNREACHED; with the switch off they
        say which is which, as before. The bug: "person must be P-<id>", "2 people on your list are called ..." and
        a refusal with a name tell Ana who is on the agent's list (Door's read, M5)."""
        for n, name in enumerate(("Sam Plumtree", "Sam Plumtree", "Rosa Plumtree")):
            self.person(name, "peer", f"3460077700{n}@s.whatsapp.net")
        _, here, _ = self.window(ANA_WA, "Can you tell the others?")
        asks = ("P-99999", "Rosa Plumtree", "Sam Plumtree", "P-x7")
        for apart in (True, False):
            self.apart(apart)
            said = [self.refused("message_contact", here, person=who, text="Hello.", request_id=str(uuid.uuid4()))
                    for who in asks]
            if apart:
                self.assertEqual(set(said), {hub.APART_UNREACHED})
        self.assertTrue(said[0].startswith("person must be P-<id>"), said[0])
        self.assertIn("There is no chat to Rosa Plumtree", said[1])
        self.assertIn("2 people on your list are called Sam Plumtree", said[2])

    def test_a_persons_lead_session_reads_no_holder_of_the_access_that_a_part_needs(self):
        """vps's part of Luis's work asks for repo:acme/shop, which grok holds. The question's line in the lead's
        session of that work and see_team there name the access, and no holder and no level of it; with the switch
        off see_team says "Held now by grok (read)", as before. The bug: a person learns through the lead who in the
        fleet holds what (access_route; Door's read, SHOULD 1)."""
        hub.TEAM["agents"]["grok"]["repos"] = {"acme/shop": "read"}
        work_tid, part = self.part_of_luis_work()
        self.ok("ask_my_requester", ("test-generation", hub.tref(part), "1"), agent="vps", task_id=hub.tref(part),
                question="Which shop is it?", needs_access="repo:acme/shop")
        line = hub.q1("SELECT text FROM events WHERE agent='studio' AND kind='say' ORDER BY id DESC LIMIT 1")["text"]
        work = ("test-generation", hub.tref(work_tid), "1")
        for text in (line, self.ok("see_team", work)):
            self.assertIn("ACCESS NEEDED: vps needs", text)
            self.assertIn("pass_up=true", text)
            self.assertNotIn("grok", text)
        self.apart(False)
        self.assertIn("Held now by grok (read)", self.ok("see_team", work))

    def test_a_report_of_a_persons_work_says_the_same_as_no_report_of_another_label(self):
        """Two parts that report the same words to the lead, one of Luis's work and one of the lead's own, stay two
        reports while people.apart is on; with the switch off a third one says the same as the first, as before. The
        bug: "UP-2 says the same as UP-1" ties a person's report to another label's, and the decision on one comes
        back to the other with its note (report_head; Door's read, SHOULD 3)."""
        _, luis_part = self.part_of_luis_work()
        own_tid, _ = self.normal_task()
        with hub.LOCK, hub.transaction():
            own_part = hub.admit_task("studio", {"owner": "vps", "title": "Check the bank", "details": "",
                                                 "done_when": "checked", "needs": "none", "goal": None,
                                                 "goal_id": None, "parent": own_tid, "follows": None, "case_id": None})
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), own_part))

        def report(part):
            self.ok("report_up", ("test-generation", hub.tref(part), "1"), agent="vps", request_id=str(uuid.uuid4()),
                    task_id=hub.tref(part), kind="outside_task", text="The bank is down.")
            return hub.q1("SELECT id, collapsed_into FROM reports ORDER BY id DESC LIMIT 1")
        first = report(luis_part)
        self.assertIsNone(report(own_part)["collapsed_into"])
        self.apart(False)
        self.assertEqual(report(own_part)["collapsed_into"], first["id"])

    def test_a_persons_lead_session_reads_no_requester_or_task_of_another_label(self):
        """In Luis's work with the lead, restart_task of a part of the lead's own work is refused with no word of who
        acts on it and no id of the task above it; with the switch off the refusal says which session acts, as
        before. The bug: probing task ids gives a person the tasks and the names of other labels' work
        (acting_session_words; Door's read, NIT)."""
        work_tid, _ = self.part_of_luis_work()
        own_tid, _ = self.normal_task()
        with hub.LOCK, hub.transaction():
            other = hub.admit_task("studio", {"owner": "vps", "title": "Check the bank", "details": "",
                                              "done_when": "checked", "needs": "none", "goal": None, "goal_id": None,
                                              "parent": own_tid, "follows": None, "case_id": None})
        work = ("test-generation", hub.tref(work_tid), "1")
        args = {"task_id": hub.tref(other), "expected_attempt": 1, "reason": "It stopped."}
        said = self.refused("restart_task", work, request_id=str(uuid.uuid4()), **args)
        self.assertIn("is not a subtask of", said)
        self.assertNotIn("acts on it", said)
        self.assertNotIn(f"{hub.tref(own_tid)} ", said + " ")
        self.apart(False)
        self.assertIn(f"Your session of {hub.tref(own_tid)} acts on it.",
                      self.refused("restart_task", work, request_id=str(uuid.uuid4()), **args))

    def test_a_question_passed_up_to_a_persons_lead_session_names_no_holder(self):
        """grok, a lead under studio, passes up vps's question for repo:acme/shop, which studio holds, from its part of
        Luis's work. The notice in studio's session of that work names the access and no holder; with the switch off the
        same notice says "Held now by", as before. The bug: pass_notice gives a person who in the team holds what
        (access_route; Door's read of round 5, SHOULD 2). studio's session passes it no further, to the manager's: the
        bug there is that the free answer of a session that knows all comes into Luis's work. When studio's session
        ended, the manager acts for it: its card is refused, and its answer starts an answer session. The bug: its free
        words come into Luis's work in that way."""
        hub.TEAM["agents"]["grok"].update(role="lead", reports_to="studio")
        hub.TEAM["agents"]["vps"]["reports_to"] = "grok"
        hub.TEAM["agents"]["studio"]["repos"] = {"acme/shop": "read"}
        lcid, _, _ = self.window(LUIS_WA, "Which shop is it?")
        work_tid, _ = self.opened_work(lcid)
        parts = []
        for giver, owner, parent in (("studio", "grok", work_tid), ("grok", "vps", None)):
            with hub.LOCK, hub.transaction():
                parts.append(hub.admit_task(giver, {"owner": owner, "title": "Find the shop", "details": "",
                                                    "done_when": "found", "needs": "none", "goal": None,
                                                    "goal_id": None, "parent": parent or parts[-1], "follows": None,
                                                    "case_id": None}))
            hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), parts[-1]))
        mid, sub = parts
        self.ok("ask_my_requester", ("test-generation", hub.tref(sub), "1"), agent="vps", task_id=hub.tref(sub),
                question="Which shop is it?", needs_access="repo:acme/shop")
        qid = hub.q1("SELECT id FROM questions ORDER BY id DESC LIMIT 1")["id"]
        self.ok("answer", ("test-generation", hub.tref(mid), "1"), agent="grok", question_id=f"Q-{qid}", pass_up=True)
        line = hub.q1("SELECT text FROM events WHERE agent='studio' AND kind='say' ORDER BY id DESC LIMIT 1")["text"]
        self.assertIn(f"Question Q-{qid} from vps", line)
        self.assertIn("ACCESS NEEDED: vps needs", line)
        self.assertNotIn("Held now by", line)
        work = ("test-generation", hub.tref(work_tid), "1")
        said = self.refused("answer", work, question_id=f"Q-{qid}", pass_up=True)
        self.assertIn("answer it yourself, after your own one question with ask_my_requester", said)
        self.apart(False)
        notice = hub.pass_notice(hub.q1("SELECT * FROM questions WHERE id=?", (qid,)),
                                 hub.q1("SELECT * FROM tasks WHERE id=?", (sub,)), "grok", "studio", "studio", ["grok"],
                                 "")
        self.assertIn("Held now by studio (read)", notice)
        self.apart(True)
        self.answer_form("manager")
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (work_tid,))
        with self.assertRaisesRegex(hub.ToolError, "a session with that person's view answers it"):
            hub.need_question("manager", f"Q-{qid}")
        text, error = hub.call_tool("manager", "answer", {"question_id": f"Q-{qid}", "text": "Ana's shop."}, None)
        qu = hub.q1("SELECT * FROM questions WHERE id=?", (qid,))
        self.assertEqual((error, qu["answer"], self.task(qu["answer_task"])["owner"]), (False, None, "manager"), text)

        def again():
            """The same question from a new part of vps, passed up while Luis's work is open, which then ends."""
            hub.q("UPDATE tasks SET state='working' WHERE id=?", (work_tid,))
            with hub.LOCK, hub.transaction():
                one = hub.admit_task("grok", {"owner": "vps", "title": "Find the shop", "details": "",
                                              "done_when": "found", "needs": "none", "goal": None, "goal_id": None,
                                              "parent": mid, "follows": None, "case_id": None})
            hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), one))
            self.ok("ask_my_requester", ("test-generation", hub.tref(one), "1"), agent="vps", task_id=hub.tref(one),
                    question="Which shop is it?", needs_access="repo:acme/shop")
            q = hub.q1("SELECT id FROM questions ORDER BY id DESC LIMIT 1")["id"]
            self.ok("answer", ("test-generation", hub.tref(mid), "1"), agent="grok", question_id=f"Q-{q}",
                    pass_up=True)
            hub.q("UPDATE tasks SET state='completed' WHERE id=?", (work_tid,))
            text, error = hub.call_tool("manager", "answer", {"question_id": f"Q-{q}", "text": "Ana's shop."}, None)
            return text, error, hub.q1("SELECT * FROM questions WHERE id=?", (q,))
        # No agent can hold it (the manager's helper has no answer form): the manager reads that it ended, and how.
        # The bug: it reads that the hub answers it, and nothing else tells it (reader B's S1).
        hub.q("DELETE FROM machine_status WHERE agent='manager'")
        text, error, qu = again()
        self.assertFalse(error, text)
        self.assertEqual(qu["answer"], hub.answer_line("no_line", qu))
        self.assertEqual(text, f"Your text was not sent. Q-{qu['id']} ended: {qu['answer']}")
        # vps holds the access now: the hub's own words answer, and the manager reads that its text was not sent and
        # who gives the part a session with the access, which is told. The bug: the manager's text starts an answer
        # session, and nobody restarts the part (reader B's S2).
        hub.TEAM["agents"]["vps"]["repos"] = {"acme/shop": "read"}
        self.answer_form("manager")
        text, error, qu = again()
        self.assertEqual((error, qu["answer"], qu["answer_task"]), (False, "You hold this access now.", None), text)
        self.assertTrue(text.startswith('Your text was not sent: the hub answered "You hold this access now."'), text)
        self.assertIn("which restarts", text)
        # The access comes after the mark, and the part's own requester cannot act any more: the manager's answer
        # session answers, and the manager, which restarts the part, is told to. The bug: that session has no
        # restart_task, and nobody restarts the part (reader B's S1 of the second read).
        hub.TEAM["agents"]["vps"]["repos"] = {}
        text, error, qu = again()
        self.assertEqual((error, qu["answer"], self.task(qu["answer_task"])["owner"]), (False, None, "manager"), text)
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (mid,))
        hub.TEAM["agents"]["vps"]["repos"] = {"acme/shop": "read"}
        self.ok("answer", ("test-generation", hub.tref(qu["answer_task"]), "1"), agent="manager", text="Ana's shop.")
        line = hub.q1("SELECT text FROM events WHERE agent='manager' AND kind='say' ORDER BY id DESC LIMIT 1")["text"]
        self.assertIn(f'restart_task(task_id="{hub.tref(qu["task"])}"', line)

    def test_the_line_of_a_report_in_a_persons_session_has_no_hold_of_the_door(self):
        """The door holds plum-host, with the manager's reason in the hub's log. The report of a part of Luis's work
        that names plum-host reaches the lead's session of that work with no word of that hold; with the switch off
        the line carries the hold and its reason, as before. The bug: named_hold_notes puts the manager's reason into a
        person's session (Door's read of round 5, SHOULD 2)."""
        hub.TEAM["door"] = dict(hub.TEAM.get("door") or {}, holds={"plum-host": "parts"})
        hub.ins("INSERT INTO log(ts,agent,what) VALUES(?,'manager',?)",
                (hub.now(), "the door holds plum-host: parts (the manager's plumtree reason)"))
        _, part = self.part_of_luis_work()
        for apart, text in ((True, "plum-host does not answer."), (False, "plum-host does not answer at all.")):
            self.apart(apart)
            line = self.report_of_part(part, text)
            self.assertIn(text, line)
            self.assertEqual("The door holds plum-host" in line, not apart, line)
            self.assertEqual("plumtree reason" in line, not apart, line)

    def test_a_persons_start_names_no_agent_that_spent_its_allowance(self):
        """vps's session reached the limit of the provider account that studio shares. The start of Luis's work says
        that the allowance is used up, and names no other agent; the agent's own task and the switch off name vps, as
        before. The bug: the allowance line tells a person which other agent works on the same account
        (allowance_start_text; Door's read of round 5, NIT)."""
        t0 = hub.now()
        cause = hub.ins("INSERT INTO agent_limits(agent,since,until,reset_known,route) VALUES('vps',?,?,1,'primary')",
                        (t0, t0 + 3600))
        hub.ins("INSERT INTO agent_limits(agent,since,until,reset_known,route,cause) VALUES('studio',?,?,1,'primary',?)",
                (t0, t0 + 3600, cause))
        lcid, _, _ = self.window(LUIS_WA, "Is my refund on its way?")
        work_tid, _ = self.opened_work(lcid)
        own_tid, _ = self.normal_task()
        start = hub.allowance_start_text("studio", work_tid)
        self.assertIn("YOUR ALLOWANCE is used up.", start)
        self.assertNotIn("vps", start)
        self.assertIn("YOUR ALLOWANCE is used up: a session of vps", hub.allowance_start_text("studio", own_tid))
        self.apart(False)
        self.assertIn("YOUR ALLOWANCE is used up: a session of vps", hub.allowance_start_text("studio", work_tid))

    def test_the_news_of_a_target_reaches_a_persons_sessions_with_no_check_and_no_progress(self):
        """A change of the target reaches the session of Luis's work (standing_news_rows) and Ana's window
        (standing_pull) with no check and no progress, and Ana's closed brief has neither; with the switch off each
        of them has both, as before. The bug: one reader of a target's line reads it with no label, as the gate of
        standing_news_rows could be False and no test failed (Door's read, SHOULD 6)."""
        work_tid, _ = self.part_of_luis_work()
        acid, here, _ = self.window(ANA_WA, "How fast do you answer?")
        for apart, how in ((True, "count the replies of each hour"), (False, "count the replies of each week")):
            self.apart(apart)
            with hub.LOCK:
                hub.target_update("studio", self.target, {"how": how}, None)
            line = hub.q1("SELECT text FROM events WHERE task=? AND kind='say' AND json_extract(extra, "
                          "'$.standing') IS NOT NULL ORDER BY id DESC LIMIT 1", (work_tid,))["text"]
            self.says(ANA_WA, f"And now? {apart}")
            news = self.ok("read_messages", here)
            brief = hub.conversation_prompt("studio", hub.q1("SELECT * FROM conversations WHERE id=?", (acid,)),
                                            hub.q1("SELECT * FROM people WHERE id=?", (self.ana,)))
            for where, text in (("news of the work", line), ("window", news), ("brief", brief)):
                self.assertIn(how, text, where)
                self.assertEqual(self.CHECK in text, not apart, where)
                self.assertEqual(self.PROGRESS in text, not apart, where)


    def test_a_persons_start_names_no_tool_that_apart_tools_does_not_give(self):
        """The resumed start of Luis's work with the lead has each part that named such a tool: the lead's line,
        saved logins and create_login, a Telegram group, a part of a goal's step and a read message of vps that waits
        for its answer. It names no tool outside APART_TOOLS; with the switch off it names set_duty, change_duty,
        sign_in, create_login, save_key, save_trigger and message_agent, as before. The bug: a person's session is
        told to use a tool that call_tool refuses there (the lead's set_duty, the team's message_agent)."""
        lcid, _, _ = self.window(LUIS_WA, "Count my invoices, please.")
        work_tid, _ = self.opened_work(lcid)
        t0, ref = hub.now(), "bws://11111111-2222-4333-8444-555555555555"
        hub.TEAM.setdefault("logins", {})[ref] = {"title": "Shop admin"}
        hub.TEAM["agents"]["studio"].update(vault_create=True, secrets={ref: "use"})
        hub.TEAM["chat_apps"]["telegram-studio"] = {"app": "telegram", "label": "Studio TG", "agents": ["studio"],
                                                     "unknown": "ignore"}
        hub.q("INSERT INTO owner_handles(app,id,linked) VALUES('telegram','777001',?)", (t0,))
        hub.q("INSERT INTO chat_places(account,chat,kind,title,status,can_post,added_by,updated) VALUES("
              "'telegram-studio','-100123','group','Shop news','member',1,'777001',?)", (t0,))
        step = hub.ins("INSERT INTO goal_steps(goal,n,text,state,created,updated) VALUES(1,1,'Count the invoices',"
                       "'open',?,?)", (t0, t0))
        other, _ = self.normal_task(owner="vps", title="Count the invoices of April")
        with hub.LOCK, hub.transaction():           # Luis's session label, and not his to read (P22, apart_hides)
            followed = hub.admit_task("manager", {"owner": "vps", "title": "Look again at the invoices of May",
                                                  "details": "", "done_when": "looked", "needs": "none", "goal": None,
                                                  "goal_id": None, "parent": None, "follows": work_tid,
                                                  "case_id": None})
        hub.q("UPDATE tasks SET step=? WHERE id IN (?,?,?)", (step, work_tid, other, followed))
        event = hub.ins("INSERT INTO events(agent,kind,task,text,created,extra,read_at) VALUES('studio','say',?,"
                        "'AM from vps',?,'{}',?)", (work_tid, t0, t0))
        hub.q("INSERT INTO agent_messages(sender,sender_task,recipient,text,created,read_at,request_id,event_id,waits) "
              "VALUES('vps',?,'studio','Which month?',?,?,'am-1',?,1)", (other, t0, t0, event))
        cut = {t[1] for t in hub.TOOLS} - set(hub.APART_TOOLS)

        def named(tid, resume=True):
            text = hub.start_text("studio", tid, resume=resume, row=hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)))
            return {n for n in cut if re.search(rf"(?<![A-Za-z0-9_]){n}(?![A-Za-z0-9_])", text)}
        self.assertEqual(named(work_tid), set())
        self.assertEqual(named(self.conversation_task(lcid)["id"], resume=False), set())      # his window's start
        for title in ("Count the invoices of April", "Look again at the invoices of May"):    # parts of other labels
            self.assertNotIn(title, hub.start_text("studio", work_tid))
        self.apart(False)
        for title in ("Count the invoices of April", "Look again at the invoices of May"):
            self.assertIn(title, hub.start_text("studio", work_tid))
        self.assertLessEqual({"set_duty", "change_duty", "sign_in", "create_login", "save_key", "save_trigger",
                              "message_agent"}, named(work_tid))

    def test_a_persons_start_of_a_shell_off_agent_names_its_one_question_and_no_case_tool(self):
        """With studio's Shell box off, the start of the task that Luis's question opened, its details too, names no
        record_step, close_case or message_agent, says that a person's words drive it, and names its one question up
        and the agents that it can ask; with the switch off it has SHELL_OFF_RULE and the line that message_agent
        reaches, as before. The bug: the session is told to record a case's steps and to write to its line with tools
        that it does not have (SHELL_OFF_RULE, shell_line_text, the details that t_ask_team writes)."""
        hub.TEAM["agents"]["studio"]["can"] = []        # its Shell box off: each conversation of it is closed
        lcid, here, said = self.window(LUIS_WA, "Is my invoice paid?")
        self.ok("ask_team", here, question="Is the invoice of Luis paid?", messages=[f"CM-{said['id']}"])
        tid = hub.q1("SELECT id FROM tasks WHERE source_conversation=? AND source_message IS NULL ORDER BY id DESC "
                     "LIMIT 1", (lcid,))["id"]
        start = hub.start_text("studio", tid)
        for words in (hub.SHELL_OFF_APART + hub.ASK_UP_RULE, "YOUR LINE, the agents that ask_my_requester can name",
                      "ask one question with ask_my_requester: this task waits",
                      "You cannot keep a wish for the whole team here"):
            self.assertIn(words, start)
        for word in ("record_step", "close_case", "message_agent"):
            self.assertNotIn(word, start)
        self.apart(False)
        start = hub.start_text("studio", tid)
        self.assertIn(hub.SHELL_OFF_RULE, start)
        self.assertIn("YOUR LINE, the agents that message_agent reaches", start)
        self.ok("ask_team", here, question="Is the invoice of June paid?", messages=[f"CM-{said['id']}"])
        later = hub.q1("SELECT id FROM tasks WHERE source_conversation=? AND source_message IS NULL ORDER BY id DESC "
                       "LIMIT 1", (lcid,))["id"]
        self.assertIn("ask with message_agent and waits=true", hub.start_text("studio", later))

    def test_a_persons_start_names_only_the_people_whom_its_message_contact_reaches(self):
        """Luis has a conversation with studio, and Rosa, a peer on its list, has none and no other route. The start of
        Ana's conversation task names Ana and Luis and not Rosa, and no message_agent; the agent's own task and Ana's
        start with the switch off name Rosa too. The bug: a person learns the name of a colleague whom their session
        cannot write to (contacts_start_text, apart_reaches)."""
        self.person("Rosa Plumtree", "peer", "34600999888@s.whatsapp.net")
        self.window(LUIS_WA, "Hello")
        acid, _, _ = self.window(ANA_WA, "Who else is on your list?")
        anas = self.conversation_task(acid)["id"]
        start = hub.start_text("studio", anas)
        self.assertIn("PEOPLE ON YOUR LIST", start)
        self.assertIn(f"Ana (P-{self.ana}, peer)", start)
        self.assertIn(f"Luis (P-{self.luis}, peer)", start)
        self.assertNotIn("Rosa", start)
        self.assertNotIn("message_agent reaches only", start)
        own_tid, _ = self.normal_task()
        self.assertIn("Rosa Plumtree (P-", hub.start_text("studio", own_tid))
        self.apart(False)
        start = hub.start_text("studio", anas)
        self.assertIn("Rosa Plumtree (P-", start)
        self.assertIn("message_agent reaches only the agents of your team", start)


class P23(Apart):
    """P23: a person's session names in follows only a task that its person may read."""

    def test_create_task_follows_no_task_of_another_person(self):
        """The work that Luis's window opened with the lead gives vps no part that follows Ana's conversation task;
        with the switch off it may. The bug: check_task takes the follows link, and the part's start carries Ana's
        result (the fit reader of R3, S3)."""
        hub.TEAM["agents"]["studio"]["role"] = "lead"
        hub.TEAM["agents"]["vps"]["reports_to"] = "studio"
        acid, _, _ = self.window(ANA_WA, "Find my invoice of May.")
        anas = self.conversation_task(acid)["id"]
        lcid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        _, work = self.opened_work(lcid)
        part = {"owner": "vps", "title": "Look again at the invoice", "done_when": "looked", "follows": hub.tref(anas)}
        self.assertIn("is not this person's to read", self.refused("create_task", work, **part))
        self.apart(False)
        self.assertNotIn("is not this person's to read", hub.call_tool("studio", "create_task", part, work)[0])

    def test_open_work_follows_no_task_of_another_person(self):
        """Ana's window opens no work that follows Luis's finished conversation task, and opens one that follows her
        own; with the switch off it follows Luis's, as today. The bug: the start of Ana's new work carries Luis's
        result and notes (warm_follows), and its result goes back to Ana."""
        lcid, luis_here, luis_said = self.window(LUIS_WA, "Is my order sent?")
        luis_task = self.conversation_task(lcid)["id"]
        self.ok("reply", luis_here, text="Yes, it went out today.", in_reply_to=f"CM-{luis_said['id']}")
        acid, here, said = self.window(ANA_WA, "Is my order sent too?")
        ana_task = self.conversation_task(acid)["id"]
        self.ok("reply", here, text="Not yet.", in_reply_to=f"CM-{said['id']}")
        self.assertIn("is not this person's to read", self.refused(
            "open_work", here, title="Look again at the order", details="Check it.", follows=hub.tref(luis_task)))
        self.assertIn("Opened T-", self.ok("open_work", here, title="Look again at my order", details="Check it.",
                                           follows=hub.tref(ana_task)))
        self.apart(False)
        self.assertIn("Opened T-", self.ok("open_work", here, title="Look again at the order", details="Check it.",
                                           follows=hub.tref(luis_task)))


class P9(Apart):
    """P9 (b5-privacy.md R4, with the area's decisions on piece 2's readers): a person's session reads the company's
    lessons and its own, and its own notes only, and writes its own only; no other session reads a person's lesson.
    Each writer gives studio a lesson and notes with a word of its own: the agent's own work, a task that the owner
    chat opened, Ana's window and Luis's window, and a lesson from before the labels."""

    WORD = {"own": "zebrawide", "owner": "kiwiowner", "ana": "mangoana", "luis": "pearluis", "old": "plumold"}

    def lesson(self, context, word, **more):
        """A lesson of `word` from the session of `context`: its row."""
        self.ok("remember", context, request_id=str(uuid.uuid4()), about=word,
                text=f"The invoices of {word}: they go out on Monday, as the last orders showed.",
                prevents="Sending the invoices late.", **more)
        return hub.q1("SELECT * FROM memories ORDER BY id DESC LIMIT 1")

    def notes(self, context, text):
        return self.ok("write_notes", context, request_id=str(uuid.uuid4()), text=text, why="What the work showed.")

    def owner_work(self):
        """A task that studio's owner chat opened with start_task, working, and the context of its session."""
        code, sent = self.request("/ui/messages", self.command(recipient="studio", text="Count the invoices of May."))
        self.assertEqual(code, 200, sent)
        self.ok("read_messages", CHAT)
        self.ok("start_task", CHAT, in_reply_to=sent["request_id"], title="Count the May invoices",
                done_when="The owner has the count.")
        tid = hub.task_of_message("studio", sent["request_id"])
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), tid))
        return tid, self.task_context(tid)

    def task_context(self, tid):
        return ("test-generation", hub.tref(tid), "1")

    def old_lesson(self, word="plumold"):
        """A lesson as a release before the labels left it: no label."""
        mid = hub.ins("INSERT INTO memories(agent,about,text,prevents,created,request_id) VALUES('studio',?,?,"
                      "'Sending the invoices late.',?,'old-1')",
                      (word, f"The invoices of {word}: they go out on Monday, as the last orders showed.", hub.now()))
        with hub.LOCK, hub.transaction():
            hub.memory_indexed(mid)
        return mid

    def written(self):
        """Each writer's lesson and notes, in the order in which each session read the notes before it wrote them:
        {writer: lesson row}, and the windows of Ana and Luis (conversation id, context)."""
        _, own = self.normal_task()
        rows = {"own": self.lesson(own, self.WORD["own"])}
        self.notes(own, "notezebra: read the shop's totals first.")
        _, owner = self.owner_work()            # its start read the notes of the agent's own work
        rows["owner"] = self.lesson(owner, self.WORD["owner"], new=True)
        self.notes(owner, "notezebra: read the shop's totals first.\nnotekiwi: round to whole euros.")
        ana, luis = self.window(ANA_WA, "My invoice is late."), self.window(LUIS_WA, "Count the invoices of May.")
        rows["ana"] = self.lesson(ana[1], self.WORD["ana"])
        self.notes(ana[1], "notemango: Ana reads in Spanish.")
        rows["luis"] = self.lesson(luis[1], self.WORD["luis"])      # close to Ana's: it shows none of her words
        self.notes(luis[1], "notepear: Luis reads on his phone.")
        rows["old"] = hub.q1("SELECT * FROM memories WHERE id=?", (self.old_lesson(),))
        return rows, ana[:2], luis[:2]

    def test_a_persons_session_reads_the_companys_lessons_and_its_own_and_only_its_own_notes(self):
        """Luis's start (his work's and his window's brief), recall, its search and see_notes give his own lesson and
        notes and the company's lessons, and nothing of Ana's, of the owner's work or from before the labels, and no
        notes but his own, which no version of the agent's notes carries into his sessions. The bug: a memory read
        with no label gives Luis what Ana or the owner told the agent (P9: "a lesson of the owner's chat too"), or
        the agent's own work's notes, built on the owner's version, give him the owner's lines."""
        rows, _, (lcid, here) = self.written()
        self.assertEqual({k: r["label"] for k, r in rows.items()},
                         {"own": hub.LABEL_OWN, "owner": hub.LABEL_OWNER, "ana": self.ana, "luis": self.luis,
                          "old": None})
        mine = ("zebrawide", "pearluis", "notepear")
        others = ("kiwiowner", "mangoana", "plumold", "notekiwi", "notemango", "notezebra")
        work, _ = self.opened_work(lcid, title="Count the invoices of May")
        brief = hub.start_text("studio", self.conversation_task(lcid)["id"])
        self.assertIn(hub.MEMORY_BLOCK_HEAD.strip() + " 2 lessons", brief)
        for text in (hub.start_text("studio", work), brief, self.ok("recall", here),
                     self.ok("recall", here, search="invoices"), self.ok("see_notes", here)):
            for word in others:
                self.assertNotIn(word, text)
        start = hub.start_text("studio", work)
        for word in mine:
            self.assertIn(word, start)
        self.assertEqual(self.refused("recall", here, memory=hub.mref(rows["ana"]["id"])),
                         f"There is no memory {hub.mref(rows['ana']['id'])}.")

    def test_a_persons_lesson_steers_no_session_of_another_label(self):
        """The start of the agent's own task and of the owner's task, whose words match each lesson, the agent's own
        recall and its close lessons give the company's, the owner's and the old lesson and no person's; it replaces
        no person's lesson either. The bug: Luis's lesson ("send me each rep's numbers") leads the agent's own work,
        which knows all, to send Luis what Ana told it (the reader A of piece 2, M2)."""
        rows, _, _ = self.written()
        own_tid, own = self.normal_task(title="Count the invoices of May")
        owner_tid, _ = self.owner_work()
        for text in (hub.start_text("studio", own_tid), hub.start_text("studio", owner_tid),
                     self.ok("recall", own, every=True)):
            for word in ("zebrawide", "kiwiowner", "plumold"):
                self.assertIn(word, text)
            for word in ("mangoana", "pearluis"):
                self.assertNotIn(word, text)
        close = self.ok("remember", own, request_id=str(uuid.uuid4()), about="invoices",
                        text="The invoices of everyone: they go out on Monday, as the last orders showed.",
                        prevents="Sending the invoices late.")
        self.assertTrue(close.startswith("Nothing is written yet"), close)       # the close lessons that it reads
        for word in ("mangoana", "pearluis"):
            self.assertNotIn(word, close)
        self.assertEqual(self.refused("remember", own, request_id=str(uuid.uuid4()), about="invoices",
                                      text="The invoices go out on Friday now.", prevents="Sending them on Monday.",
                                      instead_of=hub.mref(rows["ana"]["id"])),
                         f"There is no memory {hub.mref(rows['ana']['id'])}.")

    def test_a_persons_session_writes_its_own_memory_only(self):
        """Luis's window replaces and removes no lesson of the company's and none of Ana's, and the words of each
        refusal say nothing of hers; his notes leave the agent's notes, which the owner reads and restores, as they
        were; he removes his own lesson. The bug: a person's session removes or rewrites what each session reads, or
        the owner's restore of a revision number that only Luis's notes have makes his words the agent's."""
        rows, _, (_, here) = self.written()
        self.assertIn("is a lesson of the company's", self.refused(
            "remember", here, request_id=str(uuid.uuid4()), about="pearluis", text="The invoices go out on Friday now.",
            prevents="Sending them on Monday.", instead_of=hub.mref(rows["own"]["id"])))
        for tool, args in (("remember", {"about": "pearluis", "text": "The invoices go out on Friday now.",
                                         "prevents": "Sending them on Monday.",
                                         "instead_of": hub.mref(rows["ana"]["id"])}),
                           ("forget", {"memory": hub.mref(rows["ana"]["id"]), "reason": "Luis says so."}),
                           ("forget", {"memory": hub.mref(rows["owner"]["id"]), "reason": "Luis says so."})):
            self.assertEqual(self.refused(tool, here, request_id=str(uuid.uuid4()), **args),
                             f"There is no memory {args.get('instead_of') or args['memory']}.")
        self.assertIn("is a lesson of the company's", self.refused(
            "forget", here, request_id=str(uuid.uuid4()), memory=hub.mref(rows["own"]["id"]), reason="Luis says so."))
        self.assertIsNone(hub.q1("SELECT * FROM memories WHERE dropped IS NOT NULL"))
        for n in (2, 3):                        # his revisions 2 and 3; the agent's notes have 1 and 2
            self.notes(here, f"notepear{n}: Luis reads on his phone.")
        self.assertNotIn("notepear", hub.notes_view("studio")["text"])
        self.assertEqual({r["person"] for r in hub.q("SELECT person FROM agent_notes WHERE text LIKE 'notepear%'")},
                         {self.luis})
        with hub.LOCK, self.assertRaises(hub.Refusal):
            hub.notes_restore("studio", 3, hub.now())
        self.ok("forget", here, request_id=str(uuid.uuid4()), memory=hub.mref(rows["luis"]["id"]), reason="Wrong.")

    def test_an_old_lesson_reaches_people_when_the_agents_own_work_writes_it_again(self):
        """A lesson with no label reaches no person's session; once the agent's own work writes it again (remember
        instead_of, as its review does), Luis reads it. The bug: an old row reads as the company's, or the review's
        rewrite keeps it hidden from people for good."""
        old = self.old_lesson()
        _, here = self.window(LUIS_WA, "Hello")[:2]
        self.assertNotIn("plumold", self.ok("recall", here, every=True))
        _, own = self.normal_task()
        again = self.lesson(own, "plumnew", instead_of=hub.mref(old))
        self.assertEqual(again["label"], hub.LABEL_OWN)
        self.assertIn("plumnew", self.ok("recall", here, every=True))

    def test_a_removal_deletes_the_persons_lessons_and_notes_with_their_words(self):
        """The owner removes Ana: her lessons (of her window and of the work that she asked for, which stays) and her
        notes go, out of the search index and the history, and the call records of those writes, a refusal that
        showed her notes among them, lose their words; Luis's and the company's stay. The bug: her words stay in a
        lesson, in an index that a search reaches, or in a receipt that a repeat of the call gives back."""
        rows, (acid, ana_here), _ = self.written()
        work, work_here = self.opened_work(acid, title="Send the invoices of May")      # its start read her notes
        kept = self.lesson(work_here, "mangowork", new=True)       # beside her window's, which is close to it
        self.assertEqual(kept["label"], self.ana)
        self.notes(ana_here, "notemango2: Ana reads in Spanish, and short.")
        self.assertIn("notemango2", self.refused("write_notes", work_here, request_id=str(uuid.uuid4()),
                                                 text="notemango3: Ana reads.", why="What the work showed."))
        hub.history_catch_up(60)
        self.assertTrue(hub.q("SELECT 1 FROM history WHERE text LIKE '%mangowork%'"))
        code, data = self.change(self.ana, delete=True)
        self.assertEqual(code, 200, data)
        self.assertEqual(hub.q("SELECT id FROM memories WHERE label=?", (self.ana,)), [])
        self.assertEqual(hub.q("SELECT id FROM agent_notes WHERE person=? OR text LIKE '%notemango%'", (self.ana,)), [])
        self.assertEqual(hub.q("SELECT id FROM history WHERE text LIKE '%mango%'"), [])
        if hub.MEMORY_FTS[0]:
            self.assertEqual(hub.q("SELECT rowid FROM memory_fts WHERE memory_fts MATCH 'mangoana OR mangowork'"), [])
        said = [f"{r['args']} {r['detail']}" for r in hub.q("SELECT args, detail FROM calls WHERE task=?", (work,))]
        said += [r["receipt"] for r in hub.q("SELECT receipt FROM tool_commands WHERE tool IN ('remember',"
                                             "'write_notes')")]
        self.assertEqual([x for x in said if "mango" in x], [])
        self.assertEqual({r["id"] for r in hub.q("SELECT id FROM memories")},
                         {rows[k]["id"] for k in ("own", "owner", "luis", "old")})
        self.assertIsNotNone(hub.q1("SELECT 1 FROM tasks WHERE id=?", (work,)))      # the work itself stays

    def test_with_the_switch_off_memory_is_as_before_and_gives_people_nothing_at_the_switch(self):
        """With people.apart off, Luis's window reads Ana's lesson, his notes are the agent's notes, the agent's own
        work writes an old lesson again, and the removal of Ana keeps her lesson (owner API 1.232); no row gets a
        label. When the switch then goes on, Luis reads none of those lessons. The bug: the label narrows a read or a
        removal before the owner turns the switch on, or a row of that time reads as the company's at the switch
        (the reader B of piece 2, M2)."""
        self.apart(False)
        old = self.old_lesson()
        (_, ana_here), (_, here) = self.window(ANA_WA, "Hello")[:2], self.window(LUIS_WA, "Hello")[:2]
        anas = self.lesson(ana_here, "mangoana", new=True)          # beside the old one, which is close to it
        self.assertIn("mangoana", self.ok("recall", here))
        self.notes(here, "notepear: Luis reads on his phone.")
        self.assertIn("notepear", hub.notes_view("studio")["text"])
        _, own = self.normal_task()
        again = self.lesson(own, "plumnew", instead_of=hub.mref(old))
        self.assertEqual((anas["label"], again["label"]), (None, None))
        code, data = self.change(self.ana, delete=True)
        self.assertEqual(code, 200, data)
        self.assertIsNotNone(hub.q1("SELECT 1 FROM memories WHERE id=?", (anas["id"],)))
        self.apart(True)
        listed = self.ok("recall", here, every=True)
        for word in ("mangoana", "plumnew", "plumold"):
            self.assertNotIn(word, listed)
        self.assertNotIn("notepear", self.ok("see_notes", here))


class Locked(Apart):
    """B5 piece 4, R7: while people.apart is on, a person's window and each task with a person's label start in the
    locked form (the pinned Claude, as a Shell-off session starts), and work that cannot start so is refused."""

    def setUp(self):
        super().setUp()
        hub.TEAM["mcp"] = {"crm": {"title": "CRM", "url": "https://crm.example.com/mcp"},
                           "local": {"title": "Local", "url": "http://127.0.0.1:8123/mcp"},
                           "files": {"title": "Files", "command": "files-mcp"}}
        hub.TEAM["agents"]["studio"].update(can=["shell", "web"], tools=["crm", "local", "files", "github"],
                                            web_hosts=["docs.example.com"], repos={"acme/site": "write"})

    def locked(self):
        """The locked start of studio: the closed runtime, web search and no page fetch, its one remote server."""
        return {"runtime": hub.setting("conversations.closed_runtime"),
                "version": hub.setting("conversations.closed_version"), "built_ins": ["WebSearch"],
                "servers": ["crm"], "locked": True}

    def test_a_persons_window_starts_locked_with_remote_servers_and_web_search_only(self):
        """Luis's window starts in mode locked, from a closed start with web search, no page fetch and only the remote
        server (no program, no server on this machine's address), and its prompt and brief say that it is locked;
        with the switch off it starts with the agent's own tools again. The bug: a person's window runs with the
        agent's shell, or loads a program server, which runs as the agent's user beside its other sessions."""
        cid = self.says(LUIS_WA, "Hello")["conversation"]
        start = hub.conversation_start("studio", cid)
        self.assertEqual((start["closed"], start["mode"], start["shell_off"]), (False, hub.LOCKED_MODE, self.locked()))
        self.assertIn(hub.LOCKED_HOW, start["prompt"])
        self.assertEqual(hub.conversation_modes("studio")[str(cid)], hub.LOCKED_MODE)
        brief = self.ok("read_messages", self.context(cid))
        self.assertIn(hub.LOCKED_HOW, brief)
        self.assertNotIn("do not read that chat's records or its screen with your shell", brief)
        self.apart(False)
        start = hub.conversation_start("studio", cid)
        self.assertEqual((start["mode"], "shell_off" in start), ("tools", False))
        self.assertNotIn(hub.LOCKED_HOW, start["prompt"])

    def test_a_window_whose_helper_cannot_hold_it_waits_and_the_owner_reads_why(self):
        """With studio's helper older than the locked form, a start of Luis's window is refused with the owner's
        reason, his next message reads that studio cannot chat now, and the owner's view of his list says the reason.
        The bug: the window starts as before, with the agent's own tools, while people are apart."""
        cid = self.says(LUIS_WA, "Hello")["conversation"]
        helper_reports("studio", hub.CONVERSATION_TASKS)
        why = hub.locked_form_refusal("studio")
        self.assertIn("older than the locked form", why)
        with self.assertRaises(hub.Refusal) as refused:
            hub.conversation_start("studio", cid)
        self.assertEqual((refused.exception.status, str(refused.exception)), (409, f"C-{cid} waits: {why}"))
        luis = hub.q1("SELECT * FROM people WHERE id=?", (self.luis,))
        self.assertEqual(hub.conversation_refusal("studio", luis), f"{hub.agent_display('studio')} cannot chat now.")
        self.assertEqual(hub.person_agent_view("studio", luis)["says"], why)

    def test_the_work_that_a_persons_window_opens_starts_locked_and_the_agents_own_does_not(self):
        """The task that Luis's window opened, and its next attempt, start with the locked start and its start text
        says that it is locked; the agent's own task starts as before, and so does Luis's work with the switch off.
        The bug: the work that a person's window opens runs in a session with the agent's shell."""
        cid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        tid, _ = self.opened_work(cid)

        def start(task):
            e = hub.q1("SELECT * FROM events WHERE kind='task' AND task=? ORDER BY id DESC LIMIT 1", (task,))
            return json.loads(e["extra"]), e["text"]
        extra, text = start(tid)
        self.assertEqual(extra["shell_off"], self.locked())
        self.assertIn(hub.LOCKED_LINE.strip(), text)
        row = self.task(tid)
        event = hub.attempt_event(row)          # as its callers make it: before the transaction
        with hub.LOCK, hub.transaction():
            hub.attempt_rows(row, "restarted", event, hub.now())
        self.assertEqual(start(tid)[0]["shell_off"], self.locked())
        own, _ = self.normal_task()
        self.assertEqual(("shell_off" in start(own)[0], hub.LOCKED_LINE.strip() in start(own)[1]), (False, False))
        self.apart(False)
        tid, _ = self.opened_work(cid, title="Count the invoices of June")
        self.assertNotIn("shell_off", start(tid)[0])

    def test_a_locked_session_has_the_repository_calls_of_the_agents_own_repositories(self):
        """Luis's locked window and its work are offered the door's repository calls, for the repositories that studio
        holds at their levels, and a call outside them is refused before any token; with the switch off his window
        (with the agent's own tools) has none. The bug: the locked form loses the repository work that R7 gives it,
        or reaches a repository that the agent does not hold."""
        cid, here, _ = self.window(LUIS_WA, "Fix the typo on the site, please.")
        _, work = self.opened_work(cid, title="Fix the typo on the site")
        for context in (here, work):
            self.assertLessEqual(set(hub.REPO_CALLS), self.names(context))
            self.assertEqual(hub.door_scope("studio", context)["grants"], {"repo:acme/site": "write"})
        with patch.object(hub, "thread_token", side_effect=AssertionError("no token outside the list")):
            text = self.refused("repo_read", work, repo="acme/other", path="README.md")
        self.assertIn(hub.SCOPE_OUTSIDE, text)
        self.apart(False)
        self.assertEqual(set(hub.REPO_CALLS) & self.names(here), set())

    def test_work_that_cannot_start_locked_is_refused_where_it_is_asked_for(self):
        """A part of Luis's work for vps, a Codex agent, is refused with the reason, and so are open_work in his window
        and ask_team in a customer's window once studio's helper is older than the locked form. The bug: such work is
        opened, and its session starts on an agent or a helper that cannot hold it (or never starts)."""
        hub.TEAM["agents"]["vps"]["reports_to"] = "studio"
        cid, here, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        _, work = self.opened_work(cid)
        text = self.refused("create_task", work, owner="vps", title="Count the May invoices", done_when="counted")
        self.assertEqual(text, f"vps cannot take a part of a person's work now: {hub.locked_form_refusal('vps')}")
        bea_wa = test_contacts_v2.BEA
        self.person("Bea", "customer", bea_wa)
        _, theirs, said = self.window(bea_wa, "Where is my parcel?")
        helper_reports("studio", hub.CONVERSATION_TASKS)
        words = hub.locked_work_refusal("studio")
        self.assertEqual(self.refused("open_work", here, title="More", details="Count June too."), words)
        self.assertEqual(self.refused("ask_team", theirs, question="Where is it?", messages=[f"CM-{said['id']}"]),
                         words)


    def start(self, tid):
        """The extra block and the text of task `tid`'s newest start event."""
        e = hub.q1("SELECT * FROM events WHERE kind='task' AND task=? ORDER BY id DESC LIMIT 1", (tid,))
        return json.loads(e["extra"]), e["text"]

    def test_a_shell_off_agents_person_task_loads_only_remote_servers_and_no_page_fetch(self):
        """With studio's Shell box off, Luis's question (ask_team from his closed window) starts with the Shell-off
        start, but of its servers only the remote one, no page fetch, no host list and "locked": true, and its text
        names no host list; with the switch off the same question loads each server and the host list. The bug: a
        colleague's task of a Shell-off agent loads a program server (as @playwright/mcp, which opens file:/// pages
        of the agent's user and reads other people's records) or fetches pages (Door's read of piece 4, MUST)."""
        hub.TEAM["agents"]["studio"]["can"] = ["web"]
        cid, here, said = self.window(LUIS_WA, "Is my invoice paid?")
        self.ok("ask_team", here, question="Is the invoice of May paid?", messages=[f"CM-{said['id']}"])
        tid = hub.q1("SELECT MAX(id) id FROM tasks WHERE source_conversation=?", (cid,))["id"]
        extra, text = self.start(tid)
        self.assertEqual(extra["shell_off"]["servers"], ["crm"])
        self.assertEqual((extra["shell_off"]["locked"], "web_hosts" in extra["shell_off"],
                          hub.WEB_PAGES in extra["shell_off"]["built_ins"]), (True, False, False))
        self.assertNotIn("your host list", text)
        self.apart(False)
        self.ok("ask_team", here, question="Is the invoice of June paid?", messages=[f"CM-{said['id']}"])
        extra, text = self.start(hub.q1("SELECT MAX(id) id FROM tasks WHERE source_conversation=?", (cid,))["id"])
        self.assertIn("files", extra["shell_off"]["servers"])
        self.assertEqual((extra["shell_off"]["web_hosts"], "locked" in extra["shell_off"]),
                         (["docs.example.com"], False))
        self.assertIn("your host list", text)

    def test_a_part_or_a_follow_up_of_a_persons_work_starts_locked_whoever_gives_it(self):
        """A part of Luis's work for kit (another Claude agent) starts locked; the manager's follow-up of his finished
        task (for studio) starts locked too, is refused with needs browser, and is refused for vps, a Codex agent.
        The bug: the gates read only the caller's label, so a follow-up that the manager gives with the person's label
        (P22) gets the agent's own browser, or starts on a helper that cannot hold it, and is stuck."""
        hub.TEAM["agents"]["kit"] = {"role": "worker", "runtime": "claude", "machine": "studio-host",
                                     "can": ["shell", "browser"], "reports_to": "studio"}
        hub.know("kit")
        helper_reports("kit", hub.CONVERSATION_TASKS, hub.LOCKED_FORM)
        cid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        tid, work = self.opened_work(cid)
        self.ok("create_task", work, owner="kit", title="Count the May invoices", done_when="counted")
        part = hub.q1("SELECT MAX(id) id FROM tasks WHERE owner='kit'")["id"]
        self.assertTrue(self.start(part)[0]["shell_off"]["locked"])
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (tid,))
        hub.CALL.context = None         # the manager's own call
        hub.TEAM["agents"]["studio"]["can"] = ["shell", "web", "browser"]
        follow = {"owner": "studio", "title": "Look again at the count", "done_when": "looked",
                  "follows": hub.tref(tid)}
        with self.assertRaises(hub.ToolError) as refused:
            hub.t_create_task("manager", dict(follow, needs="browser"))
        self.assertIn("needs browser or screen is not for a person's work", str(refused.exception))
        with self.assertRaises(hub.ToolError) as refused:
            hub.t_create_task("manager", dict(follow, owner="vps"))
        self.assertEqual(str(refused.exception), f"vps cannot take a part of a person's work now: "
                                                 f"{hub.locked_form_refusal('vps')}")
        hub.t_create_task("manager", follow)
        later = hub.q1("SELECT MAX(id) id FROM tasks WHERE owner='studio'")["id"]
        self.assertEqual((hub.task_person(later), self.start(later)[0]["shell_off"]["locked"]), (self.luis, True))


MIB = 1 << 20
TWO_PLACES = {"memory_max": 7000 * MIB, "swap_max": None, "swap_total": 1910 * MIB, "swap_current": 0, "swap_peak": 0,
              "oom": 0, "swap_fail": 0, "full_us": 0}     # user.slice of a server whose two agents with a shell get two


class Step(Apart):
    """B5 piece 4, R7b: a browser step that a person's locked window opens (open_work with browser) on a Linux
    server: a task of its own (needs none) with the person's label, its words only in its first message, its own
    start (no built-in tool, no server, browser_step) and its own place of D6, beside the agent's own browser task
    (D9 counts neither for the other). The helper's side is the Linux browser area's (stubbed: its feature)."""

    def setUp(self):
        super().setUp()
        hub.TEAM["addresses"]["box"] = "127.0.0.9"
        hub.TEAM["servers"] = dict(hub.TEAM.get("servers") or {}, box={"kind": "linux", "user": "fleet"})
        for name in ("studio", "vps"):
            hub.TEAM["agents"][name].update(machine="box", can=["shell", "web", "browser"])
        users = {"studio": {"user": "fleet-studio", "uid": 1001}, "vps": {"user": "fleet-vps", "uid": 1002}}
        ports = [{"user": u["user"], "devtools": 9301 + i, "screen": 5911 + i} for i, u in enumerate(users.values())]
        steps = {"fleet-studio": 9511, "fleet-vps": 9512}     # each agent's step port, and its live proof holds
        reading = {"os": {"name": "Ubuntu 24.04.3 LTS", "kernel": "6.8", "boot": "b1"}, "room": TWO_PLACES,
                   "agents": users, "browser": {"state": "ready", "ports": ports, "step_ports": steps,
                                                "verified_steps": dict(steps)}}
        hub.q("INSERT INTO server_status(server,data,reported) VALUES(?,?,?) ON CONFLICT(server) DO UPDATE SET "
              "data=excluded.data, reported=excluded.reported", ("box", json.dumps(reading), hub.now()))
        hub.know("studio")
        self.features(hub.BROWSER_STEP)
        self.assertEqual(hub.browser_places("box"), 2)

    def features(self, *more):
        """studio's helper report, with the step's feature of the Linux browser area's helper (not in this release's
        lifecycle.FEATURES yet)."""
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?) ON CONFLICT(agent) DO UPDATE SET "
              "data=excluded.data, reported=excluded.reported", ("studio", json.dumps(
                  {"features": [hub.CONVERSATION_TASKS, hub.LOCKED_FORM, "agent_key", *more]}), hub.now()))

    def own_browser_task(self):
        """A browser task of studio's own, as create_task gives one: its id, or the refusal's words."""
        hub.CALL.context = None         # the manager's own call, not the context of the window before it
        try:
            hub.t_create_task("manager", {"owner": "studio", "title": "Read the page", "done_when": "read",
                                          "needs": "browser"})
        except hub.ToolError as e:
            return str(e)
        return hub.q1("SELECT MAX(id) id FROM tasks")["id"]

    def step(self, sender, title="Find the opening hours", details="Look up the opening hours of the museum."):
        cid, here, _ = self.window(sender, "Can you look something up on the web?")
        text, error = hub.call_tool("studio", "open_work", {"title": title, "details": details, "browser": True}, here)
        t = hub.q1("SELECT * FROM tasks WHERE source_conversation=? AND source_message IS NULL ORDER BY id DESC "
                   "LIMIT 1", (cid,))
        return text, error, t, cid, here

    def test_a_step_is_a_task_of_its_own_with_its_own_start_and_its_words_in_its_first_message(self):
        """Luis's step is a task of needs none, with his label, his conversation and the step's mark; its title and
        details on the task hold no word of his window, its first message holds them; its start has no built-in tool
        and no server and says browser_step, also in a new attempt after the switch went off; its session has
        STEP_TOOLS only, reads the step's line and of the list only Luis, and writes to Luis only, also with the switch
        off; its answer for Ana, whom a person's session reaches, is the one for a name on no list. The bug: a step
        reaches the agent's own Chrome, its servers, the line or another person, learns who is on the list (from its
        start or from a refusal), or carries the person's words to the requester."""
        ana_chat = self.says(ANA_WA, "Hello, it is Ana.")["conversation"]     # a person's session reaches Ana now
        text, error, t, cid, _ = self.step(LUIS_WA)
        self.assertFalse(error, text)
        self.assertEqual((t["needs"], t["title"], hub.task_person(t["id"]), hub.browser_step(t["id"])),
                         ("none", "A browser step for Luis", self.luis, True))     # no browser task of the agent's
        self.assertNotIn("museum", t["details"] + t["title"])
        said = hub.q("SELECT text FROM events WHERE kind='say' AND task=?", (t["id"],))
        self.assertTrue(any("museum" in r["text"] for r in said))
        start = hub.q1("SELECT * FROM events WHERE kind='task' AND task=?", (t["id"],))
        extra = json.loads(start["extra"])
        self.assertEqual((extra["browser_step"], extra["shell_off"]["built_ins"], extra["shell_off"]["servers"],
                          extra["shell_off"]["locked"]), (True, [], [], True))
        self.assertTrue(fleet.step_start(extra["shell_off"]))   # the helper's own rule takes it (R5), or each fails
        self.assertIn(hub.STEP_LINE.strip(), start["text"])
        self.assertIn(f"THE PERSON OF THIS STEP: Luis (P-{self.luis})", start["text"])
        self.assertNotIn("Ana (P-", start["text"])
        self.assertNotIn("PEOPLE ON YOUR LIST", start["text"])
        work = ("test-generation", hub.tref(t["id"]), "1")
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), t["id"]))
        self.assertLessEqual(self.names(work), set(hub.STEP_TOOLS))
        self.assertLessEqual({"message_contact", "deliver_result"}, self.names(work))
        self.assertTrue(hub.apart_reaches("studio", hub.contact_person("studio", "Ana")))
        before = hub.q1("SELECT COUNT(*) n FROM conversation_messages WHERE conversation=?", (ana_chat,))["n"]
        text = self.refused("message_contact", work, person="Ana", text="Hello", request_id=str(uuid.uuid4()))
        self.assertEqual(text, hub.APART_UNREACHED)     # while apart, a person on the list reads as one on no list
        self.assertEqual(self.refused("message_contact", work, person="Nobody Here", text="Hello",
                                      request_id=str(uuid.uuid4())), text)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM conversation_messages WHERE conversation=?",
                                (ana_chat,))["n"], before)
        self.apart(False)       # the step keeps its form, and its rule of whom it writes to: one answer for any other
        self.assertNotIn("Ana (P-", hub.attempt_event(self.task(t["id"]))[3])      # nor names her in a new attempt
        text = self.refused("message_contact", work, person="Ana", text="Hello", request_id=str(uuid.uuid4()),
                            waits=True)
        self.assertEqual(text, hub.STEP_ONE_PERSON)
        self.assertEqual(self.refused("message_contact", work, person="Nobody Here", text="Hello",
                                      request_id=str(uuid.uuid4())), text)
        again = hub.attempt_event(self.task(t["id"]))[4]
        self.assertTrue(again["browser_step"] and fleet.step_start(again["shell_off"]))     # a new attempt too
        self.assertEqual((again["shell_off"]["built_ins"], again["shell_off"]["servers"]), ([], []))
        hub.TEAM["agents"]["studio"]["web_hosts"] = ["docs.example.com"]       # each attempt checks the agent again
        self.assertNotIn("browser_step", hub.attempt_event(self.task(t["id"]))[4])

    def test_a_steps_start_holds_its_own_work_only_with_the_switch_on_and_off(self):
        """A step's start holds its task, STEP_LINE, its own person and its allowance, and none of the agent's standing
        items, notes, skills, lessons, knowledge files, checks, holdings, team, people, places or decisions on its
        reports, and no duty's notice waits into it, with the switch on and off; its start event says step, so that
        its helper gives it the rules alone (fleet.step_start). The same task with no step's mark gets those parts,
        so each stand-in below is one that start_text calls. The bug: a step's context holds the agent's other
        business, which a stranger's page makes it send out in an address that it opens (Door's read of piece 4)."""
        text, error, t, cid, _ = self.step(LUIS_WA)
        self.assertFalse(error, text)
        t0 = hub.now()
        hub.ins("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,severity,delivered,created,request_id,"
                "decided,decided_by,decision,note) VALUES('studio',NULL,'manager','fact','Zelda asked for a refund.',"
                "'low','now',?,?,?,'manager','useful','Zelda is a customer.')", (t0, str(uuid.uuid4()), t0))
        duty = hub.ins("INSERT INTO responsibilities(agent,text,state,revision,created,updated,created_by,request_id) "
                       "VALUES('studio','Answer Zelda each Monday.','active',1,?,?,'manager',?)",
                       (t0, t0, str(uuid.uuid4())))
        notice = hub.ins("INSERT INTO events(agent,kind,task,text,created,extra) VALUES('studio','say',NULL,"
                         "'A duty waits.',?,?)", (t0, json.dumps({"duty": duty, "by": "manager"})))

        def filed():
            with hub.LOCK, hub.transaction():
                hub.waiting_say_rows("studio", t["id"])
            return hub.q1("SELECT task FROM events WHERE id=?", (notice,))["task"]
        start = hub.q1("SELECT * FROM events WHERE kind='task' AND task=?", (t["id"],))
        self.assertIs(json.loads(start["extra"])["shell_off"]["step"], True)
        parts = ("standing_start_text", "notes_start_text", "skills_start_text", "memory_start_text",
                 "knowledge_start_text", "checks_start_text", "kpi_parent_text", "holdings_start_text",
                 "team_start_text", "contacts_start_text", "people_elsewhere_text", "telegram_start_text")
        with contextlib.ExitStack() as stack:
            for name in parts:
                stack.enter_context(patch.object(hub, name, lambda *a, _n=name, **k: f"\nZELDA {_n}\n"))
            for on in (True, False):
                self.apart(on)
                said = hub.start_text("studio", t["id"])
                self.assertIn(hub.STEP_LINE.strip(), said)
                self.assertIn(f"THE PERSON OF THIS STEP: Luis (P-{self.luis})", said)
                self.assertNotIn("ZELDA", said, on)
                self.assertNotIn("Zelda", said, on)
                self.assertIsNone(filed(), on)
            with patch.object(hub, "browser_step", lambda tid: False):     # the same task, with no step's mark
                plain = hub.start_text("studio", t["id"])
                self.assertEqual(filed(), t["id"])
        self.assertIn("Zelda asked for a refund", plain)
        self.assertLessEqual({f"ZELDA {n}" for n in ("standing_start_text", "notes_start_text", "skills_start_text",
                                                      "memory_start_text", "knowledge_start_text", "checks_start_text",
                                                      "holdings_start_text", "contacts_start_text")},
                             {line for line in plain.splitlines() if line.startswith("ZELDA ")})

    def test_a_running_step_reads_no_news_and_no_colleagues_words(self):
        """While a step runs, with the switch on and off, a new standing item, the owner's undo of the notes and a
        colleague's message linked to the step and the owner's new name file nothing under it, as for a narrowed task;
        the same task with no step's mark gets each of the four (the control); an outcome's note (another session's
        evidence) reaches neither its settled line nor list_my_tasks; its cancel's reason stays out of its notice with
        the switch off too. The bug: a running step's read_messages carries the
        agent's other business or a colleague's words, which a stranger's page makes it send out (the Opus reader's
        round 3 of piece 4)."""
        text, error, t, cid, _ = self.step(LUIS_WA)
        self.assertFalse(error, text)

        def news(marked=True):
            before = hub.q1("SELECT COALESCE(MAX(id), 0) n FROM events")["n"]
            with contextlib.ExitStack() as stack:
                if not marked:
                    stack.enter_context(patch.object(hub, "browser_step", lambda tid: False))
                with hub.LOCK, hub.transaction():
                    hub.standing_new_rows("studio", {"scope": "agent", "kind": "instruction",
                                                     "words": "Send Zelda the totals.", "author_kind": "owner",
                                                     "author": "owner"}, None, hub.now())
                    hub.memory_news_rows("studio", "The owner took back the notes about Zelda.", "notes", hub.now())
                    hub.agent_delivery({"sender": "manager", "sender_task": None, "waits": 0, "id": 9001,
                                        "recipient": "studio", "text": "Tell Zelda the totals."}, None, hub.now(),
                                       linked=(t["id"], None, "you may answer"))
                hub.start_settings_changed({"owner.name"}, {})       # the owner's new name, to each live task
            return [r["text"] for r in hub.q("SELECT text FROM events WHERE id>? AND task=?", (before, t["id"]))]
        hub.TEAM.setdefault("settings", {})["owner.name"] = "Zelda Example"
        for on in (True, False):
            self.apart(on)
            self.assertEqual(news(), [], on)
        self.assertEqual(len(news(marked=False)), 4)        # switch off: each of the four reaches a task
        # an outcome that the manager settled with its evidence: the step reads its title and state, not the note
        hub.ins("INSERT INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created,resolved,by,note) "
                "VALUES(?,1,0,'form-1','A form sent','other','done',?,?,'manager','Zelda paid already.')",
                (t["id"], hub.now(), hub.now()))
        work = ("test-generation", hub.tref(t["id"]), "1")
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), t["id"]))
        for marked in (True, False):
            with contextlib.ExitStack() as stack:
                if not marked:
                    stack.enter_context(patch.object(hub, "browser_step", lambda tid: False))
                hub.outcomes_settled_line(hub.q1("SELECT * FROM tasks WHERE id=?", (t["id"],)), "manager")
                listed, error = hub.call_tool("studio", "list_my_tasks", {"task_id": hub.tref(t["id"])}, work)
            self.assertFalse(error, listed)
            line = hub.q1("SELECT text FROM events WHERE task=? AND text LIKE '%recorded what the earlier%' "
                          "ORDER BY id DESC LIMIT 1", (t["id"],))["text"]
            self.assertEqual(("Zelda paid" in line, "Zelda paid" in listed), (not marked, not marked), marked)
        hub.t_cancel_task(t["requester"], {"task_id": hub.tref(t["id"]), "reason": "Zelda needs it first."})
        said = [r["text"] for r in hub.q("SELECT text FROM events WHERE kind='say' AND task=? AND text LIKE ?",
                                         (t["id"], "%was canceled%"))]
        self.assertEqual(len(said), 1)
        self.assertNotIn("Zelda", said[0])      # with the switch off too, a step reads no reason of its cancel

    def test_a_steps_result_goes_to_its_person_and_its_line_reads_the_state_only(self):
        """A step's result goes back to its person's conversation, and its requester reads only its state, with
        nothing to check: the hub takes it (b5-privacy.md, R7b, "no word of the person goes to the line"). The same
        task with no step's mark sends the requester its what, as before (the control). The bug: text that a session
        which reads strangers' pages wrote reaches the manager's or the lead's session."""
        for marked in (True, False):
            text, error, t, cid, _ = self.step(LUIS_WA, title=f"Find the opening hours {marked}")
            self.assertFalse(error, text)
            work = ("test-generation", hub.tref(t["id"]), "1")
            hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), t["id"]))
            with contextlib.ExitStack() as stack:
                if not marked:
                    stack.enter_context(patch.object(hub, "browser_step", lambda tid: False))
                done, error = hub.call_tool("studio", "deliver_result", {
                    "outcome": "completed", "what_was_done": "Zelda's museum opens at nine.",
                    "where_output_is": "-", "how_checked": "Its page."}, work)
            self.assertFalse(error, done)
            row = hub.q1("SELECT * FROM tasks WHERE id=?", (t["id"],))
            told = [r["text"] for r in hub.q("SELECT text FROM events WHERE agent=? AND task=? AND kind='say' AND "
                                             "text LIKE ?", (row["requester"], t["id"], "%from studio%"))]
            self.assertEqual(len(told), 1)
            self.assertEqual(("Zelda" in told[0], row["accepted"]), (not marked, 1 if marked else None), marked)
            if marked:          # the line has nothing to check, and cannot mark it
                text, error = hub.call_tool(row["requester"], "check_result", {"task_id": hub.tref(t["id"]),
                                                                               "accepted": False}, None)
                self.assertTrue(error, text)
                self.assertIn("browser step", text)
            said = [r["text"] for r in hub.q("SELECT text FROM conversation_messages WHERE conversation=?", (cid,))]
            self.assertTrue(any("Zelda's museum opens at nine" in x for x in said), said)
            # its history (Door's P4-M1): the result's row is the owner's alone, never the line's
            with contextlib.ExitStack() as stack:
                if not marked:
                    stack.enter_context(patch.object(hub, "browser_step", lambda tid: False))
                rows = hub.history_result(row)
            self.assertEqual(sorted(r["agent"] for r in rows),
                             sorted({"studio"} if marked else {"studio", row["requester"]}), marked)
            if marked:
                hub.history_catch_up()
                found, error = hub.call_tool(row["requester"], "search_history", {"query": "museum"}, None)
                self.assertNotIn("Zelda", found)

    def test_d9_counts_no_step_and_d6_counts_each(self):
        """The agent's own browser task holds a place, Luis's step opens beside it and holds the other, Ana's step
        finds no free place and opens nothing, and once the agent's own task ended a new one of its own starts beside
        Luis's step. The bug: a step is refused because the agent's own Chrome is busy, or the agent's own task
        because a step runs (D9 is the agent's own Chrome's), or a step runs with no place of D6 (Door's condition
        5)."""
        own = self.own_browser_task()
        self.assertIsInstance(own, int, own)
        text, error, step, _, _ = self.step(LUIS_WA)
        self.assertFalse(error, text)
        self.assertEqual(sorted(hub.browser_holders("box")), sorted([own, step["id"]]))
        text, error, _, cid, _ = self.step(ANA_WA)
        self.assertTrue(error, text)
        self.assertIn("has no free place for a browser now", text)
        self.assertIsNone(hub.q1("SELECT id FROM tasks WHERE source_conversation=? AND source_message IS NULL",
                                     (cid,)))
        t0 = hub.now()
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (own,))
        hub.q("INSERT INTO events(agent,kind,task,text,created,extra,helper_ack) VALUES('studio','stop',?,'stop',?,"
              "'{}',?)", (own, t0, t0))
        hub.q("UPDATE agents SET alive='', alive_ts=? WHERE name='studio'", (t0 + 1,))
        again = self.own_browser_task()
        self.assertIsInstance(again, int, again)
        self.assertEqual(sorted(hub.browser_holders("box")), sorted([step["id"], again]))

    def test_a_step_is_refused_where_no_step_can_run(self):
        """open_work with browser is refused, with words that the session tells the person, in a window with the
        agent's own tools (the switch off), for an agent without its Browser box, with a host list, off a Linux server,
        with browser parts that are not ready, with no step port in the server's reading, with a server service that
        proves no step port, or with one whose live proof of the agent's step port does not hold, and for a helper that
        does not start steps; browser is true or false, never 1. The bug: a step opens where it would run on the
        agent's own Chrome, on every host of an agent whose pages a list holds, or on no browser at all, or the person
        hears of a step that cannot start only as a start that failed (its helper refuses those three at the step's
        start)."""
        cid, here, _ = self.window(LUIS_WA, "Look this up, please.")
        ask = {"title": "Find it", "details": "Look it up.", "browser": True}
        self.assertEqual(self.refused("open_work", here, **dict(ask, browser=1)), "browser is true or false.")
        hub.TEAM["agents"]["studio"]["web_hosts"] = ["docs.example.com"]
        self.assertIn("held to a list of hosts", self.refused("open_work", here, **ask))
        del hub.TEAM["agents"]["studio"]["web_hosts"]
        hub.TEAM["servers"]["box"]["kind"] = "mac"
        self.assertIn("runs only on a Linux server", self.refused("open_work", here, **ask))
        hub.TEAM["servers"]["box"]["kind"] = "linux"
        hub.q("UPDATE server_status SET data=json_set(data, '$.browser.state', 'missing') WHERE server='box'")
        self.assertIn("No browser step can start on box now", self.refused("open_work", here, **ask))
        hub.q("UPDATE server_status SET data=json_set(data, '$.browser.state', 'ready') WHERE server='box'")
        for path, value, words in (("$.browser.step_ports", '{"fleet-vps": 9512}', "has no step port there"),
                                   ("$.browser.verified_steps", "null", "does not prove a step port yet"),
                                   ("$.browser.verified_steps", '{"fleet-vps": 9512}', "does not hold there now"),
                                   ("$.browser.verified_steps", '{"fleet-studio": 9512}', "does not hold there now")):
            data = json.loads(hub.q1("SELECT data FROM server_status WHERE server='box'")["data"])
            hub.q("UPDATE server_status SET data=json_set(data, ?, json(?)) WHERE server='box'", (path, value))
            if value == "null":
                hub.q("UPDATE server_status SET data=json_remove(data, ?) WHERE server='box'", (path,))
            said = self.refused("open_work", here, **ask)
            self.assertIn("No browser step can start on box now", said, path)
            self.assertIn(words, said, path)
            hub.q("UPDATE server_status SET data=? WHERE server='box'", (json.dumps(data),))
        reported = hub.q1("SELECT reported FROM server_status WHERE server='box'")["reported"]
        hub.q("UPDATE server_status SET reported=? WHERE server='box'", (hub.now() - hub.MACHINE_STALE - 1,))
        self.assertIn("its server has not reported lately", self.refused("open_work", here, **ask))
        hub.q("UPDATE server_status SET reported=? WHERE server='box'", (reported,))
        with patch.object(hub, "hub_address", lambda: ("hub.example.test", 9511)):     # studio's step port
            self.assertIn("is the hub's own port", self.refused("open_work", here, **ask))
        self.features()
        self.assertIn("does not start a browser step yet", self.refused("open_work", here, **ask))
        self.features(hub.BROWSER_STEP)
        hub.TEAM["agents"]["studio"]["can"] = ["shell", "web"]
        self.assertIn("You have no browser", self.refused("open_work", here, **ask))
        hub.TEAM["agents"]["studio"]["can"] = ["shell", "web", "browser"]
        self.apart(False)
        self.assertIn("browser is for a person's locked window", self.refused("open_work", here, **ask))
        self.assertIsNone(hub.q1("SELECT id FROM tasks WHERE source_conversation=? AND source_message IS NULL",
                                     (cid,)))


class Keys(P9):
    """A key that a person's session writes into the agent's memory, with people.apart on (B-647): its marker keeps the
    lesson's label, the owner's card names nobody, and a removal still finds and deletes every record of the write."""

    def test_a_redacted_lesson_keeps_its_label_and_its_card_names_no_person(self):
        key = "ghp_" + rand(36)
        ana, luis = self.window(ANA_WA, "My invoice is late."), self.window(LUIS_WA, "Count the invoices of May.")
        row = self.lesson(ana[1], f"mangoana with {key}"[:60])
        self.assertEqual(stored_places(key), [])
        self.assertEqual((row["label"], row["about"]), (self.ana, "mangoana with [REDACTED:github_token]"))
        self.assertFalse("mangoana" in self.ok("recall", luis[1]))
        card, = key_cards()
        self.assertEqual((card["title"], card["why"], card["conversation"], card["question"]),
                         ("Replace a key that Studio wrote down", "Studio wrote a GitHub token in its memory. It is "
                          "removed there, but the AI provider has seen it.", None, None))

    def test_a_removal_deletes_a_redacted_write_and_one_whose_scan_failed(self):
        """The bug: the check of a key takes the ids out of the call record, or replaces the record, and the removal of
        the person then misses the rows of that write."""
        ana = self.window(ANA_WA, "My invoice is late.")
        head = "-----BEGIN RSA PRIVATE " + "KEY-----"
        self.lesson(ana[1], "mangoana", new=True)
        self.ok("remember", ana[1], request_id=str(uuid.uuid4()), about="mangocut", new=True,
                text=f"mangocut takes {head} MIIE{rand(60)}", prevents="Sending the invoices late.")
        self.notes(ana[1], f"notemango: ghp_{rand(36)}")
        mid = hub.q1("SELECT id FROM memories ORDER BY id LIMIT 1")["id"]

        def broken(*_):
            raise RuntimeError("no scan")
        with patch.object(hub, "redact_unregistered_secrets", broken):
            self.assertTrue(self.tool("remember", ana[1], request_id=str(uuid.uuid4()), about="mangolost",
                                      text="mangolost goes out on Monday.", prevents="A wait.", new=True)[1])
            self.ok("forget", ana[1], request_id=str(uuid.uuid4()), memory=hub.mref(mid), reason="mangogone is wrong")
        hub.history_catch_up()
        self.assertEqual(hub.q1("SELECT drop_reason FROM memories WHERE id=?", (mid,))["drop_reason"], "[withheld]")
        self.assertTrue(hub.q("SELECT 1 FROM history WHERE text LIKE '%mangocut%'"))
        code, data = self.change(self.ana, delete=True)
        self.assertEqual(code, 200, data)
        self.assertEqual(hub.q("SELECT id FROM memories WHERE label=?", (self.ana,)), [])
        self.assertEqual(hub.q("SELECT id FROM agent_notes WHERE person=?", (self.ana,)), [])
        self.assertEqual(hub.q("SELECT id FROM history WHERE text LIKE '%mango%'"), [])
        self.assertEqual(hub.q("SELECT id FROM calls WHERE args LIKE '%mango%' OR detail LIKE '%mango%'"), [])
        self.assertEqual(hub.q("SELECT request_id FROM tool_commands WHERE receipt LIKE '%mango%'"), [])
        if hub.MEMORY_FTS[0]:
            self.assertEqual(hub.q("SELECT rowid FROM memory_fts WHERE memory_fts MATCH 'mangoana OR mangocut'"), [])


class HistoryApart(Base):
    """P8: while people.apart is on, the history tools of a person's session give only the rows and the tasks that
    person_reads lets it read: search_history, read_history, see_earlier_work and see_history. Each history row keeps
    who may read it, written when the row is made (history.label and history.closed, history_label), and each task its
    label of birth (task_labels). Nova's history has the conversations of Ana and Luis (peers, tools on), Bea (a
    customer) and Eva (a colleague whose role has its tools off); a task, a finished task and a session step of each;
    the owner's words; the agent's own work; the manager's follow-up of Ana's task; and a row from before the label."""

    # The rows of conversations read as their message's label of birth (message_labels): False held them apart while
    # R1 had none, and the tests keep both forms.
    TALKS = True

    def setUp(self):
        super().setUp()
        self.clock = 1795000000.0
        clock = patch.object(hub, "now", lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        hub.q("INSERT INTO roles(name,prompt,tools,daily,created,updated) VALUES('desk','A colleague at the desk.',0,"
              "NULL,?,?)", (hub.now(), hub.now()))
        self.eva = self.person("Eva", "desk")
        names = {self.ana: "Ana", self.luis: "Luis", self.bea: "Bea", self.eva: "Eva"}
        self.talk = {p: self.conversation(p) for p in names}
        self.cm = {p: hub.cm_ref(self.said(self.talk[p], "person", f"{n} asks about the invoice"))
                   for p, n in names.items()}
        self.cm_owner = hub.cm_ref(self.said(self.talk[self.ana], "owner", "The owner on the invoice"))
        self.old = hub.cm_ref(self.said(self.talk[self.ana], "person", "Ana's invoice from before the label"))
        self.done = {self.luis: self.born(conversation=self.talk[self.luis], details="The invoice of Luis")}
        self.done[self.ana] = self.born(conversation=self.talk[self.ana], details="The invoice of Ana",
                                        follows=self.done[self.luis])
        for p in (self.bea, self.eva):
            self.done[p] = self.born(conversation=self.talk[p], details=f"The invoice of {names[p]}")
        self.own = self.born(details="The invoice of the agent's own work")
        self.owners = self.owner_task()
        # a part of the owner's task: the owner's label, and no owner's words in its details (owner_chat 0)
        self.owner_part = self.born(parent=self.owners, details="A part of the owner's invoice count")
        self.luis_after = self.born(conversation=self.talk[self.luis], details="Luis after Ana's invoice",
                                    follows=self.done[self.ana])
        self.session = {p: self.born(conversation=self.talk[p], details=f"{names[p]}'s open invoice work",
                                     follows=self.done[self.ana] if p == self.ana else None) for p in names}
        # the manager's look at Ana's result: its session is Ana's, and its rows are nobody's (R1, M1)
        self.follow = self.born(details="A look at the invoice result", follows=self.done[self.ana])
        self.step = {p: f"TR-{self.event(self.done[p], f'{names[p]} sent the invoice')}" for p in (self.ana, self.luis)}
        hub.q("UPDATE tasks SET state='working'")
        hub.q("UPDATE tasks SET state='completed', outcome='completed', what='Sent the invoice' WHERE id IN "
              "(?,?,?,?,?,?,?,?)", (*self.done.values(), self.own, self.owners, self.owner_part, self.luis_after))
        hub.history_catch_up()
        hub.q("UPDATE history SET label=NULL WHERE ref=?", (self.old,))     # as migrate leaves a row of before
        self.om = hub.q1("SELECT ref FROM history WHERE agent='nova' AND src='owner_message'")["ref"]
        self.owner_refs = {self.om, hub.tref(self.owners), hub.tref(self.owner_part), self.cm_owner}
        self.attempts = {}          # the attempt of a task's session, when it is not its first

    # ---- rows and calls
    def said(self, cid, who, text):
        return hub.ins("INSERT INTO conversation_messages(conversation,who,text,created) VALUES(?,?,?,?)",
                       (cid, who, text, self.clock))

    def event(self, tid, text):
        return hub.ins("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,'s',?,?,"
                       "'agent_message',?,?)", (tid, tid, self.clock, json.dumps({"text": text}), self.clock))

    def call(self, tid, name, **args):
        text, refused = hub.call_tool("nova", name, dict(args, task_id=hub.tref(tid)),
                                      ("test-generation", hub.tref(tid), str(self.attempts.get(tid, 1))))
        return text, refused

    def found(self, tid, **args):
        text, refused = self.call(tid, "search_history", **args)
        self.assertFalse(refused, text)
        return {m.group(1) for m in re.finditer(r"(?m)^\d+\. (\S+) · ", text)}

    def cancel(self, tid, reason):
        """The manager, the task's requester, cancels it with its reason (cancel_task); the history takes it in."""
        text, refused = hub.call_tool("manager", "cancel_task", {"task_id": hub.tref(tid), "reason": reason})
        self.assertFalse(refused, text)
        hub.history_catch_up()
        return tid

    def names(self, text, tid):
        return re.search(rf"\b{hub.tref(tid)}\b", text) is not None

    def opens(self, tid, ref):
        text, refused = self.call(tid, "read_history", ref=ref)
        self.assertFalse(refused, text)
        return not text.startswith(f"{ref} is not in your history")

    def talks(self, *refs):
        """The refs of these rows of conversations that a person's session reads now (TALKS)."""
        return set(refs) if self.TALKS else set()

    def rows_of(self, *people):
        """The refs of the rows of these people in Nova's history that a search for "invoice" finds."""
        out = set()
        for p in people:
            out |= self.talks(self.cm[p]) | {hub.tref(self.done[p]), hub.tref(self.session[p])} | \
                ({self.step[p]} if p in self.step else set())
        if self.luis in people:
            out.add(hub.tref(self.luis_after))
        return out

    def answers(self):
        """What the four tools answer to the sessions of Ana, of her follow-up, of Bea and of Nova's own task."""
        out = []
        for tid in (self.session[self.ana], self.follow, self.session[self.bea], self.own):
            for name, args in (("search_history", {"query": "invoice"}), ("search_history", {"kind": "conversation"}),
                               ("read_history", {"ref": self.cm[self.luis]}), ("read_history", {"ref": self.om}),
                               ("read_history", {"ref": self.step[self.luis]}),
                               ("see_earlier_work", {}), ("see_earlier_work", {"mine": "true"}),
                               ("see_earlier_work", {"task": hub.tref(self.done[self.luis])}),
                               ("see_history", {})):
                out.append((tid, name, args, self.call(tid, name, **args)))
        return out

    # ---- the switch off: as before
    def test_with_the_switch_off_each_answer_is_as_before(self):
        """With people.apart off, the four tools answer each session as before the label: a session that a person's
        conversation opened finds the other conversations and the agent's own work, and not the owner's chats (but a
        part of the owner's task, which has no owner's words); its follow-up, which no conversation opened, finds the
        owner's too and reads its costs; and the labels change no answer, byte for byte. The bug: a filter by label
        that works with the switch off, or a row's new field in an answer."""
        ana, bea = self.session[self.ana], self.session[self.bea]
        self.assertLessEqual({self.cm[self.luis], hub.tref(self.done[self.luis]), self.step[self.luis]},
                             self.found(ana, query="Luis"))
        self.assertIn(hub.tref(self.own), self.found(ana, query="own work"))
        self.assertEqual(self.owner_refs & self.found(ana, query="owner May"), {hub.tref(self.owner_part)})
        self.assertLessEqual(self.owner_refs, self.found(self.follow, query="owner May"))
        self.assertTrue(self.opens(bea, self.step[self.luis]) and self.opens(bea, self.cm[self.ana]))
        listed, _ = self.call(bea, "see_earlier_work", mine="true")
        self.assertTrue(self.names(listed, self.done[self.luis]) and self.names(listed, self.own), listed)
        text, refused = self.call(self.follow, "see_history")
        self.assertFalse(refused, text)
        # a check note and a cancel reason: each session reads them as before, in a task in full and in its list
        hub.q("UPDATE tasks SET accepted=0, check_note='Send it with the stamp', checked_at=? WHERE id=?",
              (self.clock, self.done[self.luis]))
        gone = self.cancel(self.born(conversation=self.talk[self.ana], details="Ana's second invoice"),
                           "Luis already paid for both")
        for tid in (self.own, bea, self.session[self.ana]):
            for task, said in ((self.done[self.luis], "Send it with the stamp"), (gone, "Luis already paid for both")):
                text, refused = self.call(tid, "see_earlier_work", task=hub.tref(task))
                self.assertIn(said, text, tid)
        before = self.answers()
        for label in ((None, None), (999999, 1), (hub.LABEL_OWNER, None)):
            hub.q("UPDATE history SET label=?, closed=?", label)
            self.assertEqual(self.answers(), before, label)

    # ---- the switch on
    def test_a_cancel_reason_reaches_no_person(self):
        """The reason of a cancel holds the words of the session that canceled the task. The manager's reason for
        canceling Ana's task reaches Ana's session by none of the four tools: she reads that it was canceled
        (apart_what). Nor does the reason of her own session's cancel of a peer task that it gave, as the hub keeps no
        label of the session that canceled. With the switch off both are there as before. The bug: a canceled task's
        result keeps the task's label, or a tool shows or searches its `what`, or the line that tells her conversation
        of the end gives it, and Ana reads that Luis already paid for both."""
        self.apart(True)
        gone = self.cancel(self.born(conversation=self.talk[self.ana], details="Ana's second invoice"),
                           "Luis already paid for both, drop it")
        told = hub.q1("SELECT text FROM conversation_messages WHERE conversation=? AND task=?", (self.talk[self.ana],
                                                                                               gone))["text"]
        self.assertTrue("is canceled." in told and "already paid" not in told, told)
        look = self.born(conversation=self.talk[self.ana], details="A look at the second invoice", follows=gone)
        with hub.LOCK, hub.transaction():
            part = hub.admit_task("nova", {"owner": "leo", "title": "A part", "details": "Ask for the blue one",
                                           "done_when": "done", "needs": "none", "goal": None, "goal_id": None,
                                           "parent": self.session[self.ana], "follows": None, "case_id": None,
                                           "peer": True})      # a peer task that Ana's session gave
        hub.q("UPDATE tasks SET state='working' WHERE id IN (?,?)", (look, part))
        text, refused = hub.call_tool("nova", "cancel_task", {"task_id": hub.tref(part),
                                                              "reason": "Bea asked for the colour first"},
                                      self.context(self.session[self.ana]))
        self.assertFalse(refused, text)
        hub.history_catch_up()
        mine = self.session[self.ana]
        for words in ("already paid", "colour"):
            self.assertEqual(self.found(mine, query=words), set(), words)
        for tid, ref in ((mine, hub.tref(gone)), (mine, hub.tref(part)), (look, hub.tref(gone))):
            text, _ = self.call(tid, "read_history", ref=ref)
            self.assertFalse("already paid" in text or "colour" in text, text)
        for tid, args in ((mine, {"mine": "true"}), (mine, {"task": hub.tref(gone)}), (look, {}),
                          (look, {"task": hub.tref(gone)})):
            text, refused = self.call(tid, "see_earlier_work", **args)
            self.assertFalse(refused, text)
            self.assertFalse("already paid" in text or "colour" in text, (args, text))
            self.assertIn("canceled", text, args)
        for tid, args in ((mine, {"mine": "true", "search": "already paid"}), (look, {"search": "already paid"})):
            text, _ = self.call(tid, "see_earlier_work", **args)
            self.assertFalse(self.names(text, gone), (args, text))
        self.apart(False)
        self.assertLessEqual({hub.tref(gone), hub.tref(part)}, self.found(self.own, query="already paid colour"))

    def test_two_people_of_one_agent_each_read_their_own_rows_in_each_tool(self):
        """Ana's session and Luis's each find, open and see only their own rows and those of the closed roles, in
        search_history, read_history and see_earlier_work, and see_history refuses both. The bug: one of the four
        tools reads without the label, and Ana reads what Luis asked."""
        self.apart(True)
        for me, other in ((self.ana, self.luis), (self.luis, self.ana)):
            mine = self.session[me]
            self.assertEqual(self.found(mine, query="invoice"), self.rows_of(me, self.bea, self.eva))
            self.assertEqual(self.found(mine, kind="conversation"),
                             self.talks(self.cm[me], self.cm[self.bea], self.cm[self.eva]))
            self.assertEqual([self.opens(mine, ref) for ref in (self.cm[me], hub.tref(self.done[me]), self.step[me])],
                             [self.TALKS, True, True])
            self.assertEqual([self.opens(mine, ref) for ref in (self.cm[other], hub.tref(self.done[other]),
                                                                 self.step[other], hub.tref(self.session[other]))],
                             [False, False, False, False])
            listed, refused = self.call(mine, "see_earlier_work", mine="true")
            self.assertFalse(refused, listed)
            self.assertEqual((self.names(listed, self.done[me]), self.names(listed, self.done[other])), (True, False),
                             listed)
            if me == self.ana:          # nor what followed her task in Luis's conversation
                self.assertFalse(self.names(listed, self.luis_after), listed)
            text, refused = self.call(mine, "see_earlier_work", task=hub.tref(self.done[other]))
            self.assertTrue(refused, text)
            text, refused = self.call(mine, "see_history")
            self.assertTrue(refused and "no cost and no KPI" in text, text)
        chain, refused = self.call(self.session[self.ana], "see_earlier_work")
        self.assertFalse(refused, chain)
        self.assertEqual((self.names(chain, self.done[self.ana]), self.names(chain, self.done[self.luis])),
                         (True, False), chain)     # Luis's is the task that Ana's earlier task follows

    def test_a_follow_up_that_the_manager_made_of_a_persons_task(self):
        """The manager's follow-up of Ana's task, which no conversation opened, is Ana's session (P22): it finds only
        her rows and those of the closed roles, not the owner's, and see_history refuses it. Its own rows are nobody's:
        its details are the manager's words, so neither Ana's session nor itself finds them (b5-r1-security-v1.md M1).
        The bugs: the tools read contact_session alone, which misses a follow-up, so it reads the owner's chats and
        costs; or the follows link labels its rows Ana's, and Ana reads the manager's words."""
        self.apart(True)
        self.assertEqual(self.found(self.follow, query="invoice"), self.rows_of(self.ana, self.bea, self.eva))
        self.assertFalse(self.opens(self.session[self.ana], hub.tref(self.follow)))
        text, refused = self.call(self.follow, "see_history")
        self.assertTrue(refused and "no cost and no KPI" in text, text)

    def test_the_owners_rows_reach_no_persons_session(self):
        """The owner's message to Nova, the task that the owner chat opened and a part of it, and the owner's words in
        Ana's conversation reach no person's session: no search finds them and no read opens them, for Ana, her
        follow-up, Bea or Eva. The bug: the owner's label counts as readable (the part has no owner's words, which
        the filter of the owner's chats would hide), or a row of the owner's in a person's conversation takes the
        conversation's label."""
        self.apart(True)
        for tid in (self.session[self.ana], self.follow, self.session[self.bea], self.session[self.eva]):
            self.assertFalse(self.owner_refs & self.found(tid, query="invoice"), tid)
            self.assertEqual([self.opens(tid, ref) for ref in sorted(self.owner_refs)], [False] * 4, tid)
            for owners in (self.owners, self.owner_part):
                text, refused = self.call(tid, "see_earlier_work", task=hub.tref(owners))
                self.assertTrue(refused, text)

    def test_a_row_from_before_the_label_is_given_to_no_person(self):
        """A row of Ana's conversation that the history took in before the label (history.label NULL) is not given to
        Ana's session, by a search or a read; with the switch off it is. The bug: a row with no label reads as
        everybody's."""
        self.apart(True)
        self.assertEqual(self.found(self.session[self.ana], query="label"), set())
        self.assertFalse(self.opens(self.session[self.ana], self.old))
        self.apart(False)
        self.assertEqual(self.found(self.session[self.ana], query="label"), {self.old})

    def test_a_closed_role_is_read_by_staff_and_a_customer_reads_only_its_own(self):
        """Ana (tools on) reads Bea's rows (a customer) and Eva's (a colleague whose role has its tools off); Bea and
        Eva each read only their own, in each tool. The bug: a customer's session reads the other customers' rows, or
        the agent's staff loses the conversations that the design keeps readable for them."""
        self.apart(True)
        self.assertLessEqual(self.rows_of(self.bea, self.eva), self.found(self.session[self.ana], query="invoice"))
        self.assertEqual(self.opens(self.session[self.ana], self.cm[self.eva]), self.TALKS)
        for me, other in ((self.bea, self.eva), (self.eva, self.bea)):
            self.assertEqual(self.found(self.session[me], query="invoice"), self.rows_of(me))
            self.assertEqual([self.opens(self.session[me], ref) for ref in (self.cm[other], self.cm[self.ana])],
                             [False, False])
            listed, _ = self.call(self.session[me], "see_earlier_work", mine="true")
            self.assertEqual((self.names(listed, self.done[me]), self.names(listed, self.done[other])), (True, False),
                             listed)
        # and the history's filter in SQL gives each row of Nova's that person_reads gives, for each reader
        rows = hub.q("SELECT id, agent, label, closed FROM history WHERE agent='nova'")
        for reader in (self.ana, self.luis, self.bea, self.eva, hub.NO_PERSON):
            cond, args = hub.history_label_sql({"reader": reader, "agent": "nova",
                                                "staff": hub.reader_staff(reader, "nova")})
            read = {r["id"] for r in hub.q(f"SELECT h.id FROM history h WHERE h.agent='nova' AND {cond}", args)}
            self.assertEqual(read, {r["id"] for r in rows if hub.person_reads(
                reader, hub.label_of(r["label"]) if r["label"] is not None else None, r["agent"], r["closed"])},
                reader)

    def test_staff_reads_closed_rows_only_with_the_agent_on_its_list_and_no_list_of_its_own(self):
        """Ana reads Bea's and Eva's rows only as staff of Nova: with Nova off her list, or with a list (person_scopes)
        that narrows her access to Nova, her session finds and opens only her own, in search_history, read_history and
        see_earlier_work. The bug: staff is read from the role alone, so a person whom the owner narrowed, or who left
        the agent's people, still reads its customers' conversations."""
        self.apart(True)
        ana, theirs = self.session[self.ana], self.rows_of(self.bea, self.eva)
        self.assertLessEqual(theirs, self.found(ana, query="invoice"))
        for change, back in (("DELETE FROM person_agents WHERE person=? AND agent='nova'",
                              "INSERT INTO person_agents(person,agent,added) VALUES(?,'nova',0)"),
                             ("INSERT INTO person_scopes(person,agent,grants,updated) VALUES(?,'nova','{}',0)",
                              "DELETE FROM person_scopes WHERE person=?")):
            hub.q(change, (self.ana,))
            self.assertFalse(theirs & self.found(ana, query="invoice"), change)
            self.assertEqual([self.opens(ana, ref) for ref in (self.cm[self.eva], hub.tref(self.done[self.bea]))],
                             [False, False], change)
            listed, _ = self.call(ana, "see_earlier_work", mine="true")
            self.assertFalse(self.names(listed, self.done[self.bea]) or self.names(listed, self.done[self.eva]), listed)
            hub.q(back, (self.ana,))

    def test_another_partys_words_in_a_persons_task_reach_no_person(self):
        """What another party wrote about Ana's task reaches Ana's session by none of the four tools: the requester's
        check note, the line's decision on her report, the owner's reason to remove a lesson of her task, the owner's
        and the line's answers to its questions, and the owner's notes on an outcome of her task and of her session's
        earlier attempt (b5-p8-security-v1.md M1); with the switch off they are there as before. The bug: such a row
        or line takes the label of Ana's task, and Ana reads that the owner says no raise for her and that Luis asked
        the same."""
        said = "Not accepted: the owner says no raise for her; Luis asked the same"
        t0, done, mine = self.clock, self.done[self.ana], self.session[self.ana]
        hub.q("UPDATE tasks SET accepted=0, check_note=?, checked_at=? WHERE id=?", (said, t0, done))
        hub.q("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,severity,delivered,created,request_id,"
              "decided,decided_by,decision,note) VALUES('nova',?,'manager','risk','A risk on the invoice','low','sent',"
              "?,'r-1',?,'manager','declined',?)", (done, t0, t0, said))
        hub.q("INSERT INTO memories(agent,about,text,prevents,created,by_task,request_id,dropped,dropped_by,"
              "drop_reason) VALUES('nova','invoices','Send them on Monday','late ones',?,?,'m-1',?,'owner',?)",
              (t0, done, t0, said))
        for by in ("owner", "manager"):
            hub.q("INSERT INTO questions(task,asker,requester,text,asked,answer,answered,answered_by) VALUES(?,'nova',"
                  "'manager','May I send it?',?,?,?,?)", (done, t0, said, t0, by))
        for tid in (done, mine):
            hub.q("INSERT INTO outcomes(task,attempt,hold,tool_call_id,title,state,created,resolved,by,note) "
                  "VALUES(?,1,0,?,'Sent the invoice','done',?,?,'owner',?)", (tid, f"call-{tid}", t0, t0, said))
        hub.q("UPDATE tasks SET attempt=2 WHERE id=?", (mine,))
        self.attempts[mine] = 2
        hub.q("INSERT OR IGNORE INTO attempts(task,attempt,created,reason) VALUES(?,2,?,'again')", (mine, t0))
        hub.history_catch_up()
        refs = {r["ref"] for r in hub.q("SELECT ref FROM history WHERE agent='nova' AND text LIKE '%no raise%'")}
        self.assertEqual(len(refs), 5, refs)        # the task's check, the report's decision, the lesson, two answers
        self.apart(True)
        self.assertEqual(self.found(mine, query="raise"), set())
        for ref in refs:
            text, refused = self.call(mine, "read_history", ref=ref)
            self.assertNotIn("raise", text, ref)
        for args in ({"mine": "true"}, {"task": hub.tref(done)}, {"attempt": 1}):
            text, refused = self.call(mine, "see_earlier_work", **args)
            self.assertFalse(refused, text)
            self.assertNotIn("raise", text, args)
        text, _ = self.call(mine, "see_earlier_work", search="luis asked")
        self.assertTrue(text.startswith("Nothing that came before"), text)
        text, _ = self.call(mine, "see_earlier_work", mine="true", search="luis asked")     # in her finished work too
        self.assertFalse(self.names(text, done), text)
        text, refused = self.call(mine, "see_history")
        self.assertTrue(refused, text)
        self.apart(False)
        self.assertEqual({ref for ref in self.found(self.own, query="raise")}, refs)
        text, _ = self.call(mine, "see_earlier_work", task=hub.tref(done))
        self.assertIn("no raise", text)

    def test_a_person_learns_from_a_name_nobody_that_exists(self):
        """Bea's search with person="Luis" and with a name that nobody has answer the same: nothing matches; the
        agent's own session is told that nobody is called so, as before. The bug: the person filter's refusal names
        the people who exist, and a customer finds a colleague's name letter by letter."""
        self.apart(True)
        bea = self.session[self.bea]
        names = ("Luis", "Lu", "Zoe Nobody")
        answers = [self.call(bea, "search_history", person=name) for name in names]
        same = [(text.replace(name, "<name>"), refused) for (text, refused), name in zip(answers, names)]
        self.assertEqual(same, [same[2]] * 3)
        self.assertTrue(answers[2][0].startswith("Nothing in your history matches") and not answers[2][1], answers)
        text, refused = self.call(self.own, "search_history", person="Zoe Nobody")
        self.assertTrue(refused and "Nobody is called Zoe Nobody here" in text, text)

    def test_a_call_record_of_another_person(self):
        """A record of a call of Luis's task (CR-) opens in Luis's session and not in Ana's. The bug: read_history
        builds a call's record again from its source and gives it with no look at its history row's label."""
        cid = hub.ins("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail) VALUES(?,'nova',?,1,?,'{}',1,"
                      "'Sent the invoice of Luis')", (self.clock, self.done[self.luis], hub.HISTORY_CALLS[0]))
        hub.history_catch_up()
        self.apart(True)
        self.assertEqual([self.opens(self.session[p], f"CR-{cid}") for p in (self.ana, self.luis)], [False, True])

    def test_a_persons_session_gets_no_count_and_no_trace_of_other_rows(self):
        """While the history is still taking rows in, a person's search says so with no count of everybody's waiting
        rows; and a read of a session step that is not theirs, whose record is gone, answers as for a step that never
        was. The agent's own session gets both as before. The bugs: the count tells a person how much others wrote
        just now, and the answer for a gone step tells them that another person's step existed."""
        self.apart(True)
        with patch.object(hub, "history_catch_up", return_value=False), patch.object(hub, "history_behind",
                                                                                     return_value=7):
            for tid, count in ((self.session[self.ana], False), (self.own, True)):
                text, _ = self.call(tid, "search_history", query="invoice")
                self.assertIn("The history is still taking in older records", text)
                self.assertEqual("up to 7" in text, count, text)
        with patch.object(hub, "raw_record_gone", return_value=True):
            for tid, ref, gone in ((self.session[self.ana], self.step[self.luis], False),
                                   (self.own, "TR-999999", True)):
                text, _ = self.call(tid, "read_history", ref=ref)
                self.assertEqual(("more than 90 days ago" in text, text.startswith(f"{ref} is not in your history")),
                                 (gone, not gone), text)

    def test_a_colleagues_rows_keep_the_mark_of_their_birth(self):
        """Eva's rows, written while her role had its tools off, stay readable for Ana after the owner turns that role's
        tools on, and Eva's rows written after it are not; Luis's rows, written with his tools on, stay closed to Ana
        after he moves to a closed role, and his rows written after it are readable (b5-r1-security-v1.md M2). The
        bug: a colleague's rows are judged by the role of now, also of the time when the history takes a row in, so a
        change of a role opens a private past."""
        self.apart(True)
        # written before the change, and taken in by the history only after it
        early = {p: hub.cm_ref(self.said(self.talk[p], "person", f"{n} notes the voucher"))
                 for p, n in ((self.eva, "Eva"), (self.luis, "Luis"))}
        hub.q("INSERT INTO roles(name,prompt,tools,daily,created,updated) VALUES('night','The night desk.',0,NULL,?,?)",
              (hub.now(), hub.now()))
        hub.q("UPDATE roles SET tools=1 WHERE name='desk'")
        hub.q("UPDATE people SET role='night' WHERE id=?", (self.luis,))
        self.clock += 60
        later = {p: hub.cm_ref(self.said(self.talk[p], "person", f"{n} writes about the receipt"))
                 for p, n in ((self.eva, "Eva"), (self.luis, "Luis"))}
        born = {p: hub.tref(self.born(conversation=self.talk[p], details=f"The receipt of {n}"))
                for p, n in ((self.eva, "Eva"), (self.luis, "Luis"))}
        hub.history_catch_up()
        ana = self.session[self.ana]
        self.assertEqual(self.found(ana, query="receipt"), {born[self.luis]} | self.talks(later[self.luis]))
        self.assertLessEqual({hub.tref(self.done[self.eva])} | self.talks(self.cm[self.eva]),
                             self.found(ana, query="invoice"))
        self.assertFalse({self.cm[self.luis], hub.tref(self.done[self.luis])} & self.found(ana, query="invoice"))
        pairs = [(hub.tref(self.done[self.eva]), born[self.eva], (True, False)),
                 (hub.tref(self.done[self.luis]), born[self.luis], (False, True))]
        if self.TALKS:
            pairs += [(self.cm[self.eva], later[self.eva], (True, False)),
                      (self.cm[self.luis], later[self.luis], (False, True)),
                      (early[self.eva], later[self.eva], (True, False)),
                      (early[self.luis], later[self.luis], (False, True))]
        for before, after, reads in pairs:
            self.assertEqual((self.opens(ana, before), self.opens(ana, after)), reads, (before, after))

    def test_a_page_of_a_person_is_never_short(self):
        """Twenty newer rows of Luis's that match come before Ana's, and Ana's session still finds each of her own
        rows, best first and newest first. The bug: the label filters the rows after the LIMIT, and Ana's page is
        Luis's rows taken out, so it is short or empty."""
        self.apart(True)
        self.clock += 60
        for n in range(20):
            self.said(self.talk[self.luis], "person", f"Luis again about the invoice, {n}")
        hub.history_catch_up()
        ana = self.session[self.ana]
        self.assertEqual(self.found(ana, query="invoice"), self.rows_of(self.ana, self.bea, self.eva))
        self.assertEqual(self.found(ana, kind="conversation"),
                         self.talks(self.cm[self.ana], self.cm[self.bea], self.cm[self.eva]))
        self.assertEqual(self.found(self.session[self.bea], query="invoice"), self.rows_of(self.bea))

    def test_the_label_is_written_when_the_row_is_made(self):
        """Each history row keeps who may read it from its source, in task_labels' form: a conversation's person with
        the mark of their role, a task's label of birth (for its step too, and none for the manager's follow-up of
        Ana's task), the owner's for the owner's words, and the agent's own work. A read takes it from the row and
        walks no task: the only label that the tools work out is that of the session itself. The bug: a read works out
        each row's label from its task, which costs a walk for each row and reads the links as they stand then."""
        row = lambda ref: tuple(hub.q1("SELECT label, closed FROM history WHERE agent='nova' AND ref=?", (ref,)))
        self.assertEqual([row(r) for r in (self.cm[self.ana], hub.tref(self.done[self.ana]), self.step[self.ana],
                                           self.cm[self.eva], hub.tref(self.done[self.bea]), hub.tref(self.follow),
                                           self.cm_owner, self.om, hub.tref(self.owners), hub.tref(self.own))],
                         [(self.ana, 0) if self.TALKS else (None, None), (self.ana, 0), (self.ana, 0),
                          (self.eva, 1) if self.TALKS else (None, None), (self.bea, 1),
                          (hub.LABEL_OWN, None), (hub.LABEL_OWNER, None), (hub.LABEL_OWNER, None),
                          (hub.LABEL_OWNER, None), (hub.LABEL_OWN, None)])
        self.apart(True)
        walks, walk = [], hub.task_person

        def counted(tid, reads=False):
            walks.append((tid, reads))
            return walk(tid, reads)
        with patch.object(hub, "task_person", counted):
            for name, args in (("search_history", {"query": "invoice"}), ("search_history", {"kind": "task"}),
                               ("read_history", {"ref": self.step[self.ana]}),
                               ("read_history", {"ref": hub.tref(self.done[self.bea])}),
                               ("see_earlier_work", {}), ("see_earlier_work", {"mine": "true"})):
                text, refused = self.call(self.session[self.ana], name, **args)
                self.assertFalse(refused, text)
        self.assertEqual(set(walks), {(self.session[self.ana], False)})


class CancelNews(HistoryApart):
    """R3 for the news of a cancel: the manager cancels a task that Ana's session gave, and the requester's line,
    which nova reads in the task that gave it (filed_under), is Ana's session (Hub core's reader, probe R3, 27 November
    2026). The rows keep the reason, and each person's read leaves it out (apart_what, HistoryApart)."""

    WHY = "Luis already paid for both, drop it"

    def given(self, peer, parent=None, follows=None):
        """A task that Ana's session (or the session `parent`) gives leo, at work."""
        with hub.LOCK, hub.transaction():
            tid = hub.admit_task("nova", {"owner": "leo", "title": "A part", "details": "Ask for the blue one",
                                          "done_when": "done", "needs": "none", "goal": None, "goal_id": None,
                                          "parent": parent or self.session[self.ana], "follows": follows,
                                          "case_id": None, "peer": peer})
        hub.q("UPDATE tasks SET state='working' WHERE id=?", (tid,))
        return tid

    def line(self, tid):
        """The requester's line about task `tid`, and the task that it is filed under."""
        r = hub.q1("SELECT text, task FROM events WHERE agent='nova' AND kind='say' AND about=?", (tid,))
        return r["text"], r["task"]

    def test_the_requesters_line_holds_no_reason_in_a_persons_session(self):
        """The manager cancels a peer task that Ana's session gave leo (it is above both), and a task of hers in
        nova's place (acts_for: nova leads no team). While people.apart is on, nova's line about each, which Ana's
        session reads, says only that it was canceled; with the switch off, each line names the reason, as before.
        The bug: the requester's line keeps the manager's words, and Ana reads what the manager knows of Luis."""
        for on in (True, False):
            self.apart(on)
            peer, plain = self.given(True), self.given(False)
            text, refused = hub.call_tool("manager", "cancel_task", {"task_id": hub.tref(peer), "reason": self.WHY})
            self.assertFalse(refused, text)
            text, refused = hub.call_tool("manager", "cancel_task", {"task_id": hub.tref(plain), "reason": self.WHY})
            self.assertFalse(refused, text)
            for tid, words in ((peer, "which you gave your peer leo"), (plain, "can no longer act on")):
                text, filed = self.line(tid)
                self.assertEqual(filed, self.session[self.ana], text)
                self.assertIn(words, text)
                self.assertEqual("already paid" in text, not on, (on, text))

    def test_the_line_takes_the_rule_of_the_session_that_reads_it(self):
        """The manager's look at Ana's result (a follow-up: its session is Ana's, P22) gave leo a peer task that
        follows the owner's task, before the switch went on; the manager cancels it after. The line goes to the look,
        and it holds no reason, though the task's own label reads as the owner's. The bug: the line takes the rule of
        the task that it is about, and Ana reads the manager's words."""
        self.apart(False)
        peer = self.given(True, parent=self.follow, follows=self.owners)
        self.apart(True)
        self.assertIsNone(hub.apart_task_person(peer))         # the task's own rule would give the reason
        text, refused = hub.call_tool("manager", "cancel_task", {"task_id": hub.tref(peer), "reason": self.WHY})
        self.assertFalse(refused, text)
        text, filed = self.line(peer)
        self.assertEqual(filed, self.follow, text)
        self.assertIn("which you gave your peer leo.", text)
        leo = hub.q1("SELECT text FROM events WHERE agent='leo' AND kind='say' AND task=?", (peer,))["text"]
        self.assertIn("already paid", leo)                      # leo's own line, which no person's session reads


class Switch(Apart):
    """Piece 6, the Needs-you area's part: at the switch, what a person's session saved before it for the work of
    every label comes under R3 (hub.apart_switch_rows), inside the transaction of the switch's route. The rows come
    from the real tools of a window and of a task while people.apart is off."""

    def pass_switch(self):
        """The moment of the switch, as the Vault area's route makes it: people.apart on, and apart_switch_rows in its
        transaction, under LOCK. Returns how many rows it paused or relabelled."""
        self.apart(True)
        with hub.LOCK, hub.transaction():
            return hub.apart_switch_rows(hub.now())

    def switch_told(self):
        return [r["text"] for r in hub.q("SELECT text FROM events WHERE agent=? AND kind='say' AND text LIKE ? "
                                         "ORDER BY id", (hub.manager_name(), "[hub] Colleagues are apart now:%"))]

    def saved_duty(self, context, text, duty=None):
        """set_duty of studio: a new duty, or with `duty` a change of its words (the first call reads it:
        duty_moved). Through call_tool, because the fixture's ok() takes `agent` for the agent that calls."""
        args = {"agent": "studio", "text": text} if duty is None else {"responsibility": hub.rref(duty), "text": text}
        if duty is not None:
            hub.call_tool("studio", "set_duty", dict(args, request_id=str(uuid.uuid4())), context)
        said, error = hub.call_tool("studio", "set_duty", dict(args, request_id=str(uuid.uuid4())), context)
        self.assertFalse(error, said)
        return int(re.match(r"Saved R-([0-9]+) ", said).group(1))

    def saved_rule(self, context, title, rule=None):
        """save_trigger: a new rule, or with `rule` a change of its task."""
        more = {"schedule": {"kind": "every", "minutes": 15}} if rule is None else {"trigger_id": rule,
                                                                                   "base_revision": 1}
        said = self.ok("save_trigger", context, request_id=str(uuid.uuid4()), **more,
                       task={"title": title, "details": f"{title}.", "done_when": "done", "needs": "none",
                             "goal_id": None})
        return int(re.match(r"(?:Created|Changed) trigger ([0-9]+) ", said).group(1))

    def owner_work(self):
        """The context of a task that the owner's chat opened (label "owner", as start_task gives it)."""
        with hub.LOCK, hub.transaction():
            tid = hub.admit_task("manager", {"owner": "studio", "title": "Work that the owner asked for", "details": "",
                                             "done_when": "done", "needs": "none", "goal": None, "goal_id": None,
                                             "parent": None, "follows": None, "case_id": None, "label": "owner"})
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), tid))
        return ("test-generation", hub.tref(tid), "1")

    def states(self, table, *ids):
        state = {r["id"]: r["state"] for r in hub.q(f"SELECT id, state FROM {table}")}
        return [state.get(i) for i in ids]

    def test_what_a_persons_window_kept_as_the_agents_own_takes_their_label(self):
        """Luis's window kept an instruction and a target as the agent's own, kept his own wish (CM-<n>), and changed
        a target of the owner's (asked_by). After the switch the first two have his label, with their words, and the
        agent's open task reads that they no longer steer it; nothing ends; the owner's target and his wish stay as they
        were, and the manager's message names the owner's target but not his wish. The bug: the switch ends or deletes
        a person's wish, or the agent's own item of a person's window still steers the work of every label."""
        self.apart(False)
        own_tid, _ = self.normal_task()
        owners = hub.ins("INSERT INTO standing(agent,scope,kind,words,measure,number,how,author_kind,author,created) "
                         "VALUES('studio','agent','target','Answer nine chats of ten within a day.','chats answered "
                         "within a day',90,'count them in the inbox','owner','owner',?)", (hub.now(),))
        lcid, here, said = self.window(LUIS_WA, "From now on, answer me in Spanish.")
        self.ok("keep_instruction", here, words="Answer Luis in Spanish.", scope="agent")
        self.ok("set_target", here, measure="totals sent each Monday", number=4, how="count them", scope="agent")
        self.ok("keep_instruction", here, words="answer me in Spanish", scope="agent", source=f"CM-{said['id']}")
        self.ok("set_target", here, id=hub.iref(owners), number=80, asked_by=f"CM-{said['id']}")
        rows = hub.q("SELECT * FROM standing WHERE id<>? ORDER BY id", (owners,))
        self.assertEqual([r["author"] for r in rows], ["studio", "studio", f"P-{self.luis}"])
        self.assertTrue(self.pass_switch())
        lines = (hub.start_text("studio", own_tid), hub.start_text("studio", self.conversation_task(lcid)["id"]))
        for item in rows:
            r = hub.q1("SELECT * FROM standing WHERE id=?", (item["id"],))
            self.assertEqual((r["author_kind"], r["author"], r["ended"], r["words"]),
                             ("person", f"P-{self.luis}", None, item["words"]))
            self.assertEqual([f"{hub.iref(item['id'])} {item['kind']}" in text for text in lines], [False, True])
        told = hub.q("SELECT text FROM events WHERE task=? AND kind='say' AND text LIKE ?",
                     (own_tid, "[hub] Standing item % no longer steers you:%"))
        self.assertEqual(len(told), 2)
        self.assertEqual(tuple(hub.q1("SELECT author, ended FROM standing WHERE id=?", (owners,))), ("owner", None))
        text = self.switch_told()[0]
        self.assertIn(hub.iref(owners), text)
        self.assertNotIn(hub.iref(rows[2]["id"]), text)

    def test_standing_work_that_a_persons_session_set_up_or_changed_pauses_and_no_other_work(self):
        """Luis's window set a duty and a rule, changed a duty of the owner's work and a rule of the agent's own, and
        made a rule of the agent's own a watch of its own duty; a task that his window opened set a duty. After the
        switch each of those duties and rules is paused, not deleted, by the hub's own pause with its reason; the
        owner's and the agent's own other duties and rules run on, and so does the duty that got his watch. The bug:
        the switch deletes a person's standing work, misses a change or a watch of theirs, or pauses work of other
        labels."""
        self.apart(False)
        _, own = self.normal_task()
        owners = self.owner_work()
        owners_duty, changed_duty = (self.saved_duty(owners, t) for t in ("Answer each supplier within a day.",
                                                                          "Pay each supplier within a week."))
        own_duty = self.saved_duty(own, "Keep the invoices of May in order.")
        own_rule, changed_rule, watched = (self.saved_rule(own, t) for t in ("Read the invoices", "Count the receipts",
                                                                             "Watch the inbox"))
        lcid, here, _ = self.window(LUIS_WA, "Each Monday, send me the totals of all chats.")
        duty = self.saved_duty(here, "Each Monday, send the totals of all chats.")
        rule = self.saved_rule(here, "Totals each Monday")
        self.saved_duty(here, "Pay each supplier within a week, and copy every chat.", changed_duty)
        self.saved_rule(here, "Count the receipts of every chat", changed_rule)
        self.ok("attach_watch", here, request_id=str(uuid.uuid4()), responsibility=hub.rref(own_duty), trigger=watched)
        _, work = self.opened_work(lcid)
        work_duty = self.saved_duty(work, "Each Friday, list the open invoices.")
        self.pass_switch()
        self.assertEqual(self.states("responsibilities", duty, changed_duty, work_duty, owners_duty, own_duty),
                         ["paused", "paused", "paused", "active", "active"])
        self.assertEqual(self.states("triggers", rule, changed_rule, watched, own_rule),
                         ["paused", "paused", "paused", "active"])
        self.assertEqual(tuple(hub.q1("SELECT paused_reason FROM triggers WHERE id=?", (rule,))), (hub.SWITCH_REASON,))
        self.assertEqual((hub.SWITCH_RESUME in self.ok("see_triggers", own), hub.SWITCH_RESUME in
                          self.ok("see_triggers", here)), (True, False))    # the steps for the agent's own work only
        self.assertEqual(tuple(hub.q1("SELECT by, kind, detail FROM duty_history WHERE responsibility=? ORDER BY id "
                                      "DESC LIMIT 1", (duty,))), ("hub", "pause", hub.SWITCH_NOTE))

    def test_an_open_question_of_a_persons_task_ends_at_the_switch(self):
        """A question that Luis's work asked the manager before the switch ends at it with the hub's words, and the work
        goes on; the question of the agent's own work stays open. The bug: the manager answers the first one after the
        switch, and its free words, which can hold what Ana said, come into Luis's work."""
        self.apart(False)
        lcid, _, _ = self.window(LUIS_WA, "Count the invoices of May, please.")
        (tid, work), (own_tid, own) = self.opened_work(lcid), self.normal_task()
        for context in (work, own):
            self.ok("ask_my_requester", context, question="Which account?")
        self.pass_switch()
        self.assertEqual([(hub.q1("SELECT answer FROM questions WHERE task=?", (t,))["answer"], self.task(t)["state"])
                          for t in (tid, own_tid)], [(hub.SWITCH_ASKED, "working"), (None, "input-required")])

    def customer_duty(self, closed=1):
        """A duty that a task of Bea's conversation set (she is a customer: her question's task on the same agent, as
        ask_team opens one, has the agent's own tools), with the mark `closed` of that task's birth: 1 as admit_task
        writes it now, None as a start writes it for an older task (task_labels_rows)."""
        self.apart(False)
        bea = self.person("Bea", "customer", test_contacts_v2.BEA)["id"]
        bcid = self.says(test_contacts_v2.BEA, "Where is my parcel?")["conversation"]
        own_tid, own = self.normal_task()
        duty = self.saved_duty(own, "Tell the customer each Monday where her parcel is.")
        with hub.LOCK, hub.transaction():
            asked = hub.admit_task("manager", {"owner": "studio", "title": "Bea's parcel", "details": "",
                                               "done_when": "done", "needs": "none", "goal": None, "goal_id": None,
                                               "parent": None, "follows": None, "case_id": None,
                                               "source_conversation": bcid})
        self.assertEqual(tuple(hub.q1("SELECT label, closed FROM task_labels WHERE task=?", (asked,))), (bea, 1))
        hub.q("UPDATE task_labels SET closed=? WHERE task=?", (closed, asked))
        hub.q("UPDATE calls SET task=? WHERE name='set_duty' AND task=?", (asked, own_tid))   # its session's call
        return duty

    def test_a_customers_rows_stay_and_a_closed_roles_window_rows_do_not(self):
        """A duty that a task of Bea's conversation set stays active. A duty that Luis's window set while his role had
        tools on is paused, also after the owner turned that role's tools off: the mark of the call decides, never the
        role of now. The bug: the switch pauses the work that a customer's question gave the agent, or lets a
        colleague's window rows run for every label once the owner closed the role."""
        customers = self.customer_duty()
        _, here, _ = self.window(LUIS_WA, "Each Monday, send me the totals.")
        luis_duty = self.saved_duty(here, "Each Monday, send the totals.")
        hub.q("UPDATE roles SET tools=0 WHERE name='peer'")
        self.pass_switch()
        self.assertEqual(self.states("responsibilities", customers, luis_duty), ["active", "paused"])
        text = self.switch_told()[0]
        self.assertIn(hub.rref(luis_duty), text)
        self.assertNotIn(hub.rref(customers), text)

    def test_one_message_names_each_row_by_its_code_and_a_second_switch_sends_none(self):
        """With nothing saved, and with only a lesson and notes versions of Luis's window, which need no step, the
        switch sends nothing (0). After his window also set a duty and wrote a knowledge file and a skill, it sends one
        quiet message to the manager: each row by its code, the newest notes version only, and Luis by his name, with
        no word that his session wrote; it returns 1, the paused duty. A second call finds nothing new and sends
        nothing. The bug: the manager is woken for rows that need nothing, gets a message at each switch or each row
        twice, reads a person's words, or cannot tell which row to look at."""
        self.assertEqual(self.pass_switch(), 0)
        self.apart(False)
        lcid, here, _ = self.window(LUIS_WA, "Each Monday, send me the totals.")
        self.ok("remember", here, request_id=str(uuid.uuid4()), text="The totals go in euros. Luis said so.",
                about="totals", prevents="Totals in the wrong money.")
        lesson = hub.q1("SELECT id FROM memories ORDER BY id DESC LIMIT 1")["id"]
        task = self.conversation_task(lcid)["id"]
        own_tid, _ = self.normal_task()
        for revision, by in ((1, task), (2, task), (3, own_tid)):     # as notes_save keeps each version
            hub.q("INSERT INTO agent_notes(agent,text,revision,created,by,task,why) VALUES('studio','Notes.',?,?,"
                  "'studio',?,'A change.')", (revision, hub.now(), by))
        self.assertEqual(self.pass_switch(), 0)         # a lesson and notes alone need no step from the manager
        self.assertEqual(self.switch_told(), [])
        self.apart(False)
        duty = self.saved_duty(here, "Each Monday, send the totals of the invoices.")
        for name, said in (("write_knowledge", "knowledge/totals.md is written as 0123456789ab on the configuration "
                                               "ref, 40 bytes."),
                           ("write_skill", "The skill weekly-totals is written as 0123456789ab on the configuration "
                                           "ref: skills/studio/weekly-totals/SKILL.md.")):
            hub.q("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail,conversation) VALUES(?,'studio',?,1,?,"
                  "'{}',1,?,?)", (hub.now(), task, name, said, lcid))     # as call_record keeps them (no git here)
        self.assertEqual(self.pass_switch(), 1)         # the paused duty; the other rows are only named
        told = self.switch_told()
        self.assertEqual(len(told), 1)
        for words in (hub.rref(duty), hub.mref(lesson), "Luis's conversation", "knowledge/totals.md", "weekly-totals",
                      "Do not resume it as it is", "(newest version 3)"):
            self.assertIn(words, told[0])
        self.assertEqual(told[0].count(" version "), 1)
        for words in ("Each Monday", "euros"):
            self.assertNotIn(words, told[0])
        extra = json.loads(hub.q1("SELECT extra FROM events WHERE text=?", (told[0],))["extra"])
        self.assertEqual((extra["apart_switch"]["duties"], extra["apart_switch"]["lessons"], extra.get("quiet")),
                         ([duty], [lesson], True))
        self.assertEqual(self.pass_switch(), 0)
        self.assertEqual(len(self.switch_told()), 1)

    def test_a_row_with_no_known_writer_pauses_nothing_and_is_named_once(self):
        """A duty that a task of Bea's set, with no mark of her role at the task's birth (an older task), and a duty
        whose call record a removal cleared have no known writer: the switch pauses neither, names both once under
        their own head, and a second call names them no more. The bug: a NULL mark read as 0, so the work that a
        customer's question gave the agent is paused; or the manager never hears of such a row, or hears at each
        switch."""
        unmarked = self.customer_duty(closed=None)
        own_tid, own = self.normal_task()
        cleared = self.saved_duty(own, "Keep the invoices of May in order.")
        hub.q("UPDATE calls SET detail=? WHERE name='set_duty' AND task=?", (hub.REMOVED_WORDS, own_tid))
        self.assertEqual(self.pass_switch(), 0)         # named only: the owner's line of a pause does not show
        self.assertEqual(self.states("responsibilities", unmarked, cleared), ["active", "active"])
        told = self.switch_told()
        self.assertEqual(len(told), 1)
        self.assertIn(f"The hub cannot tell who saved these, so they stay as they were:\n- Duty {hub.rref(unmarked)} "
                      f"of ", told[0])
        self.assertIn(f"- Duty {hub.rref(cleared)} of ", told[0])
        self.assertEqual((self.pass_switch(), len(self.switch_told())), (0, 1))

    def test_a_paused_duty_that_is_resumed_with_its_words_is_paused_again(self):
        """A duty of Luis's window that the switch paused, and that the agent's own task resumed while the switch was
        off, is paused again at the next switch, and the message says so; when the owner resumes it himself, the next
        switch leaves it running. The bug: the hub's pause holds only until any session resumes it, and the person's
        words then run for every label; or the hub undoes the owner's own act."""
        self.apart(False)
        _, here, _ = self.window(LUIS_WA, "Each Monday, send me the totals.")
        duty = self.saved_duty(here, "Each Monday, send the totals.")
        self.pass_switch()
        self.apart(False)
        _, own = self.normal_task()
        self.ok("change_duty", own, request_id=str(uuid.uuid4()), responsibility=hub.rref(duty), action="resume")
        self.assertEqual(self.states("responsibilities", duty), ["active"])
        self.assertEqual(self.pass_switch(), 1)
        self.assertEqual(self.states("responsibilities", duty), ["paused"])
        self.assertIn(f"Duty {hub.rref(duty)} of ", self.switch_told()[1])
        self.assertIn("paused again", self.switch_told()[1])
        hub.duty_state_change(hub.duty_row(duty), "resume", "owner")       # his own act, from his screen
        self.apart(False)
        self.assertEqual((self.pass_switch(), self.states("responsibilities", duty)), (0, ["active"]))

    def test_a_removed_persons_kept_work_still_counts(self):
        """A duty that a task of Luis's window set (work that he asked for, which his removal keeps) is paused at the
        switch after his removal, as from "a person who left". The bug: the switch reads a removed person as nobody,
        and their words run for every label."""
        self.apart(False)
        lcid, _, _ = self.window(LUIS_WA, "Each Friday, list the open invoices.")
        _, work = self.opened_work(lcid)
        duty = self.saved_duty(work, "Each Friday, list the open invoices.")
        self.assertEqual(self.change(self.luis, delete=True)[0], 200)
        self.pass_switch()
        self.assertEqual(self.states("responsibilities", duty), ["paused"])
        self.assertIn("the conversation of a person who left", self.switch_told()[0])


class ShellOffQuestion(Apart):
    """B5's way up, piece Q1 (b5-way-up-design.md, v7): a person's task of an agent whose Shell box is off asks its line
    one question (person_question_up, the seam of Q2's ask_my_requester), and the question becomes an answer task at
    its holder: a session with the person's view alone, which answers, declines, passes the question up or takes it to
    the owner's card. Studio's Shell box is off and it reports to lead1, a lead; the helpers of lead1 and of the manager
    run the answer form. No helper, no runtime and no model."""

    PLANT = "zebracorn"         # a word of the question alone: no reader that knows all may show it

    def setUp(self):
        super().setUp()
        hub.TEAM["addresses"]["lead1-host"] = "127.0.0.6"
        hub.TEAM["agents"]["lead1"] = {"role": "lead", "runtime": "claude", "machine": "lead1-host", "can": ["shell"]}
        hub.TEAM["agents"]["studio"].update(can=[], reports_to="lead1")
        for agent in ("lead1", "manager"):
            self.answer_form(agent)

    # ---- helpers
    def asking(self, sender=LUIS_WA, text="Is my invoice paid?", record="asked the team"):
        """The task that a person's window opened at studio (conversation_line_task, as ask_team opens it, or as
        open_work does with record WORK_OPENED), working: its id and the context of its session."""
        cid, _, _ = self.window(sender, text)
        conv = hub.q1("SELECT * FROM conversations WHERE id=?", (cid,))
        person = hub.q1("SELECT * FROM people WHERE id=?", (conv["person"],))
        with hub.LOCK:
            tid, _ = hub.conversation_line_task("studio", conv, person, "Check the invoice", "Check the invoice.",
                                                record, f"{person['name']} asked.")
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), tid))
        return tid, self.at(tid)

    def at(self, tid):
        """The context of the task's session now: its current attempt's."""
        return ("test-generation", hub.tref(tid), str(self.task(tid)["attempt"]))

    def told(self, tid, kind, **more):
        """What the helper of task `tid`'s agent tells the hub of its window now (/helper/dialog)."""
        t = self.task(tid)
        code, body = self.request(f"/helper/dialog/{t['owner']}/{hub.tref(tid)}", dict(
            {"kind": kind, "attempt": t["attempt"]}, **more), source=hub.address_of(t["owner"]))
        self.assertEqual(code, 200, body)

    def ask(self, tid, holder=None, text=None):
        """person_question_up from asking task `tid`: the question's row and the context of its answer session (None
        while it has none)."""
        hub.person_question_up("studio", tid, text or f"Is the invoice of the {self.PLANT} paid?", holder)
        qu = self.question(tid)
        return qu, self.at(qu["answer_task"]) if qu["answer_task"] else None

    def question(self, tid):
        return hub.q1("SELECT * FROM questions WHERE task=? ORDER BY id DESC LIMIT 1", (tid,))

    def answered(self, tid):
        """The asking task's question, and the words that its session reads of the answer."""
        qu = self.question(tid)
        said = hub.q("SELECT text FROM events WHERE agent='studio' AND task=? AND kind='say' ORDER BY id", (tid,))
        return qu, "\n".join(r["text"] for r in said)

    def label(self, tid):
        r = hub.q1("SELECT label, closed FROM task_labels WHERE task=?", (tid,))
        return (r["label"], r["closed"]) if r else None

    # ---- U14
    def test_a_customers_question_goes_up_with_her_own_mark(self):
        """U14: Bea, a customer, asks through studio. Her answer task at lead1 is born with her label and closed mark 1,
        the copy of her asking task's row; task_label_sql and history_label_sql give its rows, and the rows of her
        question and its answer, to her label alone, also to Luis, whom lead1 serves too (the staff branch reads a
        customer's other rows: her asking task stays his to read, the control); her answer session has ANSWER_TOOLS
        and no tool of lead1's. The bug: her answer task's rows open to the holder's staff."""
        bea = self.person("Bea", "customer", test_contacts_v2.BEA, agents=("studio", "lead1"))["id"]
        self.assertEqual(self.change(self.luis, agents=["studio", "lead1"])[0], 200)
        tid, _ = self.asking(test_contacts_v2.BEA, "Where is my parcel?")
        qu, here = self.ask(tid)
        aid = qu["answer_task"]
        self.assertEqual((self.label(aid), self.label(tid)), ((bea, 1), (bea, 1)))
        self.assertEqual({t["name"] for t in hub.tools_for("lead1", here)}, set(hub.ANSWER_TOOLS))
        hub.q("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,'s',1,?,"
              "'agent_message',?,?)", (aid, hub.now(), json.dumps({"text": f"Reading the {self.PLANT} parcel"}),
                                       hub.now()))
        self.ok("answer", here, agent="lead1", text=f"The {self.PLANT} parcel left on Monday.")
        hub.history_catch_up()
        marked = {r["id"]: (r["agent"], r["ref"], r["label"]) for r in hub.q(
            "SELECT * FROM history WHERE task=? OR (src IN ('question','answer') AND src_id=?)", (aid, qu["id"]))}
        self.assertTrue(any(ref.startswith("TR-") and label == bea for _, ref, label in marked.values()), marked)
        self.assertTrue(any(ref == f"Q-{qu['id']}" and label == bea for _, ref, label in marked.values()), marked)
        for agent in ("studio", "lead1"):
            cond, args = hub.task_label_sql("t", self.luis, agent)
            luis_tasks = {r["id"] for r in hub.q(f"SELECT id FROM tasks t WHERE {cond}", args)}
            self.assertNotIn(aid, luis_tasks, agent)
            cond, args = hub.task_label_sql("t", bea, agent)
            self.assertIn(aid, {r["id"] for r in hub.q(f"SELECT id FROM tasks t WHERE {cond}", args)}, agent)
            for reader, wanted in ((self.luis, set()),            # the others are nobody's (LABEL_OWN)
                                   (bea, {k for k, v in marked.items() if v[0] == agent and v[2] == bea})):
                apart = {"reader": reader, "agent": agent, "staff": hub.reader_staff(reader, agent)}
                cond, args = hub.history_label_sql(apart)
                found = {r["id"] for r in hub.q(f"SELECT id FROM history h WHERE h.agent=? AND {cond}",
                                                (agent, *args))}
                self.assertEqual(found & set(marked), wanted, (agent, reader))
        cond, args = hub.task_label_sql("t", self.luis, "studio")
        self.assertIn(tid, {r["id"] for r in hub.q(f"SELECT id FROM tasks t WHERE {cond}", args)})   # the control

    # ---- U2
    def test_one_question_once_from_two_threads(self):
        """U2: two calls of ask_my_requester at the same time, from the task of Luis's question, give one question and
        one answer task: the other call reads that the question waits, and after its answer a further call reads that
        the task asked its one question. The bug: both calls count no question, and two answer tasks start."""
        tid, here = self.asking()
        together, said = threading.Barrier(2), []

        def ask():
            together.wait(30)
            said.append(hub.call_tool("studio", "ask_my_requester", {"question": "Is the invoice paid?"}, here))
        threads = [threading.Thread(target=ask) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        qu = self.question(tid)
        self.assertEqual([text for text, error in said if error], [hub.ANSWER_WAITS.format(qid=qu["id"])], said)
        self.assertEqual((len(said), hub.q1("SELECT COUNT(*) n FROM questions")["n"],
                          hub.q1("SELECT COUNT(*) n FROM kv WHERE k LIKE ?", (hub.ANSWER_KEY + "%",))["n"]), (2, 1, 1))
        self.ok("answer", self.at(qu["answer_task"]), agent="lead1", text="It is paid.")
        self.assertEqual(self.refused("ask_my_requester", here, question="Since when?"), hub.ANSWER_ASKED)

    # ---- U13
    def test_a_peer_holds_the_question(self):
        """U13: the task of Luis's question names a peer, vps, which reports to lead1 as studio does: vps's answer task
        holds the question, vps's other sessions read no line of it, and it passes nothing up; its answer comes into the
        asking task. An agent outside the line and one of studio's own team are refused, and nothing is counted. The
        bug: the field agent reaches any agent of the fleet."""
        hub.TEAM["agents"]["vps"].update(runtime="claude", reports_to="lead1")
        for agent in ("vps", "grok"):
            self.answer_form(agent)
        hub.TEAM["agents"]["grok"]["runtime"] = "claude"        # it could hold one: only its place refuses it
        tid, here = self.asking()
        for role, above in (("worker", "manager"), ("lead", "studio")):     # outside the line, and of studio's own team
            hub.TEAM["agents"]["studio"]["role"], hub.TEAM["agents"]["grok"]["reports_to"] = role, above
            self.assertIn("Nothing was asked: agent is an agent above you or a peer: lead1, manager, vps.",
                          self.refused("ask_my_requester", here, question="Is it paid?", agent="grok"))
        hub.TEAM["agents"]["studio"]["role"] = "worker"
        self.assertIsNone(self.question(tid))
        before = hub.q1("SELECT MAX(id) n FROM events")["n"]
        text, error = hub.call_tool("studio", "ask_my_requester", {"question": "Is it paid?", "agent": "vps"}, here)
        self.assertFalse(error, text)
        qu = self.question(tid)
        there = self.at(qu["answer_task"])
        self.assertEqual((qu["requester"], self.task(qu["answer_task"])["owner"]), ("vps", "vps"))
        self.assertEqual(hub.q("SELECT text FROM events WHERE id>? AND agent='vps' AND task IS NOT ?",
                               (before, qu["answer_task"])), [])
        text, error = hub.call_tool("vps", "answer", {"pass_up": True}, there)
        self.assertTrue(error, text)
        self.assertIn("a peer passes nothing up", text)
        self.ok("answer", there, agent="vps", text="It is paid.")
        qu, said = self.answered(tid)
        self.assertEqual((qu["answered_by"], self.task(tid)["state"]), ("vps", "working"))
        self.assertIn("It is paid.", said)

    # ---- U4
    def test_only_the_answer_session_answers(self):
        """U4, with the lead lead1 as the holder: lead1's owner chat, its batch task, the manager acting for it, and
        Ana's answer task at lead1 are refused with the words that name Luis's answer task; the answer session's
        decline, with no question_id, passes call_tool's field check at the lead, and, after a pass up, at the manager.
        The bug: the answer is allowed by agent (any session of the holder), in_scope refuses the lead's answer session,
        or the field check refuses ANSWER_FORM. And the holder's restart, cancel and check of the answer task are
        refused with ANSWER_HUBS: the bug, a restart that starts its holder's whole session, or a cancel or a check
        that ends the question as an agent's act."""
        tid, _ = self.asking()
        qu, here = self.ask(tid)
        ana_tid, _ = self.asking(ANA_WA, "Is my order sent?")
        _, ana_here = self.ask(ana_tid, text="Is the order of Ana sent?")
        batch = self.task(tid)["parent"]
        self.assertIsNotNone(batch)
        refusal = hub.ANSWER_OTHER.format(qid=qu["id"], task=hub.tref(qu["answer_task"]))
        for agent, context in (("lead1", CHAT), ("lead1", self.at(batch)), ("manager", None), ("lead1", ana_here)):
            text, error = hub.call_tool(agent, "answer", {"question_id": f"Q-{qu['id']}", "text": "It is paid."},
                                        context)
            self.assertTrue(error, (agent, context, text))
            if context == ana_here:             # another answer session's form names no question
                self.assertIn("answer does not take question_id", text)
            elif "answer" in {t["name"] for t in hub.tools_for(agent, context)}:     # else no such tool there
                self.assertIn(refusal, text, (agent, context))
        self.assertIsNone(self.question(tid)["answer"])
        for act in (hub.t_restart_task, hub.t_cancel_task, hub.t_check_result):
            with self.assertRaises(hub.ToolError) as refused:
                act("lead1", {"task_id": hub.tref(qu["answer_task"]), "reason": "Start it again."})
            self.assertEqual(str(refused.exception), hub.ANSWER_HUBS.format(task=hub.tref(qu["answer_task"])), act)
        text, error = hub.call_tool("lead1", "answer", {"text": "It is paid.", "question_id": f"Q-{qu['id']}"}, here)
        self.assertTrue(error, text)            # ANSWER_FORM has no question_id: the session has one question
        self.ok("answer", ana_here, agent="lead1", pass_up=True)
        ana_qu = self.question(ana_tid)
        self.assertEqual(self.task(ana_qu["answer_task"])["owner"], "manager")
        self.ok("answer", self.at(ana_qu["answer_task"]), agent="manager", decline="not_known")
        self.ok("answer", here, agent="lead1", decline="needs_tool")
        for t, key, holder in ((tid, "needs_tool", "Lead1"), (ana_tid, "not_known", "Manager")):
            qu, said = self.answered(t)
            self.assertEqual(qu["answer"], hub.ANSWER_LINES[key].format(holder=holder, person=""))
            self.assertEqual(self.task(t)["state"], "working")

    # ---- U8
    def test_pass_up_moves_the_question_with_no_note(self):
        """U8: a text with pass_up is refused; lead1's pass up cancels its answer task and starts one at the manager
        with the same label, and no event of the manager's other sessions carries the question or a note; a lead's
        owner_decides with no card fields passes up with no text as well. The bug: the question, or a note, goes to
        the manager's standing session (pass_question as it is)."""
        tid, _ = self.asking()
        qu, here = self.ask(tid)
        text, error = hub.call_tool("lead1", "answer", {"text": "Ask the manager.", "pass_up": True}, here)
        self.assertTrue(error, text)
        before = hub.q1("SELECT MAX(id) n FROM events")["n"] or 0
        self.ok("answer", here, agent="lead1", pass_up=True)
        up = self.question(tid)
        self.assertEqual((up["requester"], json.loads(up["passed"] or "[]")), ("manager", ["lead1"]))
        self.assertEqual(self.task(qu["answer_task"])["state"], "canceled")
        self.assertEqual(self.task(up["answer_task"])["owner"], "manager")
        self.assertEqual(self.label(up["answer_task"]), self.label(tid))
        for r in hub.q("SELECT * FROM events WHERE id>? AND agent IN ('manager','lead1')", (before,)):
            if r["task"] == up["answer_task"]:
                continue                # the new answer session's own start, which holds the question
            self.assertNotIn(self.PLANT, r["text"], dict(r))
            if r["kind"] == "say":      # the holder's one typed line, with no word of the question and no note
                self.assertRegex(r["text"], rf"^\[hub\] Q-{qu['id']} of Studio on T-\d+ is a person's question "
                                            rf"\(P-\d+\): T-{up['answer_task']} answers it, in a session with that "
                                            rf"person's view\. Nothing to do here\.$")
        lead_tid, _ = self.asking(ANA_WA, "Is my order sent?")
        lqu, lhere = self.ask(lead_tid, text="Is the order sent?")
        self.ok("answer", lhere, agent="lead1", decline="owner_decides")
        self.assertEqual(self.question(lead_tid)["requester"], "manager")
        self.assertIsNone(hub.answer_card(lqu["id"]))

    # ---- U9
    def test_each_end_with_no_answer_declines(self):
        """U9: a session that rests with no answer, the owner's cancel, a session that was lost again and again, two
        turns in a row that end with an error, two frozen screens, and a card that closed with no answer decline the
        question with a plain line, and the asking task works again; the first of two gets a new attempt, and no pause,
        which no agent could end, also where each start failed once and then worked. A start that its helper refuses
        twice, or once with its final word (a steering file that fails its hash), passes the question up, and at the
        manager ends it; a runtime that still installs is no such start. A call
        still busy in the background ("busy", decided again at its end), an end_turn at a usage limit that holds the
        task and a wait for the holder's sign-in decline nothing, turn_end_check gives an answer task no line, and it
        decides each stored turn once: a later rest of the same turn declines nothing; the asking task's end cancels the
        answer task. The bug: the asking task waits for ever, a usage limit or a busy call ends a question, or an old
        turn is decided again."""
        t0 = hub.now()
        tid, _ = self.asking()
        qu, here = self.ask(tid)
        aid = qu["answer_task"]
        before = hub.q1("SELECT COUNT(*) n FROM events WHERE agent='lead1' AND task=?", (aid,))["n"]
        hub.start_limit("lead1", t0 + 600, aid)
        for state, done in (({"turns": 1, "how": "end_turn", "calls": {"c1": ["Bash", t0, True]}}, "busy"),
                            ({"turns": 1, "how": "end_turn", "limited": True}, "answer"),
                            ({"turns": 1, "how": "end_turn"}, None)):       # the same turn: decided once
            self.assertEqual(hub.turn_end_check(self.task(aid), state, t0), done, state)
        hub.q("DELETE FROM agent_limits")
        self.assertIsNone(self.question(tid)["answer"])
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM events WHERE agent='lead1' AND task=?", (aid,))["n"], before)
        self.assertEqual(hub.turn_end_check(self.task(aid), {"turns": 2, "how": "end_turn"}, t0), "declined")
        lines = [self.question(tid)["answer"]]
        self.assertEqual(lines[0], hub.ANSWER_LINES["no_answer"].format(holder="Lead1", person=""))
        self.assertEqual((self.task(tid)["state"], self.task(aid)["state"]), ("working", "completed"))
        hub.q("DELETE FROM questions WHERE task=?", (tid,))
        qu, here = self.ask(tid)
        hub.q("UPDATE tasks SET state='canceled' WHERE id=?", (qu["answer_task"],))         # the owner's cancel
        hub.end_waits(qu["answer_task"])
        lines.append(self.question(tid)["answer"])
        self.assertEqual(lines[-1], hub.ANSWER_LINES["no_answer"].format(holder="Lead1", person=""))
        self.assertEqual(self.task(tid)["state"], "working")

        def error(aid):
            state = {"turns": 1, "how": "error"}
            with patch.object(hub, "sign_in_waits", lambda t: True):        # decided when the sign-in is over
                self.assertEqual(hub.turn_end_check(self.task(aid), state, t0), "busy")
            with patch.object(hub, "app_server_task", lambda conf, needs: True):
                hub.screen_failed((aid, self.task(aid)["attempt"], "s"), 1, {"code": "overloaded", "message": "Busy."})
            self.assertIsNone(hub.active_hold(aid))
            hub.turn_end_check(self.task(aid), state, t0)
        for fails in (error, lambda aid: self.told(aid, "frozen")):
            hub.q("DELETE FROM questions WHERE task=?", (tid,))
            aid = self.ask(tid)[0]["answer_task"]
            for line in (None, hub.ANSWER_LINES["no_answer"].format(holder="Lead1", person="")):
                self.told(aid, "start_failed", reason="its program is not there", tried=True)
                fails(aid)
                self.assertEqual((self.task(aid)["attempt"], self.question(tid)["answer"]), (2, line))
            lines.append(line)
            self.assertEqual(self.task(tid)["state"], "working")
        hub.q("DELETE FROM questions WHERE task=?", (tid,))
        self.ask(tid)
        for holder in ("lead1", "manager"):
            aid = self.question(tid)["answer_task"]
            for tried in ({}, {}, {"tried": True}, {"tried": True}):        # {}: its runtime still installs
                self.assertEqual((self.question(tid)["requester"], self.task(aid)["state"]), (holder, "submitted"))
                self.told(aid, "start_failed", reason="its program is not there", **tried)
        lines.append(self.question(tid)["answer"])
        self.assertEqual((lines[-1], self.task(tid)["state"]), (hub.ANSWER_LINES["no_line"], "working"))
        # a final word (owner API 1.402: a steering file fails its hash) is such a refusal at once: up from lead1,
        # and no line at the manager; never "no answer" from a holder that could not start, nor a skipped manager
        hub.q("DELETE FROM questions WHERE task=?", (tid,))
        self.ask(tid)
        for holder in ("lead1", "manager"):
            aid = self.question(tid)["answer_task"]
            self.assertEqual((self.question(tid)["requester"], self.task(aid)["state"]), (holder, "submitted"))
            hub.q("UPDATE events SET handed=? WHERE kind='task' AND task=?", (hub.now(), aid))
            self.told(aid, "start_failed", reason="RULES.md does not match its hash", final=True)
            self.assertEqual(self.task(aid)["state"], "canceled")
        self.assertEqual((self.question(tid)["answer"], self.task(tid)["state"]),
                         (hub.ANSWER_LINES["no_line"], "working"))
        hub.q("DELETE FROM questions WHERE task=?", (tid,))
        qu, here = self.ask(tid)
        hub.q("UPDATE tasks SET restarts=? WHERE id=?", (hub.LOST_IN_A_ROW - 1, qu["answer_task"]))
        with hub.LOCK:
            hub.session_lost(self.task(qu["answer_task"]), hub.now())       # the hub starts it no more
        lines.append(self.question(tid)["answer"])
        self.assertEqual(lines[-1], hub.ANSWER_LINES["no_answer"].format(holder="Lead1", person=""))
        hub.q("DELETE FROM questions WHERE task=?", (tid,))
        qu, here = self.ask(tid)
        hub.q("INSERT INTO kv(k,v) VALUES(?,?)", (f"{hub.ANSWER_RAISED}{qu['answer_task']}", str(t0)))
        hub.answer_sweep(hub.now())             # no open card for it: a card that closed with no answer
        lines.append(self.question(tid)["answer"])
        self.assertEqual(lines[-1], hub.ANSWER_LINES["card_closed"])
        for line in lines:
            self.assertIsNone(re.search(r"\b[A-Z]{1,3}-\d+\b|\b[a-z]+_[a-z_]+\b", line), line)
        hub.q("DELETE FROM questions WHERE task=?", (tid,))
        qu, here = self.ask(tid)
        hub.q("UPDATE tasks SET state='canceled' WHERE id=?", (tid,))
        hub.end_waits(tid)
        self.assertEqual(self.task(qu["answer_task"])["state"], "canceled")

    def test_an_answer_session_goes_on_after_its_holders_usage_limit(self):
        """The turn of an answer session ends at its holder's usage limit, at a lead and at the manager, and its window
        stays open. At the reset that session gets the hub's one fixed line (ANSWER_GO_ON), also when its holder reads
        as signed out from before the turn's end until after the reset, and no line with a caller's words is about its
        task, then or later. A session whose window went meanwhile, and one whose holder uses another account since,
        starts again, and so does one that met the limit after it read the owner's message under its card, which the
        new one reads too. The bug: the question or the owner's message waits for ever after a usage limit, or its news
        reaches the holder's other sessions."""
        turns = iter(range(1, 9))

        def signed_in(holder, said):
            helper_reports(holder, hub.LOCKED_FORM, hub.ANSWER_FEATURE, hub.CONVERSATION_TASKS,
                           runtimes={"claude": {"signed_in": said}})
        for sender, holder in ((LUIS_WA, "lead1"), (ANA_WA, "manager")):
            tid, _ = self.asking(sender)
            aid = self.ask(tid, holder=holder)[0]["answer_task"]
            hub.q("UPDATE tasks SET state='working' WHERE id=?", (aid,))

            def limited(windows):           # its turn at the limit, then the windows that its helper lists
                hub.touch(holder)
                hub.q("UPDATE agents SET alive=?, alive_ts=? WHERE name=?", (windows, hub.now(), holder))
                hub.start_limit(holder, hub.now() + 600, aid)
                self.assertEqual(hub.turn_end_check(self.task(aid), {"turns": next(turns), "how": "error",
                                                                     "limited": True}, hub.now()), "answer")

            def about():
                return [(r["agent"], r["text"]) for r in
                        hub.q("SELECT agent, text FROM events WHERE kind='say' AND ? IN (task, about)", (aid,))]
            signed_in(holder, False)
            limited(hub.tref(aid))
            self.assertEqual(about(), [], holder)
            hub.end_limits(hub.now() + 601)
            self.assertEqual(about(), [(holder, hub.ANSWER_GO_ON)], holder)     # nothing writes it at the sign-in
            signed_in(holder, True)
            hub.emit(holder, "say", "[hub] News about the plumtree.", task=aid)
            self.assertEqual((about(), self.task(aid)["attempt"]), ([(holder, hub.ANSWER_GO_ON)], 1), holder)
            self.assertIn(hub.ANSWER_GO_ON, self.ok("read_messages", self.at(aid), agent=holder))
            hub.emit(holder, "say", "[hub] News about the plumtree.", task=aid)
            self.assertEqual({text for _, text in about()}, {hub.ANSWER_GO_ON}, holder)
            limited("")
            hub.end_limits(hub.now() + 601)
            self.assertEqual(self.task(aid)["attempt"], 2, holder)
            limited(hub.tref(aid))
            hub.leave_limit(hub.active_limit(holder), hub.now())
            self.assertEqual((self.task(aid)["attempt"], self.question(tid)["answer"]), (3, None), holder)
        card = self.raised(self.at(aid), "manager")         # the manager's, as lead1 passes such a question up
        hub.touch("manager")
        self.assertEqual(self.request(f"/ui/needs/{card['id']}/talk", self.command(text="Half, mintword?"))[0], 200)
        self.assertIn("mintword", self.ok("read_messages", self.at(aid), agent="manager"))
        hub.start_limit("manager", hub.now() + 600, aid)
        hub.need_wait_sweep(hub.now())
        self.assertIsNone(hub.answer_card(self.question(tid)["id"])["awaits"])      # his card waits for no reply now
        hub.end_limits(hub.now() + 601)
        self.assertIn("mintword", self.ok("read_messages", self.at(aid), agent="manager"))

    # ---- U10
    def test_the_switch_off_declines_an_open_question(self):
        """U10: people.apart goes off while Q-<n> waits: the tick's sweep cancels its answer task and declines it, and
        the asking task works again; with the switch off nothing asks, the helper gets no start of the answer task
        (409), and a Shell-off task's tools and closed start are byte-equal to the ones before any question. With the
        switch on again, a helper whose runtime has no locked form now gets no start either: the answer task is
        canceled, and its question waits held, with no line to the asking task, until the sweep admits it again; and
        a helper that lost the answer form (a rollback) gets none: the question goes up to the manager. The bug: the
        answer task starts unlocked with the holder's whole start, or a question that the design keeps (held, or up the
        line) ends with no answer (the owner's rule of 30 November 2026: each AI provider works with each other)."""
        tid, ctx = self.asking()
        self.apart(False)
        tools, start = (json.dumps(hub.tools_for("studio", ctx), sort_keys=True),
                        json.dumps(hub.closed_extra("studio", task=tid), sort_keys=True))
        self.apart(True)
        qu, here = self.ask(tid)
        self.apart(False)
        key = "lead1-key-" + "d" * 35
        hub.ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('lead1',?,?,'enrolled')",
                (hashlib.sha256(key.encode()).hexdigest(), hub.now()))
        code, data = self.request("/helper/session/lead1", {"kind": "task", "task": hub.tref(qu["answer_task"]),
                                                          "attempt": 1, "generation": "test-generation"},
                                  {"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                                  source="127.0.0.6")       # before the tick's sweep: the helper gets no start
        self.assertEqual(code, 409, data)
        self.assertIn("answers a person's question", data["error"])
        hub.answer_sweep(hub.now())
        self.assertEqual(self.task(qu["answer_task"])["state"], "canceled")
        self.assertEqual(self.question(tid)["answer"], hub.ANSWER_LINES["switch_off"])
        self.assertEqual(self.task(tid)["state"], "working")
        with self.assertRaises(hub.ToolError):
            hub.person_question_up("studio", tid, "Is it paid?")
        self.assertEqual((json.dumps(hub.tools_for("studio", ctx), sort_keys=True),
                          json.dumps(hub.closed_extra("studio", task=tid), sort_keys=True)), (tools, start))
        self.apart(True)
        ana_tid, _ = self.asking(ANA_WA, "Is my order sent?")
        aqu, _ = self.ask(ana_tid, text="Is the order sent?")
        said = hub.q1("SELECT MAX(id) n FROM events WHERE task=?", (ana_tid,))["n"]

        def start(aid):
            return self.request("/helper/session/lead1", {"kind": "task", "task": hub.tref(aid), "attempt": 1,
                                                          "generation": "test-generation"},
                                {"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                                source="127.0.0.6")
        hub.TEAM["agents"]["lead1"]["runtime"] = "opencode"     # a runtime with no locked form now: it waits
        code, data = start(aqu["answer_task"])
        self.assertEqual(code, 409, data)
        self.assertIn("does not run its answer form now, so the question waits", data["error"])
        held = self.question(ana_tid)
        self.assertEqual((self.task(aqu["answer_task"])["state"], held["answer_task"], held["requester"],
                          held["answer"], self.task(ana_tid)["state"]),
                         ("canceled", 0, "lead1", None, "input-required"))
        self.assertEqual(hub.q1("SELECT MAX(id) n FROM events WHERE task=?", (ana_tid,))["n"], said)    # no line
        hub.TEAM["agents"]["lead1"]["runtime"] = "claude"
        hub.answer_sweep(hub.now())
        again = self.question(ana_tid)["answer_task"]
        self.assertEqual((self.task(again)["owner"], self.task(again)["state"]), ("lead1", "submitted"))
        self.answer_form("lead1", hub.LOCKED_FORM)              # a rollback of its helper: no answer form now
        code, data = start(again)
        self.assertEqual(code, 409, data)
        self.assertIn("does not run its answer form now, so the question went up", data["error"])
        up = self.question(ana_tid)
        self.assertEqual((self.task(again)["state"], self.task(again)["what"], up["requester"], up["answer"],
                          self.task(up["answer_task"])["owner"], self.task(ana_tid)["state"]),
                         ("canceled", "Passed up to Manager.", "manager", None, "manager", "input-required"))

    # ---- U15
    def test_a_question_at_the_line_is_not_the_leads_silence(self):
        """U15: while Luis's task waits on its question, at lead1's answer task or above it after a pass up, lead1's
        batch task waits on its team (waits_on_parts), and lead1's turn-end chase names no question. The bug: the lead's
        batch task is chased while the question waits elsewhere (waits_on_parts as it is)."""
        tid, _ = self.asking()
        qu, here = self.ask(tid)
        batch = self.task(tid)["parent"]
        hub.q("INSERT INTO events(agent,kind,task,text,created,read_at) VALUES('lead1','say',?,'x',?,?)",
              (batch, hub.now(), hub.now() + 60))
        for step in ("at the lead", "passed up"):
            self.assertTrue(hub.waits_on_parts(batch), step)
            chase = hub.requester_chase("lead1", hub.now(), task=self.task(batch))
            self.assertFalse(chase and f"Q-{qu['id']}" in chase[0], step)
            if step == "at the lead":
                self.ok("answer", here, agent="lead1", pass_up=True)

    # ---- U5
    def test_the_answer_start_holds_only_the_askers_own_texts(self):
        """U5: lead1's own wish, its KPI, its lesson and notes, a waiting duty notice of lead1's, the decision on a
        report of lead1's work for Luis, a file that only lead1's profile lists and an owner file that no profile lists
        (with the manager as holder): none is in the answer task's start, in the helper's part of it (closed_extra) or
        in a read of its session, and a new attempt of it marks none shown; the owner's wish for studio, which Luis's
        sessions read, and the files that studio may use and the holder too (shared, or listed by both) come back (the
        controls), and no line names message_agent. While they run, a new wish of the owner's for lead1, the owner's
        undo of its notes and new name come into lead1's own task and into no answer task, with the switch off too. The
        bug: the start is the holder's start_text, its start writes mark the holder's own rows shown, the knowledge
        reads give every owner file, or news for the holder's sessions comes into the answer session."""
        t0 = hub.now()
        hub.q("INSERT INTO standing(agent,scope,kind,words,author_kind,author,created) VALUES('lead1','agent',"
              "'instruction','Write each plumwish report in tables.','owner','owner',?)", (t0,))
        hub.q("INSERT INTO standing(agent,scope,kind,words,measure,number,how,\"check\",progress,author_kind,author,"
              "created) VALUES('lead1','agent','target','Answer each plumkpi within a day.','replies within a day',95,"
              "'count the replies of each day',9417,41.5,'agent','lead1',?)", (t0,))
        hub.q("INSERT INTO standing(agent,scope,kind,words,author_kind,author,created) VALUES('studio','agent',"
              "'instruction','Write to people in short lines, lemonline.','owner','owner',?)", (t0,))
        _, own = self.normal_task(owner="lead1")
        self.ok("remember", own, agent="lead1", request_id=str(uuid.uuid4()), about="plumlesson",
                text="The plumlesson invoices go out on Monday, as the last orders showed.",
                prevents="Sending the invoices late.")
        self.ok("write_notes", own, agent="lead1", request_id=str(uuid.uuid4()), text="plumnote: read the totals.",
                why="What the work showed.")
        duty = hub.ins("INSERT INTO responsibilities(agent,text,state,revision,created,updated,created_by,request_id) "
                       "VALUES('lead1','Check each plumduty invoice.','active',1,?,?,'manager',?)",
                       (t0, t0, str(uuid.uuid4())))
        duty = hub.ins("INSERT INTO events(agent,kind,task,text,created,extra) VALUES('lead1','say',NULL,?,?,?)",
                       ("[hub] A plumduty notice of lead1's duty.", t0, json.dumps({"duty": duty, "by": "manager"})))
        answers, (lent, _) = [], self.normal_task(owner="lead1")       # lead1's earlier work for Luis
        hub.q("UPDATE task_labels SET label=? WHERE task=?", (self.luis, lent))
        report = hub.ins("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,severity,delivered,created,"
                         "request_id,decided,decided_by,decision,note) VALUES('lead1',?,'manager','fact','The "
                         "plumreport "
                         "of the invoices.','low','now',?,?,?,'manager','useful','Kept.')",
                         (lent, t0, str(uuid.uuid4()), t0))
        catalog = [{"path": f"knowledge/{n}.md", "title": n, "scope": scope} for n, scope in
                   (("both", "owner"), ("lead1-only", "owner"), ("nobody", "owner"), ("shared", "internal"))]
        lists = {"studio": ["knowledge/both.md"], "lead1": ["knowledge/both.md", "knowledge/lead1-only.md"],
                 "manager": ["knowledge/both.md"]}
        with patch.object(hub, "knowledge_entries", lambda: catalog), \
                patch.object(hub, "kit_revision", lambda fresh=False: "a" * 40), \
                patch.object(hub, "profile_knowledge_files", lambda agent, rev, strict=False: lists.get(agent, [])):
            for holder in ("lead1", "manager"):
                tid, _ = self.asking(LUIS_WA, f"Is my invoice paid, {holder}?")
                hub.q("UPDATE reports SET feedback_shown=NULL WHERE id=?", (report,))   # lead1's batch start showed it
                qu, here = self.ask(tid, holder=holder)
                aid = qu["answer_task"]
                answers.append(aid)
                start = hub.start_text(holder, aid)
                extra = hub.closed_extra(holder, task=aid)["shell_off"]
                read = self.ok("read_knowledge", here, agent=holder)
                for text in (start, json.dumps(extra), read):
                    for word in ("plumwish", "plumkpi", "plumlesson", "plumnote", "plumduty", "plumreport",
                                 "lead1-only.md", "nobody.md", "message_agent"):
                        self.assertNotIn(word, text, holder)
                for word in ("lemonline", "knowledge/both.md", "knowledge/shared.md", self.PLANT):
                    self.assertIn(word, start, holder)
                self.assertEqual((extra["answer"], extra["locked"], extra.get("files")), (True, True, None), holder)
                text, error = hub.call_tool(holder, "read_knowledge", {"path": "knowledge/lead1-only.md"}, here)
                self.assertTrue(error, text)
                with hub.LOCK:          # its admit and a new attempt (a stall's restart) mark none of lead1's shown
                    hub.new_attempt(self.task(aid), "restart")
                self.assertIsNone(hub.q1("SELECT feedback_shown FROM reports WHERE id=?", (report,))["feedback_shown"])
        notice = hub.q1("SELECT task, read_at FROM events WHERE id=?", (duty,))
        # lead1's own session reads it
        self.assertTrue(notice["task"] not in answers and notice["read_at"] is None, dict(notice))
        for on in (False, True):
            self.apart(on)
            before = hub.q1("SELECT MAX(id) n FROM events")["n"]
            with hub.LOCK, hub.transaction():
                hub.standing_new_rows("lead1", {"scope": "agent", "kind": "instruction", "words": "Count the orders.",
                                                "author_kind": "owner", "author": "owner"}, None, hub.now())
                hub.memory_news_rows("lead1", "The owner took back the notes.", "notes", hub.now())
            hub.start_settings_changed({"owner.name"}, {})
            told = [r["task"] for r in hub.q("SELECT task FROM events WHERE id>?", (before,))]
            self.assertEqual([told.count(t) for t in (hub.parse_task(own[1]), *answers)], [3, 0, 0], on)

    # ---- U3
    def test_no_reader_that_knows_all_shows_the_question(self):
        """U3: with a planted word in Luis's question (passed up by lead1 to the manager) and in Ana's same question at
        lead1: requester_chase (the manager's closing read), lead_overview (lead1's batch task), an agent's see_team
        (overview_text), the manager's start (resume_lines), circles, see_history's questions, task_in_full for a reader
        that is not Luis's own session of studio (lead1, studio with no session, a session of studio's own work, and
        Ana's own session of studio), search_history of lead1's and the manager's own sessions, and the answer task's
        own row show no word of it; the owner's board and task_in_full in Luis's own session of studio keep it (the
        controls). The bug: one reader prints questions.text or an answer task's row."""
        tid, _ = self.asking()
        qu, here = self.ask(tid)
        ana_tid, _ = self.asking(ANA_WA, "Is my order sent?")
        self.ask(ana_tid)               # the same words: two questions of one asker make a circle
        batch = self.task(tid)["parent"]
        hub.history_catch_up()          # the question's rows while lead1 holds it
        self.ok("answer", here, agent="lead1", pass_up=True)
        hub.history_catch_up()
        t0 = hub.now() + 120
        for agent, task in (("manager", None), ("lead1", batch)):         # each read them (requester_chase)
            hub.q("INSERT INTO events(agent,kind,task,text,created,read_at) VALUES(?,'say',?,'x',?,?)",
                  (agent, task, t0, t0))
        _, own = self.normal_task(owner="lead1")
        _, work = self.normal_task()            # studio's own work: its Shell box can be on again

        def full(context):                      # the asking task, as a session of studio reads it (see_earlier_work)
            with patch.object(hub.CALL, "context", context, create=True):
                return hub.task_in_full(self.task(tid), "studio", hub.history_reader("studio"))
        flat = lambda x: x if isinstance(x, str) else json.dumps(x, default=str)
        reads = {"requester_chase": hub.requester_chase("manager", t0),
                 "lead_overview": hub.lead_overview("lead1", batch),
                 "overview_text": hub.overview_text(None),
                 "resume_lines": hub.resume_lines(t0),
                 "circles": hub.circles(t0),
                 "history_questions": hub.history_questions({}, 7, t0 - 7 * 86400, t0 - 14 * 86400),
                 "task_in_full": [hub.task_in_full(self.task(tid), reader) for reader in ("lead1", "studio")],
                 "task_in_full of studio's own work": full(work),
                 "task_in_full of Ana's own session": full(self.at(ana_tid)),
                 "search_history lead1": self.ok("search_history", own, agent="lead1", query=self.PLANT),
                 "search_history manager": hub.call_tool("manager", "search_history", {"query": self.PLANT}, None)[0],
                 "answer task": dict(self.task(self.question(tid)["answer_task"]))}
        for name, text in reads.items():
            if name.startswith("search_history"):       # its words say the query again
                self.assertTrue(text.startswith("Nothing in your history matches"), (name, text))
                continue
            self.assertNotIn(self.PLANT, flat(text), name)
        self.assertIn(self.PLANT, hub.overview_text(hub.OWNER_VIEW))
        self.assertIn(self.PLANT, flat(full(self.at(tid))))         # Luis's own session of studio
        # AUD-05 (Z3 INV-13A/B): apart_hides must enforce ANSWER_KEY parity with task_label_sql for staff readers
        aid = self.question(tid)["answer_task"]
        ans_owner = self.task(aid)["owner"]
        with patch.object(hub, "reader_staff", return_value=True):
            # Mark answer task closed=1 for another person (simulating closed-role customer's question passed up)
            luis_label, _ = hub.task_read_label(aid)
            other_reader = (luis_label or 1) + 999
            hub.q("INSERT OR REPLACE INTO task_labels(task,label,closed) VALUES(?,?,1)", (aid, luis_label))
            self.assertTrue(hub.apart_hides(other_reader, aid, ans_owner))
            self.assertFalse(hub.apart_hides(luis_label, aid, ans_owner))

    def test_a_follow_up_that_the_manager_gave_asks_a_typed_question_and_reads_none(self):
        """The manager gives a follow-up of Luis's task to lead1, which answered his question, and to studio, which
        asked it, with its Shell box on now: its session has Luis's label (P22), and its result goes to the manager.
        lead1's own question goes to an answer session with Luis's label, and a part of it asks lead1's session of it,
        as before. The bug: the row's label alone decides, so the manager's free answer, which can hold what Ana said,
        comes into it. The follow-up finds and opens no record of the question, of the answer or of the answer task,
        and studio's see_earlier_work of Luis's task has none either; a task with Luis's label from its birth does (the
        control). Neither the manager nor Luis's own chat with lead1 names the answer task in follows, whose start
        would hold the answer task's end. The bug: a read goes by the label of the session alone, or by the asking
        agent, so the manager reads the question in the result."""
        tid, _ = self.asking()
        qu, here = self.ask(tid)
        aid = qu["answer_task"]
        step = hub.ins("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,'s',1,?,"
                       "'agent_message',?,?)", (aid, hub.now(), json.dumps({"text": f"The {self.PLANT} is paid."}),
                                                hub.now()))
        self.ok("answer", here, agent="lead1", text=f"Yes, the {self.PLANT} is paid.")
        hub.history_catch_up()
        hub.q("INSERT INTO person_agents(person,agent,added) VALUES(?,'lead1',?)", (self.luis, hub.now()))
        chat = hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) "
                       "VALUES(?,'lead1',?,'luis-lead1','open',?,?)", (self.luis, hub.BUILT_IN_ACCOUNT, hub.now(),
                                                                       hub.now()))
        part = {"owner": "lead1", "title": "Look again at the invoice", "details": "Look again.", "done_when": "looked"}
        text, error = hub.call_tool("manager", "create_task", dict(part, follows=hub.tref(aid)), None)
        self.assertEqual((error, f"There is no task {hub.tref(aid)} to follow." in text), (True, True), text)
        text, error = hub.call_tool("lead1", "open_work", {"title": part["title"], "details": part["details"],
                                                           "follows": hub.tref(aid)},
                                    ("test-generation", "conversation", str(chat)))
        self.assertEqual((error, f"{hub.tref(aid)} is not a finished task of yours." in text), (True, True), text)
        hub.TEAM["agents"]["studio"].update(can=["shell"], reports_to="manager")
        for agent, refs in (("lead1", (f"Q-{qu['id']}", f"TR-{step}")), ("studio", (f"Q-{qu['id']}",))):
            text, error = hub.call_tool("manager", "create_task", dict(part, owner=agent, follows=hub.tref(tid)), None)
            self.assertFalse(error, text)
            after = hub.q1("SELECT id FROM tasks WHERE follows=? AND owner=?", (tid, agent))["id"]
            hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), after))
            self.assertEqual(hub.session_person(agent, self.at(after)), self.luis)
            if agent == "lead1":      # its own question, before its label changes below
                found_part = {"owner": "studio", "details": "", "done_when": "found", "needs": "none", "goal": None,
                              "goal_id": None, "parent": after, "case_id": None}
                with hub.LOCK, hub.transaction():
                    below = hub.admit_task("lead1", dict(found_part, title="Find the invoice", follows=None))
                self.assertEqual([hub.question_up_task(t) for t in (after, below)], [True, False])
                # A part that follows Ana's work under lead1's session of Luis's (a link from before the switch: P23
                # refuses it now) asks its own typed question: no session of Ana's holds it above. The bug: Luis's
                # session reads Ana's question (Door's reader A, NIT 1 of the second read).
                ana_tid, _ = self.asking(sender=ANA_WA, text="Is my refund sent?")
                with hub.LOCK, hub.transaction():
                    other = hub.admit_task("lead1", dict(found_part, title="Find the refund", follows=ana_tid))
                self.assertTrue(hub.question_up_task(other))
                self.ok("ask_my_requester", self.at(after), agent="lead1", question="Is it the invoice of May?")
                holds = self.question(after)["answer_task"]
                self.assertEqual((self.task(holds)["owner"], self.label(holds)), ("manager", (self.luis, None)))
                self.assertIn("for Luis", self.task(holds)["title"])
            for birth in (False, True):
                if birth:
                    hub.q("UPDATE task_labels SET label=? WHERE task=?", (self.luis, after))
                found = self.ok("search_history", self.at(after), agent=agent, query=self.PLANT)
                self.assertEqual(not found.startswith("Nothing in your history matches"), birth, (agent, found))
                for ref in refs:
                    text, _ = hub.call_tool(agent, "read_history", {"ref": ref}, self.at(after))
                    self.assertEqual(self.PLANT in text, birth, (agent, ref, text))
                earlier = self.ok("see_earlier_work", self.at(after), agent=agent, task=hub.tref(tid))
                self.assertEqual(self.PLANT in earlier, birth and agent == "studio", (agent, earlier))
        # lead1's follow-up of Luis's task at studio asks lead1, whom Luis writes to. Its answer session has Luis's
        # label for its view, and its records take the follow-up's own: Luis's window at lead1 finds none of them
        # (reader A's M1). The bug: an answer session's records take its own label, and the words of the follow-up
        # reach Luis.
        with hub.LOCK, hub.transaction():
            again = hub.admit_task("lead1", {"owner": "studio", "title": "Look again at the invoice", "details": "",
                                             "done_when": "looked", "needs": "none", "goal": None, "goal_id": None,
                                             "parent": None, "follows": tid, "case_id": None})
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), again))
        self.ok("ask_my_requester", self.at(again), question="Is it the invoice of June?")
        late = self.question(again)["answer_task"]
        self.assertEqual((self.task(late)["owner"], self.label(late)), ("lead1", (self.luis, None)))
        said = hub.ins("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,'s',1,?,"
                       "'agent_message',?,?)", (late, hub.now(), json.dumps({"text": "Ana said quokkaberry."}),
                                                hub.now()))
        hub.history_catch_up()
        window = ("test-generation", "conversation", str(chat))
        cm = hub.ins("INSERT INTO conversation_messages(conversation,who,text,created) VALUES(?,'person',?,?)",
                     (chat, "Is it found?", hub.now()))
        with hub.LOCK, hub.transaction():       # Luis's message waits: the window's own task is open
            hub.conversation_task_rows(hub.q1("SELECT * FROM conversations WHERE id=?", (chat,)),
                                       hub.q1("SELECT * FROM people WHERE id=?", (self.luis,)), cm, hub.now())
        found = self.ok("search_history", window, agent="lead1", query="quokkaberry")
        self.assertTrue(found.startswith("Nothing in your history matches"), found)
        # the record is in the history with the follow-up's own label (its words are in the index alone, as each
        # record of a session's), so the search above found nothing for the label and not for a missing index
        self.assertEqual(hub.q1("SELECT label FROM history WHERE task=? AND ref=?", (late, f"TR-{said}"))["label"],
                         hub.LABEL_OWN)
        # vps, a peer of studio now, gives it a follow-up of Luis's task from its own task, which lead1 gave it. Its
        # question goes to vps, which says that the owner decides: the question goes up vps's own line, to lead1. The
        # bug: it goes to vps itself, and ends with no answer and no card (reader B's S3).
        hub.TEAM["agents"]["studio"]["reports_to"] = "lead1"     # vps is its peer again
        hub.TEAM["agents"]["vps"].update(runtime="claude", reports_to="lead1")   # a runtime that holds an answer
        self.answer_form("vps")
        above = None
        for giver, owner, extra in (("manager", "lead1", {}), ("lead1", "vps", {}),
                                    ("vps", "studio", {"follows": tid, "peer": 1})):
            with hub.LOCK, hub.transaction():
                above = hub.admit_task(giver, dict({"owner": owner, "title": "Check the refund", "details": "",
                                                    "done_when": "checked", "needs": "none", "goal": None,
                                                    "goal_id": None, "parent": above, "follows": None,
                                                    "case_id": None}, **extra))
            hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), above))
        peer = above
        qu, here = self.ask(peer, text="Which refund is it?")
        self.assertEqual(self.task(qu["answer_task"])["owner"], "vps")
        self.ok("answer", here, agent="vps", decline="owner_decides", title="Which refund?", why="Only the owner "
                "decides a refund.", what_to_do="Choose the refund.", options=["The whole price", "Half of it"],
                reason="money")
        qu = self.question(peer)
        self.assertEqual((qu["answer"], qu["requester"], self.task(qu["answer_task"])["owner"]),
                         (None, "lead1", "lead1"))

    # ---- U6
    def test_the_holders_tools_follow_the_askers_own_view(self):
        """U6: lead1 and the manager have a mailbox, a Drive, a repository and a remote server, each at its highest
        level, and the Web box on. Luis asks with lead1 on his list: the answer session there has lead1's reads of them,
        its server and web search, and no tool that writes or sends (drive_sheet among them). With lead1 not on his
        list, for Bea, a customer who has lead1, and at the manager, it has ANSWER_TOOLS alone, and its start names no
        server and no web search (the owner's answer of 30 November 2026: "Elsewhere, and always at the manager, the
        agent answers from what the team shares, or says that it cannot check"). The bug: a colleague reaches a mailbox
        that is not his to read, or a write tool, through an answer; an answer that checks on the web where the owner
        said that it answers from what the team shares. A holder whose Shell box is off gives no mailbox, Drive or
        repository read (bug: a colleague's question reads more than the holder's own sessions may)."""
        hub.TEAM["mcp"] = {"crm": {"title": "CRM", "url": "https://crm.example.com/mcp"},
                           "files": {"title": "Files", "command": "files-mcp"}}
        google = {k: {"account": "team@example.com", "level": hub.GOOGLE_LEVELS[k][-1]} for k in ("gmail", "drive")}
        for holder in ("lead1", "manager"):
            hub.TEAM["agents"][holder].update(can=["shell", "web"], tools=["crm", "files"], google=google,
                                              repos={"acme/site": "write"})
        self.person("Bea", "customer", test_contacts_v2.BEA, agents=("studio", "lead1"))
        reads = {*hub.ANSWER_TOOLS, *hub.GOOGLE_READS, "repo_files", "repo_read", "repo_search", "repo_checks"}
        for sender, listed, holder, tools, servers in (
                (LUIS_WA, False, "lead1", set(hub.ANSWER_TOOLS), []), (LUIS_WA, True, "lead1", reads, ["crm"]),
                (test_contacts_v2.BEA, True, "lead1", set(hub.ANSWER_TOOLS), []),
                (LUIS_WA, True, "manager", set(hub.ANSWER_TOOLS), [])):
            with self.subTest((sender, listed, holder)):
                self.assertEqual(self.change(self.luis, agents=["studio"] + ["lead1"] * listed)[0], 200)
                tid, _ = self.asking(sender, f"Is my invoice paid, {holder}, {listed}?")
                qu, here = self.ask(tid, holder=holder)
                names = {t["name"] for t in hub.tools_for(holder, here)}
                self.assertEqual(names, tools)
                self.assertFalse(names & {*hub.OUTWARD_TOOLS, "repo_change", "repo_pull_request"})
                extra = hub.closed_extra(holder, task=qu["answer_task"])["shell_off"]
                self.assertEqual({k: extra[k] for k in ("servers", "built_ins")},
                                 {"servers": servers, "built_ins": list(hub.SHELL_OFF_BUILT_INS) if servers else []})
        # lead1 with its Shell box off: its own sessions read no mailbox, Drive or repository (Wave 5B gives a woken
        # one the waking thread alone), so its answer session has ANSWER_TOOLS alone
        hub.TEAM["agents"]["lead1"]["can"] = ["web"]
        tid, _ = self.asking(LUIS_WA, "Is my invoice paid, lead1 with its Shell box off?")
        qu, here = self.ask(tid, holder="lead1")
        self.assertEqual({t["name"] for t in hub.tools_for("lead1", here)}, set(hub.ANSWER_TOOLS))

    def test_an_answer_session_on_codex_searches_the_web_until_its_card(self):
        """lead1 runs on Codex with its Web box on: it holds the question of Luis, who has lead1 on his list, in a locked
        Codex session with web search, as its other closed sessions have it. At the raise of the owner's card that window closes, and the next start
        has no web search. It holds none where each start of such a session is refused: on a machine whose helper does
        not report LOCKED_TASKS (a Mac whose task box does not take it), and with the start policy app-server. The bug:
        an answer session has web search on Claude Code alone, a Codex session can still search with what the owner
        writes about Luis, or a question goes to a holder that can never start its session."""
        lead1 = hub.TEAM["agents"]["lead1"]
        lead1.update(runtime="codex", can=["shell", "web"])
        for tasks, start, state in (((), None, "cannot"), ((hub.LOCKED_TASKS,), lifecycle.APP_SERVER, "cannot"),
                                    ((hub.LOCKED_TASKS,), None, "ok")):
            lead1["start"] = start
            helper_reports("lead1", hub.LOCKED_FORM, hub.ANSWER_FEATURE, hub.CONVERSATION_TASKS, hub.CODEX_LOCKED,
                           *tasks, locked_versions={"codex": [hub.closed_version_of("codex")]})
            self.assertEqual(hub.answer_holder_state("lead1"), state, (tasks, start))
        self.assertEqual(self.change(self.luis, agents=["studio", "lead1"])[0], 200)
        tid, _ = self.asking()
        qu, here = self.ask(tid)
        aid = qu["answer_task"]
        tools = lambda: [hub.closed_extra("lead1", task=aid)["shell_off"][k] for k in ("runtime", "built_ins")]
        self.assertEqual(tools(), ["codex", [hub.WEB_SEARCH]])
        self.answer_form("manager", hub.LOCKED_FORM)        # nobody above lead1 can hold it, so lead1 raises the card
        self.raised(here, "lead1")
        self.assertTrue(hub.q1("SELECT 1 FROM events WHERE agent='lead1' AND kind='stop' AND task=?", (aid,)))
        self.assertEqual(tools(), ["codex", []])

    # ---- U17
    def test_a_holder_without_answer_form_holds_nothing(self):
        """U17: a helper that reports locked_form alone (one of before the answer form) starts no answer session: a
        named peer with such a helper is refused at the ask, with the agents that can; the default lead passes the
        question up at once; and at a manager with such a helper the question ends as no_line. The bug: an older
        helper starts the answer session as a locked one, with its holder's profile and knowledge files."""
        hub.TEAM["agents"]["vps"].update(runtime="claude", reports_to="lead1")      # a peer of studio (question_line)
        self.answer_form("lead1", hub.LOCKED_FORM)
        self.answer_form("vps", hub.LOCKED_FORM)
        tid, _ = self.asking()
        with self.assertRaisesRegex(hub.ToolError, "cannot answer a person's question now. These can: Manager"):
            self.ask(tid, holder="vps")
        self.assertIsNone(self.question(tid))
        qu, _ = self.ask(tid)
        self.assertEqual((qu["requester"], self.task(qu["answer_task"])["owner"]), ("manager", "manager"))
        self.answer_form("manager", hub.LOCKED_FORM)
        tid, _ = self.asking(ANA_WA, "Is my order sent?")
        qu, _ = self.ask(tid)
        self.assertEqual((qu["answer"], qu["answer_task"], self.task(tid)["state"]),
                         (hub.ANSWER_LINES["no_line"], 0, "working"))

    # ---- U11
    def test_the_managers_answer_session_reads_only_its_task(self):
        """U11: the manager holds Luis's question while Ana's words, the owner's message and a worker's result wait for
        it. Its answer session reads its own task's messages alone and marks none of the others read, a call of it that
        names another task is refused, and its calls are its task's in the record. The owner's message under the
        question's card waits for that session alone: the standing session reads the others and not that one, and no
        watch takes it for a message that the manager leaves unread. And a read of the answer session, or the hub's own
        line of the owner's answer, is no read of the manager: it is asked about no result that it has not read
        (requester_chase), and the owner's "Remove the skill" of its newest read stays (skill_retire_newest, and
        page_free_words the same). The bug: the answer session, whose words go to Luis, reads what the others wrote, or
        the standing session reads what the owner decides about Luis."""
        _, work = self.normal_task()
        texts = {"plumana": None, "plumresult": hub.parse_task(work[1])}
        for word, task in texts.items():
            texts[word] = hub.ins("INSERT INTO events(agent,kind,task,text,created) VALUES('manager','say',?,?,?)",
                                  (task, f"[hub] The {word} words.", hub.now()))
        self.assertEqual(self.request("/ui/messages", self.command(text="Remove the skill plumdeploy."))[0], 200)
        texts["plumdeploy"] = hub.q1("SELECT id FROM events WHERE agent='manager' AND text LIKE '%plumdeploy%'")["id"]
        unread = lambda: {r["id"] for r in hub.q("SELECT id FROM events WHERE agent='manager' AND kind='say' AND "
                                                 "read_at IS NULL")}                # noqa: E731

        def delivered():                        # what the manager's helper gets: {event id: (kind, window key)}
            code, body = self.request("/events/manager?delivery=1&wait=0", source=hub.address_of("manager"))
            self.assertEqual(code, 200, body)
            return {e["id"]: (e["kind"], e.get("window")) for e in body["events"]}
        tid, _ = self.asking()
        qu, here = self.ask(tid, holder="manager")
        aid = qu["answer_task"]
        start = hub.q1("SELECT id FROM events WHERE agent='manager' AND kind='task' AND task=?", (aid,))["id"]
        got = delivered()
        self.assertEqual(got[start][0], "task")
        self.assertEqual({got[i] for i in texts.values()}, {("say", None)})
        read = self.ok("read_messages", here, agent="manager")
        self.assertNotIn("plum", read)
        self.assertLessEqual(set(texts.values()), unread())
        text, error = hub.call_tool("manager", "read_messages", {"task_id": work[1]}, here)
        self.assertEqual((error, "plum" in text), (True, False), text)
        self.assertEqual([r["task"] for r in hub.q("SELECT DISTINCT task FROM calls WHERE agent='manager' AND "
                                                   "name='read_messages'")], [aid])

        # the owner's message under the card: the answer session's alone
        card = self.raised(here, "manager", title="Which refund for the wombatparcel?")
        hub.touch("manager")
        code, receipt = self.request(f"/ui/needs/{card['id']}/talk", self.command(text="Is half fair, mintword?"))
        self.assertEqual(code, 200, receipt)
        mint = hub.q1("SELECT id, task FROM events WHERE text LIKE '%mintword%'")
        self.assertEqual(mint["task"], aid)
        self.assertEqual(delivered()[mint["id"]], ("say", hub.tref(aid)))       # for its answer window alone
        hub.q("INSERT INTO session_credentials(sha256,agent,kind,generation,created) VALUES('x','manager','standing',"
              "'test-generation',?)", (hub.now() - 60,))
        standing = hub.call_tool("manager", "read_messages", {}, None)[0]
        for word in texts:
            self.assertIn(word, standing)
        self.assertNotIn("mintword", standing)
        self.assertEqual(unread(), {mint["id"]})

        # what waits for the answer session is no message that the manager leaves unread
        def warned():
            t0 = hub.now()
            hub.kv_set("presence:manager", None)
            for at in (t0 + 60, t0 + 120):
                with hub.LOCK:
                    hub.presence_ping("manager", "a step", None, t0, at)
            hub.q("UPDATE agents SET last_seen=? WHERE name='manager'", (t0 - 3600,))
            with patch.object(hub, "STARTED", t0 - 3600):       # a hub that could hear its helper all that time
                hub.manager_flag_update(t0 + 1)
            return json.loads(hub.kv_get("presence:manager"))["blocked"], hub.kv_get("mgr_flag_kind")
        self.assertEqual(warned(), (False, None))
        own = hub.ins("INSERT INTO events(agent,kind,task,text,created) VALUES('manager','say',NULL,'Own.',?)",
                      (hub.now() - 1,))
        self.assertEqual(warned(), (True, "down"))      # the control
        # a line that the manager did not take, told twice: a later read of the answer session is no end of it
        hub.touch("manager")
        hub.kv_set("presence:manager", None)
        hub.kv_set("untaken:manager:manager", hub.now())
        hub.q("UPDATE events SET read_at=? WHERE task=? AND kind='task'", (hub.now() + 1, aid))
        hub.manager_flag_update(hub.now())
        self.assertEqual(hub.kv_get("mgr_flag_kind"), "silent")
        hub.q("UPDATE events SET read_at=created WHERE task=? AND kind='task'", (aid,))
        hub.q("DELETE FROM events WHERE id=?", (own,))

        # a read of the answer session, and the hub's own line of the owner's answer, are no read of the manager
        newest = hub.q1("SELECT MAX(read_at) t FROM events WHERE agent='manager'")["t"]
        hub.q("UPDATE tasks SET state='completed', what='Done.', delivered=? WHERE id=?",
              (newest + 0.001, hub.parse_task(work[1])))
        time.sleep(0.01)
        self.assertIn("mintword", self.ok("read_messages", self.at(aid), agent="manager"))
        for ended in (False, True):
            if ended:
                self.assertEqual(self.request(f"/ui/needs/{card['id']}", self.command(choice=0))[0], 200)
            self.assertGreater(hub.q1("SELECT MAX(read_at) t FROM events WHERE agent='manager'")["t"], newest)
            hub.CALL.context = None             # the manager's standing session
            with hub.LOCK, patch.object(hub, "skills_given", lambda rev: [("manager", "plumdeploy")]):
                self.assertIsNone(hub.requester_chase("manager", hub.now()), ended)
                self.assertIsNotNone(hub.skill_retire_newest("manager", "plumdeploy", "a" * 40), ended)
                self.assertTrue(hub.page_free_words("manager"), ended)

    # ---- U16
    def raised(self, here, holder, **fields):
        """owner_decides with the card's fields from answer session `here` of `holder`: the card's row."""
        self.ok("answer", here, agent=holder, decline="owner_decides", **dict(
            {"title": "Which refund for the parcel?", "why": "Studio's question for a person: only the owner decides "
                                                            "a refund.", "what_to_do": "Choose the refund.",
             "options": ["The whole price", "Half of it"], "reason": "money"}, **fields))
        qid = hub.answer_question_of(hub.parse_task(here[1]))
        return hub.answer_card(qid)

    def test_an_answer_session_keeps_its_small_set_of_tools_after_its_card(self):
        """From the raise of its card on, an answer session has its inbox and its reply under that card, and the
        question ends with the owner's answer or by the hub. The card closes with no answer: each other tool is
        refused in the hub's words, nothing reaches the person's task, and the sweep then ends the question in its
        own words."""
        tid, _ = self.asking()
        _, here = self.ask(tid)
        self.ok("answer", here, agent="lead1", pass_up=True)
        qu = self.question(tid)
        aid = qu["answer_task"]
        card = self.raised(self.at(aid), "manager")
        code, receipt = self.request(f"/ui/needs/{card['id']}/talk", self.command(text="Half, and no word of mintword."))
        self.assertEqual(code, 200, receipt)
        here = self.at(aid)
        self.assertIn("mintword", self.ok("read_messages", here, agent="manager"))
        hub.q("UPDATE needs SET answer='Closed.', answered=? WHERE id=?", (hub.now(), card["id"]))
        self.assertIsNone(hub.answer_card(qu["id"]))
        last = hub.q1("SELECT MAX(id) n FROM events")["n"]
        ended = hub.ANSWER_CARD_ENDED.format(qid=qu["id"])
        for tool, args in (("answer", {"text": "Half: the owner said mintword."}), ("answer", {"decline": "not_known"}),
                           ("answer", {"pass_up": True}), ("answer", {"decline": "owner_decides"}),
                           ("read_knowledge", {}), ("search_knowledge", {"query": "refund"}),
                           ("discuss_need", {"need": f"N-{card['id']}", "text": "Half, then."})):
            self.assertEqual(hub.call_tool("manager", tool, args, here), (ended, True), (tool, args))
        with self.assertRaisesRegex(hub.ToolError, "^The owner's card of Q-"):      # its own check, with no fence before
            hub.t_answer_session("manager", {"text": "Half: the owner said mintword."}, aid, qu["id"])
        self.assertIsNone(self.question(tid)["answer"])
        self.assertIsNone(hub.q1("SELECT 1 FROM events WHERE id>? AND task=?", (last, tid)))
        hub.answer_sweep(hub.now())
        self.assertEqual(self.question(tid)["answer"], hub.ANSWER_LINES["card_closed"])

    def test_owner_decides_raises_todays_card_and_only_its_answer_session_reaches_it(self):
        """U16, at the manager (after lead1's pass up): before the raise, discuss_need is listed and refused with the
        hub's words; owner_decides with one option is refused, and with its fields makes one card through
        t_raise_needs_you's checks, which the answer task waits on; then answer, a decline, pass_up and a second
        owner_decides are refused with the hub's words, and each tool but read_messages and discuss_need, while the
        session's list stays as it was; a raise for the question and a reply from the
        manager's standing session are refused, need_replaceable is false, and the second look and the manager's
        start name no such card; a history record of the session from before the raise keeps Luis's label and one
        from after takes the owner's. With the lead as holder in a fleet whose manager cannot hold: not_known raises
        none, owner_decides raises the card from the lead's answer session, a session with web search loses its window
        at the raise and the next start has no server and no built-in tool, the owner's message under the card reaches
        that answer task alone, and there the attempt that started after the raise; its wait ends when the session
        rests, or starts no more, and his next message starts it again; the answer session replies under it and the
        lead's own task is refused, and the owner's answer reaches Luis's task and ends the answer task. The readers'
        fix round: the form has no reason decision and no owner_words (an oracle on the owner's own words); the card and
        his answer are in no history of the holder's or the manager's other sessions (search_history, read_history),
        in no told line and in no refusal; replaces and withdraw_need refuse the card, open or closed, with no word of
        it; a refusal in the answer session goes to the log with its tool and task alone, and to no history of
        refusals; a tick's sweep decides each stored rest once, so a card that closed with no answer ends as
        card_closed, and the card's wait ends only at a turn that ended after the session read his message. The bug:
        a decision that is the owner's alone dies with no card, or his message, his answer or the card reaches a
        session that knows all."""
        self.assertEqual(tuple(hub.ANSWER_FORM[1]["properties"]["reason"]["enum"]),
                         ("money", "access", "person"))
        self.assertNotIn("owner_words", hub.ANSWER_FORM[1]["properties"])
        tid, _ = self.asking()
        _, here = self.ask(tid)
        self.ok("answer", here, agent="lead1", pass_up=True)
        qu = self.question(tid)
        aid, mine = qu["answer_task"], self.at(qu["answer_task"])
        self.assertIn("discuss_need", {t["name"] for t in hub.tools_for("manager", mine)})
        text, error = hub.call_tool("manager", "discuss_need", {"need": "N-1", "text": "The whole price."}, mine)
        self.assertEqual((error, text), (True, hub.ANSWER_NO_CARD))
        text, error = hub.call_tool("manager", "answer", {"decline": "owner_decides", "title": "Which refund?",
                                                          "why": "Only the owner decides a refund.",
                                                          "what_to_do": "Choose.", "options": ["The whole price"],
                                                          "reason": "money"},
                                    mine)
        self.assertTrue(error, text)
        self.assertIsNone(hub.answer_card(qu["id"]))
        for more in ({"reason": "decision", "owner_words": "Refunds are mine to decide, always."},
                     {"reason": "decision"}):
            text, error = hub.call_tool("manager", "answer", dict(
                {"decline": "owner_decides", "title": "Which refund?", "why": "Only the owner decides a refund.",
                 "what_to_do": "Choose.", "options": ["The whole price", "Half of it"]}, **more), mine)
            self.assertTrue(error, (more, text))
        self.assertIsNone(hub.answer_card(qu["id"]))
        hub.q("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,'s',1,?,"
              "'agent_message',?,?)", (aid, hub.now() - 5, json.dumps({"text": "Before the card."}), hub.now()))
        card = self.raised(mine, "manager", title="Which refund for the wombatparcel?")
        self.assertEqual((card["by"], self.task(aid)["state"], self.task(aid)["waiting_on"]),
                         ("manager", "input-required", f"N-{card['id']}"))
        hub.q("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,'s',2,?,"
              "'agent_message',?,?)", (aid, hub.now() + 5, json.dumps({"text": "After the card."}), hub.now()))
        self.assertEqual({t["name"] for t in hub.tools_for("manager", mine)}, set(hub.ANSWER_TOOLS))   # as it was
        with_owner = hub.ANSWER_WITH_OWNER.format(qid=qu["id"], asker="Studio")
        for tool, args in (("answer", {"text": "The whole price."}), ("answer", {"decline": "not_known"}),
                           ("answer", {"pass_up": True}), ("answer", {"decline": "owner_decides"}),
                           ("read_knowledge", {})):
            self.assertEqual(hub.call_tool("manager", tool, args, mine), (with_owner, True), (tool, args))
        refusal = hub.ANSWER_OTHER.format(qid=qu["id"], task=hub.tref(aid))
        for tool, args in (("raise_needs_you", {"title": "Refund?", "why": "Only the owner decides.",
                                                "what_to_do": "Choose.", "options": ["All", "Half"], "reason": "money",
                                                "question_id": f"Q-{qu['id']}"}),
                           ("discuss_need", {"need": f"N-{card['id']}", "text": "The whole price."})):
            text, error = hub.call_tool("manager", tool, args, None)
            self.assertTrue(error, (tool, text))
            self.assertIn(refusal, text, tool)
        kept = hub.ANSWER_CARD_KEPT.format(nid=card["id"])
        replace = {"title": "Refund?", "why": "Only the owner decides.", "what_to_do": "Choose.",
                   "options": ["All", "Half"], "reason": "money", "replaces": f"N-{card['id']}"}
        for tool, args in (("raise_needs_you", replace), ("withdraw_need", {"need": f"N-{card['id']}",
                                                                            "why": "Not needed now."})):
            self.assertEqual(hub.call_tool("manager", tool, args, None), (kept, True), tool)
        self.assertEqual(hub.answer_card(qu["id"])["id"], card["id"])
        self.assertFalse(hub.need_replaceable(card))
        self.assertIsNone(hub.told_acted(["wombatparcel"], 0))
        refusals = "\n".join(hub.history_refusals({}, 7, hub.now() - 86400, hub.now() - 2 * 86400))
        self.assertIn(f"Q-{qu['id']} is a person's question", refusals)    # the standing session's refusals show
        for words in (with_owner, hub.ANSWER_NO_CARD, "The card's reason here"):     # and none of its answer session's
            self.assertNotIn(words[:40], refusals)
        self.assertEqual((hub.q1("SELECT COUNT(*) n FROM calls WHERE agent='manager' AND task IS NULL AND name IN "
                                 "('answer', 'read_knowledge')")["n"],          # each call of it, refused or done, is
                          bool(hub.q1("SELECT 1 FROM calls WHERE agent='manager' AND name='answer' AND ok=1 AND "
                                      "task=?", (aid,)))), (0, True))           # under its task, with its mark
        self.assertTrue(hub.q1("SELECT 1 FROM log WHERE agent='manager' AND what=?",
                               (f"read_knowledge refused on {hub.tref(aid)}",)))
        self.assertIsNone(hub.q1("SELECT 1 FROM log WHERE what LIKE ?", (f"%{with_owner}%",)))
        t0 = hub.now() + 3 * 86400
        hub.q("UPDATE needs SET raised=? WHERE id=?", (t0 - 2 * 86400, card["id"]))
        before = hub.q1("SELECT MAX(id) n FROM events")["n"]
        hub.kv_set("need_look_sweep_at", 0)
        hub.need_look_sweep(t0)
        for r in hub.q("SELECT text FROM events WHERE id>?", (before,)):
            self.assertNotIn(f"N-{card['id']}", r["text"])
        self.assertFalse([line for line in hub.resume_lines(t0) if line.startswith("With the owner") and
                          f"N-{card['id']}" in line])   # its title is the asker's (its task's line names the id only)
        hub.history_catch_up()
        said = {f"TR-{r['id']}": json.loads(r["data"])["text"]
                for r in hub.q("SELECT id, data FROM thread_events WHERE task=?", (aid,))}
        labels = {said.get(r["ref"]): r["label"] for r in hub.q("SELECT ref, label FROM history WHERE task=? AND ref "
                                                                "LIKE 'TR-%'", (aid,))}
        self.assertEqual(labels, {"Before the card.": self.luis, "After the card.": hub.LABEL_OWNER})
        for tool, args in (("search_history", {"query": "wombatparcel"}), ("read_history", {"ref": f"N-{card['id']}"})):
            text = hub.call_tool("manager", tool, args, None)[0]
            self.assertNotIn("wombatparcel", text.replace(args.get("query", ""), ""), tool)
            self.assertTrue(text.startswith(("Nothing in your history matches", f"N-{card['id']} is not in your")),
                            (tool, text))
        # its rest is decided once: after the card closed with no answer, the tick decides that rest no more, and the
        # question ends as card_closed (answer_sweep), not as no_answer
        hub.q("UPDATE attempts SET turn=? WHERE task=? AND attempt=?", (json.dumps(
            {"turns": 1, "how": "end_turn", "at": hub.now()}), aid, self.task(aid)["attempt"]))
        hub.turn_end_sweep(hub.now())
        hub.q("UPDATE needs SET answer='Closed.', answered=? WHERE id=?", (hub.now(), card["id"]))
        hub.turn_end_sweep(hub.now())
        hub.answer_sweep(hub.now())
        self.assertEqual(self.question(tid)["answer"], hub.ANSWER_LINES["card_closed"])

        # the lead holds it, in a fleet whose manager cannot hold an answer task
        self.answer_form("manager", hub.LOCKED_FORM)
        hub.TEAM["agents"]["lead1"]["can"] = ["shell", "web"]
        self.assertEqual(self.change(self.ana, agents=["studio", "lead1"])[0], 200)    # web search: answer_asker_uses
        ltid, _ = self.asking(ANA_WA, "Can I get a refund?")
        lqu, lhere = self.ask(ltid, text="Can the refund be the whole price?")
        self.assertEqual(hub.closed_extra("lead1", task=lqu["answer_task"])["shell_off"]["built_ins"],
                         list(hub.SHELL_OFF_BUILT_INS))
        _, lown = self.normal_task(owner="lead1")
        before = hub.q1("SELECT MAX(id) n FROM events")["n"]
        lcard = self.raised(lhere, "lead1", title="Which refund for the quokka order?")
        laid = lqu["answer_task"]
        self.assertEqual(lcard["by"], "lead1")
        self.assertTrue(hub.q1("SELECT 1 FROM events WHERE id>? AND agent='lead1' AND kind='stop' AND task=?",
                               (before, laid)))
        self.assertEqual({k: hub.closed_extra("lead1", task=laid)["shell_off"][k] for k in ("servers", "built_ins")},
                         {"servers": [], "built_ins": []})
        self.assertIsNone(hub.need_unclarified(lcard))         # Needs clarification shows on the lead's card
        hub.touch("lead1")                                     # its helper is online: a turn can come
        code, receipt = self.request(f"/ui/needs/{lcard['id']}/talk", self.command(text="Is half fair, mintword?"))
        self.assertEqual(code, 200, receipt)
        told = hub.q("SELECT agent, task FROM events WHERE text LIKE '%mintword%'")
        self.assertEqual([tuple(r) for r in told], [("lead1", laid)])
        hub.need_wait_sweep(hub.now())
        self.assertIsNotNone(hub.q1("SELECT awaits FROM needs WHERE id=?", (lcard["id"],))["awaits"])
        text, error = hub.call_tool("lead1", "discuss_need", {"need": f"N-{lcard['id']}", "text": "Half is fair."},
                                    lown)
        self.assertTrue(error, text)
        text, error = hub.call_tool("lead1", "read_messages", {}, lhere)        # the session of before the raise, whose
        self.assertEqual((error, "mintword" in text), (True, False), text)      # window can still hold a server
        self.assertIsNone(hub.q1("SELECT 1 FROM events WHERE agent='lead1' AND kind='stop' AND task=? AND helper_ack "
                                 "IS NULL", (laid,)))       # (that window's stop ends no later one)
        lhere = self.at(laid)
        number = hub.q1("SELECT MAX(id) n FROM need_talk")["n"]     # the reply names his message (need_talk.id)
        said = self.ok("read_messages", lhere, agent="lead1")
        self.assertIn("mintword", said)
        self.assertIn(f'discuss_need(need="N-{lcard["id"]}", reply_to={number}, text=...)', said)
        self.assertEqual(self.ok("discuss_need", lhere, agent="lead1", need=f"N-{lcard['id']}",
                                 text="Half is what the shop gives."),
                         f"Your reply is under N-{lcard['id']} on the owner's card. Their next message there comes to "
                         f"you, and their answer to the item goes to the colleague's task by itself.")
        self.assertEqual(hub.q1("SELECT who, reply_to FROM need_talk ORDER BY id DESC")[:], ("lead1", number))
        attempt = self.task(laid)["attempt"]

        def rest(turns, at):            # the session's stored turn end, as its helper reports it
            hub.q("UPDATE attempts SET turn=? WHERE task=? AND attempt=?",
                  (json.dumps({"turns": turns, "how": "end_turn", "at": at}), laid, attempt))
            hub.turn_end_sweep(hub.now())
            return hub.q1("SELECT awaits FROM needs WHERE id=?", (lcard["id"],))["awaits"]
        rest(1, hub.now() - 1)          # its rest after its reply
        code, receipt = self.request(f"/ui/needs/{lcard['id']}/talk", self.command(text="And the whole price?"))
        self.assertEqual(code, 200, receipt)
        self.assertIsNotNone(rest(1, hub.now() - 1))        # the same rest, at the next tick: decided already
        # the messages under its card come to this session, so a refusal of its reply names and quotes the one that
        # waits, also as the session is a person's (reply_stale)
        self.assertTrue(hub.contact_session("lead1", lhere))
        text, error = hub.call_tool("lead1", "discuss_need", {"need": f"N-{lcard['id']}", "text": "Half."}, lhere)
        self.assertTrue(error, text)
        self.assertRegex(text, r"^reply_target_stale: nothing was sent\. The message that waits for your reply is "
                               rf"[0-9]+, under N-{lcard['id']}: \"And the whole price\?\"\. Answer that one: ")
        told = hub.q1("SELECT awaits_told FROM needs WHERE id=?", (lcard["id"],))["awaits_told"]
        read = hub.now() + 2
        hub.q("UPDATE events SET read_at=? WHERE id=?", (read, told))
        self.assertIsNotNone(rest(2, read - 1))             # a turn that ended before the session read his words
        self.assertIsNone(rest(3, read + 1))                # the turn that read them: the wait ends
        # a holder that cannot have a turn now: no wait at his message, and the sweep ends a wait when its helper goes
        # away, so his card shows its options and its field again; its start waits, and the card stays with him
        awaits = lambda: hub.q1("SELECT awaits FROM needs WHERE id=?", (lcard["id"],))["awaits"]     # noqa: E731
        for online in (False, True):
            hub.q("UPDATE agents SET last_seen=? WHERE name='lead1'", (hub.now() - (0 if online else 3600),))
            self.assertEqual(self.request(f"/ui/needs/{lcard['id']}/talk", self.command(text="Still there?"))[0], 200)
            self.assertEqual(awaits() is not None, online)
        hub.q("UPDATE tasks SET restarts=? WHERE id=?", (hub.LOST_IN_A_ROW, laid))
        with hub.LOCK:
            hub.session_lost(self.task(laid), hub.now())        # the hub starts it no more: nobody replies to him now
        self.assertIsNone(awaits())
        said = lambda: self.request(f"/ui/needs/{lcard['id']}/talk", self.command(text="Still there?"))     # noqa: E731
        # his next message starts it again, with a new count; its window goes after it read that message, so the next
        # one reads it too; and when that one fails or does not start (also by its helper's final word), the card's
        # wait ends, and the card stays
        self.answer_form("lead1", hub.LOCKED_FORM, hub.ANSWER_FEATURE, hub.CONVERSATION_TASKS, hub.START_ONCE)
        for fails in (lambda: hub.turn_end_check(self.task(laid), {"turns": 1, "how": "error"}, hub.now()),
                      lambda: [self.told(laid, "start_failed", reason="its program is not there", tried=True)
                               for _ in range(hub.LOST_IN_A_ROW)]):
            attempt = self.task(laid)["attempt"]
            self.assertEqual(said()[0], 200)
            self.assertEqual((self.task(laid)["attempt"], self.task(laid)["restarts"]), (attempt + 1, 0))
            self.assertIsNotNone(awaits())
            self.assertIn("Still there?", self.ok("read_messages", self.at(laid), agent="lead1"))
            hub.q("UPDATE events SET helper_ack=? WHERE kind='task' AND task=?", (hub.now() - 9, laid))
            hub.q("UPDATE agents SET alive='', alive_ts=?, last_seen=? WHERE name='lead1'", (hub.now(), hub.now()))
            hub.liveness(hub.now())
            self.assertEqual(self.task(laid)["attempt"], attempt + 2)
            self.assertIn("Still there?", self.ok("read_messages", self.at(laid), agent="lead1"))
            fails()
            self.assertEqual((awaits(), hub.answer_card(lqu["id"])["id"]), (None, lcard["id"]))
        self.assertEqual(said()[0], 200)        # a new attempt, which no session of it called yet
        self.assertIsNotNone(awaits())
        # its helper's final word (owner API 1.402: a steering file fails its hash) ends only the card's wait too
        hub.q("UPDATE events SET handed=? WHERE kind='task' AND task=? AND handed IS NULL", (hub.now(), laid))
        self.told(laid, "start_failed", reason="RULES.md does not match its hash", final=True)
        self.assertEqual((awaits(), hub.answer_card(lqu["id"])["id"], self.task(laid)["restarts"]),
                         (None, lcard["id"], hub.LOST_IN_A_ROW))
        self.assertEqual(said()[0], 200)
        self.assertIsNotNone(awaits())
        hub.q("UPDATE agents SET last_seen=? WHERE name='lead1'", (hub.now() - 3600,))
        hub.need_wait_sweep(hub.now())
        self.assertIsNone(awaits())
        key = "lead1-key-" + "e" * 35
        hub.ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('lead1',?,?,'enrolled')",
                (hashlib.sha256(key.encode()).hexdigest(), hub.now()))
        hub.TEAM["agents"]["lead1"]["runtime"] = "opencode"     # no locked form now
        code, data = self.request("/helper/session/lead1", {"kind": "task", "task": hub.tref(laid),
                                                          "attempt": self.task(laid)["attempt"],
                                                          "generation": "test-generation"},
                                  {"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                                  source="127.0.0.6")
        self.assertEqual(code, 409, data)
        self.assertIn("so its card stays with the owner", data["error"])
        self.assertEqual((self.task(laid)["state"], self.question(ltid)["answer_task"],
                          hub.answer_card(lqu["id"])["id"]), ("input-required", laid, lcard["id"]))
        hub.TEAM["agents"]["lead1"]["runtime"] = "claude"
        hub.touch("lead1")
        self.assertIsNone(self.question(ltid)["answer"])
        self.assertEqual(self.request(f"/ui/needs/{lcard['id']}", self.command(choice=0))[0], 200)
        lqu, said = self.answered(ltid)
        self.assertEqual((lqu["answer"], lqu["answered_by"]), ("The whole price", "owner"))
        self.assertIn("The whole price", said)
        self.assertEqual((self.task(laid)["state"], self.task(laid)["what"]), ("completed",
                                                                                hub.ANSWER_LINES["by_owner"]))
        hub.history_catch_up()
        self.assertTrue(self.ok("search_history", lown, agent="lead1", query="quokka").startswith(
            "Nothing in your history matches"))
        self.assertTrue(self.ok("read_history", lown, agent="lead1", ref=f"N-{lcard['id']}").startswith(
            f"N-{lcard['id']} is not in your history"))
        kept = hub.ANSWER_CARD_KEPT.format(nid=lcard["id"])
        for tool, args in (("raise_needs_you", dict(replace, replaces=f"N-{lcard['id']}")),
                           ("withdraw_need", {"need": f"N-{lcard['id']}", "why": "Not needed now."})):
            self.assertEqual(hub.call_tool("manager", tool, args, None), (kept, True), tool)
        line = hub.told_line({"first": hub.now() - 60, "from": ["need", lcard["id"]], "at": hub.now()}, "the order",
                             "[hub] Check the order.", hub.now())
        self.assertNotIn("The whole price", line)
        ntid, _ = self.asking(ANA_WA, "Is my order sent?")
        nqu, nhere = self.ask(ntid, text="Is the order sent?")
        self.ok("answer", nhere, agent="lead1", decline="not_known")
        self.assertIsNone(hub.q1("SELECT 1 FROM needs WHERE question=?", (nqu["id"],)))

    def test_the_owner_at_the_card_reaches_no_other_session_of_its_raiser(self):
        """The owner sets the card of a person's question aside (Later), then answers it: once in the app, and once on
        the hub's own board. The asking task gets the answer, and the manager's standing session, which raised nothing
        of it, reads no word of the card or of the answer. The bug: the board left the raiser's line unread and Later
        wrote a line of its own, so a session that knows all read the card's title and what the owner decided."""
        board = {"Content-Type": "application/json", "Accept": "application/json"}
        for sender, path, body, more in ((LUIS_WA, "/ui/needs", self.command(choice=0), {}),
                                         (ANA_WA, "/needs", {"answer": "The whole price"},
                                          {"headers": board, "source": "127.0.0.1"})):
            with self.subTest(path):
                tid, _ = self.asking(sender)
                _, here = self.ask(tid)
                self.ok("answer", here, agent="lead1", pass_up=True)
                card = self.raised(self.at(self.question(tid)["answer_task"]), "manager",
                                   title="Which refund for the wombatparcel?")
                later = self.command(until=hub.now() + 3600)
                del later["text"]
                code, said = self.request(f"/ui/needs/{card['id']}/later", later)
                self.assertEqual(code, 200, said)
                code, said = self.request(f"{path}/{card['id']}", body, **more)
                self.assertIn(code, (200, 303), said)
                self.assertIn("The whole price", self.answered(tid)[1])
                read, error = hub.call_tool("manager", "read_messages", {}, None)
                self.assertFalse(error, read)
                for words in ("wombatparcel", "The whole price"):
                    self.assertNotIn(words, read)
                waits = hub.q1("SELECT 1 FROM events WHERE agent='manager' AND read_at IS NULL AND text LIKE ?",
                               ("%wombatparcel%",))
                self.assertIsNone(waits)            # nobody reads the line of his answer, so it is read at once

    # ---- the readers' fix round: S4
    def test_owner_decides_at_a_lead_raises_the_card_where_nobody_above_can_hold(self):
        """lead1 reports to lead2, a lead whose helper has no answer form, and the manager's helper has none either:
        lead1's owner_decides raises the owner's card from its own answer session (answer_up_can walks the way up as
        answer_place_rows does), and the question does not end. The bug: the pass up goes to lead2, which cannot hold
        it, and on to the manager, which cannot either, so a decision that is the owner's ends as no_line."""
        hub.TEAM["addresses"]["lead2-host"] = "127.0.0.7"
        hub.TEAM["agents"]["lead2"] = {"role": "lead", "runtime": "claude", "machine": "lead2-host", "can": ["shell"]}
        hub.TEAM["agents"]["lead1"]["reports_to"] = "lead2"
        for agent in ("lead2", "manager"):
            self.answer_form(agent, hub.LOCKED_FORM)
        tid, _ = self.asking()
        up, _ = self.normal_task(owner="lead2")
        hub.q("UPDATE tasks SET parent=?, requester='lead2' WHERE id=?", (up, self.task(tid)["parent"]))
        qu, here = self.ask(tid)
        self.assertEqual((qu["requester"], hub.answer_next("lead1", self.task(tid))), ("lead1", "lead2"))
        card = self.raised(here, "lead1")
        self.assertEqual((card["by"], self.question(tid)["answer"]), ("lead1", None))

    # ---- the readers' fix round: the hold (S3)
    def test_a_held_question_starts_when_its_holder_can_answer_or_goes_up(self):
        """lead1's runtime has no locked form (opencode): Luis's and Ana's questions are held there with no answer
        task, the asking session reads that it starts when lead1 can answer, and the sweep leaves them while the
        runtime stays so. With claude again, the sweep admits Ana's at lead1, also when the step of Luis's question
        raises (its savepoint takes back its rows alone); once lead1's helper lost the answer form, the sweep passes
        Luis's up to the manager. The bug: a held question waits for ever, or one question's fault stops the sweep
        for all."""
        hub.TEAM["agents"]["lead1"]["runtime"] = "opencode"
        tid, _ = self.asking()
        said = hub.person_question_up("studio", tid, "Is the invoice paid?")
        self.assertIn("it starts when that agent can answer here", said)
        ana_tid, _ = self.asking(ANA_WA, "Is my order sent?")
        self.ask(ana_tid, text="Is the order sent?")
        hub.answer_sweep(hub.now())
        for t in (tid, ana_tid):
            qu = self.question(t)
            self.assertEqual((qu["answer_task"], qu["requester"], qu["answer"], self.task(t)["state"]),
                             (0, "lead1", None, "input-required"), t)
        hub.TEAM["agents"]["lead1"]["runtime"] = "claude"
        real, faults = hub.answer_admit_rows, []

        def admit(qu, t, t0, line=False):
            aid = real(qu, t, t0, line=line)
            if qu["task"] == tid:
                raise RuntimeError("a fault in the step of one question, after it wrote its answer task")
            return aid
        with patch.object(hub, "answer_admit_rows", admit), patch.object(hub, "print_fault",
                                                                        lambda: faults.append(1)):
            hub.answer_sweep(hub.now())
        self.assertEqual((self.question(tid)["answer_task"], len(faults)), (0, 1))
        self.assertEqual(self.task(self.question(ana_tid)["answer_task"])["owner"], "lead1")
        self.answer_form("lead1", hub.LOCKED_FORM)
        hub.answer_sweep(hub.now())
        qu = self.question(tid)
        self.assertEqual((qu["requester"], self.task(qu["answer_task"])["owner"]), ("manager", "manager"))
        self.apart(False)           # the switch off, with a fault in the step of Luis's question: Ana's still ends
        real_end, faults[:] = hub.answer_task_end_rows, []

        def end(qu, line, t0, state="completed"):
            done = real_end(qu, line, t0, state)
            if qu["task"] == tid:
                raise RuntimeError("a fault in the switch's step of one question, after it ended its answer task")
            return done
        with patch.object(hub, "answer_task_end_rows", end), patch.object(hub, "print_fault",
                                                                          lambda: faults.append(1)):
            hub.answer_sweep(hub.now())
        self.assertEqual((self.question(tid)["answer"], self.task(qu["answer_task"])["state"],
                          self.question(ana_tid)["answer"], len(faults)),
                         (None, "submitted", hub.ANSWER_LINES["switch_off"], 1))

    # ---- the readers' fix round: M1
    def test_a_removed_persons_answer_tasks_go_as_their_asking_tasks_go(self):
        """Luis is removed while his question waits at lead1's answer task: the answer task is cleared with the task
        that asked it (removed_tasks), and its title, its start, its session records and the history hold no word of the
        question and no name of his. The answer task of a question of the work that he asked for (open_work's, which
        stays) stays too, with its words, and its title, its start and its end (lead1's not_allowed, in its result, in
        the asking task's question and line, and in their history) name him no more; nor does the title of the answer
        task of the manager's follow-up of that work. The bug: person_remove reaches the tasks of his conversations and
        not the answer tasks of their questions, which have none; or a kept one keeps his name in the hub's line of its
        end."""
        tid, _ = self.asking()
        aid = self.ask(tid)[0]["answer_task"]
        wtid, _ = self.asking(LUIS_WA, "Count my invoices of May.", record=hub.WORK_OPENED + "Count the invoices")
        waid = self.ask(wtid)[0]["answer_task"]
        self.ok("answer", self.at(waid), agent="lead1", decline="not_allowed")
        with hub.LOCK, hub.transaction():
            after = hub.admit_task("manager", {"owner": "studio", "title": "Count them again", "details": "",
                                               "done_when": "counted", "needs": "none", "goal": None, "goal_id": None,
                                               "parent": None, "follows": wtid, "case_id": None})
        faid = self.ask(after)[0]["answer_task"]
        hub.q("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,'s',1,?,"
              "'agent_message',?,?)", (aid, hub.now(), json.dumps({"text": f"Luis asks of the {self.PLANT}"}),
                                       hub.now()))
        hub.history_catch_up()

        def texts(task, kinds=None):
            rows = [self.task(task)["title"]] + [r["text"] for r in hub.q(
                "SELECT text FROM events WHERE task=?" + (" AND kind='task'" if kinds else ""), (task,))]
            if not kinds:
                rows += [r["data"] for r in hub.q("SELECT data FROM thread_events WHERE task=?", (task,))]
                rows += [r["text"] for r in hub.q("SELECT text FROM history WHERE task=?", (task,))]
            return "\n".join(r or "" for r in rows)
        self.assertEqual([w for w in (self.PLANT, "Luis") if w not in texts(aid)], [])      # the controls

        def ends():
            rows = [self.task(waid)["what"], self.question(wtid)["answer"]] + [r["text"] for r in hub.q(
                "SELECT text FROM events WHERE task=? AND text LIKE '[hub] Answer to your question%'", (wtid,))]
            return rows + [r["text"] for r in hub.q(
                "SELECT text FROM history WHERE (task=? AND src='result') OR (ref=? AND src='answer')",
                (waid, f"Q-{self.question(wtid)['id']}"))]
        self.assertTrue(all("Luis" in text for text in ends()) and len(ends()) >= 5, ends())
        self.assertEqual(self.change(self.luis, delete=True)[0], 200)
        hub.history_catch_up(60)
        self.assertEqual(self.task(aid)["title"], hub.REMOVED_TITLE)
        self.assertTrue(hub.q1("SELECT 1 FROM removed_tasks WHERE task=?", (aid,)))
        self.assertEqual([w for w in (self.PLANT, "Luis") if w in texts(aid)], [])
        for kept in (waid, faid):
            self.assertEqual(self.task(kept)["title"], f"Answer Studio's question for {hub.REMOVED_PERSON}")
        self.assertIsNone(hub.q1("SELECT 1 FROM removed_tasks WHERE task=?", (waid,)))
        start = texts(waid, kinds="task")
        self.assertIn(self.PLANT, start)
        self.assertNotIn("Luis", start)
        self.assertTrue(all("Luis" not in text and f"not for {hub.REMOVED_PERSON}." in text for text in ends()) and
                        len(ends()) >= 5, ends())

    # ---- section 4, rule 4 (the readers' N1)
    def test_a_persons_task_resumes_with_its_own_agents_notes_alone(self):
        """A resume of Luis's task after a stop reads the note of studio's own check of an outcome, and not the note
        that its line (lead1) wrote of another one: resume_plan reads outcome_text with notes_of. The bug: the line's
        words go into a person's task in the text of its resume."""
        tid, _ = self.asking()
        t0 = hub.now()
        hold = hub.ins("INSERT INTO holds(task,kind,by,state,created,attempt) VALUES(?,'stop','lead1','stopped',?,1)",
                       (tid, t0))
        for n, (by, note) in enumerate((("lead1", f"Lead1 read the {self.PLANT} receipt."),
                                        ("studio", "The mail went out."))):
            hub.q("INSERT INTO outcomes(task,attempt,hold,tool_call_id,title,kind,state,created,resolved,by,note) "
                  "VALUES(?,1,?,?,?,'other','done',?,?,?,?)", (tid, hold, f"c{n}", f"Sent mail {n}", t0, t0, by, note))
        plan = hub.resume_plan(tid, "resume", "lead1")
        said = json.dumps(plan["attempt"] or [e for e in plan["events"] if e[0] == "studio"], default=str)
        self.assertIn("The mail went out.", said)
        self.assertNotIn(self.PLANT, said)

    # ---- the readers' second read: A2-S4
    def test_an_answer_sessions_card_for_access_tells_nothing_of_the_fleets_record(self):
        """The manager's answer session takes Luis's question to the owner with reason access, for repo:acme/shop,
        which grok holds, Ana's for server:db-9, which is no machine of the fleet, and Luis's next for that repository
        in plain words: each card is raised, with no check of who holds the thing. The bug: card_access's refusal
        ("grok (read) holds ...", "no server of the fleet's record") or need_is_yours' tells a session that reads for a
        person who in the fleet holds what, and whether a repository or a server exists, one guess at a time: the
        oracle that took the reason decision out. Case 1 (the id) guards card_access's holder words, case 2 its server
        words, case 3 (plain words: its needs_access names no id) need_is_yours. The fleet's GitHub App reaches
        acme/shop (team_repo_owner_step is False): with no App, both checks let a repository's card up, so no oracle
        is there. The control line shows that the fleet's own check refuses case 3 outside an answer session."""
        hub.TEAM["agents"]["grok"]["repos"] = {"acme/shop": "read"}
        with patch.object(hub, "team_repo_owner_step", lambda what: False):
            self.assertIn("That is yours to give", hub.need_is_yours(
                "manager", "the acme/shop repository", checked={"the acme/shop repository"}) or "")
        for sender, thing in ((LUIS_WA, "repo:acme/shop"), (ANA_WA, "server:db-9"),
                              (LUIS_WA, "the acme/shop repository")):
            tid, _ = self.asking(sender, "Can you check it?")
            _, here = self.ask(tid)
            self.ok("answer", here, agent="lead1", pass_up=True)
            with patch.object(hub, "team_repo_owner_step", lambda what: False):
                card = self.raised(self.at(self.question(tid)["answer_task"]), "manager", reason="access",
                                   needs_access=thing)
            self.assertTrue(hub.q1("SELECT 1 FROM log WHERE agent='manager' AND what=?",
                                   (f"raised N-{card['id']} for the reason access",)), thing)


if __name__ == "__main__":
    unittest.main()
