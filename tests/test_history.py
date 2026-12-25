"""History search (AUTONOMY.md P6, lane L5): one search for each agent over everything it took part in.

The owner, 27 October 2026: keep everything, and make it searchable by date and topic "very easily (and fast)". These
checks are the plan's own: a search finds a conversation by date and person; ranking prefers the closer match; an
agent finds only its own records; a session that a contact drives finds no owner chat; the owner finds any agent's;
a long task keeps more than 5,000 tool records; and the backfill and the table sweeps hold (with selftest.py). Then
what makes those true: the streams index each record once as it arrives, pull by pull; a rollback's gap is taken in;
a tool record keeps what the session did and not what was typed into it; a rename keeps the history and a removed
person leaves it; a registered login never reaches the index; and a machine without FTS5 searches linearly.

In-process hub, a temporary database and a set clock. No AI calls.

Run: python3 -m unittest -v test_history.py
"""
import datetime
import hashlib
import inspect
import json
import re
import sqlite3
import threading
import time
import unittest
import urllib.parse
import uuid
from unittest.mock import patch
from zoneinfo import ZoneInfo

import hub
import owner_mcp
from test_ui_api import OwnerAPI, check_ends

MADRID = ZoneInfo("Europe/Madrid")
TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3", "mac-studio": "127.0.0.4"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]},
                   "studio": {"role": "worker", "runtime": "claude", "machine": "mac-studio", "can": ["shell"]}},
        "goals": {"timezone": "Europe/Madrid", "review_hour": 9, "sweep_minutes": 15}}
SESSION = "11111111-2222-4333-8444-555555555555"
SECRET = "Hx7-Pw!q2Zr9-Lk4"


def at(text):
    return datetime.datetime.fromisoformat(text).replace(tzinfo=MADRID).timestamp()


def index_words():
    """{id: sorted (column, word)} of what the history's index holds now, read from the index itself (fts5vocab)."""
    hub.q("CREATE VIRTUAL TABLE IF NOT EXISTS temp.test_held USING fts5vocab(main, 'history_fts', 'instance')")
    out = {}
    for r in hub.q("SELECT doc, col, term FROM temp.test_held"):
        out.setdefault(r["doc"], []).append((r["col"], r["term"]))
    return {doc: sorted(words) for doc, words in out.items()}


def row_words():
    """{id: sorted (column, word)} that each row of the history gives the index as it reads now (its words beside its
    agent's key), made into words by a contentless FTS5 table of the index's own shape. Only for rows that keep their
    words: a tool record keeps its words in its session record, not in its row."""
    shape = sqlite3.connect(":memory:")
    shape.execute("CREATE VIRTUAL TABLE f USING fts5(text, agent, content='', tokenize='unicode61 remove_diacritics 2')")
    shape.execute("CREATE VIRTUAL TABLE v USING fts5vocab(f, 'instance')")
    for h in hub.q("SELECT id, agent, text FROM history"):
        shape.execute("INSERT INTO f(rowid, text, agent) VALUES(?,?,?)", (h["id"], h["text"], hub.history_key(h["agent"])))
    out = {}
    for doc, column, word in shape.execute("SELECT doc, col, term FROM v"):
        out.setdefault(doc, []).append((column, word))
    shape.close()
    return {doc: sorted(words) for doc, words in out.items()}


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: the fixture it borrows from test_ui_api.py carries its own."""
    suite = unittest.TestSuite()
    for cls in (Finding, Own, ContactDriven, Owner, Messages, LongTask, Indexing, ToolRecords, Keeping, Tools):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class Base(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(TEAM))
        self.clock = at("2026-10-26T10:00")
        clock = patch.object(hub, "now", lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        hub.HISTORY_CALL_CACHE.clear()
        self.addCleanup(hub.HISTORY_CALL_CACHE.clear)
        self.sessions = {}

    # ---- records, as the hub's own writers leave them
    def task(self, owner="vps", requester="manager", title="A task", details="", done_when="it is done",
             parent=None, created=None):
        return hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt,parent) "
                       "VALUES(?,?,?,'none',?,?,'working',?,1,?)",
                       (title, details, done_when, owner, requester, self.clock if created is None else created, parent))

    def person(self, name):
        return hub.ins("INSERT INTO people(name,role,added) VALUES(?,'customer',?)", (name, self.clock))

    def conversation(self, person, agent="vps"):
        return hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) "
                       "VALUES(?,?,'discord-1',?,'open',?,?)", (person, agent, f"chat-{person}", self.clock, self.clock))

    def said(self, conversation, who, text, when=None):
        return hub.ins("INSERT INTO conversation_messages(conversation,who,text,created) VALUES(?,?,?,?)",
                       (conversation, who, text, self.clock if when is None else when))

    def owner_says(self, text, agent="vps"):
        with hub.LOCK, hub.transaction():
            hub.owner_message_rows(str(uuid.uuid4()), "message", None, text, "founderizer-swift/1/test", agent, None,
                                   self.clock)
        return hub.q1("SELECT rowid FROM ui_requests ORDER BY rowid DESC LIMIT 1")["rowid"]

    def note(self, tid, text, agent="vps"):
        hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,?,?,?)", (tid, agent, self.clock, text))

    def records(self, tid, events, agent="vps", source="127.0.0.3", attempt=1):
        return self.request(f"/helper/events/{agent}", {"generation": "test-generation", "task": f"T-{tid}",
                                                        "attempt": attempt, "session": SESSION, "events": events},
                            source=source)

    # ---- an agent's calls, in a session of its own task (or the manager's own session)
    def session(self, who):
        """The task of the one session an agent calls from in a test, unless the call names another."""
        if who not in self.sessions:
            self.sessions[who] = self.task(owner=who, title="Session", details="", done_when="done")
        return self.sessions[who]

    def tool(self, who, name, task=None, **args):
        if hub.role_of(who) == "manager":
            return hub.call_tool(who, name, args)
        tid = task if task is not None else self.session(who)
        return hub.call_tool(who, name, dict(args, task_id=hub.tref(tid)), ("test-generation", hub.tref(tid), 1))

    def search(self, who, task=None, **args):
        text, error = self.tool(who, "search_history", task=task, **args)
        self.assertFalse(error, text)
        return text

    def read(self, who, ref, task=None):
        text, error = self.tool(who, "read_history", task=task, ref=ref)
        self.assertFalse(error, text)
        return text

    def refs(self, text):
        """The refs of a search's answer, in its order."""
        return re.findall(r"(?m)^\d+\. (\S+) · ", text)

    def owner(self, **query):
        query.setdefault("db", "test-generation")
        return self.request("/ui/history?" + urllib.parse.urlencode(query))

    def tick(self):
        printed = []
        with patch.dict(hub.CFG, {"silence": 180, "question_wait": 120, "manager_silence": 120, "stop_after": 60,
                                  "offline_after": 90, "tick": 5, "hook_wait": 240,
                                  "attachment_dir": self.tmp.name + "/attachments"}), \
                patch.object(hub.traceback, "print_exc", lambda *a, **k: printed.append(1)):
            hub.tick()
            check_ends()                    # the pass started it, and what it raises counts too
        self.assertEqual(printed, [], "a sweep raised")


class Finding(Base):
    def test_a_search_finds_a_conversation_by_date_and_person(self):
        bruno, angela = self.person("Bruno Dupont"), self.person("Ángela Ruiz")
        with_bruno, with_angela = self.conversation(bruno), self.conversation(angela)
        self.said(with_bruno, "person", "The export of the invoices is wrong again", at("2026-10-24T09:15"))
        yesterday = self.said(with_bruno, "person", "Can you send the invoice export as csv?", at("2026-10-25T16:40"))
        self.said(with_bruno, "agent", "Sent: invoices.csv", at("2026-10-25T16:55"))
        self.said(with_angela, "person", "Please hold the invoice export for me", at("2026-10-25T17:00"))
        found = self.search("vps", query="invoice export", person="Bruno", **{"from": "2026-10-25", "to": "2026-10-25"})
        self.assertEqual(self.refs(found), [f"CM-{yesterday}", f"CM-{yesterday + 1}"], found)
        self.assertIn("conversation with Bruno Dupont", found)
        self.assertIn("2026-10-25 16:40", found)                                 # the fleet's own time zone
        self.assertIn("Times are in Europe/Madrid", found)
        # with no words: that person's records of that day, the newest first
        newest = self.search("vps", person="bruno dupont", **{"from": "2026-10-25", "to": "2026-10-25"})
        self.assertEqual(self.refs(newest), [f"CM-{yesterday + 1}", f"CM-{yesterday}"], newest)
        self.assertIn("the newest first", newest)
        # Ángela's message is hers, and accents do not matter to the search
        self.assertEqual(self.refs(self.search("vps", person="angela", query="hold")), [f"CM-{yesterday + 2}"])
        self.assertIn("Nothing in your history matches",
                      self.search("vps", query="invoice", person="Bruno", **{"to": "2026-10-23"}))

    def test_ranking_prefers_the_closer_match(self):
        one = self.task(title="Refund the customer", details="One refund for the order of March")
        both = self.task(title="Refund the Stripe charge", details="The refund goes through Stripe, then the csv")
        none = self.task(title="Rotate the logs", details="Nothing about money")
        found = self.search("vps", query="refund stripe csv")
        self.assertEqual(self.refs(found)[:2], [f"T-{both}", f"T-{one}"], found)
        self.assertNotIn(f"T-{none}", self.refs(found))
        self.assertIn("the best first", found)

    def test_word_forms_phrases_and_refs(self):
        refunded = self.task(title="Customer refunded twice", details="see T-12 for the first one")
        spanish = self.task(title="Reembolso pedido por Ángela", details="la cliente pide un reembolso")
        self.assertIn(f"T-{refunded}", self.refs(self.search("vps", query="refund")))      # a word finds its forms
        self.assertIn(f"T-{spanish}", self.refs(self.search("vps", query="refund reembolso")))
        self.assertEqual(self.refs(self.search("vps", query="angela")), [f"T-{spanish}"])
        self.assertEqual(self.refs(self.search("vps", query="T-12")), [f"T-{refunded}"])   # a ref is a phrase
        self.assertEqual(self.refs(self.search("vps", query='"refunded twice"')), [f"T-{refunded}"])
        self.assertIn("Nothing", self.search("vps", query='"twice refunded"'))

    def test_dates_are_the_fleets_own_and_a_search_needs_something(self):
        self.task(title="Early", created=at("2026-10-25T00:30"))     # 22:30 UTC the day before
        self.task(title="Late", created=at("2026-10-25T23:30"))
        found = self.search("vps", **{"from": "2026-10-25", "to": "2026-10-25"})
        self.assertEqual(len(self.refs(found)), 2, found)
        self.clock = at("2026-10-26T08:00")
        self.assertEqual(len(self.refs(self.search("vps", **{"from": "yesterday", "to": "yesterday"}))), 2)
        self.assertEqual(len(self.refs(self.search("vps", **{"from": "2026-10-25 12:00"}))), 2)   # Late, and the
        text, error = self.tool("vps", "search_history", **{"from": "last week"})               # session's task
        self.assertTrue(error)
        self.assertIn("2026-10-26 14:00", text)
        newest = self.search("vps", query="  ")                         # nothing at all: the newest of all
        self.assertEqual(len(self.refs(newest)), 3, newest)
        self.assertIn("Your 3 newest records:", newest)
        text, error = self.tool("vps", "search_history", kind="gossip")
        self.assertTrue(error)
        self.assertIn("kind is one of", text)

    def test_a_search_with_words_reads_the_index_first_whatever_it_filters_by(self):
        """A search with words reads the index once, and then only the records that it found: never the index again
        for each record that a filter keeps. On 17 November 2026 SQLite, which has no statistics of these tables, took
        that other order for an agent's search from a date (the rows of history_agent_at first): 9,230 records took
        28 s under LOCK, and every request of the hub waited, the Mac app's reads of the state with them. Which loop
        is the outer one is a fact of the query's plan, so the test reads the plan of each search that it makes."""
        bruno = self.person("Bruno Dupont")
        self.said(self.conversation(bruno), "person", "Can you send the invoice export as csv?", at("2026-10-25T16:40"))
        self.task(title="Fix the invoice export")          # 26 October, and the one that the search card finds
        hub.history_catch_up()
        loops, read_rows = [], hub.read_rows

        def planned(sql, args=()):
            if "MATCH" in sql:      # the loops of the join that reads the index, the outer one first
                plan = [(r[0], r[1], r[3]) for r in hub.DB.execute("EXPLAIN QUERY PLAN " + sql, args).fetchall()]
                join = next(parent for _, parent, step in plan if "VIRTUAL TABLE" in step)
                loops.append([step for _, parent, step in plan
                              if parent == join and step.startswith(("SCAN", "SEARCH"))])
            return read_rows(sql, args)

        with patch.object(hub, "read_rows", planned):
            for filters in ({"from": "2026-10-25", "to": "2026-10-25"}, {"person": "Bruno", "from": "2026-10-25"}):
                self.assertEqual(len(self.refs(self.search("vps", query="invoice export", **filters))), 1)
            code, found = self.owner(query="invoice export", person="Bruno", **{"from": "2026-10-25"})
            self.assertEqual((code, len(found["results"])), (200, 1), found)
            code, found = self.owner(mode="messages", query="invoice export")       # the search card
            self.assertEqual((code, len(found["results"])), (200, 1), found)
        self.assertGreaterEqual(len(loops), 4, loops)
        for each in loops:
            self.assertIn("VIRTUAL TABLE", each[0], loops)

    def test_read_history_opens_a_task_with_its_notes_result_and_check(self):
        tid = self.task(title="Fix the export")
        hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,'vps',?,'Found the bad column')", (tid, self.clock))
        self.clock += 60
        hub.q("UPDATE tasks SET state='completed', outcome='completed', what='Fixed the column', where_='commit 1a2b', "
              "how='ran the export', delivered=? WHERE id=?", (self.clock, tid))
        self.clock += 60
        hub.q("UPDATE tasks SET accepted=0, check_note='the header is still wrong', checked_at=? WHERE id=?",
              (self.clock, tid))
        mine = self.read("vps", f"T-{tid}")
        for text in ("Fix the export", "Found the bad column", "Fixed the column", "commit 1a2b",
                     "manager did not accept the result", "the header is still wrong"):
            self.assertIn(text, mine)
        self.assertLess(mine.index("Fix the export"), mine.index("Found the bad column"))
        self.assertLess(mine.index("Found the bad column"), mine.index("Fixed the column"))
        asked = self.read("manager", f"t{tid}")                 # the requester's: no progress note, which is vps's own
        self.assertIn("Fixed the column", asked)
        self.assertNotIn("Found the bad column", asked)
        self.assertIn("ref is one that search_history gave", self.tool("vps", "read_history", ref="X-1")[0])

    def test_read_history_of_a_long_task_gives_its_first_and_its_newest_records(self):
        """5 December 2026: read_history gave the oldest 40 records of a ref, so a session that came back to a long
        task never read its newest notes. It gives the task, the count of what it left out with the search that finds
        it, and the newest 39. The count is of the reader's own records: studio's notes on the task are not vps's."""
        tid = self.task(title="Migrate the shop")
        for n in range(1, 46):
            self.clock += 60
            self.note(tid, f"Moved part {n}.")
            if n in (3, 4, 5):
                self.note(tid, f"Checked part {n}.", agent="studio")
        hub.history_catch_up(60)
        mine = self.read("vps", f"T-{tid}")
        gap = (f'… 6 more records here, left out: search_history task="T-{tid}" finds them; narrow it with from, to or '
               'kind.')
        self.assertTrue(mine.startswith(f"T-{tid}: 40 records of yours, the oldest first."), mine)
        self.assertEqual(len(re.findall(r"(?m)^— ", mine)), 40, mine)
        self.assertEqual(mine.count("left out"), 1, mine)
        for n in range(1, 7):
            self.assertNotIn(f"Moved part {n}.", mine)
        order = [mine.index(text) for text in ("Migrate the shop", gap, "Moved part 7.", "Moved part 45.")]
        self.assertEqual(order, sorted(order), mine)
        self.assertNotIn("Checked part", mine)

    def test_read_history_of_a_task_of_40_records_leaves_nothing_out(self):
        tid = self.task(title="Migrate the shop")
        for n in range(1, 40):
            self.clock += 60
            self.note(tid, f"Moved part {n}.")
        hub.history_catch_up(60)
        mine = self.read("vps", f"T-{tid}")
        self.assertTrue(mine.startswith(f"T-{tid}: 40 records of yours, the oldest first."), mine)
        self.assertNotIn("left out", mine)
        self.assertIn("Moved part 1.", mine)
        self.clock += 60
        self.note(tid, "Moved part 40.")                     # the 41st: the first note is the one left out
        hub.history_catch_up(60)
        mine = self.read("vps", f"T-{tid}")
        self.assertIn(f'… 1 more record here, left out: search_history task="T-{tid}" finds them', mine)
        self.assertNotIn("Moved part 1.", mine)
        self.assertLess(mine.index("Migrate the shop"), mine.index("Moved part 2."))


class Own(Base):
    def test_an_agent_finds_only_its_own_records(self):
        mine = self.task(owner="vps", title="Deploy the shop", requester="manager")
        theirs = self.task(owner="studio", title="Deploy the landing page", requester="manager")
        self.records(mine, [{"seq": 1, "type": "agent_message", "text": "The shop deploy is green"}])
        self.records(theirs, [{"seq": 1, "type": "agent_message", "text": "The landing deploy is green"}],
                     agent="studio", source="127.0.0.4")
        self.assertEqual(sorted(self.refs(self.search("vps", task=mine, query="deploy"))),
                         sorted([f"T-{mine}", "TR-1"]))
        studio = self.search("studio", task=theirs, query="deploy")
        self.assertNotIn(f"T-{mine}", studio)
        self.assertNotIn("shop", studio)
        for ref in (f"T-{mine}", "TR-1"):
            self.assertIn("is not in your history", self.read("studio", ref, task=theirs))
        # the manager asked for both, so both tasks are its own records; the sessions' own records are not
        both = self.search("manager", query="deploy")
        self.assertEqual(sorted(self.refs(both)), sorted([f"T-{mine}", f"T-{theirs}"]), both)
        self.assertIn("is not in your history", self.read("manager", "TR-1"))

    def test_a_message_between_two_agents_is_in_both_histories(self):
        hub.ins("INSERT INTO agent_messages(sender,recipient,text,created,request_id) VALUES('vps','studio',"
                "'Which port does the staging proxy use?',?,'r1')", (self.clock,))
        for who in ("vps", "studio"):
            found = self.search(who, query="staging proxy")
            self.assertEqual(self.refs(found), ["AM-1"], found)
            self.assertIn("message with " + ("studio" if who == "vps" else "vps"), found)
        self.assertIn("Nothing", self.search("manager", query="staging proxy"))
        self.assertEqual(self.refs(self.search("vps", person="studio")), ["AM-1"])


class ContactDriven(Base):
    """A session that a contact drives never finds the owner's chats (the plan's one hard limit)."""

    def setUp(self):
        super().setUp()
        self.bruno = self.person("Bruno")
        self.talk = self.conversation(self.bruno)
        self.said(self.talk, "person", "Is my invoice ready?")
        self.said(self.talk, "owner", "Bruno pays late; the invoice waits for his payment")
        self.owner_says("Keep the invoice for Bruno until he pays")
        hub.ins("INSERT INTO owner_reports(text,about,created,agent) VALUES('I hold the invoice for Bruno','',?,'vps')",
                (self.clock,))
        work = self.task(title="Send the invoice", details=hub.HISTORY_OWNER_TASK + "vps's chat: send the invoice "
                                                                                    "to Bruno once he pays")
        hub.ins("INSERT INTO steers(task,attempt,text,event_id,request_id,client,created) VALUES(?,1,'not before the "
                "invoice is paid',0,'s1','test',?)", (work, self.clock))
        self.owner_records = 5          # the conversation's owner line, the chat both ways, the task, the steer
        self.theirs = 1                 # Bruno's own line

    def contact_task(self, column=True):
        if column and "source_conversation" not in {r["name"] for r in hub.q("PRAGMA table_info(tasks)")}:
            hub.DB.execute("ALTER TABLE tasks ADD COLUMN source_conversation INTEGER")     # lane L2's column
        tid = self.task(title="Answer Bruno")
        if column:
            hub.q("UPDATE tasks SET source_conversation=? WHERE id=?", (self.talk, tid))
        return tid

    def test_a_contact_driven_session_finds_no_owner_chat(self):
        everything = self.search("vps", query="invoice")
        self.assertEqual(len(self.refs(everything)), self.theirs + self.owner_records, everything)
        driven = self.contact_task()
        found = self.search("vps", task=driven, query="invoice")
        self.assertEqual(self.refs(found), ["CM-1"], found)
        self.assertIn("the owner's chats are not searched", found)
        for ref in ("CM-2", "OM-1", "OR-1", "T-1"):
            self.assertIn("is not in your history", self.read("vps", ref, task=driven))
        self.assertIn("Is my invoice ready?", self.read("vps", "CM-1", task=driven))
        # a part of it is driven by the same person; a task of its own is not
        part = self.task(title="Look up the sum", parent=driven)
        self.assertEqual(self.refs(self.search("vps", task=part, query="invoice")), ["CM-1"])
        self.assertEqual(len(self.refs(self.search("vps", task=self.task(), query="invoice"))),
                         self.theirs + self.owner_records)

    def test_a_task_the_owner_asked_for_in_his_chat_stays_his_after_its_note_its_result_and_its_steps(self):
        """Only that task's own record says owner chat (history_task): its note, its result, its check and its
        session's steps do not. Bug: once the task has a note, a session that a contact drives finds the owner's task,
        its result and its steps, in search_history and in read_history (HISTORY_NO_OWNER_CHAT)."""
        work = 1                        # "Send the invoice", which the owner asked for in vps's chat (setUp)
        hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,'vps',?,'Waiting for the payment')", (work, self.clock))
        self.records(work, [{"seq": 1, "type": "agent_message", "text": "The payment is not in yet"}])
        self.clock += 60
        hub.q("UPDATE tasks SET state='completed', outcome='completed', what='Sent it after the payment', "
              "delivered=?, accepted=1, checked_at=? WHERE id=?", (self.clock, self.clock, work))
        mine = self.search("vps", query="payment")
        self.assertEqual(set(self.refs(mine)), {"CM-2", "T-1", "TR-1"}, mine)      # the owner's line too
        for ref, said in (("T-1", "Sent it after the payment"), ("TR-1", "The payment is not in yet")):
            self.assertIn(said, self.read("vps", ref))
        driven = self.contact_task()
        self.assertEqual(self.refs(self.search("vps", task=driven, query="payment")), [])
        for ref in ("T-1", "TR-1"):
            self.assertIn("is not in your history", self.read("vps", ref, task=driven))

    def test_the_persons_own_conversation_stays_theirs_when_a_task_from_the_owners_chat_wrote_in_it(self):
        """The owner asks vps in its chat to send Bruno a price: message_contact keeps that task on the message, and
        Bruno's answer to it gets the same task. Bug: a session that Bruno's words drive later finds neither, because
        their task is one that the owner asked for in his chat (HISTORY_NO_OWNER_CHAT), and it answers Bruno as if
        nothing had been said."""
        work = 1                        # "Send the invoice", which the owner asked for in vps's chat (setUp)
        sent = self.said(self.talk, "agent", "The plan costs forty euros a month")
        answer = self.said(self.talk, "person", "Forty euros is fine for me")
        hub.q("UPDATE conversation_messages SET task=? WHERE id IN (?,?)", (work, sent, answer))
        driven = self.contact_task()
        found = self.search("vps", task=driven, query="euros")
        self.assertEqual(sorted(self.refs(found)), sorted([f"CM-{sent}", f"CM-{answer}"]), found)
        self.assertIn("Forty euros is fine for me", self.read("vps", f"CM-{answer}", task=driven))
        self.assertIn("is not in your history", self.read("vps", "T-1", task=driven))     # the task itself is his

    def test_the_owner_chat_finds_the_owners_chats_and_a_contact_session_still_does_not(self):
        """T3 Code idea 9A: the owner asks the agent in its chat where it said something, and the agent finds its own
        records, his chats included. The owner chat is no contact's session, and a contact's session keeps its limit."""
        chat = ("test-generation", "owner-chat", "1")
        self.assertFalse(hub.contact_session("vps", chat))
        found, error = hub.call_tool("vps", "search_history", {"query": "invoice"}, chat)
        self.assertFalse(error, found)
        self.assertEqual(len(self.refs(found)), self.theirs + self.owner_records, found)
        self.assertIn("OM-1", self.refs(found))
        self.assertNotIn("the owner's chats are not searched", found)
        text, error = hub.call_tool("vps", "read_history", {"ref": "OM-1"}, chat)
        self.assertFalse(error, text)
        self.assertIn("Keep the invoice for Bruno until he pays", text)
        self.assertEqual(self.refs(self.search("vps", task=self.contact_task(), query="invoice")), ["CM-1"])
        mine, _ = hub.call_tool("studio", "search_history", {"query": "invoice"}, chat)     # another agent's chat
        self.assertEqual(self.refs(mine), [], mine)

    def test_a_task_of_each_opening_of_start_task_stays_the_owners_chat(self):
        """start_task's details began with other words before 3 November 2026, and since 30 November 2026 the task of a
        message that an AI session, a program or a connected app wrote for the owner, or that the owner forwarded from a
        chat app, begins with words that say so (chat_task_opening): each of those tasks is still the owner's chat,
        which a session that a contact drives never finds. The bug: the history reads the owner's own words alone, so a
        contact's session finds the task of an AI session's message in the owner chat, with the words of that chat in
        it."""
        for opening, word in ((hub.HISTORY_OWNER_TASK_BEFORE, "hosting"), (hub.HISTORY_TOOL_TASK, "domain"),
                              (hub.HISTORY_PROGRAM_TASK, "backup"), (hub.HISTORY_APP_TASK, "mailbox"),
                              (hub.HISTORY_FORWARD_TASK, "parcel")):
            with self.subTest(opening=opening):
                old = self.task(title=f"Pay the {word}", details=opening + f"vps's chat: pay the {word}")
                self.assertEqual(self.refs(self.search("vps", query=word)), [hub.tref(old)])
                self.assertEqual(self.refs(self.search("vps", task=self.contact_task(), query=word)), [])

    def test_before_lane_l2_no_task_is_a_contacts(self):
        tid = self.contact_task(column=False)
        self.assertFalse(hub.contact_session("vps", ("test-generation", hub.tref(tid), 1)))
        self.assertEqual(len(self.refs(self.search("vps", task=tid, query="invoice"))),
                         self.theirs + self.owner_records)

    def test_a_conversation_window_is_driven_by_its_person(self):
        self.assertTrue(hub.contact_session("vps", ("test-generation", "conversation", str(self.talk))))
        self.assertFalse(hub.contact_session("manager", None))


class Owner(Base):
    def test_the_owner_finds_any_agents_history(self):
        bruno = self.person("Bruno")
        self.said(self.conversation(bruno), "person", "Where is the refund?")
        self.owner_says("Refund Bruno only after the review", agent="studio")
        tid = self.task(owner="studio", title="Refund review")
        code, found = self.owner(agent="vps", query="refund")
        self.assertEqual(code, 200, found)
        self.assertEqual([r["ref"] for r in found["results"]], ["CM-1"])
        self.assertEqual(found["results"][0]["person_name"], "Bruno")
        self.assertEqual(found["index"]["zone"], "Europe/Madrid")
        code, every = self.owner(query="refund")
        self.assertEqual({(r["agent"], r["ref"]) for r in every["results"]},
                         {("vps", "CM-1"), ("studio", "OM-1"), ("studio", f"T-{tid}"), ("manager", f"T-{tid}")})
        self.assertTrue(next(r for r in every["results"] if r["ref"] == "OM-1")["owner_chat"])     # his own chats too
        code, one = self.owner(agent="studio", ref="OM-1")
        self.assertEqual((code, [r["text"] for r in one["records"]]),
                         (200, ["The owner: Refund Bruno only after the review"]))
        code, dated = self.owner(agent="vps", **{"from": "2026-10-27"})
        self.assertEqual((code, dated["results"]), (200, []))
        self.assertEqual(self.owner(agent="vps", query="refund", db="old")[0], 409)
        for bad in ({"agent": "Not An Agent"}, {"kind": "gossip"}, {"limit": "0"}, {"from": "soon"}, {"ref": "X"}):
            code, said = self.owner(**bad)
            self.assertEqual(code, 400, (bad, said))
        code, newest = self.owner(agent="studio")                         # an agent alone: its newest records
        self.assertEqual((code, sorted(r["ref"] for r in newest["results"])), (200, ["OM-1", f"T-{tid}"]))
        self.assertIn("history", self.request("/ui/state")[1]["ui_features"])

    def test_the_owners_mcp_server_has_a_tool_for_it(self):
        tool = next(t for t in owner_mcp.tools() if t["name"] == "search_history")
        self.assertEqual(set(tool["inputSchema"]["properties"]), set(owner_mcp.HISTORY_WORDS))
        asked = []
        with patch.object(owner_mcp, "queries_hub", lambda: False), \
                patch.object(owner_mcp, "answered", lambda route, headers=None, **q: asked.append((route, q)) or
                             type("Answer", (), {"status": 200, "data": {"results": []}})()):
            self.assertEqual(tool["run"]({"agent": "vps", "query": "refund", "from": "2026-10-25"}), {"results": []})
        self.assertEqual(asked, [("/ui/history", {"agent": "vps", "query": "refund", "from": "2026-10-25"})])


class Messages(Base):
    """GET /ui/history?mode=messages: the owner's search card in the Mac app (UI-API.md 1.128)."""

    def messages(self, words, **query):
        code, found = self.owner(mode="messages", query=words, **query)
        self.assertEqual(code, 200, found)
        return found

    def test_every_word_must_match_and_the_last_one_begins_words(self):
        tid = self.task(owner="vps", requester="manager", title="Rotate the staging certificate")
        self.clock += 30
        self.owner_says("Rotate the production certificate first", agent="vps")
        hub.ins("INSERT INTO agent_messages(sender,recipient,text,created,request_id) VALUES('vps','studio',"
                "'The staging certificate expires on Friday',?,'r1')", (self.clock + 60,))
        hub.history_catch_up()
        found = self.messages("staging certif")
        self.assertEqual([r["ref"] for r in found["results"]], ["AM-1", f"T-{tid}"], found)     # the newest first
        self.assertEqual([r["ref"] for r in self.messages("certificate rotate")["results"]], ["OM-1", f"T-{tid}"])
        self.assertEqual(self.messages("staging certificate monday")["results"], [])           # every word
        self.assertEqual(self.messages("stag certificate")["results"], [])        # only the last word is a start
        # one row for each record: the task is in the history of vps and of the manager, the message of vps and studio
        self.assertEqual([(r["ref"], r["agent"]) for r in found["results"]], [("AM-1", "vps"), (f"T-{tid}", "vps")])
        self.assertEqual(found["results"][1]["task"], f"T-{tid}")
        self.assertEqual((found["mode"], found["more"], found["index"]["zone"]), ("messages", False, "Europe/Madrid"))
        self.assertEqual(self.messages(" -- ")["results"], [])                    # no letter and no digit: nothing
        self.assertEqual(len(self.messages("certificate", limit="1")["results"]), 1)
        self.assertTrue(self.messages("certificate", limit="1")["more"])

    def test_a_row_carries_what_opens_its_chat_and_the_records_own_words(self):
        mine = self.owner_says("Please renew the domain before the end of the month", agent="studio")
        request = hub.q1("SELECT request_id FROM ui_requests WHERE rowid=?", (mine,))["request_id"]
        report = hub.ins("INSERT INTO owner_reports(text,about,created,agent) VALUES('The domain renews on the 30th',"
                         "'renewal',?,'studio')", (self.clock + 60,))
        hub.history_catch_up()
        rows = {r["ref"]: r for r in self.messages("domain")["results"]}
        self.assertEqual(set(rows), {f"OM-{mine}", f"OR-{report}"})
        self.assertEqual((rows[f"OM-{mine}"]["message"], rows[f"OM-{mine}"]["owner_chat"]), (request, True))
        self.assertIsNone(rows[f"OR-{report}"]["message"])
        self.assertEqual(rows[f"OM-{mine}"]["snippet"], "Please renew the domain before the end of the month")
        self.assertEqual(rows[f"OR-{report}"]["snippet"], "The domain renews on the 30th")   # no "studio to the owner"

    def test_a_message_of_a_connected_app_says_so_and_its_snippet_drops_the_head(self):
        connection = hub.ins("INSERT INTO capp_connections(client,name,redirect_host,level,resource,created) "
                             "VALUES('c','Claude','claude.ai','act','https://hub-1.tail0000.ts.net/mcp',?)",
                             (self.clock,))
        with hub.LOCK, hub.transaction():
            hub.owner_message_rows(str(uuid.uuid4()), "message", None, "Renew the domain today", f"connected:{connection}",
                                   "studio", None, self.clock, connection={"id": connection, "name": "Claude"})
        mine = hub.q1("SELECT rowid FROM ui_requests ORDER BY rowid DESC LIMIT 1")["rowid"]
        need = hub.ins("INSERT INTO needs(title,why,todo,raised,by) VALUES('Which name','w','t',?,'studio')",
                       (self.clock,))
        with hub.LOCK, hub.transaction():
            hub.owner_message_rows(str(uuid.uuid4()), "answer", hub.read_row("SELECT * FROM needs WHERE id=?", (need,)),
                                   "The domain of the shop", f"connected:{connection}", "studio", None, self.clock,
                                   connection={"id": connection, "name": "Claude"})
        hub.history_catch_up()
        code, one = self.owner(agent="studio", ref=f"OM-{mine}")
        self.assertEqual((code, [r["text"] for r in one["records"]]),
                         (200, ["The owner (through the app Claude): Renew the domain today"]))
        code, answer = self.owner(agent="studio", ref=f"N-{need}")
        self.assertIn("The owner (through the app Claude) answered N-%d (Which name): The domain of the shop" % need,
                      [r["text"] for r in answer["records"]])
        rows = {r["ref"]: r for r in self.messages("domain")["results"]}
        self.assertEqual(rows[f"OM-{mine}"]["snippet"], "Renew the domain today")
        self.assertEqual(rows[f"N-{need}"]["snippet"], "The domain of the shop")
        later = self.owner_says("Renew the domain tomorrow", agent="studio")     # the owner's Mac: no app named
        hub.history_catch_up()
        code, plain = self.owner(agent="studio", ref=f"OM-{later}")
        self.assertEqual([r["text"] for r in plain["records"]], ["The owner: Renew the domain tomorrow"])

    def test_no_tool_record_lesson_standing_item_or_conversation(self):
        tid = self.task(title="Session")
        self.records(tid, [{"seq": 1, "type": "agent_message", "text": "The parrot backup ran"}])
        hub.ins("INSERT INTO memories(agent,about,text,prevents,created,request_id) VALUES('vps','backups',"
                "'The parrot bucket rotates keys','a failed backup',?,'m1')", (self.clock,))
        hub.ins("INSERT INTO standing(agent,scope,kind,words,author_kind,author,created) VALUES('vps','agent',"
                "'instruction','Feed the parrot daily','owner','owner',?)", (self.clock,))
        self.said(self.conversation(self.person("Bruno")), "person", "My parrot is lost")
        hub.history_catch_up()
        self.assertGreaterEqual(hub.q1("SELECT COUNT(*) n FROM history")["n"], 4)
        self.assertEqual(self.messages("parrot")["results"], [])
        self.assertTrue(self.owner(query="parrot")[1]["results"])             # the route's own search finds them

    def test_no_index_work_comes_before_the_answer(self):
        self.task(title="Renew the TLS certificate")
        calls = []
        with patch.object(hub, "history_catch_up", lambda budget=None: calls.append(budget) or True):
            self.assertEqual(self.messages("certificate")["results"], [])     # not in the index yet
            self.assertEqual(calls, [])
            self.owner(query="certificate")                                  # the route's own search does it
            self.assertEqual(calls, [hub.HISTORY_SEARCH_STEP])
        hub.history_catch_up()                                                # the tick's pass
        self.assertEqual(len(self.messages("certificate")["results"]), 1)

    def test_a_registered_login_is_masked(self):
        salt = "c0ffee"
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES('crm',?,?,?,'')",
                (salt, hashlib.sha256((salt + SECRET).encode()).hexdigest(), len(SECRET)))
        self.owner_says(f"The crm password is {SECRET} now")
        hub.history_catch_up()
        found = self.messages("crm password")
        self.assertEqual(len(found["results"]), 1)
        self.assertIn(hub.MASK, found["results"][0]["snippet"])
        self.assertNotIn(SECRET, json.dumps(found))

    def test_refusals_and_the_feature(self):
        for bad in ({"mode": "everything"}, {"mode": "messages", "agent": "vps"}, {"mode": "messages", "kind": "task"},
                    {"mode": "messages", "ref": "T-1"}, {"mode": "messages", "limit": "101"}):
            code, said = self.owner(**bad)
            self.assertEqual(code, 400, (bad, said))
        self.assertEqual(self.owner(mode="messages", query="x", db="old")[0], 409)
        self.assertIn("history_messages", self.request("/ui/state")[1]["ui_features"])


class LongTask(Base):
    def test_a_long_task_keeps_more_than_5000_tool_records(self):
        tid = self.task(title="A very long migration")
        hub.ins("INSERT INTO attempts(task,attempt,created) VALUES(?,1,?)", (tid, self.clock))
        seq = 0
        for batch in range(52):
            events = []
            for _ in range(100):
                seq += 1
                events.append({"seq": seq, "type": "agent_message", "text": f"Moved table {seq} of the migration"})
            code, body = self.records(tid, events)
            self.assertEqual((code, body["stored"]), (200, 100), body)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM thread_events WHERE task=?", (tid,))["n"], 5200)
        self.assertEqual(hub.q("SELECT * FROM thread_events WHERE type='truncated'"), [])
        self.assertFalse(hasattr(hub, "EVENT_CAP"))
        self.assertEqual(hub.turn_state(tid, 1)["seq"], 5200)
        hub.history_catch_up(60)
        found = self.search("vps", query='"table 5199"')
        self.assertEqual(self.refs(found), ["TR-5199"], found)


class Indexing(Base):
    def test_the_backfill_takes_in_every_old_record_once(self):
        tid = self.task()
        n = hub.HISTORY_CHUNK * 2 + 7
        with hub.LOCK:              # every commit holds the lock (hub.held)
            hub.DB.executemany("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) "
                               "VALUES(?,1,?,?,?,'agent_message',?,?)",
                               [(tid, SESSION, i, self.clock, json.dumps({"text": f"step {i} of the backfill"}),
                                 self.clock) for i in range(1, n + 1)])
            hub.commit()
        self.assertEqual(hub.history_behind(), n + 1)                       # the task, and every record
        steps = 0
        while not hub.history_catch_up(0):                                  # one record a pass: the shortest hold
            steps += 1
        self.assertGreaterEqual(steps, 2)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history WHERE kind='tool'")["n"], n)
        self.assertTrue(hub.history_catch_up())                             # nothing twice
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history")["n"], n + 2)      # and the task, for both agents
        self.assertEqual((hub.history_behind(), hub.kv_get("history:tool")), (0, str(n)))
        self.assertEqual(self.refs(self.search("vps", query='"step 801"')), ["TR-801"])
        self.assertEqual(hub.q("SELECT * FROM log WHERE what LIKE 'history:%'"), [])

    def test_a_step_takes_no_row_past_its_budget_and_goes_on_from_the_next(self):
        """A step holds the hub's lock, and one row can be slow to mask (a long run of characters, many registered
        logins): a step of 400 such rows held it for seconds. Now a pass takes no row past its budget except its
        first, so that it moves, and the next pass goes on from the row after the last one taken: for a stream of rows,
        and for a stream of a moment whose rows share one time."""
        tid = self.task()
        notes = [hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,'vps',?,?)", (tid, self.clock, f"note {i}"))
                 for i in range(5)]
        questions = [hub.ins("INSERT INTO questions(task,asker,requester,text,asked,answer,answered) VALUES(?,'vps',"
                             "'manager',?,?,?,?)", (tid, f"question {i}", self.clock, f"answer {i}", self.clock))
                     for i in range(5)]
        mask = hub.mask_secrets

        def slow(text):
            time.sleep(0.02)
            return mask(text)

        def rows():
            return hub.q1("SELECT COUNT(DISTINCT src || ':' || src_id) n FROM history")["n"]

        taken, done = [], False
        with patch.object(hub, "mask_secrets", slow), \
                patch.object(hub, "HISTORY_STREAMS", [hub.HISTORY_BY_NAME["progress"], hub.HISTORY_BY_NAME["answer"]]):
            while not done and len(taken) < 40:
                before = rows()
                done = hub.history_catch_up(0.03)
                taken.append(rows() - before)
        self.assertTrue(done, taken)
        self.assertTrue(all(1 <= n <= 2 for n in taken), taken)          # 20 ms a note and 40 ms an answer
        self.assertEqual(sum(taken), 10)
        self.assertEqual(hub.q("SELECT src, src_id, agent FROM history GROUP BY src, src_id, agent "
                               "HAVING COUNT(*) > 1"), [])                # nothing twice, nothing left out
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history WHERE src='answer'")["n"], 10)   # both agents' each
        self.assertEqual((hub.kv_get("history:progress"), hub.kv_get("history:answer")),
                         (str(notes[-1]), f"{float(self.clock)!r}:{questions[-1]}"))

    def counted_steps(self):
        """How many rows each step of the index takes from now on (hub.history_step), in their order."""
        step, took = hub.history_step, []

        def counted(*args):
            more, n = step(*args)
            took.append(n)
            return more, n
        watched = patch.object(hub, "history_step", counted)
        watched.start()
        self.addCleanup(watched.stop)
        return took

    def test_one_hold_takes_a_part_of_the_budget_and_the_same_pass_goes_on_in_the_next(self):
        """A step could hold the hub's lock for the whole budget of its pass: 50 ms in a pass of the tick, as long as
        test_db_concurrency.Pass allows a hold, and up to 250 ms in a search. Now a step takes no row past HISTORY_HOLD
        (20 ms) of its hold but its first, and the same pass goes on in the next hold, from the row after the last one
        taken: for a stream of rows, and for a stream of a moment whose rows share one time. A hold whose time is over
        before its first row comes (a slow read, a pause of the host) takes that row all the same, so each one moves."""
        tid = self.task()
        notes = [hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,'vps',?,?)", (tid, self.clock, f"note {i}"))
                 for i in range(7)]
        questions = [hub.ins("INSERT INTO questions(task,asker,requester,text,asked,answer,answered) VALUES(?,'vps',"
                             "'manager',?,?,?,?)", (tid, f"question {i}", self.clock, f"answer {i}", self.clock))
                     for i in range(7)]
        mask, took = hub.mask_secrets, self.counted_steps()

        def slow(text):
            time.sleep(0.01)
            return mask(text)

        with patch.object(hub, "mask_secrets", slow), \
                patch.object(hub, "HISTORY_STREAMS", [hub.HISTORY_BY_NAME["progress"], hub.HISTORY_BY_NAME["answer"]]):
            self.assertTrue(hub.history_catch_up(60))                    # one pass, with time enough for every row
        self.assertEqual(sum(took), 14, took)
        self.assertLessEqual(max(took), 2, took)                         # 10 ms a note and 20 ms an answer
        self.assertEqual(hub.q("SELECT src, src_id, agent FROM history GROUP BY src, src_id, agent "
                               "HAVING COUNT(*) > 1"), [])               # nothing twice, nothing left out
        self.assertEqual({r["src"]: r["n"] for r in hub.q("SELECT src, COUNT(*) n FROM history GROUP BY src")},
                         {"progress": 7, "answer": 14})                  # an answer is in both agents' history
        self.assertEqual((hub.kv_get("history:progress"), hub.kv_get("history:answer")),
                         (str(notes[-1]), f"{float(self.clock)!r}:{questions[-1]}"))
        del took[:]
        for i in range(3):
            hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,'vps',?,?)", (tid, self.clock, f"later note {i}"))
        with patch.object(hub, "HISTORY_HOLD", 0), \
                patch.object(hub, "HISTORY_STREAMS", [hub.HISTORY_BY_NAME["progress"]]):
            self.assertTrue(hub.history_catch_up(60))
        self.assertEqual(took, [1, 1, 1])

    def test_a_write_that_waits_comes_between_two_holds_of_one_pass(self):
        """A thread that lets go of LOCK can take it again before a thread that waits for it wakes, and so on at each
        hold. So after each hold the pass gives way (TeamLock.give_way): a write that comes during one hold of a long
        catch-up is in the records before the next one, and does not wait for all of them. Here the first note is not
        done before the write waits for LOCK, and the pass gives way for longer than TICK_GIVE_WAY (5 ms) where the
        write needs it, so that a busy host changes nothing."""
        tid, mask, begun, seen, took = self.task(), hub.mask_secrets, threading.Event(), [], self.counted_steps()
        for i in range(8):
            hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,'vps',?,?)", (tid, self.clock, f"note {i}"))
        way, ways = hub.TeamLock.give_way, []

        def slow(text):
            if not begun.is_set():
                begun.set()
                until = time.monotonic() + 30
                while writer.ident not in hub.LOCK.held_by()[1] and time.monotonic() < until:
                    time.sleep(0.001)
            time.sleep(0.01)
            return mask(text)

        def write():
            begun.wait(30)
            with hub.LOCK:
                seen.append(hub.q1("SELECT COUNT(*) n FROM history")["n"])

        def gives(lock, most):
            ways.append(lock._is_owned())
            return way(lock, most)
        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        with patch.object(hub, "mask_secrets", slow), patch.object(hub, "TICK_GIVE_WAY", 30), \
                patch.object(hub.TeamLock, "give_way", gives), \
                patch.object(hub, "HISTORY_STREAMS", [hub.HISTORY_BY_NAME["progress"]]):
            self.assertTrue(hub.history_catch_up(60))
        writer.join(30)
        self.assertEqual(sum(took), 8, took)
        self.assertLessEqual(max(took), 2, took)
        self.assertEqual(seen, took[:1])                # the write came right after the hold that it met
        self.assertEqual(ways, [False] * len(took))     # the pass gave way once after each hold, and never inside one

    def test_a_stream_whose_filter_keeps_few_rows_reads_short_spans(self):
        """The fleet calls of an agent are mostly reads that the history leaves out: a step looks through at most
        HISTORY_SPAN ids, so the lock is never held for a scan of the whole table. The pass gives way after a step that
        kept nothing too."""
        hub.DB.executemany("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail) VALUES(?,'vps',1,1,"
                           "'list_my_tasks','{}',1,'')", [(self.clock,)] * (hub.HISTORY_SPAN + 5))
        hub.ins("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail) VALUES(?,'vps',1,1,'gmail_send',?,1,"
                "'Sent.')", (self.clock, json.dumps({"subject": "The quarterly span report"})))
        passes = 0
        with patch.object(hub, "HISTORY_STREAMS", [hub.HISTORY_BY_NAME["call"]]):
            while not hub.history_catch_up(0):
                passes += 1
        self.assertEqual((passes, hub.kv_get("history:call")), (1, str(hub.HISTORY_SPAN + 6)))
        self.assertEqual(self.refs(self.search("vps", query="quarterly")), [f"CR-{hub.HISTORY_SPAN + 6}"])
        hub.history_catch_up()
        for name in ["list_my_tasks"] * 7 + ["gmail_send"]:
            hub.ins("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail) VALUES(?,'vps',1,1,?,'{}',1,'')",
                    (self.clock, name))
        took, ways = self.counted_steps(), []
        with patch.object(hub, "HISTORY_STREAMS", [hub.HISTORY_BY_NAME["call"]]), \
                patch.object(hub, "HISTORY_SPAN", 3), \
                patch.object(hub.TeamLock, "give_way", lambda lock, most: ways.append(most)):
            self.assertTrue(hub.history_catch_up(60))
        self.assertEqual((took, ways), ([0, 0, 1], [hub.TICK_GIVE_WAY] * 3))

    def test_a_record_written_while_no_index_ran_is_taken_in(self):
        """A release that does not index (the one before this, after a rollback) leaves rows past the cursors."""
        hub.history_catch_up()
        tid = self.task(title="Written while the older release ran")
        hub.ins("INSERT INTO notes(task,agent,ts,text) VALUES(?,'vps',?,'noted under the older release')",
                (tid, self.clock))
        self.assertEqual(self.refs(self.search("vps", query="older release")), [f"T-{tid}", f"T-{tid}"])

    def test_the_records_of_a_moment_are_indexed_when_they_happen(self):
        tid = self.task(owner="vps", requester="manager")
        qid = hub.ins("INSERT INTO questions(task,asker,requester,text,asked) VALUES(?,'vps','manager','Which "
                      "bucket?',?)", (tid, self.clock))
        rid = hub.ins("INSERT INTO reports(from_agent,from_task,to_agent,kind,text,severity,delivered,created,"
                      "request_id) VALUES('vps',?,'manager','risk','The backups stop in May','note','note',?,'u1')",
                      (tid, self.clock))
        mid = hub.ins("INSERT INTO memories(agent,about,text,prevents,created,request_id) VALUES('vps','backups',"
                      "'The bucket rotates keys monthly','a failed backup',?,'m1')", (self.clock,))
        hub.history_catch_up()
        self.clock += 60
        hub.q("UPDATE questions SET answer='The eu bucket', answered=? WHERE id=?", (self.clock, qid))
        hub.q("UPDATE reports SET decided=?, decided_by='manager', decision='task', became_task=? WHERE id=?",
              (self.clock, tid, rid))
        hub.q("UPDATE memories SET dropped=?, dropped_by='vps', drop_reason='the rotation is yearly' WHERE id=?",
              (self.clock, mid))
        hub.q("UPDATE tasks SET state='canceled', outcome='canceled', what='Not needed any more', delivered=? "
              "WHERE id=?", (self.clock, tid))
        for words, ref, kind in (('"eu bucket"', f"Q-{qid}", "question"), ('"decided by manager"', f"UP-{rid}", "report"),
                                 ("yearly", f"M-{mid}", "memory"), ('"not needed"', f"T-{tid}", "result")):
            for who in (("vps", "manager") if kind != "memory" else ("vps",)):
                found = self.search(who, query=words, kind=kind)
                self.assertEqual(self.refs(found), [ref], (who, found))
        self.assertIn("The bucket rotates keys monthly", self.read("vps", f"M-{mid}"))
        self.assertIn("forgotten by vps: the rotation is yearly", self.read("vps", f"M-{mid}"))

    def test_the_tick_indexes_quietly(self):
        self.task(title="Index me on the tick")
        before = hub.change_token()
        hub.history_sweep(self.clock)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history")["n"], 2)
        self.assertEqual(hub.change_token(), before)                    # no change for the apps, not even activity
        self.task(title="And me")
        self.tick()
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history")["n"], 4)

    def test_the_indexer_thread_ends_when_it_has_caught_up(self):
        with hub.LOCK:              # every commit holds the lock (hub.held)
            for i in range(hub.HISTORY_CHUNK + 3):
                hub.DB.execute("INSERT INTO notes(task,agent,ts,text) VALUES(1,'vps',?,?)", (self.clock, f"note {i}"))
            hub.commit()
        thread = threading.Thread(target=hub.history_indexer, daemon=True)
        thread.start()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(hub.history_behind(), 0)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history WHERE kind='note'")["n"], hub.HISTORY_CHUNK + 3)

    def test_one_record_it_cannot_read_does_not_hold_back_the_rest(self):
        tid = self.task()
        hub.ins("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,?,1,?,"
                "'agent_message','not json',?)", (tid, SESSION, self.clock, self.clock))
        self.records(tid, [{"seq": 2, "type": "agent_message", "text": "the next record is fine"}])
        self.assertEqual(self.refs(self.search("vps", query="next record")), ["TR-2"])
        self.assertEqual(len(hub.q("SELECT * FROM log WHERE what LIKE 'history: tool 1 was not indexed%'")), 1)


class ToolRecords(Base):
    def test_what_a_session_did_is_indexed_and_what_was_typed_into_it_is_not(self):
        tid = self.task()
        call = lambda seq, cid, title, kind, server=None, **more: dict(
            {"seq": seq, "type": "tool_call", "tool_call_id": cid, "title": title, "kind": kind,
             "status": "in_progress", "server": server}, **more)
        done = lambda seq, cid, output: {"seq": seq, "type": "tool_call_update", "tool_call_id": cid,
                                         "status": "completed", "output": output}
        self.records(tid, [
            {"seq": 1, "type": "user_message", "text": "The owner says the alpaca plan is secret"},
            {"seq": 2, "type": "agent_thought", "text": "thinking about the alpaca plan"},
            call(3, "c1", "Bash: ./migrate.sh --apply", "execute"), done(4, "c1", "applied 12 migrations to zebra"),
            call(5, "c2", "Read config.yaml", "read", locations=[{"path": "/srv/app/config.yaml"}]),
            done(6, "c2", "secret_flamingo: yes"),
            call(7, "c3", "fleet: read_messages", "read", "fleet"), done(8, "c3", "[owner] the alpaca words"),
            call(9, "c4", "fleet: report_progress", "other", "fleet"), done(10, "c4", "Noted the koala."),
            call(11, "c5", "Edit hub.py", "edit", changes=[{"path": "/srv/app/hub.py", "action": "modify"}]),
            {"seq": 12, "type": "agent_message", "text": "Migrations applied; the gnu table is next"},
            {"seq": 13, "type": "error", "code": "api_error", "message": "the quokka API refused"},
            call(14, "c6", "acme-crm: list_tickets", "other", "acme-crm"), done(15, "c6", "ticket 7 from the wombat"),
            # a step of the session's plan, which the owner's app shows and no agent reads: a session whose Shell box
            # is off keeps a plan too, in its own words (fleet.CLOSED_PLAN_TOOLS)
            {"seq": 16, "type": "plan", "entries": [{"content": "Ask the okapi about its invoice",
                                                     "status": "in_progress"}]}])
        for words, ref in (("zebra", "TR-4"), ("migrate", "TR-3"), ("config.yaml", "TR-5"), ("hub.py", "TR-11"),
                           ("gnu", "TR-12"), ("quokka", "TR-13"), ("wombat", "TR-15")):
            self.assertIn(ref, self.refs(self.search("vps", query=words)), words)
        for words in ("alpaca", "flamingo", "koala", "okapi"):
            self.assertIn("Nothing", self.search("vps", query=words), words)
        self.assertIn("Bash: ./migrate.sh --apply → applied 12 migrations to zebra", self.read("vps", "TR-4"))
        self.assertIn("is not in your history", self.read("vps", "TR-1"))      # what was typed into the session
        self.assertIn("is not in your history", self.read("vps", "TR-8"))      # a fleet tool's answer
        self.assertIn("is not in your history", self.read("vps", "TR-16"))     # a step of its plan
        # the record itself is kept, for the owner's app
        self.assertIn("okapi", hub.q1("SELECT data FROM thread_events WHERE type='plan'")["data"])
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history WHERE kind='tool' AND text IS NOT NULL")["n"], 0)

    def test_an_update_far_from_its_call_finds_it(self):
        tid = self.task()
        self.records(tid, [{"seq": 1, "type": "tool_call", "tool_call_id": "bg", "title": "Bash: npm run build",
                            "kind": "execute", "status": "in_progress"}])
        hub.history_catch_up()
        hub.HISTORY_CALL_CACHE.clear()                                          # a hub that restarted since
        self.records(tid, [{"seq": 2, "type": "tool_call_update", "tool_call_id": "bg", "status": "completed",
                            "output": "built in 41 seconds"}])
        self.assertIn("Bash: npm run build → built in 41 seconds", self.search("vps", query="41 seconds"))

    def test_a_fleet_call_that_acted_outside_is_a_tool_record(self):
        tid = self.task()
        args = {"task_id": f"T-{tid}", "request_id": "r1", "to": ["angela@example.com"], "subject": "The refund",
                "body": "The refund of order 88 is approved"}
        hub.ins("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail) VALUES(?,'vps',?,1,'gmail_send',?,1,"
                "'Sent.')", (self.clock, tid, json.dumps(args)))
        hub.ins("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail) VALUES(?,'vps',?,1,'list_my_tasks',"
                "'{}',1,'order 88')", (self.clock, tid))
        hub.ins("INSERT INTO calls(ts,agent,task,attempt,name,args,ok,detail) VALUES(?,'vps',?,1,'gmail_send',?,0,"
                "'Refused')", (self.clock, tid, json.dumps(dict(args, subject="order 88 again"))))
        found = self.search("vps", query='"order 88"')
        self.assertEqual(self.refs(found), ["CR-1"], found)
        self.assertIn("angela@example.com", self.read("vps", "CR-1"))
        self.assertIn("is not in your history", self.read("studio", "CR-1"))


class Keeping(Base):
    def test_a_rename_keeps_the_history_and_its_index(self):
        self.task(title="Tune the database")
        hub.history_catch_up()
        key = hub.history_key("vps")
        with hub.LOCK, hub.transaction():
            hub.rename_rows("vps", "leo", self.clock)
        hub.TEAM["agents"]["leo"] = hub.TEAM["agents"].pop("vps")
        self.assertEqual(hub.history_key("leo"), key)
        self.assertEqual(self.refs(self.search("leo", query="database")), ["T-1"])
        self.assertIn("task with leo", self.search("manager", query="database"))   # the other party follows too

    def test_a_removed_person_leaves_the_history_and_its_index(self):
        gone, stays = self.person("Gonzalo"), self.person("Stella")
        self.said(self.conversation(gone), "person", "My parrot order is late")
        self.said(self.conversation(stays), "person", "My parrot order arrived")
        hub.history_catch_up()
        with hub.LOCK:
            hub.person_remove(gone, self.clock)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history WHERE person=?", (f"P-{gone}",))["n"], 0)
        self.assertEqual(self.refs(self.search("vps", query="parrot")), ["CM-2"])
        self.assertEqual(hub.q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'late'"), [])

    def test_a_removal_leaves_no_deleted_id_behind_a_cursor(self):
        """SQLite gives a deleted newest id to the next row of its table, unless the writer takes ids above a floor
        (unused_id: the conversations, their messages and the needs have one since lane L2). A person's removal deletes
        their messages and their open Needs-you items. The message here is inserted as SQLite does it, as a release
        from before the floor writes it: it takes an id that its stream had read, and the removal moved the stream
        back, in the same write, so the history takes it in. The need is raised through the hub, which gives it a new
        id: the owner's N-<id> never names a removed item."""
        stays = self.conversation(self.person("Stella"))
        self.said(stays, "person", "My parrot order arrived")
        gone = self.person("Gonzalo")
        talk = self.conversation(gone)
        said = self.said(talk, "person", "My parrot order is late")
        need = hub.ins("INSERT INTO needs(title,why,raised,by,conversation) VALUES('A refund?','Gonzalo asks',?,"
                       "'vps',?)", (self.clock, talk))
        hub.history_catch_up()
        with hub.LOCK:
            hub.person_remove(gone, self.clock)
        self.assertEqual(self.said(stays, "person", "And the kayak came too"), said)       # the deleted id, again
        raised = hub.call_tool(hub.manager_name(), "raise_needs_you", {
            "title": "Renew the domain", "why": "It ends on Friday", "what_to_do": "Renew it at the registrar", "reason": "money"})
        self.assertFalse(raised[1], raised[0])
        new = hub.q1("SELECT MAX(id) n FROM needs")["n"]
        self.assertGreater(new, need)
        self.assertEqual(self.refs(self.search("vps", query="kayak")), [f"CM-{said}"])
        self.assertEqual(self.refs(self.search(hub.manager_name(), query="domain")), [f"N-{new}"])

    def gone_tool_record(self, word):
        """A tool record of vps that is the history's newest row, and then leaves it: its session record goes, which
        nothing tells the history, and a search that finds the row takes it out. Its words stay in the index, because
        the row holds none to take them out with. Gives the row's id."""
        self.session("vps")                         # the task that vps's calls come from, in the history before it
        tid = self.task(title="An export")
        self.records(tid, [{"seq": 1, "type": "agent_message", "text": f"The {word} export went out at noon"},
                           {"seq": 2, "type": "agent_thought", "text": "thinking"}])      # no history row: a thought
        hub.history_catch_up()
        row = hub.q1("SELECT id FROM history WHERE kind='tool' ORDER BY id DESC LIMIT 1")["id"]
        self.assertEqual(row, hub.q1("SELECT MAX(id) n FROM history")["n"])
        # the record goes and the thought stays, so that SQLite gives no session record its id again
        hub.q("DELETE FROM thread_events WHERE task=? AND type='agent_message'", (tid,))
        self.assertIn("Nothing", self.search("vps", query=word))
        self.assertIsNone(hub.q1("SELECT id FROM history WHERE id=?", (row,)))
        return row

    def reply(self, word):
        """A message from vps to studio, in the history of both, the sender's row first."""
        sent = hub.ins("INSERT INTO agent_messages(sender,recipient,text,created,request_id) VALUES('vps','studio',?,?,"
                       "?)", (f"The {word} report is ready", self.clock, word))
        hub.history_catch_up()
        return sent

    def test_an_id_that_left_the_history_is_never_given_again(self):
        """15 November 2026, the owner's hub: GET /ui/history answered 500 to each ranked search that held "that" or
        "i". A row that leaves the history keeps its words in the contentless index when the row holds none (a tool
        record), and SQLite gave its id to the next row: the index then held the old words at the new row's id, a
        search found the new row by them, and when the new row left the index with its own words, the old ones stayed
        with no size. The index's ranking reads the size of each match: "database disk image is malformed". So no id
        of the history comes back, the ranking reads only what joins a row, and the start takes the old words out."""
        tool = self.gone_tool_record("walrus")
        sent = self.reply("otter")
        hub.q("UPDATE agent_messages SET text='The otter report is late' WHERE id=?", (sent,))
        self.assertEqual(self.refs(self.search("vps", query="otter")), [f"AM-{sent}"])   # read as it reads now
        code, found = self.owner(query="walrus otter noon")
        self.assertEqual(code, 200, found)                                # until 15 November 2026: a hub error
        self.assertEqual([r["ref"] for r in found["results"]], [f"AM-{sent}"] * 2, found)
        self.assertTrue(all("late" in r["snippet"] for r in found["results"]), found)
        self.assertGreater(min(r["id"] for r in hub.q("SELECT id FROM history WHERE ref=?", (f"AM-{sent}",))), tool)
        self.assertIn("Nothing", self.search("vps", query="walrus noon"))   # no row is found by the old words
        self.assertIn(tool, index_words())          # which stay at an id that no row has and none takes
        hub.settle_history_index()
        self.assertEqual(index_words(), row_words())

    def test_the_start_puts_right_an_index_that_an_older_release_left(self):
        """What the owner's hub held on 15 November 2026, made with the ids that SQLite gave until then: a row whose id
        holds an older record's words beside its own, which a search finds the row by, and an id with words and no
        size and no row, at which each ranked search failed. The start takes out each word that is not its row's,
        indexes the row again as it reads now, and puts the floor of the ids above them; then it does nothing."""
        given = hub.unused_id
        sqlite_ids = lambda table: ((hub.DB.execute(f"SELECT MAX(id) FROM {table}").fetchone()[0] or 0) + 1
                                    if table == "history" else given(table))
        with patch.object(hub, "unused_id", sqlite_ids):
            walrus = self.gone_tool_record("walrus")
            otter = self.reply("otter")                                   # its row takes the walrus's id
            beaver = self.gone_tool_record("beaver")
            heron = self.reply("heron")                                   # and this one the beaver's
            hub.q("UPDATE agent_messages SET text='The heron report is late' WHERE id=?", (heron,))
            self.assertEqual(self.refs(self.search("vps", query="heron")), [f"AM-{heron}"])
        self.assertEqual(hub.q1("SELECT ref FROM history WHERE id=?", (walrus,))["ref"], f"AM-{otter}")
        self.assertIsNone(hub.q1("SELECT id FROM history WHERE id=?", (beaver,)))
        self.assertEqual(self.refs(self.search("vps", query="walrus")), [f"AM-{otter}"])     # by a word not its own
        with self.assertRaisesRegex(sqlite3.DatabaseError, "malformed"):
            hub.q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'beaver' ORDER BY rank")
        held, rows = index_words(), row_words()
        self.assertEqual(sorted(i for i in set(held) | set(rows) if held.get(i) != rows.get(i)), [walrus, beaver])
        hub.settle_history_index()
        self.assertEqual(index_words(), row_words())
        self.assertEqual(hub.q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'beaver' ORDER BY rank"), [])
        self.assertIn("Nothing", self.search("vps", query="walrus"))
        self.assertEqual(self.refs(self.search("vps", query="otter")), [f"AM-{otter}"])      # in the index again
        self.assertGreater(hub.unused_id("history"), max(walrus, beaver, hub.q1("SELECT MAX(id) n FROM history")["n"]))
        self.assertTrue(hub.kv_get(hub.HISTORY_MENDED))
        self.assertIn("2 id(s)", hub.q1("SELECT what FROM log WHERE what LIKE 'the history''s index%'")["what"])
        with hub.LOCK, hub.transaction():           # words that no row holds, after that start
            hub.DB.execute("INSERT INTO history_fts(rowid,text,agent) VALUES(?,'a kayak','a9')", (walrus,))
        hub.settle_history_index()                  # once is enough: no id comes back now
        self.assertIn(("text", "kayak"), index_words()[walrus])
        self.assertNotIn("history_held", [r["name"] for r in hub.q("SELECT name FROM sqlite_temp_master")])
        start = inspect.getsource(hub.main)         # the start runs it after the schema, before the hub answers
        self.assertLess(start.index("build_schema()"), start.index("settle_history_index()"))
        self.assertLess(start.index("settle_history_index()"), start.index("hub_server("))
        self.assertLess(start.index("settle_history_index()"), start.index("target=history_indexer"))

    def test_a_damaged_index_still_answers_and_diagnostics_counts_it(self):
        """An index that answers "database disk image is malformed" to a read: the search answers all the same, the
        newest first and then from the words read linearly, never with a hub error, and diagnostics counts each."""
        tid = self.task(title="Renew the TLS certificate")
        hub.history_catch_up()
        faults, read = [], hub.read_rows

        def damaged(sql, args=()):
            if "history_fts MATCH" in sql:
                raise sqlite3.DatabaseError("database disk image is malformed")
            return read(sql, args)
        with patch.object(hub, "read_rows", damaged), patch.object(hub, "print_fault", lambda: faults.append(1)):
            code, found = self.owner(query="certificate")
            self.assertEqual((code, [r["ref"] for r in found.get("results", [])]), (200, [f"T-{tid}"] * 2), found)
            code, cards = self.owner(mode="messages", query="certificate")
            self.assertEqual((code, [r["ref"] for r in cards.get("results", [])]), (200, [f"T-{tid}"]), cards)
        self.assertEqual(len(faults), 3)            # the ranked read, the newest first, and the search card's read

    def test_an_edited_message_is_indexed_as_it_reads_now(self):
        """The owner edits a message that nothing has read (edit_in_place), through his own route."""
        sent = self.command(recipient="studio", text="Ship the koala build tonight")
        self.assertEqual(self.request("/ui/messages", sent)[0], 200)
        hub.history_catch_up()
        self.assertEqual(self.refs(self.search("studio", query="koala")), ["OM-1"])
        edit = self.command(recipient="studio", text="Ship the panda build tonight",
                            replaces_request_id=sent["request_id"])
        code, done = self.request("/ui/messages", edit)
        self.assertEqual((code, done.get("edited")), (200, True), done)
        self.assertIn("Nothing", self.search("studio", query="koala"))
        self.assertEqual(self.refs(self.search("studio", query="panda")), ["OM-1"])
        self.assertEqual(hub.q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'koala'"), [])

    def test_a_removal_takes_the_history_with_it_in_the_same_write_or_not_at_all(self):
        """The coordinator's condition: the index is contentless and gives words back from the record, so a record
        that is removed leaves the index in the write that removes it. That write fails whole, or it is whole."""
        gone = self.person("Gonzalo")
        self.said(self.conversation(gone), "person", "My parrot order is late")
        hub.history_catch_up()
        forget = hub.history_forget_person

        def then_fail(*args, **kwargs):
            forget(*args, **kwargs)
            raise RuntimeError("the write stops here")
        with patch.object(hub, "history_forget_person", then_fail), hub.LOCK, self.assertRaises(RuntimeError):
            hub.person_remove(gone, self.clock)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM conversation_messages")["n"], 1)      # nothing removed
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history WHERE person=?", (f"P-{gone}",))["n"], 1)
        self.assertEqual(len(hub.q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'parrot'")), 1)
        with hub.LOCK:
            hub.person_remove(gone, self.clock)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history WHERE person=?", (f"P-{gone}",))["n"], 0)
        self.assertEqual(hub.q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'parrot'"), [])

    def test_no_answer_gives_a_record_that_is_gone_or_different(self):
        """A lane that removes or changes a record and does not tell the history: a search and a read hold each row
        they find against its record as it reads now, so the old words are never answered."""
        words = ["alpha", "bravo", "charlie", "delta", "echo"]
        ids = [hub.ins("INSERT INTO agent_messages(sender,recipient,text,created,request_id) VALUES('vps','studio',"
                       "?,?,?)", (f"{w} message {i}", self.clock, f"r{i}")) for i, w in enumerate(words)]
        hub.history_catch_up()
        hub.q("DELETE FROM agent_messages WHERE id=?", (ids[0],))                    # alpha is gone
        hub.q("UPDATE agent_messages SET text='zulu message 1' WHERE id=?", (ids[1],))   # bravo is zulu now
        for who in ("vps", "studio"):
            for word in words + ["zulu", "message"]:
                found = self.search(who, query=word)
                for ref in self.refs(found):
                    row = hub.q1("SELECT text FROM agent_messages WHERE id=?", (int(ref[3:]),))
                    self.assertIsNotNone(row, (who, word, found))                    # never a record that is gone
                    self.assertIn(word, row["text"], (who, word, found))             # never one as it was
                    self.assertIn(row["text"], self.read(who, ref))
            self.assertEqual(self.refs(self.search(who, query="alpha bravo")), [])
            self.assertEqual(self.refs(self.search(who, query="zulu")), [f"AM-{ids[1]}"])
            self.assertIn("is not in your history", self.read(who, f"AM-{ids[0]}"))
        self.assertEqual(hub.q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'alpha OR bravo'"), [])
        # a standing item whose words its holder changed (lane L3's set_target), read by its ref
        text, error = self.tool("vps", "set_target", measure="tickets answered within a day, in percent", number=90,
                                how="the CRM's ticket times", scope="agent")
        self.assertFalse(error, text)
        item = hub.q1("SELECT id FROM standing ORDER BY id DESC LIMIT 1")["id"]
        hub.history_catch_up()
        hub.q("UPDATE standing SET words='answer within two hours', measure='tickets answered within two hours' "
              "WHERE id=?", (item,))
        read = self.read("vps", hub.iref(item))
        self.assertIn("answer within two hours", read)
        self.assertNotIn("within a day", read)

    def test_a_person_removed_while_an_older_release_ran_leaves_at_the_start(self):
        gone = self.person("Gonzalo")
        self.said(self.conversation(gone), "person", "My parrot order is late")
        hub.history_catch_up()
        for table in ("conversation_messages", "conversations", "people"):        # as an older person_remove does
            hub.q(f"DELETE FROM {table}")
        hub.history_orphans()
        self.assertEqual(hub.q("SELECT * FROM history WHERE kind='conversation'"), [])
        self.assertEqual(hub.q("SELECT rowid FROM history_fts WHERE history_fts MATCH 'parrot'"), [])

    def test_a_registered_login_never_reaches_the_index(self):
        salt = "c0ffee"
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES('crm',?,?,?,'')",
                (salt, hashlib.sha256((salt + SECRET).encode()).hexdigest(), len(SECRET)))
        self.said(self.conversation(self.person("Mallory")), "person", f"Here is the password {SECRET} for the crm")
        found = self.search("vps", query="password crm")
        self.assertIn(hub.MASK, found)
        self.assertNotIn(SECRET, found + self.read("vps", "CM-1"))
        self.assertNotIn(SECRET, json.dumps([dict(r) for r in hub.q("SELECT * FROM history")]))
        blocks = b"".join(r["block"] for r in hub.q("SELECT block FROM history_fts_data"))
        self.assertIn(b"crm", blocks)                                   # the index holds the record's words
        self.assertNotIn(b"q2zr9", blocks)                              # and not the login's
        self.assertIn("Nothing", self.search("vps", query="pw q2zr9"))

    def test_a_long_record_is_read_for_logins_only_where_the_index_keeps_it(self):
        """A record is masked in the part that the index keeps, and in the run of characters that the cut falls in,
        whole: a login across the cut leaves no piece of itself behind, and the rest of a long record is not read, so
        masking a row inside a step costs what the part kept costs. The heal on read finds such a record unchanged."""
        salt = "c0ffee"
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES('crm',?,?,?,'')",
                (salt, hashlib.sha256((salt + SECRET).encode()).hexdigest(), len(SECRET)))
        cut = hub.HISTORY_TEXT
        head = ("words of a long brief " * (cut // 10))[:cut - 9] + " "      # the login starts 8 characters before it
        text = head + SECRET + " and then " + "more words " * 20000
        read, mask = [], hub.mask_secrets
        with patch.object(hub, "mask_secrets", lambda t: read.append(len(t)) or mask(t)):
            kept = hub.history_masked(text)
        self.assertEqual(read, [cut + 8])                               # to the end of the login, and no further
        self.assertEqual(kept, head + hub.MASK)                         # and not cut again
        self.assertEqual(hub.history_masked("short words"), "short words")
        tid = self.task(title="The long brief", details=text)
        self.assertIn(hub.tref(tid), self.refs(self.search("vps", query='"long brief"')))
        indexed = hub.q("SELECT id, text FROM history WHERE ref=?", (hub.tref(tid),))
        self.assertTrue(indexed and all(len(r["text"]) == cut for r in indexed), indexed)
        self.search("vps", query='"long brief"')
        self.assertEqual(hub.q("SELECT id, text FROM history WHERE ref=?", (hub.tref(tid),)), indexed)  # no heal
        self.assertNotIn(SECRET[:8], json.dumps([dict(r) for r in hub.q("SELECT * FROM history")]))

    def test_a_run_that_goes_on_past_the_cut_is_left_out_and_never_read_whole(self):
        """A record can be one long run of characters with no whitespace: a blob in a task's details, which have no
        size limit. Masking that run whole held the hub's lock for seconds. When the run that the cut falls in goes on
        more than HISTORY_RUN characters past the cut, it is left out from where it starts: masking reads at most
        HISTORY_TEXT + HISTORY_RUN characters, and no piece of a login in that run is kept."""
        salt = "c0ffee"
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES('crm',?,?,?,'')",
                (salt, hashlib.sha256((salt + SECRET).encode()).hexdigest(), len(SECRET)))
        mask, cut, room = hub.mask_secrets, hub.HISTORY_TEXT, hub.HISTORY_RUN
        for size in (cut, 100000, 300000):
            text = "The brief\n" + "A" * (cut - 50) + SECRET + "B" * size          # a login in the run, before the cut
            read = []
            with patch.object(hub, "mask_secrets", lambda t: read.append(len(t)) or mask(t)):
                kept = hub.history_masked(text)
            self.assertEqual((kept, read), ("The brief\n", [len("The brief\n")]), size)
        ends = "a " + "x" * (cut + room - 2)                         # a run that ends HISTORY_RUN past the cut is kept
        self.assertEqual(hub.history_masked(ends), ends)            # whole
        self.assertEqual(hub.history_masked(ends + "x"), "a ")      # and one character more is left out
        tid = self.task(title="The blob", details="A" * (cut - 50) + SECRET + "B" * 300000)
        self.assertEqual(self.refs(self.search("vps", query='"the blob"')), [hub.tref(tid)])
        self.assertEqual([r["text"] for r in hub.q("SELECT text FROM history WHERE ref=?", (hub.tref(tid),))],
                         [f"{hub.tref(tid)} The blob\n"] * 2)                # for the agent and its requester
        self.assertNotIn(SECRET[:8], json.dumps([dict(r) for r in hub.q("SELECT * FROM history")]))

    def test_a_login_registered_after_its_record_is_kept_whole_for_the_later_mask(self):
        """A login can be registered after its record was indexed, and scrub masks a row only where it finds a whole
        login. Until 11 November 2026 the masked words were cut again at HISTORY_TEXT, so a login in the run across the
        cut, or pushed across it by a mask longer than a login before it, stayed in the row in part. Now the row keeps
        it whole, a later scrub masks it, and a read indexes the row again with it masked."""
        salt, cut = "c0ffee", hub.HISTORY_TEXT
        later, early = "Later-Login-0123456789", "Ea7-Lgn9"            # the early login is shorter than the mask

        def register(login):
            hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,'')",
                    ("crm" if login == later else "shop", salt, hashlib.sha256((salt + login).encode()).hexdigest(),
                     len(login)))

        words = "words of a long brief " * (cut // 10)
        across = words[:cut - 10] + " " + later + " and then more"
        pushed = early + " " + words[:cut - 7 - len(later) - len(early)] + " " + later + " and then more"
        self.assertEqual((across.index(later), pushed.index(later) + len(later)), (cut - 9, cut - 5))
        tid = self.task(title="The long brief")
        start = f"{hub.tref(tid)} The long brief\n"                     # how the task's record begins
        record = start + across[len(start):]                            # the login at the same place
        hub.q("UPDATE tasks SET details=? WHERE id=?", (record[len(start):], tid))
        register(early)                                                 # registered when the record is indexed
        hub.history_catch_up()
        kept = [hub.history_masked(across), hub.history_masked(pushed)]
        self.assertEqual(kept[0], across[:cut - 9 + len(later)])        # the run across the cut, whole
        self.assertEqual(kept[1], hub.MASK + pushed[len(early):cut])    # the later login now ends 13 past the cut
        for run, tail in (("abcdefg", " abc"), ("Ab3-Kq9z", " Ab3-Kq9z")):     # 7 characters: no login; 8: one can be
            self.assertEqual(hub.history_masked(words[:cut - 4] + " " + run + " more")[cut - 4:], tail)
        rows = [r["text"] for r in hub.q("SELECT text FROM history WHERE ref=?", (hub.tref(tid),))]
        self.assertEqual(rows, [record[:cut - 9] + later] * 2)          # for the agent and its requester
        register(later)
        self.assertEqual([hub.scrub(text) for text in kept + rows], [hub.MASK] * 4)
        code, shown = self.owner(ref=hub.tref(tid))
        self.assertEqual(code, 200, shown)
        self.assertNotIn(later[:6], json.dumps(shown))
        self.assertEqual([r["text"] for r in shown["records"]], [record[:cut - 9] + hub.MASK] * 2)
        self.assertNotIn(later[:6], json.dumps([dict(r) for r in hub.q("SELECT * FROM history")]))   # read again

    def test_a_row_that_an_older_release_cut_loses_the_run_it_ends_in(self):
        """A release before 11 November 2026 cut a long record's masked words at HISTORY_TEXT, so its row can end in
        part of a login registered later. history_heal indexes such a row again from its record, but never a moment's
        event (here a result) or a history_note row: so at the start the run that such a row of exactly HISTORY_TEXT
        characters ends in leaves the row and the index, NUL or not. A row that ends in a space, a shorter one and one
        that history_heal makes again stay. The next pass goes on from the last id: a row that an older release wrote
        after a rollback goes then."""
        cut, words = hub.HISTORY_TEXT, "words of a long result " * (hub.HISTORY_TEXT // 10)
        cut_in_run, nul = words[:cut - 9] + " Later-Lo", "\x00" + words[1:cut - 9] + " Later-Lo"
        self.assertEqual((len(cut_in_run), len(nul)), (cut, cut))

        def rows(*specs):                       # (src, text), as an older release wrote them, its words in the index
            with hub.LOCK, hub.transaction():
                key, ids = hub.history_key("vps", create=True), []
                for src, text in specs:
                    ids.append(hub.DB.execute("INSERT INTO history(agent,kind,ref,at,src,src_id,text) VALUES('vps',?,"
                                              "'T-9',?,?,9,?)", (src, self.clock, src, text)).lastrowid)
                    hub.DB.execute("INSERT INTO history_fts(rowid,text,agent) VALUES(?,?,?)", (ids[-1], text, key))
            return ids

        def texts(ids):
            return [hub.q1("SELECT text FROM history WHERE id=?", (i,))["text"] for i in ids]

        ids = rows(("result", cut_in_run), ("note", nul), ("result", words[:cut - 1] + " "),
                   ("result", "a short result"), ("task", cut_in_run))
        hub.history_recut()
        self.assertEqual(texts(ids), [words[:cut - 9].rstrip(), nul[:cut - 9].rstrip(), words[:cut - 1] + " ",
                                      "a short result", cut_in_run])
        match = "SELECT rowid FROM history_fts WHERE history_fts MATCH ? ORDER BY rowid"
        self.assertEqual([[r["rowid"] for r in hub.q(match, (w,))] for w in ("later", "result")], [[ids[4]], ids])
        after = rows(("result", cut_in_run))
        hub.history_recut()
        self.assertEqual(texts(ids[:1] + after), [words[:cut - 9].rstrip()] * 2)

    def test_a_standing_item_and_its_end_are_in_the_history(self):
        """Lane L3's items, as its own tools write them; one the owner gave is his words."""
        text, error = self.tool("vps", "keep_instruction", words="Answer refund mails in Spanish", scope="agent")
        self.assertFalse(error, text)
        text, error = self.tool("vps", "end_standing", id="I-1", why="the customers moved to English")
        self.assertFalse(error, text)
        self.assertEqual(self.refs(self.search("vps", query="refund spanish", kind="standing")), ["I-1", "I-1"])
        read = self.read("vps", "I-1")
        self.assertIn("I-1 instruction from vps: Answer refund mails in Spanish", read)
        self.assertIn("ended, as vps asked: the customers moved to English", read)
        with hub.LOCK, hub.transaction():
            hub.standing_new_rows("vps", {"scope": "agent", "kind": "instruction", "words": "Refunds go to Angela",
                                          "author_kind": "owner", "author": "owner"}, None, self.clock)
        self.assertIn("I-2", self.refs(self.search("vps", query="refunds")))
        driven = self.task(title="Answer a person")          # lane L2's column is in the schema since its push
        hub.q("UPDATE tasks SET source_conversation=1 WHERE id=?", (driven,))
        self.assertNotIn("I-2", self.refs(self.search("vps", task=driven, query="refunds")))

    def test_a_lane_writes_a_record_with_no_row_of_its_own(self):
        """history_note: what lanes L3 and L6 call for the end of a standing item and the removal of a lesson."""
        with hub.LOCK, hub.transaction():
            hub.history_note("vps", "standing", "I-7", "I-7 ended by Angela: refunds go back to her", task=None,
                             person="owner")
        self.assertEqual(self.refs(self.search("vps", query="refunds", kind="standing")), ["I-7"])
        self.assertIn("refunds go back to her", self.read("vps", "I-7"))
        with self.assertRaises(RuntimeError):
            hub.history_note("vps", "standing", "I-8", "outside a transaction")
        with hub.LOCK, hub.transaction(), self.assertRaises(ValueError):
            hub.history_note("vps", "gossip", "I-9", "an unknown kind")

    def test_without_fts5_the_search_reads_the_words_linearly(self):
        class NoFTS5:
            def __init__(self, db):
                self.db = db

            def execute(self, sql, *args):
                if "fts5" in sql:
                    raise sqlite3.Error("no such module: fts5")
                return self.db.execute(sql, *args)

            def __getattr__(self, name):
                return getattr(self.db, name)

        fresh = sqlite3.connect(":memory:", check_same_thread=False)
        fresh.row_factory = sqlite3.Row
        with patch.object(hub, "DB", NoFTS5(fresh)), patch.object(hub, "HISTORY_FTS", [None]), \
                patch.object(hub, "MEMORY_FTS", [None]):
            self.assertEqual(hub.build_schema(), [])          # a missing module is no refused schema step
            self.assertFalse(hub.HISTORY_FTS[0])
        with patch.object(hub, "HISTORY_FTS", [False]):
            tid = self.task(title="Renew the TLS certificate")
            self.records(tid, [{"seq": 1, "type": "agent_message", "text": "The certificate renews on Friday"}])
            found = self.search("vps", query="certificate friday")
            self.assertEqual(self.refs(found), ["TR-1", f"T-{tid}"], found)
            self.assertEqual(hub.q1("SELECT COUNT(*) n FROM history WHERE text IS NULL")["n"], 0)


class Tools(Base):
    def test_every_session_with_tools_has_them_and_a_window_of_a_person_or_the_owner_does_not(self):
        tid = self.task()
        names = lambda agent, context: {t["name"] for t in hub.tools_for(agent, context)}
        for agent, context in (("vps", ("test-generation", f"T-{tid}", 1)), ("manager", None)):
            self.assertLessEqual({"search_history", "read_history", "read_output"}, names(agent, context))
        # T3 Code idea 9A (12 November 2026): the owner chat finds what the agent said there before. It reads no
        # task's files: it never had a shell to fetch them with, and the helper's allow list of a chat
        # (fleet.CHAT_TOOLS) does not hold read_output
        chat = names("vps", ("test-generation", "owner-chat", 1))
        self.assertLessEqual({"search_history", "read_history"}, chat)
        self.assertNotIn("read_output", chat)
        person = self.person("Bruno")
        hub.ins("INSERT INTO person_agents(person,agent,added) VALUES(?,'vps',?)", (person, self.clock))
        talk = self.conversation(person)
        self.assertFalse({"search_history", "read_history", "read_output"} &
                         names("vps", ("test-generation", "conversation", str(talk))))
        read_only = {t["name"]: t["annotations"]["readOnlyHint"] for t in hub.tools_for("manager", None)}
        self.assertTrue(read_only["search_history"] and read_only["read_history"] and read_only["read_output"])

    def test_the_moment_an_agent_looks_back_names_the_search(self):
        tid = self.task()
        follows = hub.ins("INSERT INTO tasks(title,owner,requester,state,created,attempt,follows) "
                          "VALUES('Again','vps','manager','working',?,1,?)", (self.clock, tid))
        text, _ = self.tool("vps", "see_earlier_work", task=follows, search="nothing like this")
        self.assertIn("search_history", text)
        text, _ = self.tool("vps", "recall", task=follows, search="nothing like this")
        self.assertIn("search_history", text)


if __name__ == "__main__":
    unittest.main()
