"""What GET /ui/team, the owner's team page, reads again for each request. For each agent it asks for the newest model
records (hub/triggers.py: newest_model) and for what holds its machine's desktop (hub/needs_you.py: desktop_busy), which
went through every task that the agent ever had, and for the owner's messages without a reply (switch_busy), which went
through every reply of the fleet for each message. The newest records are kept in memory now and the other two reads stay
with the agent's own rows. Each change is in the next answer, and the access check stays before them on every call. An
in-process hub; no fleet and no AI call."""
import json
import unittest
from unittest.mock import patch

import hub
import query_plans
import test_mobile
import test_team_agent_read
from leftovers import scratch_home

PAGE = "/ui/team?db=test-generation"
WALK = "FROM tasks t CROSS JOIN thread_events"        # newest_model's read of every task of the agent
DESKTOP = "WHERE t.needs IN ('browser','screen')"     # desktop_busy's read
WAITING = "WHERE u.kind='message' AND u.recipient=? AND NOT EXISTS"        # switch_busy's count
OLD = 1_000_000.0                                     # the time of the records of long ago
TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell", "browser"]},
                   "nova": {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["web"]}}}


def setUpModule():
    scratch_home()


def load_tests(_loader, _tests, _pattern):
    """Only the tests of this file: the fixture that it borrows carries its own tests."""
    return unittest.TestSuite(TeamPageCost(name) for name in TeamPageCost.__dict__ if name.startswith("test_"))


class TeamPageCost(test_team_agent_read.TeamAgent):
    call, code = test_mobile.Devices.call, test_mobile.Devices.code
    enroll, enrolled = test_mobile.Devices.enroll, test_mobile.Devices.enrolled

    def setUp(self):
        super().setUp()
        self.commit(TEAM)
        hub.DB = self.records = query_plans.Kept(hub.DB)
        for agent in TEAM["agents"]:
            hub.know(agent)
            hub.ins("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?)",
                    (agent, json.dumps({"features": ["agent_key"]}), hub.now()))

    def task(self, agent, needs="none", state="completed"):
        return hub.ins("INSERT INTO tasks(title,owner,state,needs) VALUES('Work',?,?,?)", (agent, state, needs))

    def report(self, task, model, created=None):
        """The session record in which the runtime of this task says its model."""
        return hub.ins("INSERT INTO thread_events(task,attempt,session,seq,type,data,created) "
                       "VALUES(?,1,'s',(SELECT COUNT(*) FROM thread_events),'model',?,?)",
                       (task, json.dumps({"model": model, "effort": "high"}), created or hub.now()))

    def history(self, count):
        """So many more ended tasks of two agents, each with the model that its session reported."""
        with hub.transaction():
            for n in range(count):
                self.report(self.task(("vps", "nova")[n % 2]), "an-old-model", OLD + n)

    def said(self, agent, request, corrects=None):
        """A message of the owner to this agent, which corrects another one."""
        hub.ins("INSERT INTO ui_requests(request_id,kind,event_id,created,client,recipient,text,replaces_request_id) "
                "VALUES(?,'message',0,?,'app',?,'Hello',?)", (request, hub.now(), agent, corrects))

    def answered(self, agent, request):
        return hub.ins("INSERT INTO owner_reports(text,about,created,agent,in_reply_to) VALUES('Yes','',?,?,?)",
                       (hub.now(), agent, request))

    def page(self):
        code, data = self.request(PAGE)
        self.assertEqual(code, 200, data)
        return data

    def line(self, agent="vps"):
        return next(line for line in self.page()["lines"] if line["agent"] == agent)

    def model(self, agent="vps", key="reported_model"):
        said = self.line(agent)[key]
        return said and said["model"]

    def waiting(self, agent="vps"):
        busy = self.line(agent)["runtime_switch"]["busy"]
        return busy["chats_waiting"] if busy else 0

    def desktop(self, agent="vps"):
        busy = self.line(agent)["runtime_switch"]["busy"]
        return busy and busy["desktop"]

    def cost(self):
        """(the page, how many of SQLite's own steps it took, its statements)."""
        steps, count = [0], self.records.db.set_progress_handler

        def step():
            steps[0] += 1
        del self.records.ran[:]
        count(step, 1)
        try:
            data = self.page()
        finally:
            count(None, 0)
        return data, steps[0], [sql for sql, _ in self.records.ran]

    def test_a_second_read_does_not_go_through_the_agents_tasks_again(self):
        """With nothing changed, the second read gives the first one's answer without the read of every task, and what
        it costs does not grow with the tasks of the past."""
        self.history(300)
        first, _, statements = self.cost()
        self.assertTrue([sql for sql in statements if WALK in sql])
        again, few, statements = self.cost()
        self.assertEqual(again, first)
        self.assertEqual([sql for sql in statements if WALK in sql], [])
        self.history(6000)
        first = self.page()
        again, many, statements = self.cost()
        self.assertEqual(again, first)
        self.assertEqual([sql for sql in statements if WALK in sql], [])
        self.assertLess(many, few * 1.1, "the second read costs more with more ended tasks")

    def test_a_message_goes_through_no_other_message_and_no_other_reply(self):
        """The count of an agent's messages without a reply looks for each one's reply and correction in the agent's own
        rows, so the messages of the other agents add nothing to it."""
        for n in range(5):
            self.said("vps", f"mine-{n}")
        self.assertEqual(self.waiting(), 5)
        _, few, _ = self.cost()
        with hub.transaction():
            for n in range(1000):
                self.said("manager", f"other-{n}", f"other-{n - 1}" if n % 2 else None)
                self.answered("manager", f"other-{n}")
        self.page()
        _, many, statements = self.cost()
        self.assertLess(many, few * 1.1, "the read costs more with more messages of another agent")
        self.assertTrue([sql for sql in statements if WAITING in sql])
        for sql, args in self.records.ran:
            if WAITING in sql:
                plan = " ".join(query_plans.plan_lines(self.records.db, sql, args))
                self.assertIn("SEARCH r USING COVERING INDEX owner_reply_identity (agent=? AND in_reply_to=?)", plan)
                self.assertIn("SEARCH n USING INDEX ui_request_recipient (recipient=?)", plan)

    def test_a_message_and_its_reply_show_on_the_next_read(self):
        self.assertEqual(self.waiting(), 0)
        self.said("vps", "first")
        self.assertEqual((self.waiting(), self.waiting("nova")), (1, 0))
        self.said("vps", "second", corrects="first")            # the correction waits in the place of the first one
        self.assertEqual(self.waiting(), 1)
        reply = self.answered("vps", "second")
        self.assertEqual(self.waiting(), 0)
        hub.q("DELETE FROM owner_reports WHERE id=?", (reply,))
        self.assertEqual(self.waiting(), 1)

    def test_the_desktop_is_read_from_its_own_index(self):
        """desktop_busy opens no task without a browser or a screen, and none of the others' texts."""
        self.history(20)
        self.page()
        read = [(sql, args) for sql, args in self.records.ran if DESKTOP in sql]
        self.assertTrue(read)
        for sql, args in read:
            plan = query_plans.plan_lines(self.records.db, sql, args)
            self.assertIn("SEARCH t USING COVERING INDEX task_desktop (owner=?)", plan)

    def test_what_a_session_reports_shows_on_the_next_read(self):
        work, screen = self.task("vps"), self.task("vps", "screen")
        self.assertEqual((self.model(), self.model(key="reported_screen_model")), (None, None))
        self.report(work, "first")
        self.assertEqual((self.model(), self.model(key="reported_screen_model")), ("first", None))
        self.report(screen, "on-the-screen")
        self.assertEqual((self.model(), self.model(key="reported_screen_model")), ("first", "on-the-screen"))
        newest = self.report(self.task("vps"), "second")
        self.report(self.task("nova"), "of-another-agent")
        self.assertEqual((self.model(), self.model("nova")), ("second", "of-another-agent"))
        hub.q("DELETE FROM thread_events WHERE id=?", (newest,))        # the newest one goes: the one before it counts
        self.assertEqual((self.model(), self.model("nova")), ("first", "of-another-agent"))
        hub.q("DELETE FROM thread_events")
        self.assertEqual((self.model(), self.model("nova")), (None, None))
        self.report(work, "a-new-row-with-an-old-number")               # SQLite gives the numbers of removed rows again
        self.assertEqual((self.model(), self.model("nova")), ("a-new-row-with-an-old-number", None))

    def test_a_change_of_runtime_and_a_long_silence_show_on_the_next_read(self):
        self.report(self.task("nova"), "of-the-old-runtime", hub.now() - 50)
        self.assertEqual(self.model("nova"), "of-the-old-runtime")
        hub.kv_set("runtime_since:nova", str(hub.now() - 20))
        self.assertIsNone(self.model("nova"))
        self.report(self.task("nova"), "of-the-new-runtime")
        self.assertEqual(self.model("nova"), "of-the-new-runtime")
        with patch.object(hub, "MODELS_NEAR", 5):         # more records since the last read than that
            work = self.task("vps")
            for n in range(20):
                self.report(work, f"model-{n}")
            self.assertEqual((self.model("nova"), self.model()), ("of-the-new-runtime", "model-19"))

    def test_a_renamed_agent_has_its_records_on_the_next_read(self):
        """The page asked for a name that had no record; then an agent with records takes that name."""
        self.report(self.task("vps"), "its-own")
        self.assertIsNone(self.model("nova"))
        with hub.transaction():
            hub.rename_rows("nova", "old-nova", hub.now())
        with hub.transaction():
            hub.rename_rows("vps", "nova", hub.now())
        self.assertEqual((self.model("nova"), self.model("vps")), ("its-own", None))

    def test_a_write_that_did_not_hold_leaves_nothing_kept(self):
        work = self.task("vps")
        self.report(work, "holds")
        self.assertEqual(self.model(), "holds")
        with self.assertRaises(ZeroDivisionError), hub.transaction():
            self.report(work, "goes-again")
            self.assertEqual(hub.reported_model("vps")["model"], "goes-again")
            raise ZeroDivisionError
        self.assertEqual(self.model(), "holds")

    def test_the_desktop_of_a_task_shows_on_the_next_read(self):
        """An open browser task holds the machine's desktop for each agent on it, and an ended one until its helper
        closed its window and then reported the windows without it."""
        self.assertIsNone(self.desktop())
        task = self.task("vps", "browser", "working")
        self.assertEqual((self.desktop(), self.line()["runtime_switch"]["ready"]), (f"T-{task}", False))
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (task,))
        self.assertEqual(self.desktop(), f"T-{task}")
        hub.ins("INSERT INTO events(agent,kind,task,text,created,helper_ack) VALUES('vps','stop',?,'close',?,?)",
                (task, OLD, OLD + 5))
        hub.q("UPDATE agents SET alive='', alive_ts=? WHERE name='vps'", (OLD + 4,))        # a report from before it
        self.assertEqual(self.desktop(), f"T-{task}")
        hub.q("UPDATE agents SET alive=?, alive_ts=? WHERE name='vps'", (f"T-{task}", OLD + 6))
        self.assertEqual(self.desktop(), f"T-{task}")
        hub.q("UPDATE agents SET alive='', alive_ts=? WHERE name='vps'", (OLD + 7,))
        self.assertIsNone(self.desktop())

    def test_a_saved_change_of_the_team_shows_on_the_next_read(self):
        self.assertIsNone(self.line()["title"])
        team = json.loads(json.dumps(TEAM))
        team["agents"]["vps"]["title"] = "Support"
        self.commit(team)
        self.assertEqual(self.line()["title"], "Support")

    def test_what_is_kept_opens_the_page_to_nobody_and_each_read_gets_its_own_answer(self):
        """The access check is before the page on every call: the owner's phone, another machine and a stranger are
        refused after the owner's read as before it. What is kept is the number of a record and no words of it, so the
        read of one agent, which masks a registered login for its caller, masks it also after the page read it."""
        hub.TEAM["owner_devices"] = {"iphone": {"label": "iPhone", "address": test_mobile.PHONE}}
        key = self.enrolled()
        self.report(self.task("vps"), test_team_agent_read.MODEL)
        self.register(test_team_agent_read.MODEL)

        def refused():
            for source, token in ((test_mobile.PHONE, key), (test_mobile.PHONE, None), ("127.0.0.3", None),
                                  ("127.0.0.9", None)):
                code, data = self.call(PAGE, source=source, token=token)
                self.assertEqual((code, "lines" in data), (403, False), (source, data))
                self.assertNotIn(test_team_agent_read.MODEL, json.dumps(data))
        refused()
        mine = self.page()
        self.assertEqual(self.model(), test_team_agent_read.MODEL)
        refused()
        for client in (test_team_agent_read.APP, test_team_agent_read.TOOL):
            code, data = self.agent("vps", client=client)
            self.assertEqual((code, data["settings"]["reported_model"]["model"]), (200, hub.MASK))
        self.assertEqual(self.page(), mine)
        self.assertNotIn(test_team_agent_read.MODEL, repr(hub.MODELS_KEPT["rows"]))


if __name__ == "__main__":
    unittest.main()
