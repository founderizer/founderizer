"""Plan P0 (AUTONOMY.md): releases and runtime switches wait for the turns that run now, not for open tasks.

The change rests on one fact, which `SessionSurvivesRestart` proves first with a real hub process: a session that is
between turns survives the hub's restart. Its MCP route is plain request and answer (`GET /mcp` is 405, so no stream
is open), the hub keeps no session state in memory (it gives an `Mcp-Session-Id` and never reads it back), and the
session's credential and the hub's generation are rows of the database, which a restart keeps. So the session's next
turn reaches the new process with the same address, the same credential and the same session id, as a client does
after its idle keep-alive connection was closed.

Run: python3 -m unittest -v test_release_turns.py
The rollback read against an older release: python3 test_release_turns.py --before <commit>
"""

import contextlib
import hashlib
import http.client
import io
import json
import os
import re
import secrets
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import fleet
import leftovers
from leftovers import scratch_home
import hub
import lifecycle
import releases
import test_releases
import usage
from test_releases import manifest
from test_ui_api import check_ends, parent_pipe

try:
    from leftovers import ROOT, TEST_DIR
except ImportError:     # rollback_read runs a copy of this file in an older tree, whose leftovers.py has neither name:
    ROOT = TEST_DIR = os.path.dirname(os.path.abspath(leftovers.__file__))      # its tests and hub share one folder
KIT = ROOT
try:
    from leftovers import hub_source
except ImportError:     # an older tree's leftovers.py (rollback_read): its hub is the one file hub.py
    def hub_source(root=None):
        older = root or KIT
        with open(os.path.join(older, "hub.py"), encoding="utf-8") as f:
            return f.read()
TEAM = {"hub": {"machine": "hub", "port": 8765},
        # One address for each machine (owner API 1.12). Every call of this test comes from 127.0.0.1, so it is vps's
        # machine: the agent alone on its address, which enrolls its key and gets its session credentials itself.
        "addresses": {"hub": "127.0.0.2", "vps": "127.0.0.1", "owner": "127.0.0.3"},
        "agents": {"manager": {"role": "manager", "machine": "hub", "runtime": "claude", "can": ["shell"]},
                   "vps": {"role": "worker", "machine": "vps", "runtime": "claude", "can": ["shell"]}}}


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class McpClient:
    """One session's MCP client, as a runtime keeps it: one kept-alive connection, its route, its credential and the
    session id that `initialize` gave. Before each request it looks whether the idle connection was closed by the
    other end, and then opens a new one, as a pooling client does (urllib3's is_connection_dropped, undici's pool).
    `dropped` counts those."""

    def __init__(self, port, path, credential):
        self.port, self.path, self.credential = port, path, credential
        self.conn, self.session_id, self.dropped, self.next_id = None, None, 0, 0

    def connection(self):
        if self.conn is not None and self.conn.sock is not None and \
                select.select([self.conn.sock], [], [], 0)[0]:      # readable while idle: the other end closed it
            self.conn.close()
            self.conn = None
            self.dropped += 1
        if self.conn is None:
            self.conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        return self.conn

    def post(self, method, params=None, notify=False):
        message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            self.next_id += 1
            message["id"] = self.next_id
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "Authorization": "Bearer " + self.credential}
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        conn = self.connection()
        conn.request("POST", self.path, body=json.dumps(message), headers=headers)
        response = conn.getresponse()
        body = response.read()
        if method == "initialize" and response.status == 200:
            self.session_id = response.getheader("Mcp-Session-Id")
        return response.status, (json.loads(body) if body else None)

    def call(self, name, **arguments):
        status, answer = self.post("tools/call", {"name": name, "arguments": arguments})
        if status != 200:
            return status, None, None
        result = answer.get("result") or {}
        return status, (result.get("content") or [{}])[0].get("text"), result.get("isError")

    def close(self):
        if self.conn is not None:
            self.conn.close()


class SessionSurvivesRestart(unittest.TestCase):
    """A real hub process, a task session that works one turn, the hub's restart between its turns, and the second
    turn of the same session on the new process."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fleet-turns-")
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", self.tmp]))
        self.db = os.path.join(self.tmp, "pilot.db")
        self.team = os.path.join(self.tmp, "team.json")
        with open(self.team, "w") as f:
            json.dump(TEAM, f)
        self.port = free_port()
        self.proc = None
        self.addCleanup(self.stop)

    def start(self):
        pipe, fds = parent_pipe(self.tmp)
        self.proc = subprocess.Popen([sys.executable, "-m", "hub", "--host", "127.0.0.1",
                                      "--port", str(self.port), "--db", self.db, "--team", self.team, "--tick", "1",
                                      "--parent-pipe", str(pipe)],
                                     pass_fds=fds, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=KIT,
                                     # a home of this test's own: ~/.fleet holds the owner's files of this machine
                                     env=dict(os.environ, HOME=self.tmp))
        deadline = time.monotonic() + 120  # until it answers or ends: a start on a loaded sandbox takes long
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self.fail("the hub ended before it answered")
            try:
                if self.request("GET", "/health")[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.2)
        self.fail("the hub did not start in 120 s")

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()               # what the service manager sends at a restart
            self.proc.wait(10)
        self.proc = None

    def request(self, method, path, body=None, key=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            headers = {"Content-Type": "application/json"}
            if key:
                headers["Authorization"] = "Bearer " + key
            conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
            response = conn.getresponse()
            data = response.read()
            return response.status, (json.loads(data) if data else None)
        finally:
            conn.close()

    def rows(self, sql, args=()):
        with sqlite3.connect(self.db, timeout=10) as db:
            db.row_factory = sqlite3.Row
            return [dict(r) for r in db.execute(sql, args)]

    def test_a_session_between_turns_survives_the_hubs_restart(self):
        self.start()
        generation = self.rows("SELECT v FROM kv WHERE k='db_id'")[0]["v"]
        key = secrets.token_urlsafe(32)
        code, said = self.request("POST", "/helper/key/vps", {"sha256": hashlib.sha256(key.encode()).hexdigest()})
        self.assertEqual(code, 200, said)
        # The manager's task, as create_task leaves it: the row and its first attempt.
        with sqlite3.connect(self.db, timeout=10) as db:
            t0 = time.time()
            task = db.execute("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt) "
                              "VALUES('Read the page','','the answer is in the result','none','vps','manager',"
                              "'submitted',?,1)", (t0,)).lastrowid
            db.execute("INSERT INTO attempts(task,attempt,created) VALUES(?,1,?)", (task, t0))
        # The helper's session credential for that attempt, and the session's own route.
        code, said = self.request("POST", "/helper/session/vps", {"kind": "task", "task": f"T-{task}", "attempt": 1,
                                                                  "generation": generation}, key=key)
        self.assertEqual(code, 200, said)
        session = McpClient(self.port, f"/mcp/vps/{generation}/T-{task}/1", said["token"])
        self.addCleanup(session.close)

        # The first turn.
        code, answer = session.post("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                   "clientInfo": {"name": "claude-code", "version": "test"}})
        self.assertEqual(code, 200, answer)
        self.assertTrue(session.session_id)
        self.assertEqual(session.post("notifications/initialized", notify=True)[0], 202)
        code, listed = session.post("tools/list")
        self.assertIn("report_progress", [t["name"] for t in listed["result"]["tools"]])
        self.assertEqual(session.call("report_progress", task_id=f"T-{task}", note="first turn")[1:], ("Noted.", False))
        self.assertEqual(session.dropped, 0)            # one kept-alive connection for the whole turn
        before = self.rows("SELECT sha256, revoked FROM session_credentials WHERE kind='task'")

        # Between turns: no call is open. The hub restarts.
        self.stop()
        self.start()

        # The second turn of the same session: same route, same credential, same session id.
        code, listed = session.post("tools/list")
        self.assertEqual(code, 200, listed)
        self.assertEqual(session.dropped, 1, "the old process closed the idle connection, and the client saw it")
        self.assertIn("report_progress", [t["name"] for t in listed["result"]["tools"]])
        self.assertEqual(session.call("report_progress", task_id=f"T-{task}", note="second turn")[1:], ("Noted.", False))
        self.assertEqual([n["text"] for n in self.rows("SELECT text FROM notes WHERE task=? ORDER BY id", (task,))],
                         ["first turn", "second turn"])
        self.assertEqual(self.rows("SELECT sha256, revoked FROM session_credentials WHERE kind='task'"), before)
        self.assertIsNone(before[0]["revoked"])
        self.assertEqual(self.rows("SELECT v FROM kv WHERE k='db_id'")[0]["v"], generation)
        self.assertEqual(self.rows("SELECT state, attempt FROM tasks WHERE id=?", (task,)),
                         [{"state": "working", "attempt": 1}])
        # The helper's own route goes on with the same generation, and its key.
        code, polled = self.request("GET", f"/events/vps?delivery=1&after=0&wait=0&alive=T-{task}", key=key)
        self.assertEqual((code, polled["db"]), (200, generation))


# ---- the facts a test gives the hub about a session, as a helper and a session's records give them

def windows(owner, *names):
    """The owner's helper checked in now, with this window list (plan C2)."""
    hub.touch(owner)
    hub.q("UPDATE agents SET alive=?, alive_ts=? WHERE name=?", (",".join(names), hub.now(), owner))


def turn(task, running, attempt=None):
    """The turn state of the task's current attempt, or of `attempt`, as its session's records leave it (plan C1): a
    turn that runs now, or one that ended."""
    attempt = attempt or hub.q1("SELECT attempt FROM tasks WHERE id=?", (task,))["attempt"]
    state = {"session": "0" * 8 + "-0000-4000-8000-" + "0" * 12, "seq": 4, "turns": 0 if running else 1,
             "running": running, "how": None if running else "end_turn", "at": hub.now(), "calls": {}, "said": None}
    hub.q("INSERT INTO attempts(task,attempt,created,turn) VALUES(?,?,?,?) ON CONFLICT(task,attempt) DO UPDATE SET "
          "turn=excluded.turn", (task, attempt, hub.now(), json.dumps(state)))


class Turns(test_releases.HubUpdates):
    """What an update and a runtime switch wait for, on the release fixture of test_releases.py."""

    def setUp(self):
        super().setUp()
        hub.CFG.setdefault("offline_after", 90)

    def delivered(self, kind, agent="vps"):
        """The tasks of the events of this kind that the agent's helper is given now."""
        code, data = self.request(f"/events/{agent}?delivery=1&after=0&wait=0", source=hub.address_of(agent))
        self.assertEqual(code, 200, data)
        return [e["task"] for e in data["events"] if e["kind"] == kind]

    def sent_check(self, agent="vps", state="sent"):
        rule = hub.ins("INSERT INTO triggers(agent,state,revision,schedule,check_spec,task,late_minutes,"
                       "max_tasks_per_day,anchor,created,updated,request_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                       (agent, "active", 1, json.dumps({"kind": "every", "minutes": 15}),
                        json.dumps({"path": "checks/queue.py", "commit": "c" * 40}), json.dumps({"title": "Look"}),
                        5, 1, hub.now(), hub.now(), hub.now(), "r-" + secrets.token_hex(4)))
        return hub.ins("INSERT INTO trigger_runs(trigger_id,revision,due,state,created) VALUES(?,1,?,?,?)",
                       (rule, hub.now(), state, hub.now()))

    def handed(self, agent="vps"):
        """One poll of the agent's helper: the conversation signals that its answer hands out, and its turns."""
        code, data = self.request(f"/events/{agent}?delivery=1&after=0&wait=0", source=hub.address_of(agent))
        self.assertEqual(code, 200, data)
        return [e["id"] for e in data["events"] if e["kind"] == "conversation"], data["turns"]

    def peer_writes(self):
        """A peer's message to vps, as person_route writes it: the message, its conversation's signal and the
        conversation task that it opens. The helper of vps is one of this tree, which sends no ack of a signal: it
        types it into the open window, or starts the window, and waits for the session's read. Only a Claude agent
        holds a conversation. These tests read a conversation with tools, which DevOps D5 and support plan F1 leave to
        no agent (test_contacts_v2.ShellOffRule): they run in the fleet before those rules."""
        reach = patch.object(hub, "contact_reach", lambda agent, person=None: True)
        reach.start()
        self.addCleanup(reach.stop)
        hub.TEAM["agents"]["vps"]["runtime"] = "claude"
        helper_reports("vps", *lifecycle.FEATURES)
        person = hub.ins("INSERT INTO people(name,role,added) VALUES('Bruno','peer',?)", (hub.now(),))
        hub.q("INSERT INTO person_agents(person,agent,added) VALUES(?,'vps',?)", (person, hub.now()))
        talk = hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) "
                       "VALUES(?,?,?,?,?,?,?)", (person, "vps", "discord-1", "chat-1", "open", hub.now(), hub.now()))
        with hub.transaction():
            said = hub.DB.execute("INSERT INTO conversation_messages(conversation,who,text,created,event) "
                                  "VALUES(?,'person','Any news?',?,?)",
                                  (talk, hub.now(), hub.conversation_signal("vps", talk, hub.now()))).lastrowid
            task = hub.conversation_task_rows(hub.read_row("SELECT * FROM conversations WHERE id=?", (talk,)),
                                              hub.read_row("SELECT * FROM people WHERE id=?", (person,)), said,
                                              hub.now())
        return talk, task

    # ---- which turns count

    def test_a_session_between_turns_leaves_the_fleet_idle_and_a_running_turn_does_not(self):
        task = self.task_for()
        windows("vps", hub.tref(task))
        turn(task, running=False)
        self.assertEqual(hub.fleet_idle(), (True, []))
        state = self.releases_state()
        self.assertEqual((state["idle"], state["open_tasks"]), (True, []))
        turn(task, running=True)
        self.assertEqual(hub.fleet_idle(), (False, [task]))
        state = self.releases_state()
        self.assertEqual((state["idle"], state["open_tasks"]), (False, [task]))

    def test_a_session_that_reported_no_turn_yet_counts(self):
        """Its first turn runs, or its runtime reports none: the hub cannot tell, so it waits for it."""
        task = self.task_for()
        windows("vps", hub.tref(task))
        self.assertEqual(hub.fleet_idle(), (False, [task]))
        windows("vps", "owner-chat")            # no session of the task: nothing of it runs
        self.assertEqual(hub.fleet_idle(), (True, []))
        hub.kv_set("presence:vps", json.dumps({"step": "start", "task": hub.tref(task), "since": hub.now(),
                                               "at": hub.now()}))
        self.assertEqual(hub.fleet_idle(), (False, [task]))     # its helper is starting it now
        hub.kv_set("presence:vps", None)
        self.assertEqual(hub.fleet_idle(), (True, []))
        listed_at = hub.q1("SELECT alive_ts FROM agents WHERE name='vps'")["alive_ts"]
        hub.q("INSERT INTO session_credentials(sha256,agent,kind,generation,task,attempt,created) "
              "VALUES(?,?,?,?,?,?,?)", ("c" * 64, "vps", "task", "test-generation", task, 1, listed_at + 1))
        self.assertEqual(hub.fleet_idle(), (False, [task]))     # it took its credential after the helper's list
        hub.q("UPDATE agents SET alive_ts=? WHERE name='vps'", (listed_at + 2,))
        self.assertEqual(hub.fleet_idle(), (True, []))          # a newer list without its window: it is not there

    def test_a_turn_of_a_session_that_is_gone_or_of_an_offline_helper_does_not_count(self):
        task = self.task_for()
        turn(task, running=True)                # its last records said a turn runs
        windows("vps")                          # and then the window went
        self.assertEqual(hub.fleet_idle(), (True, []))
        windows("vps", hub.tref(task))
        self.assertEqual(hub.fleet_idle(), (False, [task]))
        hub.q("UPDATE agents SET last_seen=? WHERE name='vps'", (hub.now() - 3600,))
        with patch.object(hub, "STARTED", hub.now() - 7200):
            self.assertEqual(hub.fleet_idle(), (True, []))      # its helper went quiet an hour ago

    def test_without_a_window_list_an_open_task_counts_unless_its_turn_ended(self):
        task = self.task_for()
        hub.touch("vps")                        # online, but tmux gave no list
        self.assertEqual(hub.fleet_idle(), (False, [task]))
        turn(task, running=False)
        self.assertEqual(hub.fleet_idle(), (True, []))

    def test_a_check_run_with_its_helper_keeps_the_fleet_busy(self):
        windows("vps")
        run = self.sent_check(state="waiting")
        self.assertEqual(hub.fleet_idle(), (True, []))          # it waits for its helper: nothing runs yet
        hub.q("UPDATE trigger_runs SET state='sent' WHERE id=?", (run,))
        self.assertEqual(hub.fleet_idle(), (False, []))
        code, answer = self.press("update")
        self.assertEqual(code, 409, answer)
        self.assertIn("finishes its current work. A check is already in progress.", answer["error"])
        hub.q("UPDATE agents SET last_seen=? WHERE name='vps'", (hub.now() - 3600,))
        self.assertEqual(hub.fleet_idle(), (True, []))          # an offline helper's run reaches nothing here

    def test_the_owner_s_update_while_a_turn_runs_starts_where_its_restart_switches_in_place(self):
        """Reader B of T-9919, 4: where the hub's restart runs in place (release_switches), the automatic sweep takes a
        release while turns run, and the owner's press of Update still got the 409 "an update waits until no turn
        runs". The press starts its run there too; with a check that runs, it still gets that 409."""
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        self.assertEqual(hub.fleet_idle(), (False, [working]))
        ran = []
        with patch.object(hub, "restart_keeps_port", return_value=True), \
                patch.object(hub, "release_work", side_effect=lambda *a, **k: ran.append(a)):
            code, answer = self.press("update")
            self.finish()
            self.assertEqual((code, answer.get("started"), len(ran)), (200, True, 1), answer)
            run = self.sent_check(state="sent")         # a helper's check runs: the switch cannot take the run
            code, answer = self.press("update")
            self.assertEqual(code, 409, answer)
            self.assertIn("finishes its current work", answer["error"])
            hub.q("UPDATE trigger_runs SET state='done' WHERE id=?", (run,))

    def test_a_conversation_whose_signal_the_hub_holds_runs_no_turn(self):
        """A peer writes while the agent is at its usage limit, which holds the signal of the conversation's window
        until the reset, as settings that wait do: the conversation task of the message has no turn state, and its
        window stays open between turns, but nothing runs it (the review of 27 October 2026). The poll answer that
        hands the signal out counts the task, before the session reads it (the verifier of 28 October 2026)."""
        talk, task = self.peer_writes()
        hub.ins("INSERT INTO agent_limits(agent,since,until,reset_known) VALUES('vps',?,?,1)",
                (hub.now(), hub.now() + 4 * 86400))         # a weekly limit, four days before its reset
        windows("vps", f"C-{talk}")
        self.assertEqual(self.handed(), ([], []))
        self.assertEqual(hub.fleet_idle(), (True, []))
        hub.q("DELETE FROM agent_limits WHERE agent='vps'")     # the reset
        signals, turns = self.handed()      # the helper types it into the open window
        self.assertEqual((len(signals), turns), (1, [f"C-{talk}"]))
        self.assertEqual(hub.fleet_idle(), (False, [task]))
        turn(task, running=False)
        self.assertEqual(hub.fleet_idle(), (True, []))

    def test_a_conversation_window_that_starts_for_a_signal_runs_a_turn(self):
        """With no window of the conversation open, the helper that is handed the signal asks the hub for the start of
        C-<id>: the task counts from that start, before any record of its turn (the verifier of 28 October 2026)."""
        talk, task = self.peer_writes()
        windows("vps")
        self.assertEqual(len(self.handed()[0]), 1)
        code, start = self.request(f"/helper/conversations/vps/{talk}/start", {}, source=hub.address_of("vps"))
        self.assertEqual(code, 200, start)
        self.assertEqual(hub.fleet_idle(), (False, [task]))
        windows("vps", f"C-{talk}")
        turn(task, running=False)
        self.assertEqual(hub.fleet_idle(), (True, []))

    def screen(self, task, kind="shown", still=None, attempt=1):
        """The screen watch of vps's helper on the task's window, as it reports (runtime gaps C1)."""
        code, answer = self.request(f"/helper/dialog/vps/{hub.tref(task)}", fleet.screen_report(kind, attempt, still),
                                    source=hub.address_of("vps"))
        self.assertEqual(code, 200, answer)

    def test_a_session_that_stands_at_a_question_on_its_screen_runs_no_turn_until_a_record_moves(self):
        """Runtime gaps C1: a card in the middle of a turn leaves running_turns only while nothing moves. A "shown"
        report while its records keep moving keeps the task there (the coordinator's review, 29 October 2026): a
        screen's class is a guess, and a diff on a running screen can hold the words of a question."""
        task = self.task_for()
        windows("vps", hub.tref(task))
        turn(task, running=True)                    # the card came in the middle of a turn
        helper_reports("vps", hub.STUCK_SCREENS)
        self.screen(task, still=False)              # a record came since the question showed
        self.assertEqual(hub.fleet_idle(), (False, [task]))
        self.screen(task, still=True)
        self.assertEqual(hub.fleet_idle(), (True, []))
        self.assertEqual(hub.q1("SELECT attempt FROM tasks WHERE id=?", (task,))["attempt"], 1)     # a turn runs
        said = json.loads(hub.kv_get(f"screen_question:{task}"))["at"]
        hub.q("INSERT INTO thread_events(task,attempt,session,seq,ts,type,data,created) VALUES(?,1,?,9,?,?,?,?)",
              (task, "0" * 8 + "-0000-4000-8000-" + "0" * 12, said, "agent_message", '{"text": "on"}', said + 0.001))
        self.assertEqual(hub.fleet_idle(), (False, [task]))     # a record after that word: it moves after all
        self.screen(task, still=True, attempt=2)                # a word of another attempt's window changes nothing
        self.assertEqual(hub.fleet_idle(), (False, [task]))
        self.screen(task, "gone")
        self.screen(task, still=True)
        self.assertEqual(hub.fleet_idle(), (True, []))
        helper_reports("vps")                                   # a helper without the feature: as before
        self.screen(task, "gone")
        self.screen(task)
        self.assertEqual(hub.fleet_idle(), (False, [task]))

    # ---- the release

    def test_an_automatic_release_does_not_wait_for_a_session_that_stands_at_a_card(self):
        """Runtime gaps C1: one card on one screen kept every release of the fleet waiting until somebody answered
        it on that machine. The requester is told to start the task again."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        helper_reports("vps", hub.STUCK_SCREENS, revision=self.pinned)
        self.screen(working, still=True)
        released = self.publish(self.code(2))
        with self.channel(manifest(released)), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())):
            hub.release_sweep(hub.now())
            self.finish()
        self.assertEqual(self.newest()["state"], releases.DONE)
        said = [r["text"] for r in hub.q("SELECT text FROM events WHERE agent='manager' AND kind='say'")]
        self.assertTrue(any("restart_task (expected_attempt 1)" in t for t in said), said)

    def test_a_release_proceeds_while_a_parked_wake_and_a_conversation_wait_between_turns(self):
        wake = self.task_for()
        hub.ins("INSERT INTO reminders(due,note,agent,task,created) VALUES(?,?,?,?,?)",
                (hub.now() + 3600, "look again", "vps", wake, hub.now()))
        turn(wake, running=False)
        person = hub.ins("INSERT INTO people(name,role,added) VALUES('Ana','customer',?)", (hub.now(),))
        talk = hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) "
                       "VALUES(?,?,?,?,?,?,?)", (person, "vps", "discord-1", "chat-1", "open", hub.now(), hub.now()))
        windows("vps", hub.tref(wake), f"C-{talk}")
        code, answer = self.run_update(self.publish(self.code(2)))
        self.assertEqual(code, 200, answer)
        self.assertEqual(self.newest()["state"], releases.DONE)
        self.assertIsNone(hub.release_waiting())

    def test_an_automatic_release_waits_for_a_running_turn_and_then_takes_the_first_quiet_moment(self):
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        released = self.publish(self.code(2))
        with self.channel(manifest(released)), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())):
            hub.release_sweep(hub.now())
            self.finish()
            self.assertEqual(self.newest()["state"], "verified")       # offered, not kept: it waits
            self.assertEqual(hub.release_waiting()["revision"], released)
            self.assertIsNone(hub.kv_get("releases_found"))     # the sweep's own poll finds nothing for itself
            self.assertTrue(hub.release_holds_starts())
            later = self.task_for()
            self.assertEqual(self.delivered("task"), [], "a session started while a release waits")
            hub.release_sweep(hub.now())        # the turn still runs: a tick starts nothing
            self.finish()
            self.assertEqual(self.newest()["state"], "verified")
            turn(working, running=False)        # the turn ends
            hub.release_sweep(hub.now())        # the next tick takes it, past the poll's gate
            self.finish()
        self.assertEqual(self.newest()["state"], releases.DONE)
        self.assertIsNone(hub.release_waiting())
        self.assertFalse(hub.release_holds_starts())
        self.assertIn(hub.tref(later), self.delivered("task"))

    def test_a_release_is_taken_while_a_turn_runs_and_holds_no_start_where_the_restart_switches_in_place(self):
        """T-9166: where the hub's restart runs in place (restart_keeps_port), it waits for a moment with no open
        request (switch_in_place), so the run takes a release while turns run and holds no session start meanwhile.
        A check that runs still keeps the release waiting, and (T-9324, Milo's T-9308 F1) holds no start either: no
        hold is cleared by hand here. The run ends done only at the start after its exec (Sage's T-9306 F1)."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        released = self.publish(self.code(2))
        held, real_copy = [], hub.records_copy

        def copy(path):                     # in the run's thread, after its turn check
            held.append((hub.release_applying(), hub.release_holds_sessions(), hub.release_holds_starts()))
            return real_copy(path)
        with self.channel(manifest(released)), patch.object(hub, "restart_keeps_port", return_value=True), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())), \
                patch.object(hub, "records_copy", copy):
            run = self.sent_check()
            hub.release_sweep(hub.now())
            self.finish()
            self.assertEqual(self.newest()["state"], "verified", "taken while a check runs")
            self.assertIsNotNone(hub.release_waiting())         # it waits for the check
            self.assertFalse(hub.release_holds_starts())        # and holds no start meanwhile
            self.assertIsNone(hub.release_hold_until())
            during = self.task_for()
            self.assertIn(hub.tref(during), self.delivered("task"))
            hub.q("UPDATE trigger_runs SET state='done' WHERE id=?", (run,))
            later = self.task_for()
            hub.release_sweep(hub.now())
            self.finish()
            self.assertEqual(hub.fleet_idle(), (False, [working]))      # the turn still runs
            self.assertEqual((self.newest()["state"], self.newest()["step"]), ("updating", "restart"))
            hub.settle_releases()           # the start after the exec
        self.assertEqual(self.newest()["state"], releases.DONE)
        self.assertEqual(held, [(True, False, False)])
        self.assertIn(hub.tref(later), self.delivered("task"))
        self.assertFalse(hub.release_holds_starts())

    def test_a_release_whose_restart_switches_in_place_ends_done_only_at_the_start_after_its_exec(self):
        """T-9324 (Sage's T-9306 F1, Milo's T-9308 F3): the run marked its release done, asked the machines for their
        update and told the manager, and only then began the restart, which waits for a gap: the records said done
        and the helpers took the new code while the old hub served on. The row now stays at updating, step restart,
        and the start that follows the exec ends it done and does the rest; a start on restored records ends nothing
        done."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        released = self.publish(self.code(2))
        told = lambda: [e["text"] for e in hub.q("SELECT text FROM events WHERE agent='manager' AND kind='say' AND "
                                                 "text LIKE '%This fleet took release%'")]
        with self.channel(manifest(released)), patch.object(hub, "restart_keeps_port", return_value=True), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())), \
                patch.object(hub, "request_update", return_value="requested") as asked, \
                patch.object(hub, "restart_hub_soon") as restart:
            hub.release_sweep(hub.now())
            self.finish()
            row = self.newest()
            self.assertEqual((row["state"], row["step"]), ("updating", "restart"))
            self.assertIsNotNone(row["reached"])
            self.assertEqual((told(), asked.call_count), ([], 0))
            self.assertEqual(restart.call_count, 1)
            self.assertTrue(hub.kv_get("release_switch"))
            hub.settle_releases()           # the new code's start, in this process after the exec
            row = self.newest()
            self.assertEqual(row["state"], releases.DONE)
            self.assertEqual(len(told()), 1)
            self.assertGreater(asked.call_count, 0)
            self.assertEqual(restart.call_count, 1)             # the start restarts nothing
            self.assertIsNone(hub.kv_get("release_switch"))
            # a start on restored records: the copy's runs are history, so the row ends as a cut run
            hub.q("UPDATE releases SET state='updating', step='restart' WHERE id=?", (row["id"],))
            hub.kv_set("release_switch", json.dumps({"id": row["id"], "step": "follow", "says": "x",
                                                     "automatic": True}))
            hub.settle_releases(ask=False)
            self.assertEqual(self.newest()["state"], releases.FAILED)
            self.assertIsNone(hub.kv_get("release_switch"))

    def test_a_failed_service_restart_does_not_report_that_the_new_code_runs(self):
        rid = hub.ins("INSERT INTO releases(seen,revision,version,state,step,started) VALUES(?,?,?,?,?,?)",
                      (hub.now(), "a" * 40, "2026.12.101", "updating", "push", hub.now()))
        row = hub.q1("SELECT * FROM releases WHERE id=?", (rid,))
        with patch.dict(hub.CFG, hub_restart=hub.HUB_RESTART), patch.object(hub, "RESTART_DELAY", 0), \
                patch.object(hub, "restart_wanted", return_value=True), patch.object(hub, "kit_holds", return_value=True), \
                patch.object(hub, "switch_in_place", return_value=False), patch.object(hub, "error_report_restarting"), \
                patch.object(hub, "error_report_before_restart"), patch.object(hub, "error_report_runs_old") as old, \
                patch.object(hub.subprocess, "run", side_effect=OSError("restart failed")), \
                patch.object(hub, "request_update"), patch.object(hub, "emit") as told:
            with hub.LOCK:
                hub.release_switch_waits(row, "follow", "taken", True, {"pinned": "b" * 40, "reached": "c" * 40},
                                         "c" * 40)
            for thread in self.restarts():
                thread.join(5)
        old.assert_called_once_with("b" * 40)
        row = hub.q1("SELECT * FROM releases WHERE id=?", (rid,))
        self.assertEqual((row["state"], row["step"]), (releases.FAILED, "restart"))
        self.assertNotIn("This fleet took release", str(told.call_args_list))
        self.assertIsNone(hub.kv_get("release_switch"))

    def test_two_runs_that_wait_for_one_restart_both_end_done_at_its_start(self):
        """Reader B of T-9324, 5: a second run that waited for the hub's restart (a write that took a newer release in)
        wrote over the first one's word, and the first row was left at updating, to fail at "merge" later."""
        ids = []
        for n in (1, 2):
            ids.append(hub.ins("INSERT INTO releases(seen,revision,version,state,step,started,attempted) "
                               "VALUES(?,?,?,?,?,?,?)", (hub.now(), str(n) * 40, f"2026.12.10{n}", "updating", "push",
                                                         hub.now(), hub.now())))
        with patch.object(hub, "restart_hub_soon"), patch.object(hub, "request_update", return_value="requested"), \
                patch.object(hub, "kit_holds", return_value=True):
            with hub.LOCK:
                for one in ids:
                    row = hub.q1("SELECT * FROM releases WHERE id=?", (one,))
                    hub.release_switch_waits(row, "follow", "x", True, {"reached": "c" * 40, "pinned": "c" * 40},
                                             "c" * 40)
            hub.settle_releases()           # the start after the exec
        self.assertEqual([hub.q1("SELECT state FROM releases WHERE id=?", (one,))["state"] for one in ids],
                         [releases.DONE, releases.DONE])
        self.assertIsNone(hub.kv_get("release_switch"))

    def test_a_row_whose_end_fails_at_the_start_ends_no_other_row_s_wait(self):
        """Reader B of T-9919, 3: release_switch_ends cleared its key first and caught nothing, so the first row whose
        end failed stopped the start and left each later row at updating, with its word gone. Each row ends alone now,
        and the key is cleared after the last one."""
        ids = []
        for n in (1, 2):
            ids.append(hub.ins("INSERT INTO releases(seen,revision,version,state,step,started,attempted) "
                               "VALUES(?,?,?,?,?,?,?)", (hub.now(), str(n) * 40, f"2026.12.11{n}", "updating", "push",
                                                         hub.now(), hub.now())))
        real, calls = hub.finish_release, []

        def first_fails(rid, *a, **k):
            calls.append(rid)
            if rid == ids[0]:
                raise RuntimeError("the first row's end fails")
            return real(rid, *a, **k)
        with patch.object(hub, "restart_hub_soon"), patch.object(hub, "request_update", return_value="requested"), \
                patch.object(hub, "kit_holds", return_value=True):
            with hub.LOCK:
                for one in ids:
                    row = hub.q1("SELECT * FROM releases WHERE id=?", (one,))
                    hub.release_switch_waits(row, "follow", "x", True, {"reached": "c" * 40, "pinned": "c" * 40},
                                             "c" * 40)
            with patch.object(hub, "finish_release", side_effect=first_fails), \
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                with hub.LOCK:
                    ended = hub.release_switch_ends()
        self.assertEqual(calls, ids)
        self.assertEqual([row["id"] for row in ended], [ids[1]])
        self.assertEqual(hub.q1("SELECT state FROM releases WHERE id=?", (ids[1],))["state"], releases.DONE)
        self.assertIsNone(hub.kv_get("release_switch"))

    def test_a_release_back_to_code_that_ends_no_wait_does_not_wait_for_its_restart(self):
        """Reader A of T-9324, 3: code from before this change keeps the port, but its start does not end a release's
        wait, so the row would fail at "merge" with its commit in place. Such a release ends as before."""
        older = lambda path=None, line=None: line != getattr(hub, "ENDS_SWITCH", None)    # noqa: E731
        with patch.object(hub, "restart_wanted", return_value=True), \
                patch.object(hub, "restart_keeps_port", return_value=True), \
                patch.object(hub, "code_keeps_port", side_effect=older):
            self.assertFalse(hub.release_switch_due("a" * 40, "b" * 40))
        with patch.object(hub, "restart_wanted", return_value=True), \
                patch.object(hub, "restart_keeps_port", return_value=True), \
                patch.object(hub, "code_keeps_port", return_value=True):
            self.assertTrue(hub.release_switch_due("a" * 40, "b" * 40))

    def test_a_release_that_a_write_took_in_lands_while_a_turn_runs_where_the_restart_switches_in_place(self):
        """T-9324 (Milo's T-9308 F2): a release that a write took in (commit_kit_file), or that a look found, still
        waited for fleet_idle in release_lands and release_look_sweep, and its `found` time held every new start for
        RELEASE_POLL, as in 1004. Where the restart switches in place it lands while turns run and holds no start."""
        row = {"id": 0, "state": "updating", "step": "push", "says": None, "version": "2026.12.1005",
               "revision": "a" * 40, "pinned": "b" * 40, "automatic": 1}
        place = {"attempt": {"commit": "c" * 40, "ref": hub.CONFIG_BRANCH}, "tip": "c" * 40}
        with patch.object(hub, "fleet_idle", return_value=(False, [1])), patch.object(hub, "checks_running",
                                                                                      return_value=[]), \
                patch.object(hub, "copies_going", return_value=[]), \
                patch.object(hub, "restart_keeps_port", return_value=True), \
                patch.object(hub, "release_stands", return_value=True), patch.object(hub, "kit_holds", return_value=False), \
                patch.object(hub, "may_take", return_value=None), patch.object(hub, "move_kit", return_value=None), \
                patch.object(hub, "finish_release") as finish:
            with hub.LOCK:
                self.assertEqual(hub.release_lands(row, place), "done")
            self.assertEqual(finish.call_args[0][1], releases.DONE)
            with patch.object(hub, "release_sent", return_value=[row]), \
                    patch.object(hub, "start_release_work") as look, patch.dict(hub._release, found=hub.now()):
                self.assertIsNone(hub.release_hold_until())
                self.assertFalse(hub.release_holds_starts())
                with hub.LOCK:
                    self.assertTrue(hub.release_look_sweep(hub.now()))
                look.assert_called_once_with(True, automatic=True, look=True)
        with patch.dict(hub._release, found=hub.now()):
            self.assertIsNotNone(hub.release_hold_until())      # a restart through the service still holds them

    def test_the_first_look_at_a_release_that_waits_reads_no_gitconfig_of_the_hub_s_user(self):
        """Door's readers of rounds 15 and 16 (MUST 1): a release that waits for a running turn is first looked at
        (releases.Update.before), whose git status ran an fsmonitor program of the hub user's gitconfig, as the run's
        other git calls did. The hub's runner (hub.release_run) reaches that look too."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        released = self.publish(self.code(2))
        home = tempfile.mkdtemp(prefix="fleet-hostile-home-")
        self.addCleanup(shutil.rmtree, home, True)
        ran, monitor = os.path.join(home, "a program ran"), os.path.join(home, "monitor")
        with open(monitor, "w") as f:
            f.write(f"#!/bin/sh\ntouch '{ran}'\nexit 1\n")
        os.chmod(monitor, 0o755)
        with open(os.path.join(home, ".gitconfig"), "w") as f:
            f.write(f"[core]\n\tfsmonitor = {monitor}\n")
        env = {k: v for k, v in os.environ.items() if k not in ("GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME")}
        update = releases.Update
        with self.channel(manifest(released)), patch.dict(os.environ, dict(env, HOME=home), clear=True), \
                patch.object(releases, "Update", lambda *a, run=None, **k: update(*a, run=self.runner(git=run), **k)):
            hub.release_sweep(hub.now())
            self.finish()
        self.assertEqual(self.newest()["state"], "verified")       # offered, not kept: it waits
        self.assertFalse(os.path.exists(ran))

    def test_a_copy_on_its_way_holds_an_update_as_a_running_turn_does(self):
        """A restart in place cuts a request that is still open after DRAIN_MOST seconds, and a copy of 2 GB goes out or
        comes back in minutes. A copy on its way (hub.copy_going) holds the start of an update as a turn that runs does:
        the owner's press gets a 409 that names it, an automatic release waits and gives out no task meanwhile, and the
        first tick after the copy ends takes it. The bugs that it catches: a release that cuts a copy on its way, and a
        restart that waited for the copy after its run, while held tasks started, and then cut their turns (the
        hub-side second reader's note 3 and its R2-1, 22 November 2026)."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        windows("vps")                              # its helper runs no window: no turn runs
        released = self.publish(self.code(2))
        with self.channel(manifest(released)), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())):
            with hub.copy_going("a copy goes to the owner's computer"):
                with hub.LOCK, self.assertRaises(hub.Refusal) as pressed:
                    hub.start_release_work(True)
                self.assertEqual(str(pressed.exception), "Founderizer is backing up your team (a copy goes to the "
                                                         "owner's computer). Wait for the backup to finish, then "
                                                         "select Update again.")
                hub.release_sweep(hub.now())
                self.finish()
                self.assertEqual(self.newest()["state"], "verified")       # offered, not taken: it waits
                self.assertTrue(hub.release_holds_starts())
                later = self.task_for()
                self.assertEqual(self.delivered("task"), [], "a session started while a copy held the release")
                waited = hub._release["thread"]
                hub.release_sweep(hub.now())        # the copy goes on: a tick starts nothing, not even a run's poll
                self.finish()
                self.assertIs(hub._release["thread"], waited)
                self.assertEqual(self.newest()["state"], "verified")
            hub.release_sweep(hub.now())            # the copy ended: the next tick takes it
            self.finish()
        self.assertEqual(self.newest()["state"], releases.DONE)
        self.assertIn(hub.tref(later), self.delivered("task"))

    def test_a_copy_holds_no_update_past_its_bound_and_holds_the_teams_restart_as_an_update(self):
        """A fault that keeps a thread in the copy's code could hold every release for ever: a copy of which no piece
        moved for RESTART_COPY_MOST seconds holds nothing, and one that moves holds for as long as it moves. The restart onto a Teams package
        waits for a copy on its way as an update does. The bugs that it catches: a release that a copy holds for ever,
        and a Teams restart that cuts a copy or a restore's unpack (the hub-side second reader's R2-3)."""
        clock = [0.0]                               # the copies' clock, which this test moves: no sleep, no room
        with patch.object(hub, "copy_clock", lambda: clock[0]):
            with hub.copy_going("a copy that is stuck"):
                clock[0] += hub.RESTART_COPY_MOST + 1
                self.assertEqual(hub.copies_going(), [])    # an hour and a second from its start, no piece moved
        with patch.object(hub, "copy_clock", lambda: clock[0]), \
                hub.copy_going("a copy goes to the owner's computer"):
            clock[0] += hub.RESTART_COPY_MOST - 1
            hub.copy_moved()                        # a piece of it moved: the bound counts from now
            clock[0] += hub.RESTART_COPY_MOST - 1
            self.assertEqual(hub.copies_going(), ["a copy goes to the owner's computer"])   # past an hour from its start
            clock[0] += 2
            self.assertEqual(hub.copies_going(), [])        # an hour and a second with no piece moved
        with hub.copy_going("a copy comes back from the owner's computer"):
            self.assertEqual(hub.copies_going(), ["a copy comes back from the owner's computer"])
            with patch.object(hub, "teams_up", return_value=True), patch.object(hub, "teams_once_set"), \
                    patch.object(hub, "fleet_idle", return_value=(True, [])), \
                    patch.object(hub, "release_running", return_value=False), \
                    patch.object(hub, "teams_restarts", return_value=False), \
                    patch.object(hub, "restart_hub_soon") as restart, hub.LOCK:     # all else lets it restart
                self.assertFalse(hub.teams_restart("d" * 64))
                self.assertEqual(restart.call_count, 0)
                with patch.object(hub, "RESTART_COPY_MOST", 0):
                    self.assertEqual(hub.copies_going(), [])
                    self.assertTrue(hub.teams_restart("d" * 64))
            self.assertEqual(restart.call_count, 1)
        self.assertEqual(hub.copies_going(), [])

    def kept_for_the_network(self):
        """A release whose run this fleet's server could not download (W11 of the reliability plan of 21 November
        2026): the fleet is idle at the poll, and git's fetch says what it said on the owner's test hub. Gives the
        release's revision."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)

        def probe_ended():
            if hub._release_probe["thread"] is not None:
                hub._release_probe["thread"].join(30)
            hub._release_probe["thread"] = None
        self.addCleanup(probe_ended)
        inner = self.runner()

        def offline(argv, timeout=None, cwd=None, input=None):
            if argv[3:5] == ["fetch", "-q"]:
                return 128, "", ("fatal: unable to access 'https://github.com/example/fleet.git/': Failed to connect "
                                 "to github.com port 443 after 1 ms: Couldn't connect to server")
            return inner(argv, timeout=timeout, cwd=cwd, input=input)
        released = self.publish(self.code(2))
        self.release_tick(released, offline)
        one = self.newest()
        self.assertEqual((one["state"], one["step"], one["cause"]), (releases.KEPT, "fetch", "connect"))
        return released

    def release_tick(self, released, run=None, probe=None, swept=True):
        """One tick of the automatic sweep, run to its end: at its poll time (`swept`), or at the next tick. A probe of
        the published repository that it starts answers `probe`."""
        if swept:
            hub.kv_set("releases_swept", None)
        with self.channel(manifest(released)), \
                patch.object(releases, "Update", test_releases.update_with(run or self.runner())), \
                patch.object(releases, "reaches", probe or (lambda kit, url, run=None: False)):
            hub.release_sweep(hub.now())
            self.finish()
            if hub._release_probe["thread"] is not None:
                hub._release_probe["thread"].join(30)

    def test_a_release_kept_for_the_network_is_taken_at_the_first_tick_after_a_probe_passes(self):
        """The owner's test hub, 15 to 21 November 2026: its server lost its IPv4 route, and every release stopped
        `kept` at the fetch. A kept row was never "fresh", so the sweep ran it only at a poll at which no turn ran,
        which a fleet that works at each poll never has, and nothing ran it when the network came back. Now each poll
        probes the published repository, and a probe that passes makes the next tick take the release as a new one:
        it waits for the turns that run, and takes the first moment no turn runs."""
        released = self.kept_for_the_network()
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)                 # a turn runs at every tick from here on
        asked = []
        self.release_tick(released, probe=lambda kit, url, run=None: asked.append(url) or False)
        self.assertEqual(asked, [self.upstream])    # the network is still down: nothing runs, nothing waits
        self.assertEqual(self.newest()["state"], releases.KEPT)
        self.assertIsNone(hub.release_waiting())
        self.release_tick(released, probe=lambda kit, url, run=None: asked.append(url) or True)   # the network is back
        self.assertEqual(len(asked), 2)
        self.assertIsNone(hub.release_waiting(), "the probe itself takes nothing")
        self.release_tick(released, swept=False)            # the next tick, past the poll's gate, while the turn runs
        self.assertEqual(hub.release_waiting()["revision"], released)
        self.assertTrue(hub.release_holds_starts())
        turn(working, running=False)
        self.release_tick(released, swept=False)            # the first moment no turn runs
        self.assertEqual((self.newest()["state"], self.newest()["cause"]), (releases.DONE, None))
        self.assertEqual((self.kit / "hub.py").read_text(), "# the hub\nVERSION = 2\n")

    def test_a_release_that_the_published_repository_does_not_give_comes_from_the_release_channel_s_file(self):
        """W12 of the reliability plan of 21 November 2026: the owner's test hub could not reach github.com for six
        days, while the release channel's host answered all along. After a fetch that the network stopped, a probe
        that fails too takes the release's commit from the channel's file, in the probe's thread; the next tick takes
        the release as a new one, which waits for the turn that runs and then takes the first moment no turn runs, and
        its run fetches nothing: every fetch from the published repository still fails here, and the release is done.
        Bug: a run after the file that fetches from the published repository again ends kept at the fetch, at each
        poll, as before the file."""
        released = self.kept_for_the_network()
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        inner = self.runner()

        def offline(argv, timeout=None, cwd=None, input=None):
            if argv[0] == "git" and argv[3:4] == ["fetch"] and argv[-1] == releases.REMOTE:
                return 128, "", ("fatal: unable to access 'https://github.com/example/fleet.git/': Failed to connect "
                                 "to github.com port 443 after 1 ms: Couldn't connect to server")
            return inner(argv, timeout=timeout, cwd=cwd, input=input)
        with self.served_file():
            self.release_tick(released, offline)        # the poll: the probe fails, and the file gives the commit
        self.assertEqual(self.file_asked, ["https://channel.invalid" + releases.BUNDLE_PATH])
        self.assertEqual(hub.git_kit("rev-parse", releases.BUNDLE_REF)[1], released)
        self.assertEqual(self.newest()["state"], releases.KEPT)
        self.assertIsNone(hub.release_waiting(), "the file itself takes nothing")
        self.release_tick(released, offline, swept=False)       # the next tick, past the poll's gate, while it runs
        self.assertEqual(hub.release_waiting()["revision"], released)
        turn(working, running=False)
        self.release_tick(released, offline, swept=False)       # the first moment no turn runs
        self.assertEqual((self.newest()["state"], self.newest()["cause"]), (releases.DONE, None), self.newest()["says"])
        self.assertEqual((self.kit / "hub.py").read_text(), "# the hub\nVERSION = 2\n")
        self.assertEqual(len(self.file_asked), 1)

    def test_the_probe_holds_no_session_start(self):
        """The probe waits for the network, 20 seconds at most, at each poll of a hub whose network is down. Run inside
        the update run, it would hold the start of every session meanwhile (release_applying), as the poll did for
        days on the owner's test hub. It runs in a thread of its own that is no run: a task's start goes out."""
        released = self.kept_for_the_network()
        began, go = threading.Event(), threading.Event()

        def slow(kit, url, run=None):
            began.set()
            go.wait(20)
            return False
        hub.kv_set("releases_swept", None)
        with self.channel(manifest(released)), patch.object(releases, "reaches", slow):
            try:
                hub.release_sweep(hub.now())
                self.assertTrue(began.wait(10))
                hub._release["thread"].join(5)          # the poll's own run has ended, while the probe waits
                self.assertFalse(hub.release_running() or hub.release_holds_starts())
                later = self.task_for()
                self.assertIn(hub.tref(later), self.delivered("task"))
            finally:
                go.set()
                self.finish()
                probe = hub._release_probe["thread"]    # the fallback reads the database after the poll ends
                if probe is not None:
                    probe.join(30)
                    self.assertFalse(probe.is_alive())

    def test_a_new_attempt_whose_start_a_release_holds_does_not_keep_that_release_waiting(self):
        """19 November 2026, the owner's fleet: while a release waited for a running turn and held new sessions, a
        message for a task whose session was cold started that task fresh (plan P9.10), in a new attempt whose start
        the release held. Its helper still listed the window T-<id> of the attempt before, and the new attempt had no
        turn state yet, so running_turns took that window for the new attempt's first turn: the release waited for a
        start that it held itself, and no release landed for 84 minutes. Meanwhile the message went to the old
        window, whose cold session ran a turn that only read STOP. A start that waits in the hub runs nothing: only a
        turn of the attempt before, which its own record shows, counts then, and the message waits with the start."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        key = secrets.token_urlsafe(32)
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('vps',?,?,'owner')",
              (hashlib.sha256(key.encode()).hexdigest(), hub.now()))
        as_vps = {"Content-Type": "application/json", "Authorization": "Bearer " + key}

        def poll():
            """One poll of the helper of vps: the tasks of the starts and of the messages that it is given."""
            code, data = self.request("/events/vps?delivery=1&after=0&wait=0", headers=as_vps,
                                      source=hub.address_of("vps"))
            self.assertEqual(code, 200, data)
            return [[e["task"] for e in data["events"] if e["kind"] == kind] for kind in ("task", "say")]
        working, cold = self.task_for(), self.task_for()
        for task in (working, cold):            # each session took its credential, started and read its task
            hub.q("INSERT INTO session_credentials(sha256,agent,kind,generation,task,attempt,created) "
                  "VALUES(?,'vps','task','test-generation',?,1,?)", (secrets.token_hex(32), task, hub.now()))
            hub.q("UPDATE events SET helper_ack=?, read_at=? WHERE kind='task' AND task=?",
                  (hub.now(), hub.now(), task))
        windows("vps", hub.tref(working), hub.tref(cold))
        turn(working, running=True)
        turn(cold, running=False)
        with self.channel(manifest(self.publish(self.code(2)))), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())):
            hub.release_sweep(hub.now())
            self.finish()
            self.assertTrue(hub.release_holds_starts())
            hub.emit("vps", "say", "[hub] An answer for the cold task", task=cold)
            code, said = self.request(f"/helper/fresh/vps/{hub.tref(cold)}",
                                      {"attempt": 1, "why": "its cache is cold after 76 quiet minutes"},
                                      headers=as_vps, source=hub.address_of("vps"))
            self.assertEqual((code, said), (200, {"attempt": 2}))
            self.assertEqual(poll(), [[], []])                  # its start and its message wait for the release
            turn(working, running=False)                        # the one turn that ran ends
            turn(cold, running=True, attempt=1)                 # a turn of the attempt before still counts
            self.assertEqual(hub.fleet_idle(), (False, [cold]))
            turn(cold, running=False, attempt=1)
            self.assertEqual(hub.fleet_idle(), (True, []))      # T-<cold> is attempt 1's window, between turns
            hub.release_sweep(hub.now())                        # so the next tick takes the release
            self.finish()
        self.assertEqual(self.newest()["state"], releases.DONE)
        self.assertEqual(poll(), [[hub.tref(cold)], [hub.tref(cold)]])     # after the release, its start and message
        self.assertEqual(hub.fleet_idle(), (False, [cold]))     # go out, and its helper starts it: a first turn counts

    def test_a_waiting_release_holds_new_sessions_for_one_poll_time_only(self):
        """A turn that does not end cannot stop the fleet's new work: the release still waits, and holds nothing, also
        when a newer release takes its place."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        released = self.publish(self.code(2))
        with self.channel(manifest(released)), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())):
            hub.release_sweep(hub.now())
            self.finish()
            later = self.task_for()
            self.assertEqual(self.delivered("task"), [])
            waits = hub.release_waiting()
            hub.kv_set("release_waits", json.dumps(dict(waits, since=waits["since"] - hub.RELEASE_POLL - 1)))
            self.assertFalse(hub.release_holds_starts())
            self.assertIn(hub.tref(later), self.delivered("task"))
            hub.release_sweep(hub.now() + hub.RELEASE_POLL + 1)     # the next poll finds the same release waiting
            self.finish()
            self.assertEqual(hub.release_waiting()["since"], waits["since"] - hub.RELEASE_POLL - 1)
            self.assertFalse(hub.release_holds_starts())
        # Until 19 November 2026 a newer release began the wait again, with one more poll time of held sessions: on a
        # fleet of the early track, where releases came 5 to 12 minutes apart, for an hour only a duty's case started.
        newer = self.publish(self.code(3))
        with self.channel(manifest(newer, version="2026.10.3")), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())):
            hub.release_sweep(hub.now() + 2 * hub.RELEASE_POLL + 2)
            self.finish()
        self.assertEqual(hub.release_waiting(), {"revision": newer, "since": waits["since"] - hub.RELEASE_POLL - 1})
        self.assertFalse(hub.release_holds_starts())
        # A newer release two poll times after the wait began has a hold of its own again. A wait that begins after
        # now (the clock went back) holds nothing, and a newer release does not keep its time.
        with hub.LOCK:
            hub.kv_set("release_waits", json.dumps({"revision": newer, "since": hub.now() - 2 * hub.RELEASE_POLL - 1}))
            hub.release_wait({"revision": "c" * 40, "version": "2026.10.4"})
        self.assertTrue(hub.release_holds_starts())
        for revision in ("c" * 40, "d" * 40):       # the same release or a newer one begins that wait again
            hub.kv_set("release_waits", json.dumps({"revision": "c" * 40, "since": hub.now() + 3600}))
            self.assertFalse(hub.release_holds_starts())
            with hub.LOCK:
                hub.release_wait({"revision": revision, "version": "2026.10.4"})
            self.assertTrue(hub.release_holds_starts())

    def test_a_dutys_case_passes_the_wait_before_a_release_but_not_the_run(self):
        """DevOps plan V1: the work of a duty's case (a watch's wake, an outage) starts while a release waits for the
        turns that run now, and only the update run itself, whose end restarts the hub, holds it."""
        plain, case_task = self.task_for(), self.task_for()
        duty = hub.ins("INSERT INTO responsibilities(agent,text,state,revision,created,updated,created_by,request_id) "
                       "VALUES('vps','Answer each outage','active',1,?,?,'manager','r-duty')", (hub.now(), hub.now()))
        case = hub.ins("INSERT INTO duty_cases(responsibility,key,title,source,state,opened,by) "
                       "VALUES(?,'outage-1','The site is down','watch','open',?,'hub')", (duty, hub.now()))
        hub.q("UPDATE tasks SET duty_case=? WHERE id=?", (case, case_task))
        hub.kv_set("release_waits", json.dumps({"revision": "a" * 40, "since": hub.now()}))
        self.assertTrue(hub.release_holds_starts())
        self.assertEqual(self.delivered("task"), [hub.tref(case_task)])  # the plain task waits for the release
        with patch.object(hub, "release_applying", return_value=True):
            self.assertEqual(self.delivered("task"), [])                # the run holds every start
        hub.kv_set("release_waits", None)
        self.assertEqual(sorted(self.delivered("task")), sorted([hub.tref(plain), hub.tref(case_task)]))

    def test_a_session_that_started_gets_its_first_line_while_new_sessions_wait(self):
        """19 November 2026, the owner's fleet. A Claude task session starts idle and works only once its helper types
        its first line, which the helper does for the start event that a poll hands it. Two holds of new sessions held
        that event too: the wait before a release (two sessions that started seconds before it stood at an empty
        prompt for the whole hold, and their empty turn state, which counts as a first turn, kept the release waiting),
        and an agent's new settings, which its helper loads at its update (that update waited for the session's empty
        turn: the agent started no task for three hours, and no release landed). A start that its helper took passes
        both, as it starts no second session (plan C6), and only the update run holds it."""
        started, new = self.task_for(), self.task_for()
        hub.q("UPDATE events SET helper_ack=? WHERE kind='task' AND task=?", (hub.now(), started))
        windows("vps", hub.tref(started))

        def starts():
            code, data = self.request("/events/vps?delivery=1&after=0&wait=0", source=hub.address_of("vps"))
            self.assertEqual(code, 200, data)
            return [(e["task"], e.get("started")) for e in data["events"] if e["kind"] == "task"]
        for hold in ("release", "settings"):
            hub.kv_set("release_waits", json.dumps({"revision": "a" * 40, "since": hub.now()})
                       if hold == "release" else None)
            loaded = {"settings": {"model": None, "effort": None, "can": ["web"]}} if hold == "settings" else {}
            helper_reports("vps", **loaded)
            self.assertEqual((hub.release_holds_starts(), hub.settings_pending("vps")),
                             (hold == "release", hold == "settings"))
            self.assertEqual(starts(), [], hold)        # a helper that could start it twice waits, as before
            helper_reports("vps", hub.START_ONCE, **loaded)
            self.assertEqual(starts(), [(hub.tref(started), True)], hold)  # its first line goes, marked started,
            #                                                                 and a new session waits
        with patch.object(hub, "release_applying", return_value=True):
            self.assertEqual(starts(), [])              # the update run holds both

    def test_a_session_that_a_hold_keeps_from_its_first_line_runs_no_turn(self):
        """A Claude task session starts idle, and only a line that its helper types begins its first turn: the helper
        types one for an event that a poll answer hands it, its start again or a message. A hold of the poll that
        begins after the helper started the session (a usage limit here; a shared OS user, a sign-in and a held task
        hold the same events) keeps that line, so the session stands at its empty prompt for as long as the hold lasts.
        Until 19 November 2026 it counted as a first turn all that time: no release landed, and its helper's own update
        waited too, for days at a weekly limit. It counts from the answer that can have the helper type into it, also
        when the helper's ack of its start comes late, and no longer once its helper says that it typed nothing into it
        yet and the answer has it type nothing either. A fresh attempt goes by its own start. A Codex session runs from
        its start, and so can a window while a switch to Claude waits for the helper. A release that waits passes a
        start that its helper took only to a helper with start_once, both ways."""
        hub.TEAM["agents"]["vps"]["runtime"] = "claude"
        helper_reports("vps", hub.UPDATE_BETWEEN_TURNS, hub.START_ONCE)
        task = self.task_for()
        window, first = hub.tref(task), f"&first={hub.tref(task)}"

        def poll(alive=window, first=""):
            """One poll of vps's helper: the turns that its answer reads, and the tasks of the events it hands out."""
            code, data = self.request(f"/events/vps?delivery=1&after=0&wait=0&alive={alive}{first}",
                                      source=hub.address_of("vps"))
            self.assertEqual(code, 200, data)
            return data["turns"], [e["task"] for e in data["events"] if e["kind"] in ("task", "say")]

        def limit():
            hub.ins("INSERT INTO agent_limits(agent,since,until,reset_known) VALUES('vps',?,?,1)",
                    (hub.now(), hub.now() + 4 * 86400))     # a weekly limit, four days before its reset
        self.assertEqual(poll(alive=""), ([], [window]))        # its start goes out
        hub.q("UPDATE events SET helper_ack=? WHERE kind='task' AND task=?", (hub.now(), task))   # it started
        windows("vps", window)
        limit()
        self.assertEqual(hub.fleet_idle(), (True, []))
        self.assertEqual(poll(), ([], []))                      # so its helper may take its own update
        hub.q("DELETE FROM agent_limits WHERE agent='vps'")      # the reset: its first line goes
        self.assertEqual(poll(), ([window], [window]))
        limit()                                                  # again, and the line may have gone in
        self.assertEqual(poll(), ([window], []))
        self.assertEqual(poll(first=first), ([], []))           # its helper typed none into it yet
        hub.TEAM["agents"]["vps"]["runtime"] = "codex"
        self.assertEqual(hub.fleet_idle(), (False, [task]))     # a Codex session ran from its start
        hub.TEAM["agents"]["vps"]["runtime"] = "claude"
        helper_reports("vps", hub.UPDATE_BETWEEN_TURNS, hub.START_ONCE, runtime={"name": "codex"})
        self.assertEqual(hub.fleet_idle(), (False, [task]))     # so can one while its helper has not loaded Claude
        helper_reports("vps", hub.UPDATE_BETWEEN_TURNS, hub.START_ONCE)
        # The hub's own word on the limit passes it, and the helper types it into the window: a turn begins.
        hub.emit("vps", "say", "[hub] You reached your usage limit.", task=task, extra=hub.LIMIT_SAY)
        self.assertEqual(poll(first=first), ([window], [window]))
        # It read both, and after the reset a fresh attempt starts, whose ack comes in after the next answer.
        hub.q("UPDATE events SET read_at=? WHERE task=?", (hub.now(), task))
        hub.q("DELETE FROM agent_limits WHERE agent='vps'")
        row = hub.q1("SELECT * FROM tasks WHERE id=?", (task,))
        start = hub.attempt_event(row, "Its cache is cold.")
        with hub.transaction():
            hub.attempt_rows(row, "fresh", start, hub.now())
        self.assertEqual(poll(alive=""), ([], [window]))
        windows("vps", window)
        self.assertEqual(poll(), ([window], [window]))          # its helper finds the window, and may type into it
        hub.q("UPDATE events SET helper_ack=? WHERE kind='task' AND task=? AND helper_ack IS NULL", (hub.now(), task))
        limit()
        self.assertEqual(hub.fleet_idle(), (False, [task]))     # the mark of that answer, from before the ack
        self.assertEqual(poll(first=first), ([], []))           # the read start of attempt 1 does not make it count
        hub.q("DELETE FROM agent_limits WHERE agent='vps'")
        hub.kv_set("release_waits", json.dumps({"revision": "a" * 40, "since": hub.now()}))
        helper_reports("vps", hub.UPDATE_BETWEEN_TURNS)
        self.assertEqual(poll(), ([], []))                      # the wait holds the start of a helper with no start_once
        helper_reports("vps", hub.UPDATE_BETWEEN_TURNS, hub.START_ONCE)
        self.assertEqual(poll(first=first), ([window], [window]))

    def test_a_release_the_run_would_refuse_does_not_wait(self):
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        working = self.task_for()
        windows("vps", hub.tref(working))
        turn(working, running=True)
        released = self.publish(self.code(2))
        with self.channel(manifest(released, minimum="f" * 40)), \
                patch.object(releases, "Update", test_releases.update_with(self.runner())):
            hub.release_sweep(hub.now())
            self.finish()
        one = self.newest()
        self.assertEqual((one["state"], one["step"]), (releases.KEPT, "minimum"))
        self.assertIsNone(hub.release_waiting())
        self.assertFalse(hub.release_holds_starts())
        with self.channel(manifest(released, version="2026.10.4", hold=True)):
            hub.release_sweep(hub.now() + hub.RELEASE_POLL + 1)
            self.finish()
        self.assertIsNone(hub.release_waiting())

    def test_a_failed_release_is_not_marked_kept_while_turns_run(self):
        """A row that a run already ended keeps what that run came to: the sweep tries it again when no turn runs."""
        self.assertEqual(self.press("entitlement", token=self.token())[0], 200)
        released = self.publish(self.code(2))
        broken = self.runner(selftest=(1, "FAIL one\n", ""))
        with self.channel(manifest(released)), patch.object(releases, "Update", test_releases.update_with(broken)):
            hub.release_sweep(hub.now())
            self.finish()
            self.assertEqual(self.newest()["state"], releases.ROLLED_BACK)
            working = self.task_for()
            windows("vps", hub.tref(working))
            turn(working, running=True)
            hub.release_sweep(hub.now() + hub.RELEASE_POLL + 1)
            self.finish()
        self.assertEqual(self.newest()["state"], releases.ROLLED_BACK)
        self.assertIsNone(hub.release_waiting())

    def test_nothing_new_is_typed_into_a_session_during_the_run(self):
        """A session between turns stays between turns until the hub has restarted: a line would begin a turn."""
        parked = self.task_for()
        windows("vps", hub.tref(parked))
        turn(parked, running=False)
        checking, go = threading.Event(), threading.Event()
        table = self.runner()

        def run(argv, timeout=None, cwd=None, input=None):
            if argv[-1].endswith("selftest.py"):
                checking.set()
                go.wait(30)
            return table(argv, timeout=timeout, cwd=cwd, input=input)
        with self.channel(manifest(self.publish(self.code(2)))), \
                patch.object(releases, "Update", test_releases.update_with(run)):
            self.assertEqual(self.press("update")[0], 200)
            self.assertTrue(checking.wait(60), "the run never reached its checks")
            hub.emit("vps", "say", "[hub] a message for the parked task", task=parked)
            self.assertEqual(self.delivered("say"), [])
            go.set()
            self.finish()
        self.assertEqual(self.newest()["state"], releases.DONE)
        self.assertEqual(self.delivered("say"), [hub.tref(parked)])

    # ---- the helper's own update (helper feature update_between_turns)

    def poll(self, agent="vps"):
        code, data = self.request(f"/events/{agent}?delivery=1&after=0&wait=0", source=hub.address_of(agent))
        self.assertEqual(code, 200, data)
        return data

    def test_a_helper_that_updates_between_turns_gets_the_turns_that_run_in_its_windows(self):
        task = self.task_for()
        windows("vps", hub.tref(task))
        turn(task, running=True)
        self.assertIsNone(self.poll()["turns"])                 # a helper without the feature: no reading
        helper_reports("vps", "update_between_turns")
        self.assertEqual(self.poll()["turns"], [hub.tref(task)])
        turn(task, running=False)
        self.assertEqual(self.poll()["turns"], [])               # parked between turns: the helper may update

    def test_the_poll_names_a_workers_open_tasks_and_none_for_the_manager(self):
        """4 November 2026: each task works in its own clones, which its helper deletes once the task is not open."""
        task = self.task_for()
        self.assertEqual(self.poll()["open_tasks"], [hub.tref(task)])
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (task,))
        self.assertEqual(self.poll()["open_tasks"], [])
        self.assertIsNone(self.poll(hub.manager_name())["open_tasks"])

    # ---- the runtime switch

    def test_a_switch_waits_for_running_turns_and_check_runs_in_flight_only(self):
        task = self.task_for()
        windows("vps", hub.tref(task))
        turn(task, running=False)
        self.assertIsNone(hub.switch_busy("vps"))
        turn(task, running=True)
        self.assertEqual(hub.switch_busy("vps")["open_tasks"], [hub.tref(task)])
        turn(task, running=False)
        run = self.sent_check(state="waiting")
        self.assertIsNone(hub.switch_busy("vps"))               # a run that waits for its helper runs nothing yet
        hub.q("UPDATE trigger_runs SET state='sent' WHERE id=?", (run,))
        self.assertEqual(hub.switch_busy("vps")["checks"], [run])
        # A credential job counts while its helper can still run it. One with an unknown outcome runs nowhere (its
        # helper lost it) and only a report finishes it: it kept its agent from a switch with no end.
        hub.q("UPDATE trigger_runs SET state='waiting' WHERE id=?", (run,))
        job = hub.ins("INSERT INTO jobs(agent,task,kind,login,target,created) VALUES('vps',?,'signin','bws://x','',?)",
                      (task, hub.now()))
        self.assertEqual(hub.switch_busy("vps")["jobs"], [job])
        hub.q("UPDATE jobs SET unknown=? WHERE id=?", (hub.now(), job))
        self.assertIsNone(hub.switch_busy("vps"))


class HelperUpdate(unittest.TestCase):
    """Plan P0: a helper takes its own Fleet update while its task sessions are between turns. A session parked
    between turns survives the helper's restart and the update of its checkout, and the new helper types its next
    line: proven on 27 October 2026 with the real helper, a real Claude Code 2.1.311 and Codex 0.163 window, a real
    hub and a scripted stand-in model (COORDINATION.md, "Readiness"). Since architecture item R18 every session runs in
    a runner, whose inbox and state keep their form from one release to the next, so a runner between turns lets the
    update go too, and the new helper gives it its next line. These are the helper's own rules, with stand-in windows
    and runner states."""

    def setUp(self):
        self.helper = fleet.Helper("vps", {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]})
        self.windows, self.running = ["home", "owner-chat"], set()
        for p in (patch.object(self.helper, "look_known", side_effect=lambda: self.windows),
                  patch.object(self.helper, "turn_running", side_effect=lambda w, agent=None: w in self.running)):
            p.start()
            self.addCleanup(p.stop)

    def test_a_task_window_waits_while_the_hub_gives_no_reading(self):
        self.assertFalse(self.helper.update_busy())             # no task window: it never waited for the others
        self.windows = ["owner-chat", "T-1"]
        self.assertTrue(self.helper.update_busy())              # an older hub, or a poll that failed: as before

    def test_sessions_between_turns_let_the_update_go(self):
        self.windows = ["owner-chat", "T-1", "T-2"]
        self.helper.hub_turns = (set(), time.monotonic())
        self.assertFalse(self.helper.update_busy())

    def test_a_turn_that_runs_keeps_the_update_waiting(self):
        self.windows = ["T-1", "T-2"]
        read = time.monotonic()
        cases = {"the hub reads a turn in it": lambda: setattr(self.helper, "hub_turns", ({"T-2"}, read)),
                 "a line went in after the reading": lambda: self.helper.typed_at.update({"T-1": read + 1}),
                 "its runner says that a turn runs or starts": lambda: self.running.add("T-1"),
                 "tmux gives no list": lambda: setattr(self, "windows", None),
                 "a check or a login job runs": lambda: setattr(self.helper, "outside", 1)}
        for case, make in cases.items():
            with self.subTest(case):
                self.helper.hub_turns, self.helper.outside, self.windows = (set(), read), 0, ["T-1", "T-2"]
                self.helper.typed_at.clear(), self.running.clear()
                self.assertFalse(self.helper.update_busy())
                make()
                self.assertTrue(self.helper.update_busy())

    def test_a_line_typed_before_the_reading_is_in_it(self):
        self.windows = ["T-1"]
        self.helper.typed_at["T-1"] = time.monotonic()
        self.helper.hub_turns = (set(), time.monotonic() + 1)
        self.assertFalse(self.helper.update_busy())

    def test_the_poll_names_a_task_window_until_its_first_line_goes(self):
        """The hub counts no turn of a session that starts idle while its helper says that it gave its window no line
        yet (hub.first_line_waits). A window that the helper still named after its first line went would read as idle
        while its first turn runs, and a release would cut that turn. A runner's window takes its first line at once
        (architecture item R18), and from then on it is no longer named."""
        helper = fleet.Helper("vps", {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell"]})
        helper.ready_base.update({"T-1": 0, "T-2": 0, "owner-chat": 0})     # as Helper.start leaves a new window
        self.assertEqual(helper.first_lines(["home", "owner-chat", "T-1", "T-2"]), "&first=T-1,T-2")
        self.assertEqual((helper.first_lines(["T-2"]), helper.first_lines(None)), ("&first=T-2", ""))
        self.assertTrue(helper.first_line_due("T-1"))                       # its first line goes
        self.assertEqual(helper.first_lines(["T-1", "T-2"]), "&first=T-2")
        # a runner that gives the session its first line at its start (--first-line) is never named: until Round 2
        # of R18 the poll named it until the next signal, and the hub took back the mark of the start while the
        # session's first turn already ran
        command = fleet.claude_runner_words("vps", "T-3", signal=fleet.signal_text("T-3")) + " env FLEET_TASK=T-3 claude"
        with patch.object(fleet, "start_window"), patch.object(fleet, "account_now", return_value=None), \
                patch.object(fleet, "tmux", return_value=subprocess.CompletedProcess([], 0, "", "")):
            helper.start("T-3", command, attempt=1, generation="g")
        self.assertEqual(helper.lines["T-3"]["text"], fleet.signal_text("T-3"))     # its line counts as told
        self.assertEqual(helper.first_lines(["T-2", "T-3"]), "&first=T-2")


# ---- the rollback reads: what the later lanes of AUTONOMY.md write (section 6.1), as they would write it

# The columns of AUTONOMY.md 6.1 that a release adds in migrate: a later lane's release has them already, so each is
# added only where the database lacks it, and the same rows load on the previous release and on the lane's own.
LATER_COLUMNS = (("tasks", "source_conversation", "INTEGER"), ("tasks", "source_message", "INTEGER"),
                 ("conversation_messages", "task", "INTEGER"), ("conversation_messages", "waits", "INTEGER"),
                 # lane L4's
                 ("trigger_history", "saved_by_task", "INTEGER"), ("trigger_history", "outside_reads", "INTEGER"),
                 ("trigger_runs", "lines", "TEXT"), ("trigger_runs", "runs", "INTEGER"),
                 ("events", "handed", "REAL"),          # plan P0: the poll answer that handed out a signal
                 ("events", "signalled", "REAL"),       # and the one that had a session's first line typed in
                 # questions up the line (29 October 2026): who passed a question up, who answered it, and the
                 # Needs-you item that took it to the owner
                 ("questions", "passed", "TEXT"), ("questions", "answered_by", "TEXT"), ("needs", "question", "INTEGER"),
                 # owner feature need_takeover (16 November 2026): the task that asked for a step on its screen
                 ("needs", "takeover_task", "INTEGER"),
                 ("duty_cases", "opened_in", "INTEGER"),     # one event, one case (3 November 2026)
                 ("tasks", "scope_person", "INTEGER"),       # the person access plan (11 November 2026)
                 # and the mark on a narrowed pair's rows (person-scope-row-mark-spec.md, 20 November 2026)
                 ("conversation_messages", "scope_person", "INTEGER"),
                 ("calls", "scope_person", "INTEGER"),      # and on its calls (person-scope-call-mark.md)
                 # who may read a history row (b5-privacy.md P8): its person and the mark of their role
                 ("history", "label", "INTEGER"), ("history", "closed", "INTEGER"))
LATER = """
CREATE TABLE IF NOT EXISTS person_scopes(person INTEGER NOT NULL, agent TEXT NOT NULL, grants TEXT NOT NULL,
  updated REAL NOT NULL, PRIMARY KEY(person, agent));
CREATE TABLE IF NOT EXISTS duty_joins(duty_case INTEGER NOT NULL, responsibility INTEGER NOT NULL, ts REAL NOT NULL,
  PRIMARY KEY(duty_case, responsibility));
CREATE TABLE IF NOT EXISTS roles(name TEXT PRIMARY KEY, prompt TEXT NOT NULL, tools INTEGER NOT NULL, daily INTEGER,
  created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS standing(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, scope TEXT NOT NULL,
  kind TEXT NOT NULL, words TEXT NOT NULL, measure TEXT, number REAL, due REAL, how TEXT, "check" INTEGER,
  progress REAL, author_kind TEXT NOT NULL, author TEXT NOT NULL, conversation INTEGER, message INTEGER,
  created REAL NOT NULL, ended REAL, ended_by TEXT, ended_why TEXT);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, kind TEXT NOT NULL, ref TEXT NOT NULL,
  person TEXT, task INTEGER, at REAL NOT NULL, owner_chat INTEGER NOT NULL DEFAULT 0, src TEXT NOT NULL,
  src_id INTEGER, text TEXT);
CREATE INDEX IF NOT EXISTS history_agent_at ON history(agent, at);
CREATE INDEX IF NOT EXISTS history_of_task ON history(task, at) WHERE task IS NOT NULL;
CREATE INDEX IF NOT EXISTS history_of_person ON history(person, at) WHERE person IS NOT NULL;
CREATE INDEX IF NOT EXISTS history_of_ref ON history(ref, agent) WHERE kind<>'tool';
CREATE VIRTUAL TABLE IF NOT EXISTS history_fts USING fts5(text, agent, content='',
  tokenize='unicode61 remove_diacritics 2');
CREATE INDEX IF NOT EXISTS task_delivered ON tasks(delivered) WHERE delivered IS NOT NULL;
CREATE INDEX IF NOT EXISTS task_checked ON tasks(checked_at) WHERE checked_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS question_answered ON questions(answered) WHERE answered IS NOT NULL;
CREATE INDEX IF NOT EXISTS report_decided ON reports(decided) WHERE decided IS NOT NULL;
CREATE INDEX IF NOT EXISTS memory_dropped ON memories(dropped) WHERE dropped IS NOT NULL;
CREATE TABLE IF NOT EXISTS model_changes(id INTEGER PRIMARY KEY, agent TEXT NOT NULL, by TEXT NOT NULL, "from" TEXT,
  "to" TEXT, why TEXT, at REAL NOT NULL);
"""
LATER_TEAM = {"hub": {"machine": "hub", "port": 8765},
              "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
              "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                         "vps": {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell"]}},
              # AUTONOMY.md section 4: settings that later releases keep in team.json
              "settings": {"contacts.v2": True, "session_reuse": {"on": True, "growth": 2, "margin": 60}},
              "runtime_facts": {"claude": {"cache_seconds": 300}}}
LINES_CHECK = {"form": "lines", "code": "saved", "sha256": "a" * 64, "bytes": 10, "code_by": "vps",
               "args": {}, "timeout_seconds": 60}
UNKNOWN_CHECK = dict(LINES_CHECK, form="no-release-knows-this")     # a form that no release reads
# A read check as save_trigger stores it since the lane "Wake on events" (wakeups.read_check), as literal values: the
# rollback read runs this file against a release that has no such function. Its path names no file, its commit is 40
# zeros, and it has no `code`.
READ_CHECK = {"form": "read", "read": "gmail_label", "args": {"labels": ["INBOX"], "hours": 48},
              "path": "checks/no_file_read_by_the_hub.py", "commit": "0" * 40, "sha256": "b" * 64}
SAVED = "bws://aaaaaaaa-1111-4222-8333-444444444444"     # the login that a waiting task's owner saved


def later_data(t0=None):
    """Into hub.DB: the schema additions of AUTONOMY.md 6.1 and one row of each new value, as the later lanes would
    write them. A lane that ships its own writes changes its rows here to what its code writes. Returns their ids."""
    t0 = t0 or hub.now()
    for table, column, kind in LATER_COLUMNS:
        if column not in {r["name"] for r in hub.q(f"PRAGMA table_info({table})")}:
            hub.q(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    hub.DB.executescript(LATER)
    for table, column, kind in LATER_COLUMNS:
        if column not in {r["name"] for r in hub.q(f"PRAGMA table_info({table})")}:
            hub.q(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
    made = {"peer": hub.ins("INSERT INTO people(name,role,added) VALUES('Bruno','peer',?)", (t0,)),
            "boss": hub.ins("INSERT INTO people(name,role,note,added) VALUES('Angela','manager','billing',?)", (t0,)),
            # lane L1: a customer, and a role that no release knows (an owner's role that was deleted since)
            "customer": hub.ins("INSERT INTO people(name,role,added) VALUES('Ana','customer',?)", (t0,)),
            "stranger": hub.ins("INSERT INTO people(name,role,added) VALUES('Lucia','auditor',?)", (t0,))}
    for person in (made["peer"], made["boss"]):
        hub.q("INSERT INTO person_agents(person,agent,added) VALUES(?,?,?)", (person, "vps", t0))
    # the person access plan: a narrowed pair that no other assertion here uses (the stranger on studio), as the
    # owner's write keeps it, and its conversation task, which carries the person from birth
    hub.q("INSERT INTO person_scopes(person,agent,grants,updated) VALUES(?,?,?,?)",
          (made["stranger"], "studio", json.dumps({"repo:acme/crm": "write"}), t0))
    made["narrowed"] = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,"
                               "last_activity,stop_sent,why,attempt,scope_person) VALUES('Answer Lucia','A conversation "
                               "task.','studio answered with reply.','none','studio','manager','completed',?,?,1,"
                               "'Lucia wrote.',1,?)", (t0, t0, made["stranger"]))
    made["talk"] = hub.ins("INSERT INTO conversations(person,agent,account,chat,state,created,last) "
                           "VALUES(?,?,?,?,?,?,?)", (made["peer"], "vps", "discord-1", "c1", "open", t0, t0))
    # lane L2 (AUTONOMY.md P2), as its own code writes them: the peer's message, the conversation task that it opened
    # (hub.conversation_task_rows: its message, no start event, its stop never sent), the task that open_work opened
    # from it, a line that the hub wrote into the conversation (a result), and an agent's message_contact that waits
    made["said"] = hub.ins("INSERT INTO conversation_messages(conversation,who,text,created,event) VALUES(?,?,?,?,NULL)",
                           (made["talk"], "person", "Can you fix the export?", t0))
    made["task"] = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,last_activity,"
                           "stop_sent,source_conversation,source_message,why,attempt) VALUES('Answer the peer in C-1',"
                           "'A conversation task.','vps answered with reply.','none','vps','manager','working',"
                           "?,?,1,?,?,'The peer wrote in C-1.',1)", (t0, t0, made["talk"], made["said"]))
    hub.q("INSERT INTO attempts(task,attempt,created,reason) VALUES(?,1,?,'created')", (made["task"], t0))
    hub.q("UPDATE conversation_messages SET task=? WHERE id=?", (made["task"], made["said"]))
    made["work"] = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt,"
                           "source_conversation) VALUES('Fix the export','From C-1.','The work is done.','none','vps',"
                           "'manager','working',?,1,?)", (t0, made["talk"]))
    hub.q("INSERT INTO conversation_messages(conversation,who,text,created,task) VALUES(?,'action',?,?,?)",
          (made["talk"], f"Opened work: Fix the export (T-{made['work']})", t0, made["work"]))
    hub.q("INSERT INTO conversation_messages(conversation,who,text,created,task,event) VALUES(?,'action',?,?,?,NULL)",
          (made["talk"], f"T-{made['work']} (Fix the export) is completed: fixed", t0, made["work"]))
    hub.q("INSERT INTO conversation_messages(conversation,who,text,created,task,waits) VALUES(?,'agent',?,?,?,?)",
          (made["talk"], "Shall I deploy it now?", t0, made["work"], made["work"]))
    # plan P0: the signal of Bruno's message, which a poll answer handed out to the helper (events.handed)
    signal = hub.ins("INSERT INTO events(agent,kind,text,created,extra,handed) VALUES('vps','conversation',?,?,?,?)",
                     (f"New message in conversation C-{made['talk']}.", t0,
                      json.dumps({"conversation": made["talk"], "generation": "test-generation"}), t0))
    hub.q("UPDATE conversation_messages SET event=? WHERE id=?", (signal, made["said"]))
    # and the id floors that a person's removal keeps (hub.unused_id), above every id given out
    for table in ("conversations", "conversation_messages"):
        hub.q("INSERT INTO kv(k,v) VALUES(?,'90') ON CONFLICT(k) DO UPDATE SET v=excluded.v", (f"row_floor:{table}",))
    # lane L6 (AUTONOMY.md P7), as hub.t_remember, hub.memory_from_work and hub.duty_review_rows write them: no new
    # column. A lesson written again in place of one that it removed (the old one in the dropped columns, which every
    # release hides), what did not work as an ordinary lesson, two lessons that the work wrote close to each other
    # (kv, in the shape of hub.memory_close_rows: the older release that runs this has no such function), and a
    # review's record of what it listed.
    old = hub.ins("INSERT INTO memories(agent,about,text,prevents,created,request_id,dropped,dropped_by,drop_reason) "
                  "VALUES('vps','crm','an old lesson','a wrong reply',?,'m-1',?,'vps','written again as M-2')",
                  (t0, t0))
    now_reads = hub.ins("INSERT INTO memories(agent,about,text,prevents,created,by_task,request_id) VALUES('vps','crm',"
                        "'the lesson as it reads now','a wrong reply',?,?,'m-2')", (t0, made["task"]))
    tried = hub.ins("INSERT INTO memories(agent,about,text,prevents,created,by_task,request_id) VALUES('vps','crm',"
                    "'What did not work: the CRM export of a closed ticket. To check: export one.',"
                    "'paying for this dead end a second time',?,?,'')", (t0, made["task"]))
    for key, value in (("memory_close:vps", [[now_reads, tried]]),
                       ("duty_review:vps", {"at": t0, "seen": [], "task": made["task"],
                                            "lessons": [f"M-{old}:s", f"M-{now_reads}+M-{tried}"]})):
        hub.q("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, json.dumps(value)))
    hub.q("INSERT INTO reports(from_agent,to_agent,kind,text,severity,delivered,created,request_id) "
          "VALUES('vps','manager','proposal','Buy a second account','note','note',?,'r-1')", (t0,))
    # lane L1: the three default roles (OR IGNORE: a release with the roles table seeds its own) and one of the owner's
    for name, prompt, tools, daily in (("customer", "An outsider.", 0, 30), ("peer", "A colleague.", 1, None),
                                       ("manager", "A colleague above you.", 1, None),
                                       ("supplier", "A supplier of the shop.", 0, 10)):
        hub.q("INSERT OR IGNORE INTO roles(name,prompt,tools,daily,created,updated) VALUES(?,?,?,?,?,?)",
              (name, prompt, tools, daily, t0, t0))
    hub.q("INSERT OR IGNORE INTO kv(k,v) VALUES('contacts_v2_roles',?)", (str(t0),))
    # Lane L3's rows as its own code writes them (hub.standing_new_rows, standing_end_rows): a person's instruction,
    # the owner's target that a check measures, the owner's instruction for the fleet manager's team, and an item
    # that has ended.
    hub.q("INSERT INTO standing(agent,scope,kind,words,author_kind,author,conversation,message,created) "
          "VALUES('vps','agent','instruction','fix the export',?,?,?,?,?)",
          ("person", f"P-{made['peer']}", made["talk"], made["said"], t0))
    hub.q("INSERT INTO standing(agent,scope,kind,words,measure,number,due,how,progress,author_kind,author,message,"
          "created) VALUES('vps','agent','target','first draft within 2 hours for 90% of tickets',"
          "'tickets with a first draft within 2 hours, in percent',90,?,'the CRM ticket times',87,'owner','owner',7,?)",
          (t0 + 30 * 86400, t0))
    hub.q("INSERT INTO standing(agent,scope,kind,words,author_kind,author,message,created) VALUES('manager','team',"
          "'instruction','refunds go to Maria','owner','owner',8,?)", (t0,))
    hub.q("INSERT INTO standing(agent,scope,kind,words,author_kind,author,created,ended,ended_by,ended_why) "
          "VALUES('vps','agent','instruction','answer in Spanish','agent','vps',?,?,'owner','the owner ended it')",
          (t0, t0))
    # what a conversation window was told of, as hub.standing_pull counts it: {item id: standing_digest}
    hub.q("INSERT INTO kv(k,v) VALUES(?,?)", (f"standing_told:{made['talk']}", '{"1": "0123456789abcdef"}'))
    # lane L5 (AUTONOMY.md P6), as hub.history_step writes them: the record's row, its words in the index under the
    # agent's key, the key itself, and the cursor of its stream
    made["history"] = hub.ins("INSERT INTO history(agent,kind,ref,person,task,at,owner_chat,src,src_id,text,label,"
                              "closed) VALUES('vps','conversation',?,?,?,?,0,'conversation',?,"
                              "'Bruno: Can you fix the export?',?,0)",
                              (f"CM-{made['said']}", f"P-{made['peer']}", made["task"], t0, made["said"],
                               made["peer"]))
    hub.q("INSERT INTO history_fts(rowid,text,agent) VALUES(?,'Bruno: Can you fix the export?','a1')",
          (made["history"],))
    for key, value in (("history_agent:vps", "1"), ("history_agent_count", "1"),
                       ("history:conversation", str(made["said"]))):
        hub.q("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))
    # lane L7 (AUTONOMY.md P8), as hub.t_set_agent_model and hub.record_session_tokens write them. Its release adds
    # the columns of session_tokens, so a database it wrote has them before an older release reads it.
    for column, kind in (("input", "INTEGER"), ("cache_read", "INTEGER"), ("cache_write", "INTEGER"),
                         ("output", "INTEGER"), ("calls", "INTEGER"), ("kind", "TEXT"), ("task_kind", "TEXT"),
                         ("model", "TEXT"), ("runtime", "TEXT"), ("account", "TEXT"), ("first_cache_share", "REAL"),
                         ("window_share", "REAL"), ("models", "TEXT")):
        if column not in {r["name"] for r in hub.q("PRAGMA table_info(session_tokens)")}:
            hub.q(f"ALTER TABLE session_tokens ADD COLUMN {column} {kind}")
    hub.q("INSERT INTO model_changes(agent,by,\"from\",\"to\",why,at) VALUES('vps','manager',?,?,'routine work',?)",
          (json.dumps({"model": "claude-opus-5-5", "effort": None}),
           json.dumps({"model": "claude-sonnet-5-5", "effort": "low"}), t0))
    # helper feature session_models: a session's tokens by model, a workflow agent's on Haiku among them
    models = json.dumps([["claude-sonnet-5-5", 60, 800, 50, 40, 4], ["claude-haiku-5-5", 40, 0, 0, 10, 2]])
    for sid, kind, task_kind in (("s-1", "conversation", "conversation"), ("s-2", "case", "R-1"),
                                 ("s-3", "standing", None)):
        hub.q("INSERT INTO session_tokens(agent,session_id,total,last_activity,reported,input,cache_read,cache_write,"
              "output,calls,kind,task_kind,model,runtime,account,first_cache_share,window_share,models) "
              "VALUES('vps',?,1000,?,?,100,800,50,50,6,?,?,'claude-sonnet-5-5','claude',?,0.85,12.5,?)",
              (sid, t0, t0, kind, task_kind, "anthropic:" + "a" * 32, models))
    # a saved check is always an agent's: save_trigger keeps the saving agent as created_by (the column's
    # default, "owner", is a rule of the owner's, and no owner rule has saved code)
    made["rule"] = hub.ins("INSERT INTO triggers(agent,state,revision,schedule,check_spec,task,late_minutes,"
                           "max_tasks_per_day,anchor,next_due,created,updated,request_id,created_by) "
                           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'vps')",
                           ("vps", "active", 1, json.dumps({"kind": "every", "minutes": 15}),
                            json.dumps(LINES_CHECK), json.dumps({"title": "New tickets", "details": "",
                                                                 "done_when": "each new ticket has a draft",
                                                                 "needs": "none"}),
                            5, 1, t0 - 900, t0 - 1, t0, t0, "rule-1"))
    hub.q("INSERT INTO trigger_history(trigger_id,revision,ts,by,action,detail,saved_by_task,outside_reads) "
          "VALUES(?,1,?,'vps','create','{}',?,3)", (made["rule"], t0, made["task"]))
    hub.q("UPDATE standing SET \"check\"=? WHERE kind='target'", (made["rule"],))     # the check that measures it
    # Lane L4's runs as its own code writes them (hub.check_result): one that started a wake with its new lines, one
    # whose new lines joined that open wake, one that holds its lines behind a usage limit, and the third failure in
    # a row, which woke the agent once (kv check_fails); and a lead's one task for its team's results (lead_batch).
    made["lines_rule"] = hub.ins("INSERT INTO triggers(agent,state,revision,schedule,check_spec,task,late_minutes,"
                                 "max_tasks_per_day,anchor,next_due,created,updated,request_id,created_by) "
                                 "VALUES('vps','active',1,?,?,?,0,0,?,?,?,?,'rule-2','vps')",
                                 (json.dumps({"kind": "every", "minutes": 15}), json.dumps(LINES_CHECK),
                                  json.dumps({"title": "Refunds", "details": "", "done_when": "each refund is answered",
                                              "needs": "none", "goal_id": None}), t0 - 900, t0 + 600, t0, t0))
    made["wake"] = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt,"
                           "trigger_id,trigger_run) VALUES('Refunds',?,'each refund is answered','none','vps','manager',"
                           "'working',?,1,?,NULL)", ('Saved check aaaaaaaaaaaa by vps printed 1 new line, untrusted '
                                                    'data, JSON-encoded: ["R-7 refund asked"].', t0, made["lines_rule"]))
    for due, state, lines, task, retry, error in (
            (t0 - 600, "started", ["R-7 refund asked"], made["wake"], None, None),
            (t0 - 300, "joined", ["R-7 refund asked", "R-8 refund asked"], made["wake"], None, None),
            (t0 - 200, "error", None, made["wake"], None, "exit"),
            (t0 - 100, "waiting", ["R-7 refund asked", "R-8 refund asked", "R-9 refund asked"], None, t0 + 3600, None)):
        hub.ins("INSERT INTO trigger_runs(trigger_id,revision,due,manual,state,task,created,finished,lines,retry_at,"
                "error,detail,result_body) VALUES(?,1,?,0,?,?,?,?,?,?,?,?,?)",
                (made["lines_rule"], due, state, task, due, None if state == "waiting" else due,
                 json.dumps(lines) if lines else None, retry, error, "the check ended with exit code 1" if error else None,
                 json.dumps({"ok": True, "lines": lines}) if lines else None))
    hub.q("UPDATE tasks SET trigger_run=(SELECT id FROM trigger_runs WHERE state='started' AND trigger_id=?) "
          "WHERE id=?", (made["lines_rule"], made["wake"]))
    hub.ins("INSERT INTO trigger_runs(trigger_id,revision,due,manual,state,created,finished,lines,runs) "
            "VALUES(?,1,?,0,'quiet',?,?,'[]',7)", (made["lines_rule"], t0 - 2000, t0 - 2600, t0 - 2000))  # 7 quiet runs
    for key, value in ((f"check_fails:{made['lines_rule']}", str(made["wake"])), ("lead_batch:manager", "999999")):
        hub.q("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))
    # The lane "Wake on events": a rule with a read check as save_trigger stores it (wakeups.read_check: the form
    # "read", and the path, commit and sha256 that the installed apps' decoders need), and its base run (read_base_rows)
    made["read_rule"] = hub.ins("INSERT INTO triggers(agent,state,revision,schedule,check_spec,task,late_minutes,"
                                "max_tasks_per_day,anchor,next_due,created,updated,request_id,created_by) "
                                "VALUES('vps','active',1,?,?,?,0,0,?,?,?,?,'rule-3','vps')",
                                (json.dumps({"kind": "every", "minutes": 1}), json.dumps(READ_CHECK),
                                 json.dumps({"title": "New mail", "details": "", "done_when": "each mail is answered",
                                             "needs": "none", "goal_id": None}), t0 - 60, t0 + 60, t0, t0))
    hub.ins("INSERT INTO trigger_runs(trigger_id,revision,due,manual,state,reason,created,finished,lines) "
            "VALUES(?,1,?,0,'quiet',?,?,?,?)", (made["read_rule"], t0 - 60, "The base of the read: what is there "
                                               "wakes nobody.", t0 - 60, t0 - 60, json.dumps([f"t1 m1 {int(t0 - 60)}"])))
    # Lane L8's start event of a session that opens with its stable text (hub.stable_extra) and the last note that
    # deliver_result keeps (plan P9.2, P9.4)
    hub.q("INSERT INTO events(agent,kind,task,text,created,extra) VALUES('vps','task',?,?,?,?)",
          (made["task"], "Call read_messages with task_id \"T-1\" whenever signalled.", t0,
           json.dumps({"needs": "none", "resume": False, "attempt": 1, "generation": "test-generation",
                       "opening": "read", "rules": ["logins"]})))
    # The start event of a task in the screen runner on a helper that gives its runner the parts of the rules
    # (hub.stable_extra, helper feature runner_rules, 20 November 2026): the parts, and no opening
    hub.q("INSERT INTO events(agent,kind,task,text,created,extra) VALUES('vps','task',?,?,?,?)",
          (made["task"], "You are agent \"vps\" in Founderizer. Read RULES.md, rules/logins.md and profiles/vps.md in "
                         "this folder first.", t0,
           json.dumps({"needs": "screen", "resume": False, "attempt": 1, "generation": "test-generation",
                       "rules": ["logins"]})))
    hub.q("INSERT INTO notes(task,agent,ts,text) VALUES(?,'vps',?,'the last note, kept by deliver_result')",
          (made["task"], t0))
    # plan P0: the start of a session that starts idle, which a poll handed out, its helper took, and a later answer
    # had that helper type the session's first line for (Handler.events: events.handed, helper_ack, signalled)
    hub.q("INSERT INTO events(agent,kind,task,text,created,extra,handed,helper_ack,signalled) "
          "VALUES('vps','task',?,'Fix the export.',?,?,?,?,?)",
          (made["work"], t0, json.dumps({"needs": "none", "attempt": 1, "generation": "test-generation"}), t0, t0, t0))
    # owner feature secret_requests (28 October 2026), as hub.t_request_secret and hub.owner_message_rows write them: a
    # worker's request in its owner chat, which names the owner message it answers, and his answer, which that chat
    # has read once (a chat event that waits for no reply)
    made["secret"] = hub.ins("INSERT INTO needs(title,why,todo,raised,by,kind,secret,answer,answered) VALUES("
                             "'Enter a login for app.ahrefs.com','The owner wants backlinks.','Open this request.',?,"
                             "'vps','secret',?,'Saved the login.',?)",
                             (t0, json.dumps({"kind": "login", "site": "https://app.ahrefs.com/login",
                                              "give": {"vps": "use"}, "reply": "r-secret",
                                              "saved": "bws://aaaaaaaa-1111-4222-8333-444444444444"}), t0))
    made["secret_answer"] = hub.ins(
        "INSERT INTO events(agent,kind,text,created,extra,read_at) VALUES('vps','chat',?,?,?,?)",
        (f"[owner] Answer to Needs-you N-{made['secret']} (Enter a login for app.ahrefs.com): Saved the login. It needs "
         f"no reply.", t0, json.dumps({"generation": "test-generation", "need": made["secret"]}), t0))
    hub.q("INSERT INTO ui_requests(request_id,kind,need_id,text,event_id,created,client,recipient) "
          "VALUES('a-secret','answer',?,'Saved the login.',?,?,'test','vps')", (made["secret"], made["secret_answer"], t0))
    # runtime gaps C1 (29 October 2026), as hub.helper_dialog and hub.screen_attempt write them: a question that stands
    # on the screen of a task's session, its usage-limit menu, and the one new attempt that such a question gave a task
    made["screen"] = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt) "
                             "VALUES('Read the logs','A task.','The logs are read.','none','vps','manager',"
                             "'working',?,2)", (t0,))
    hub.q("INSERT INTO attempts(task,attempt,created,reason,ended) VALUES(?,1,?,'created',?)", (made["screen"], t0, t0))
    hub.q("INSERT INTO attempts(task,attempt,created,reason) VALUES(?,2,?,'screen question')", (made["screen"], t0))
    for key, value in ((f"screen_question:{made['screen']}", json.dumps({"attempt": 2, "at": t0, "still": True})),
                       (f"screen_limit:{made['screen']}", "2"), (f"screen_restart:{made['screen']}", "2")):
        hub.q("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))
    # Questions up the line (29 October 2026), as hub.pass_question, hub.answer_rows, hub.t_raise_needs_you,
    # hub.question_needs_close, hub.chat_result and hub.lead_unread_sweep write them: a question that a lead passed up
    # and the manager holds now, the Needs-you item that takes it to the owner, a question that the owner answered
    # through such an item and the item that the hub closed when another level answered first, the result of a task
    # that an owner chat opened, which that chat read, and the manager's note of what a lead left unread.
    made["passed"] = hub.ins("INSERT INTO questions(task,asker,requester,text,asked,passed) VALUES(?,'vps','manager',"
                             "'Blue or green?',?,'[\"lead\"]')", (made["work"], t0))
    hub.q("INSERT INTO needs(title,why,todo,raised,by,question) VALUES('Which colour?','Quoting vps (Q-1): \"Blue or "
          "green?\"','Say blue or green',?,'manager',?)", (t0, made["passed"]))
    answered = hub.ins("INSERT INTO questions(task,asker,requester,text,asked,answer,answered,passed,answered_by) "
                       "VALUES(?,'vps','manager','Which font?',?,'Serif.',?,'[\"lead\"]','owner')",
                       (made["work"], t0, t0))
    hub.q("INSERT INTO needs(title,why,todo,raised,by,question,answer,answered,answered_by) VALUES('Which font?','x',"
          "'Say it',?,'manager',?,'Closed: Q-2 was answered by lead: Serif.',?,'Fleet')", (t0, answered, t0))
    hub.q("INSERT INTO events(agent,kind,text,created,extra,read_at) VALUES('vps','chat',?,?,?,?)",
          (f"[hub] T-{made['work']} (Fix the export), which you opened from the owner's message a-1 in this chat, is "
           f"completed: fixed", t0, json.dumps({"generation": "test-generation", "task_result": made["work"],
                                             "told": "waits"}), t0))     # result_reads: it waits for message_owner
    hub.q("INSERT INTO kv(k,v) VALUES(?,'1') ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("lead_unread:stuck:1:1",))
    # and, from 12 November 2026, as hub.agent_first_message_sweep writes them: the ask for a new agent's first message
    # to the owner, which its chat read, and where that agent's first message stands
    made["first_ask"] = hub.ins(
        "INSERT INTO events(agent,kind,text,created,extra,read_at) VALUES('vps','chat',?,?,?,?)",
        ("[hub] You are new in this fleet: you run on vps with Claude", t0,
         json.dumps(dict(getattr(hub, "AGENT_FIRST_EXTRA", {"task_result": "first-message", "first_message": True}),
                         generation="test-generation")), t0))
    hub.q("INSERT INTO kv(k,v) VALUES(?,'told') ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("first_message:vps",))
    # and, from 29 October 2026, as hub.t_request_secret writes them for a task session: a task that waits on its open
    # request, and a task that waits for the secret that the owner saved to reach its machine (a delivery on its way)
    made["asking"] = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,waiting_on,created,"
                             "attempt) VALUES('Read the backlinks','From the owner.','listed','none','vps','manager',"
                             "'input-required','N-91',?,1)", (t0,))
    made["saved"] = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,waiting_on,created,"
                            "attempt) VALUES('Read the rankings','From the owner.','listed','none','vps','manager',"
                            "'input-required','N-92',?,1)", (t0,))
    for nid, task, answer, extra in ((91, made["asking"], None, {}),
                                     (92, made["saved"], "Saved the login.", {"saved": SAVED})):
        hub.q("INSERT INTO needs(id,title,why,todo,raised,by,kind,secret,answer,answered) VALUES(?,?,?,?,?,?,?,?,?,?)",
              (nid, "Enter a login for app.ahrefs.com", "The task reads backlinks.", "Open this request.", t0, "vps",
               "secret", json.dumps(dict({"kind": "login", "site": "https://app.ahrefs.com/login",
                                          "give": {"vps": "use"}, "tasks": [task]}, **extra)), answer,
               t0 if answer else None))
    hub.q("INSERT INTO deposits(login,machine,agent,recipient,sha256,request_id,created) VALUES(?,?,?,?,?,?,?)",
          (SAVED, "vps", "vps", "age1later", "0" * 64, "d-later", t0))
    # owner feature need_takeover (16 November 2026), as t_request_takeover writes them: a browser task that waits on
    # its open take-over, the one step on its own screen that it asked the owner for
    made["takeover_task"] = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,waiting_on,"
                                    "created,attempt) VALUES('Read the supplier report','From the owner.','read',"
                                    "'browser','studio','manager','input-required','N-93',?,1)", (t0,))
    hub.q("INSERT INTO needs(id,title,why,todo,raised,by,kind,takeover_task) VALUES(93,?,'','',?,'studio','takeover',?)",
          ("Solve the CAPTCHA on its screen", t0, made["takeover_task"]))
    # One event, one case (3 November 2026), as hub.t_open_case writes them: two cases that one task opened, so it
    # carries neither, and another duty that joined the first of them, with the line of its history that says so
    duty = "INSERT INTO responsibilities(agent,text,state,revision,created,updated,created_by,request_id) " \
           "VALUES('vps',?,'active',1,?,?,'vps',?)"
    made["duty"] = hub.ins(duty, ("Find each advisory that touches the shop.", t0, t0, "r-advisories"))
    made["joiner"] = hub.ins(duty, ("Fix the advisories of the shop.", t0, t0, "r-fixes"))
    cases = [hub.ins("INSERT INTO duty_cases(responsibility,key,title,source,state,opened,by,first_step,opened_in) "
                     "VALUES(?,?,?,'vps with open_case','open',?,'vps',?,?)",
                     (made["duty"], key, f"{key} touches the shop", t0, t0, made["work"]))
             for key in ("cve/1/shop", "cve/2/shop")]
    hub.q("INSERT INTO duty_joins(duty_case,responsibility,ts) VALUES(?,?,?)", (cases[0], made["joiner"], t0))
    hub.q("INSERT INTO duty_history(responsibility,ts,by,kind,detail) VALUES(?,?,'vps','case_joined',?)",
          (made["joiner"], t0, f"R-{made['duty']}/C-{cases[0]}: cve/1/shop touches the shop"))
    return made


def helper_calls():
    """What a helper of this tree sends where a newer helper changes the shape, built by its own code: the status
    report of a worker and of the manager (lifecycle.Lifecycle.collect, with every name of lifecycle.FEATURES and the
    vault part of fleet.vault_status), the usage report of usage.py, in the shape a helper sends first, in the one it
    sends to a hub that said it takes each session's kinds and in the one for a hub that said it takes each session's
    models too, and the screen watch's reports (runtime gaps C1, fleet.screen_report). The machine's readings are
    stand-ins; the shapes are this tree's. A lane whose helper changes another call's shape adds that call here, built
    by its own code.
    `python3 test_release_turns.py --before <commit>` builds them in this tree and gives them to the test of the
    older release in the file that FLEET_NEWER_HELPER names."""
    if os.environ.get("FLEET_NEWER_HELPER"):
        with open(os.environ["FLEET_NEWER_HELPER"], encoding="utf-8") as f:
            return json.load(f)

    def machine(argv, **_):
        """A Linux machine with ssh, a security update waiting, and Claude Code and Codex signed in."""
        words = " ".join(argv)
        for part, out in (("rev-parse HEAD", "c" * 40), ("uname -r", "6.8.0-45-generic"),
                          ("is-enabled unattended-upgrades", "enabled"), ("upgrade", "Inst libc6 [noble-security]"),
                          ("is-active", "active"), ("claude --version", "2.1.311 (Claude Code)"),
                          ("codex --version", "codex-cli 0.163.0"), ("auth status", '{"loggedIn": true}'),
                          ("login status", "Logged in using ChatGPT"),
                          ("claude --help", "--model <model> An alias ('sonnet' or 'opus') or a full name. "
                                            "--effort <level> Effort level (low, medium, high, max)")):
            if part in words:
                return 0, out + "\n", ""
        return 1, "", ""

    # a broker's own status answer: its program is root's copy, which no release reaches
    broker = {"callers": True, "creates": True, "captures": True, "requests": True, "deposits": True,
              "withdrawals": True, "places": True, "place_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43,
              "recipient": "age1" + "q" * 58, "source": "b" * 64}
    with patch.object(fleet, "broker_status", return_value=broker), \
            patch.object(fleet, "vault_mode", return_value="broker"), \
            patch.object(fleet, "vault_readable", return_value=[]):
        vault = fleet.vault_status("vps")
    home = os.path.realpath(tempfile.mkdtemp(prefix="fleet-newer-helper-"))
    try:
        def status(agent, role):
            conf = {"role": role, "runtime": "claude", "model": "claude-sonnet-5-5", "effort": "high",
                    "can": ["shell", "browser"], "screen_command": sys.executable,
                    "screen": {"model": "gpt-6.1-sol", "effort": "medium"}}
            switch = {"other_runtime_windows": ["owner-chat"], "owner_chat_bound": True}
            if role == "manager":
                switch.update(manager_bound=True, manager_handover={"codex": [7]})
            life = lifecycle.Lifecycle(KIT, agent, conf, None, lambda: False, run=machine, platform_name="linux",
                                       home=home, vault=lambda: vault, models=lambda exe: (None, "no model list here"),
                                       legacy=lambda: ["T-3"], switch=lambda: switch,
                                       which=lambda name: "/usr/local/bin/" + name)
            return dict(life.collect(), reading_age=0.25)

        # the usage report: one Claude session of two calls, and the account's cached limits
        kit, session = os.path.join(home, "fleet-pilot"), "5d1e6c2a-7b3f-4e8a-9c0d-1f2e3a4b5c6d"
        root = os.path.join(home, ".claude", "projects", re.sub(r"[^A-Za-z0-9-]", "-", kit))
        os.makedirs(root)
        with open(os.path.join(root, session + ".jsonl"), "w", encoding="utf-8") as f:
            for n, read, write in ((1, 0, 1000), (2, 1000, 30)):
                f.write(json.dumps({"type": "assistant", "cwd": kit, "sessionId": session, "isSidechain": False,
                                    "timestamp": f"2026-10-27T10:0{n}:00Z",
                                    "message": {"id": f"msg_{n}", "model": "claude-sonnet-5-5",
                                                "usage": {"input_tokens": 10, "output_tokens": 5,
                                                          "cache_read_input_tokens": read,
                                                          "cache_creation_input_tokens": write}}}) + "\n")
        account = "8a3f2c1e-1111-4222-8333-944455556666"
        with open(os.path.join(home, ".claude.json"), "w", encoding="utf-8") as f:
            json.dump({"oauthAccount": {"accountUuid": account, "organizationUuid": "org-1",
                                        "emailAddress": "pilot@example.com",
                                        "userRateLimitTier": "default_claude_max_20x"},
                       "cachedUsageUtilization": {"accountUuid": account, "fetchedAtMs": time.time() * 1000,
                                                  "utilization": {"limits": [
                                                      {"group": "session", "kind": "session", "percent": 12,
                                                       "resets_at": "2026-10-27T15:00:00Z"},
                                                      {"group": "weekly", "kind": "weekly", "percent": 40,
                                                       "scope": {"model": {"display_name": "Opus"}},
                                                       "resets_at": "2026-10-30T14:00:00Z"}]}}}, f)
        report = {"tokens": usage.transcript_tokens("claude", kit, home),
                  "limits": usage.claude_cache(home, "pilot@example.com")}
        # runtime gaps C1: the screen watch's reports (fleet.screen_report), of a task window and of the manager's
        dialog = {"task": [fleet.screen_report("shown", 1, False), fleet.screen_report("shown", 1, True),
                           fleet.screen_report("limit", 1), fleet.screen_report("gone", 1),
                           fleet.screen_report("frozen", 1), fleet.screen_report("moving", 1)],
                  "manager": [fleet.screen_report("limit"), fleet.screen_report("closed")]}
        # plan P0: the poll's word on a task window that the helper typed no line into yet (fleet.Helper.first_lines)
        poller = fleet.Helper("vps", {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell"]})
        poller.ready_base["T-7"] = 0
        return {"status": {"vps": status("vps", "worker"), "manager": status("manager", "manager")},
                "usage": {"plain": usage.plain_sessions(report), "kinds": usage.kinds_sessions(report),
                          "models": report}, "dialog": dialog, "poll": poller.first_lines(["T-7"])}
    finally:
        shutil.rmtree(home, ignore_errors=True)


class HubFixture(unittest.TestCase):
    """The in-process hub of test_ui_api.OwnerAPI, without its tests: `python3 -m unittest
    test_release_turns.RollbackReads` runs the rollback reads and nothing else."""
    setUp, tearDown = test_releases.OwnerAPI.setUp, test_releases.OwnerAPI.tearDown
    connect, request = test_releases.OwnerAPI.connect, test_releases.OwnerAPI.request


class RollbackReads(HubFixture):
    """The previous release reads every new value (plan P0): this release, on a database and a team.json that the
    later lanes wrote, starts, ticks and answers its reads without an error. An unknown role reads as the most limited
    role, an unknown check form as quiet, a new column and a new table as absent."""

    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(LATER_TEAM))
        made = later_data()
        self.assertEqual(hub.build_schema(), [])        # this release's own start on the newer database
        self.peer, self.boss, self.talk, self.task, self.rule = (made[k] for k in ("peer", "boss", "talk", "task",
                                                                                     "rule"))
        self.secret_answer, self.work = made["secret_answer"], made["work"]
        self.first_ask = made["first_ask"]
        self.asking, self.saved = made["asking"], made["saved"]
        self.joiner = made["joiner"]
        self.takeover_task = made["takeover_task"]

    def test_an_open_take_over_shows_and_takes_his_answer(self):
        """need_takeover: a task's open request for one step on its screen (N-93). Any release shows it as an item and
        takes his answer. A release before 1.217 gives that answer to no session and leaves the task waiting until it
        is restarted or ends: the known limit of a rollback, which UI-API.md 1.217 names."""
        code, state = self.request("/ui/state")
        self.assertEqual(code, 200, state)
        item = next(n for n in state["needs"] if n["id"] == 93)
        self.assertEqual(item["kind"], "takeover")
        code, body = self.request("/ui/needs/93", {"request_id": "5f0c3e0e-7a51-4c8e-9a1d-6b2f4c7d8e93", "db": "test-generation",
                                                   "answer": "Done"})
        self.assertEqual(code, 200, body)
        self.assertEqual(hub.q1("SELECT answer FROM needs WHERE id=93")["answer"], "Done")

    def test_a_task_that_waits_on_the_owners_secret_keeps_its_wait(self):
        """secret_requests: a task waits on its open request, and on its saved secret until a delivery reaches its
        machine. A release that knew neither told its requester that the task had stalled, and started its lost
        session again at once."""
        for tid, path in ((self.asking, "waiting for the owner's answer to N-91"),
                          (self.saved, "waiting for N-92 to reach vps's machine")):
            t = hub.q1("SELECT * FROM tasks WHERE id=?", (tid,))
            self.assertEqual(hub.live_reason(t, None)[0], "need")
            hub.liveness(hub.now())
            self.assertEqual(hub.q1("SELECT live_path FROM tasks WHERE id=?", (tid,))["live_path"], path)
        hub.secret_wakes()                                                  # its delivery is still on its way
        self.assertEqual(hub.q1("SELECT state FROM tasks WHERE id=?", (self.saved,))["state"], "input-required")

    def test_a_workers_secret_answer_that_its_chat_read_comes_no_more(self):
        """secret_requests: his answer to a worker's request is a chat event that its chat reads once. A release that
        gave it at each read, and kept it pending for a reply that nothing can send, left the chat deaf: its helper
        types no new line while one is not taken."""
        context = (hub.kv_get("db_id"), "owner-chat", "1")
        self.assertNotIn("Saved the login", hub.call_tool("vps", "read_messages", {}, context)[0])
        code, data = self.request("/events/vps?delivery=1&wait=0", source="127.0.0.3")
        self.assertEqual(code, 200, data)
        self.assertNotIn(self.secret_answer, [e["id"] for e in data["events"]])

    def test_the_ask_for_a_new_agents_first_message_that_its_chat_read_comes_no_more(self):
        """agent_first_message_sweep: the ask is a chat event of the hub's own, with no message of the owner's and no
        agent's message behind it. A release that does not know it must still give it only until it is read, or the
        chat is deaf as above: so it carries the field that every release reads so (task_result)."""
        context = (hub.kv_get("db_id"), "owner-chat", "1")
        self.assertNotIn("You are new in this fleet", hub.call_tool("vps", "read_messages", {}, context)[0])
        code, data = self.request("/events/vps?delivery=1&wait=0", source="127.0.0.3")
        self.assertEqual(code, 200, data)
        self.assertNotIn(self.first_ask, [e["id"] for e in data["events"]])

    def tick(self):
        """One pass of the hub's timers. A sweep that raises is printed and skipped there, so each one is a failure
        here."""
        printed = []
        with patch.dict(hub.CFG, {"silence": 180, "question_wait": 120, "manager_silence": 120, "stop_after": 60,
                                  "offline_after": 90, "tick": 5, "hook_wait": 240}), \
                patch.object(hub.traceback, "print_exc", lambda *a, **k: printed.append(sys.exc_info())):
            hub.tick()
            check_ends()                    # the pass started it, and what it raises counts too
        self.assertEqual(printed, [], "a sweep raised on the newer data")

    def test_the_hub_ticks_and_answers_its_reads_on_the_newer_data(self):
        self.tick()
        for path in ("/ui/state", "/ui/people?db=test-generation", "/ui/conversations?db=test-generation",
                     "/ui/triggers?db=test-generation", f"/ui/triggers/{self.rule}?db=test-generation",
                     "/ui/releases?db=test-generation", "/ui/responsibilities?db=test-generation",
                     f"/ui/responsibilities/{self.joiner}?db=test-generation", "/ui/memory/vps?db=test-generation"):
            with self.subTest(path):
                code, data = self.request(path)
                self.assertEqual(code, 200, data)

    def test_an_unknown_role_reads_as_the_most_limited_role(self):
        _, data = self.request("/ui/people?db=test-generation")
        people = {p["name"]: p for p in data["people"]}
        self.assertEqual((people["Bruno"]["role"], people["Angela"]["role"]), ("peer", "manager"))   # kept as stored
        # A name that no release knows reads as the customer does, with the customer's daily limit: in a release
        # before the roles table (lane L1) and in one with it, where the table is the list of the names it knows.
        stranger, customer = people["Lucia"], people["Ana"]
        self.assertEqual(stranger["role"], "auditor")
        self.assertEqual((stranger["role_means"], stranger["daily"]), (customer["role_means"], customer["daily"]))
        self.assertIsNotNone(stranger["daily"])
        # The peer's window: a release before the conversations of lane L2 gives a role that is not one of the four
        # of before the customer's closed window. From lane L2 on, contacts.v2 (on in LATER_TEAM) runs a peer's
        # conversation with the agent's own tools, for a helper that holds such a conversation and for no other.
        context = (hub.kv_get("db_id"), "conversation", str(self.talk))
        if not hasattr(hub, "CONVERSATION_WORK_TOOLS"):
            start = hub.conversation_start("vps", self.talk)
            self.assertEqual(start["tools"], list(hub.PERSON_TOOLS["customer"]))
            self.assertIn(hub.PERSON_ROLES["customer"], start["prompt"])
            self.assertEqual(hub.conversation_tools("vps", context), hub.PERSON_TOOLS["customer"])
            return
        reach = patch.object(hub, "contact_reach", lambda agent, person=None: True)    # the fleet before DevOps D5
        reach.start()
        self.addCleanup(reach.stop)
        with self.assertRaises(hub.Refusal):
            hub.conversation_start("vps", self.talk)
        helper_reports("vps", hub.CONVERSATION_TASKS)
        start = hub.conversation_start("vps", self.talk)
        self.assertEqual((start["closed"], start["tools"]), (False, list(hub.CONVERSATION_WORK_TOOLS)))
        self.assertTrue(set(hub.CONVERSATION_WORK_TOOLS) <= set(hub.conversation_tools("vps", context)))

    def test_a_read_check_opens_no_run_and_pauses_nothing(self):
        """The lane "Wake on events": a rule with a read check. The release that knows the form marks it for its read
        thread, and a release from before it does not know the form: for both, a due time opens no run, writes no
        work for a helper, pauses nothing, and only moves the rule's next time. Neither asks for an execution grant,
        because the stored check has no `code`."""
        rule = hub.q1("SELECT * FROM triggers WHERE request_id='rule-3'")
        runs = hub.q("SELECT id, state FROM trigger_runs WHERE trigger_id=?", (rule["id"],))
        hub.q("UPDATE triggers SET next_due=? WHERE id=?", (hub.now() - 1, rule["id"]))
        self.tick()
        after = hub.q1("SELECT * FROM triggers WHERE id=?", (rule["id"],))
        self.assertEqual((after["state"], after["paused_by"]), ("active", None))
        self.assertGreater(after["next_due"], hub.now())
        self.assertEqual(hub.q("SELECT id, state FROM trigger_runs WHERE trigger_id=?", (rule["id"],)), runs)
        self.assertEqual(hub.q("SELECT * FROM events WHERE kind='trigger_check'"), [])
        self.assertTrue(hub.wakeups.still_valid(hub.wake_org(), hub.trigger_view(after, hub.now()))[0])
        for kept in getattr(hub, "READ", {}).values():          # the marks of this release's tick, which no thread takes here
            kept.clear()

    def test_a_check_of_an_unknown_form_reads_as_quiet(self):
        hub.q("UPDATE triggers SET check_spec=? WHERE id=?", (json.dumps(UNKNOWN_CHECK), self.rule))
        self.tick()                             # its due time came: no run opens, and only its next due time moves
        self.assertEqual(hub.q("SELECT * FROM trigger_runs WHERE trigger_id=?", (self.rule,)), [])
        self.assertGreater(hub.q1("SELECT next_due FROM triggers WHERE id=?", (self.rule,))["next_due"], hub.now())
        run = hub.ins("INSERT INTO trigger_runs(trigger_id,revision,due,state,created,retry_at) "
                      "VALUES(?,1,?,'waiting',?,?)", (self.rule, hub.now(), hub.now(), hub.now()))
        self.tick()                             # a run that a later release opened ends quiet, and goes to no helper
        row = hub.q1("SELECT state, reason FROM trigger_runs WHERE id=?", (run,))
        self.assertEqual((row["state"], row["reason"]), ("quiet", hub.NEWER_CHECK))
        self.assertEqual(hub.q("SELECT * FROM events WHERE kind='trigger_check'"), [])
        with self.assertRaises(hub.Refusal) as refused:
            hub.check_now(hub.trigger_row(self.rule), hub.now())
        self.assertIn("newer form", str(refused.exception))
        said = hub.t_see_triggers("vps", {})
        self.assertIn("a check of a newer form", said)
        self.assertIn("a check of a newer form", hub.t_see_triggers("vps", {"trigger_id": self.rule}))

    def test_a_result_of_an_unknown_form_reads_as_quiet_and_a_new_field_as_absent(self):
        spec = {"path": "checks/queue.py", "commit": "c" * 40, "sha256": "b" * 64, "args": {}, "timeout_seconds": 30,
                "condition": {"op": ">", "value": 0}, "repeat_minutes": None}
        hub.q("UPDATE triggers SET check_spec=? WHERE id=?", (json.dumps(spec), self.rule))
        token = "11111111-2222-4333-8444-555555555555"
        run = hub.ins("INSERT INTO trigger_runs(trigger_id,revision,due,state,created,token,sent) "
                      "VALUES(?,1,?,'sent',?,?,?)", (self.rule, hub.now(), hub.now(), token, hub.now()))
        code, answer = self.request(f"/helper/trigger/vps/{run}", {"token": token, "ok": True,
                                                                   "lines": ["T-81 new ticket"]}, source="127.0.0.3")
        self.assertEqual((code, answer["decision"]), (200, "quiet"), answer)
        self.assertEqual(hub.q1("SELECT reason FROM trigger_runs WHERE id=?", (run,))["reason"], hub.NEWER_CHECK)
        self.assertEqual(hub.q("SELECT * FROM tasks WHERE trigger_id=?", (self.rule,)), [])
        body = hub.check_body({"token": token, "ok": True, "value": 0, "summary": "none", "lines": []})
        self.assertEqual(body, {"token": token, "ok": True, "value": 0, "summary": "none"})
        body = hub.check_body({"token": token, "ok": False, "error": "exit", "detail": "1", "tail": "Traceback"})
        self.assertEqual({k: v for k, v in body.items() if k != "tail"},       # lane L4's release keeps the tail
                         {"token": token, "ok": False, "error": "exit", "detail": "1"})

    def test_the_hub_takes_the_screen_reports_of_a_helper_of_the_newer_release(self):
        """Runtime gaps C1: the attempt of the window and whether a question stood still read as absent where a release
        does not know them, and a kind it does not know is a 400, after which the helper tells a usage-limit menu as a
        question, as before (Helper.watch_screens); the manager's closed session needs no word there."""
        calls = helper_calls().get("dialog")
        self.assertTrue(calls, "this tree's helper sends screen reports")
        for agent, path, source in (("vps", f"/helper/dialog/vps/T-{self.work}", "127.0.0.3"),
                                    ("manager", "/helper/dialog/manager/manager", "127.0.0.2")):
            for body in calls["task" if agent == "vps" else "manager"]:
                with self.subTest(agent=agent, body=body):
                    code, answer = self.request(path, body, source=source)
                    self.assertIn(code, (200, 400) if body["kind"] in ("limit", "closed") else (200,), answer)
        self.tick()

    def test_the_hub_takes_the_calls_of_a_helper_of_the_newer_release(self):
        """A helper stays on the newer release when its hub rolls back, so the release before takes what it sends. A
        status report it refuses is refused whole, with the machine's vault broker and its deliveries: the 33rd
        helper feature would have done that on 27 October 2026 (L8, 2d47ffd)."""
        calls = helper_calls()
        for agent, report in calls["status"].items():
            source = LATER_TEAM["addresses"][LATER_TEAM["agents"][agent]["machine"]]
            code, answer = self.request(f"/helper/status/{agent}", report, source=source)
            self.assertEqual(code, 200, answer)
            kept = json.loads(hub.q1("SELECT data FROM machine_status WHERE agent=?", (agent,))["data"])
            self.assertEqual(sorted(kept["features"]), sorted(set(report["features"])))
        code, answer = self.request("/helper/usage/vps", calls["usage"]["plain"], source="127.0.0.3")
        self.assertEqual(code, 200, answer)
        if answer.get("session_kinds") is True:         # the kinds go only to a hub that said it takes them
            code, answer = self.request("/helper/usage/vps", calls["usage"]["kinds"], source="127.0.0.3")
            self.assertEqual(code, 200, answer)
        if answer.get("session_models") is True:        # and the models to one that said it takes those too
            code, answer = self.request("/helper/usage/vps", calls["usage"]["models"], source="127.0.0.3")
            self.assertEqual(code, 200, answer)
        code, answer = self.request(f"/events/vps?delivery=1&after=0&wait=0{calls['poll']}", source="127.0.0.3")
        self.assertEqual(code, 200, answer)             # plan P0: a release that does not know `first` ignores it


# ---- the feature-flag convention (COORDINATION.md, "Autonomous teams")

# server.py's own report (server_status), not a helper's
SERVER_FEATURES = {"job_heartbeat", "server_names", "rename_key"}
# The features that the hub reads ahead of the release whose helpers and server services report them, each kept safe
# by a wait until then: step (c) of who reads the configuration ref (UI-API.md 1.401) waits for each live machine to
# name config_keyed (hub.CODE_FEATURE), which a helper and a server service report only once every fetch path of theirs
# carries a key (the branch config-head, lifecycle.config_keyed); while none reports it, step (c) does not begin.
AHEAD_FEATURES = {"config_keyed"}
# Features that the hub reads before any helper reports them: Release's helper adds it on its branch follow-config-head
# (the design "Only the hub's own commits steer a machine", P4). Until then the hub holds no start, which is the safe
# side. A name here that lifecycle.FEATURES lists fails, so the entry goes when Release's release lands.
AWAITED_FEATURES = {"steering_check": "P4: the helper checks the steering map before a start",
                    "tool_read": "T-A0: the helper keeps tool:<name>:read inside its hub boundary; until one says it, "
                                 "the hub gives no read (team_changes.tool_read_refusal)"}


def helper_reports(agent, *features, **data):
    """The status report of the agent's helper, as the hub keeps it, with these helper features: a test of a new
    helper behaviour runs once with its flag and once without it. A name that lifecycle.FEATURES does not list fails at
    once, because no helper would report it."""
    unknown = sorted(set(features) - set(lifecycle.FEATURES))
    if unknown:
        raise AssertionError(f"{unknown} not in lifecycle.FEATURES: no helper reports them")
    hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?) ON CONFLICT(agent) DO UPDATE SET "
          "data=excluded.data, reported=excluded.reported", (agent, json.dumps(dict(data, features=list(features))),
                                                             hub.now()))


class FeatureFlags(unittest.TestCase):
    def test_every_helper_feature_the_hub_asks_for_is_one_a_helper_reports(self):
        """A flag that the hub reads and lifecycle.FEATURES does not list is a behaviour that never runs, but for a
        feature that the hub reads ahead of its reporters behind a wait (AHEAD_FEATURES)."""
        source = hub_source(KIT)
        found = re.findall(r'(?:"([a-z_]+)"|\b([A-Z][A-Z_]+)) (?:not )?in (?:(?! in |\band\b|\bor\b)[^\n])*?'
                           r'(?:helper_features\(|\bfeatures\b)', source)
        names = {name for name, _ in found if name} | {getattr(hub, const) for _, const in found if const}
        self.assertGreater(len(names), 10, "the scan found too few: its pattern no longer matches the hub")
        self.assertEqual(sorted(names - set(lifecycle.FEATURES) - SERVER_FEATURES - AHEAD_FEATURES -
                                set(AWAITED_FEATURES)), [])
        self.assertEqual(sorted(set(AWAITED_FEATURES) & set(lifecycle.FEATURES)), [], "a helper reports it now")

    def test_the_test_helper_refuses_a_flag_that_no_helper_reports(self):
        with self.assertRaises(AssertionError):
            helper_reports("vps", "no_such_feature")


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: the fixture it borrows from test_releases.py carries its own."""
    suite = unittest.TestSuite()
    for cls in (SessionSurvivesRestart, Turns, HelperUpdate, RollbackReads, FeatureFlags):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def rollback_read(commit):
    """The rollback read against the release of `commit` (COORDINATION.md, "Readiness"): RollbackReads of that
    commit's hub, in a copy of its tree, with this file and with the calls of this tree's helper (helper_calls).
    Returns the exit status of the run."""
    with tempfile.TemporaryDirectory(prefix="fleet-rollback-") as tmp:
        tree = os.path.join(tmp, "tree")
        os.mkdir(tree)
        archive = subprocess.run(["git", "-C", KIT, "archive", commit], capture_output=True)
        if archive.returncode != 0:
            print(archive.stderr.decode(errors="replace").strip(), file=sys.stderr)
            return 2
        subprocess.run(["tar", "-x", "-C", tree], input=archive.stdout, check=True)
        shutil.copy(os.path.join(TEST_DIR, "test_release_turns.py"), tree)
        calls = os.path.join(tmp, "newer-helper.json")
        with open(calls, "w", encoding="utf-8") as f:
            json.dump(helper_calls(), f)
        print(f"RollbackReads of {commit}, with the helper calls of {KIT}", flush=True)
        return subprocess.run([sys.executable, "-m", "unittest", "test_release_turns.RollbackReads"], cwd=tree,
                              env=dict(os.environ, FLEET_NEWER_HELPER=calls,
                                       # the tests of a tree that keeps them in a folder (tests/ when published)
                                       PYTHONPATH=os.path.join(tree, os.path.relpath(TEST_DIR, KIT)))).returncode


if __name__ == "__main__":
    if sys.argv[1:2] == ["--before"] and len(sys.argv) == 3:
        sys.exit(rollback_read(sys.argv[2]))
    unittest.main()
