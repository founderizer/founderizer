"""Deterministic hub checks for thread records, pause and stop, usage-limit waits and live paths, and the helper's
control of each session's runner (RunnerSessions, architecture item R18). No AI calls."""
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import fleet
import hub
import runner_io
import usage
from leftovers import scratch_home
from test_claude_runner import STAND_IN as CLAUDE_STAND_IN, control_helper, until
from test_ui_api import check_ends, own_files


def setUpModule():
    scratch_home()      # the runners' folders, logs and session files of RunnerSessions are this run's own

SESSION = "0b7d5a8e-3c1f-4e2a-9d6b-1f2e3d4c5b6a"
SECRET = "Zq7Lm2Xc9Vb4Nn8K"
# One for all requests: a new opener reads the certificates of the machine each time (test_ui_api.LOCAL).
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Runtime(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fleet-runtime-test-")
        hub.DB = sqlite3.connect(self.tmp.name + "/test.db", check_same_thread=False)
        hub.DB.row_factory = sqlite3.Row
        hub.DB.executescript(hub.SCHEMA)
        hub.migrate()
        # This team pins no agent to an address on purpose: these checks drive the helper routes of studio and vps
        # from this one process, so each would need an address of its own. A hub that tells no agent apart by
        # address takes the name as given (hub.address_checked); the manager's own check below pins its machine
        # itself, because that is what it is about.
        hub.TEAM = {"addresses": {"owner": "127.0.0.1"},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                               "studio": {"role": "worker", "runtime": "claude", "machine": "mac-studio",
                                          "can": ["shell", "browser"]},
                               "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}}}
        hub.CFG.update(silence=180, question_wait=120, manager_silence=120, stop_after=60, offline_after=90,
                       ask_wait=1, ask_max=1, hook_wait=2, job_wait=1, tick=5)
        # The hub's own files: hub.tick() sweeps its attachment folder (resilience review, item 12), and its routes read
        # its Google file and key, its MCP file, its App key and the door's secrets (test_ui_api.OwnFiles).
        own_files(self, self.tmp.name)
        hub.kv_set("db_id", "gen1")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), hub.Handler)
        # a short poll: tearDown's shutdown() waits for the loop's next look, which was up to 0.5 s in each test
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        check_ends()
        hub.DB.close()
        self.tmp.cleanup()

    # ---- helpers
    def call(self, method, path, body=None, client="founderizer-swift/1/test"):
        headers = {"Content-Type": "application/json"}
        if client:
            headers["X-Fleet-Client"] = client
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode() if body is not None else None,
                                     headers=headers, method=method)
        try:
            with OPENER.open(req, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as response:
            with response:
                return response.code, json.load(response)

    def control(self, tid, action, request_id=None, **extra):
        return self.call("POST", f"/ui/tasks/{tid}/control",
                         dict(request_id=request_id or str(uuid.uuid4()), db="gen1", action=action, **extra))

    def settle(self, oid, finding, note="checked the outbox"):
        return self.call("POST", f"/ui/outcomes/{oid}", dict(request_id=str(uuid.uuid4()), db="gen1", finding=finding, note=note))

    def task(self, owner="studio", state="working"):
        text = hub.t_create_task("manager", {"owner": owner, "title": "Send the note once", "done_when": "outbox has it"})
        tid = int(text.split()[1][2:].rstrip("."))
        hub.q("UPDATE tasks SET state=?, started=? WHERE id=?", (state, hub.now() - 100 if state != "submitted" else None, tid))
        return tid

    def records(self, tid, records, attempt=1, session=SESSION, agent="studio", generation="gen1"):
        return self.call("POST", f"/helper/events/{agent}", dict(generation=generation, task=f"T-{tid}", attempt=attempt,
                                                                 session=session, events=records), client=None)

    def tool(self, agent, name, tid, **args):
        attempt = hub.q1("SELECT attempt FROM tasks WHERE id=?", (tid,))["attempt"]
        return hub.call_tool(agent, name, dict(args, task_id=f"T-{tid}"), context=("gen1", f"T-{tid}", str(attempt)))

    def said(self, agent, kind="say"):
        return [r["text"] for r in hub.q("SELECT text FROM events WHERE agent=? AND kind=? ORDER BY id", (agent, kind))]

    def delivered(self, agent):
        req = urllib.request.Request(self.base + f"/events/{agent}?delivery=1&after=0&wait=0")
        with OPENER.open(req, timeout=10) as response:
            return json.load(response)["events"]

    def alive(self, agent, *windows, seen=0):
        hub.know(agent)
        hub.q("UPDATE agents SET last_seen=?, alive=?, alive_ts=? WHERE name=?",
              (hub.now() - seen, ",".join(windows), hub.now() - seen, agent))

    # ---- 1. thread records
    def test_records_are_stored_once_masked_capped_and_read_by_cursor(self):
        salt = "ab12"
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
                ("pilot", salt, hashlib.sha256((salt + SECRET).encode()).hexdigest(), len(SECRET), ""))
        tid = self.task()
        batch = [{"seq": 1, "ts": 1791619200.0, "type": "session", "runtime": "claude", "session_id": SESSION},
                 {"seq": 2, "ts": None, "type": "agent_message", "text": f"the key is {SECRET}.\nnext line"},
                 {"seq": 3, "ts": None, "type": "tool_call", "tool_call_id": "toolu_1", "title": "Bash:\x1b[31m ls",
                  "kind": "execute", "status": "in_progress", "server": None},
                 {"seq": 4, "ts": None, "type": "tool_call_update", "tool_call_id": "toolu_1", "status": "completed",
                  "interrupted": False, "output": "a\nb"},
                 {"seq": 5, "ts": None, "type": "nonsense"}]
        code, body = self.records(tid, batch)
        self.assertEqual((code, body["stored"], body["last_seq"]), (200, 4, 5))
        self.assertEqual(self.records(tid, batch)[1]["stored"], 0)       # a repeat is stored once
        self.assertEqual(self.records(tid, [])[1]["last_seq"], 4)        # where a restarted helper continues
        code, page = self.call("GET", f"/ui/tasks/{tid}/events?db=gen1")
        self.assertEqual(code, 200)
        self.assertEqual([e["type"] for e in page["events"]], ["session", "agent_message", "tool_call", "tool_call_update"])
        self.assertEqual(page["events"][1]["text"], "the key is [Registered login removed]\nnext line")   # and its dot
        self.assertEqual(page["events"][2]["title"], "Bash: [31m ls")
        self.assertFalse(page["more"])
        code, rest = self.call("GET", f"/ui/tasks/{tid}/events?db=gen1&after={page['next']}")
        self.assertEqual(rest["events"], [])
        code, first = self.call("GET", f"/ui/tasks/{tid}/events?db=gen1&limit=2")
        self.assertEqual((len(first["events"]), first["more"]), (2, True))
        self.assertEqual(self.call("GET", f"/ui/tasks/{tid}/events?db=old")[0], 409)
        self.assertEqual(self.call("GET", f"/ui/tasks/{tid}/events?db=gen1&limit=0")[0], 400)
        self.assertEqual(self.call("GET", "/ui/tasks/99/events?db=gen1")[0], 404)
        self.assertEqual(self.records(tid, batch, generation="old")[0], 409)
        self.assertEqual(self.records(tid, batch, attempt=2)[0], 409)
        self.assertEqual(self.records(tid, batch, agent="vps")[0], 409)
        self.assertEqual(self.records(tid, batch, session="not-a-uuid")[0], 400)
        self.assertEqual(self.records(tid, [batch[1]] * 101)[0], 400)
        self.assertEqual(hub.leak_scan(), [])
        # AUTONOMY.md P6: every record is kept, however long the attempt; the cap of 5,000 and its marker are gone
        # (test_history.LongTask stores 5,200)
        more = [{"seq": n, "ts": None, "type": "agent_message", "text": str(n)} for n in range(6, 10)]
        code, body = self.records(tid, more)
        self.assertEqual((body["stored"], body["last_seq"]), (4, 9))
        kinds = [r["type"] for r in hub.q("SELECT type FROM thread_events WHERE task=? ORDER BY id", (tid,))]
        self.assertEqual(kinds.count("truncated"), 0)

    def test_each_attempt_keeps_its_turn_state_from_every_record(self):
        """Plan C1: turn ends, open calls and the last words are facts of the attempt, kept at intake, and each record
        counts once."""
        tid = self.task()
        call = lambda seq, cid, title: {"seq": seq, "type": "tool_call", "tool_call_id": cid, "title": title,
                                        "kind": "execute", "status": "in_progress"}
        batch = [{"seq": 1, "type": "user_message", "text": "Go."}, call(2, "b1", "Bash: npm run build"),
                 {"seq": 3, "type": "tool_call_update", "tool_call_id": "b1", "status": "in_progress", "background": True,
                  "interrupted": False, "output": "Command running in background with ID: x."},
                 call(4, "f1", "Bash: ls"), {"seq": 5, "type": "tool_call_update", "tool_call_id": "f1", "status": "completed"},
                 {"seq": 6, "type": "agent_message", "text": f"The build runs; the key is {SECRET}."},
                 {"seq": 7, "type": "result", "stop_reason": "end_turn"}]
        salt = "ab12"
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
                ("pilot", salt, hashlib.sha256((salt + SECRET).encode()).hexdigest(), len(SECRET), ""))
        self.assertEqual(self.records(tid, batch)[0], 200)
        self.records(tid, batch)                                            # a repeat counts nothing twice
        state = hub.turn_state(tid, 1)
        self.assertEqual((state["turns"], state["running"], state["how"]), (1, False, "end_turn"))
        self.assertEqual(list(state["calls"]), ["b1"])
        self.assertEqual(state["calls"]["b1"][0::2], ["Bash: npm run build", True])
        self.assertEqual(state["said"], "The build runs; the key is [Registered login removed]")
        self.assertEqual(hub.open_call(tid, 1)[0], "Bash: npm run build")    # the background build is still open
        self.records(tid, [{"seq": 8, "type": "user_message", "text": "Next."},
                           {"seq": 9, "type": "tool_call_update", "tool_call_id": "b1", "status": "completed"},
                           {"seq": 10, "type": "result", "stop_reason": "end_turn"}])
        state = hub.turn_state(tid, 1)
        self.assertEqual((state["turns"], state["seq"], state["calls"]), (2, 10, {}))
        self.assertIsNone(hub.open_call(tid, 1))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM thread_events WHERE task=? AND type='result'", (tid,))["n"], 2)
        # a record of a subagent neither starts nor ends a turn of the main session
        self.records(tid, [{"seq": 11, "type": "result", "stop_reason": "end_turn", "parent": "toolu_9"},
                           {"seq": 12, "type": "agent_message", "text": "inside", "parent": "toolu_9"}])
        self.assertEqual((hub.turn_state(tid, 1)["turns"], hub.turn_state(tid, 1)["running"]), (2, False))
        self.assertEqual(hub.leak_scan(), [])

    def test_the_manager_s_limit_report_starts_no_episode_the_hub_already_held(self):
        """Plan C1: the helper reads the manager's whole transcript again after a restart, so it may report a limit
        whose episode the hub held and ended already; the reset names the episode, and the report starts nothing."""
        reset = hub.now() + 3600
        hub.q("INSERT INTO agent_limits(agent,since,until,reset_known,ended) VALUES('manager',?,?,1,?)",
              (hub.now() - 100, reset, hub.now() - 10))
        code, body = self.call("POST", "/helper/limit/manager", {"resets_at": reset, "runtime": "claude"}, client=None)
        self.assertEqual((code, body["until"]), (200, None))
        code, body = self.call("POST", "/helper/limit/manager", {"resets_at": reset + 60, "runtime": "claude"}, client=None)
        self.assertEqual((code, body["until"]), (200, reset + 60))           # a new reset is a new episode
        # So does a hold that ended because the manager now uses another account: leave_limit keeps its reset.
        hub.leave_limit(hub.active_limit("manager"), hub.now())
        code, body = self.call("POST", "/helper/limit/manager", {"resets_at": reset + 60, "runtime": "claude"}, client=None)
        self.assertEqual((code, body["until"]), (200, None))

    def test_records_count_as_activity(self):
        tid = self.task()
        hub.q("UPDATE tasks SET nudge_level=2, last_activity=0 WHERE id=?", (tid,))
        self.records(tid, [{"seq": 1, "type": "agent_message", "text": "working"}])
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (tid,))
        self.assertEqual(t["nudge_level"], 0)                   # plan C9: a new turn clears the Stalled mark
        self.assertGreater(t["last_activity"], hub.now() - 5)

    # ---- 2. pause and stop
    def test_pause_finds_unknown_outcomes_and_resume_needs_a_check(self):
        tid = self.task()
        self.records(tid, [
            {"seq": 1, "type": "tool_call", "tool_call_id": "send", "title": "Bash: curl outbox", "kind": "execute", "status": "in_progress"},
            {"seq": 2, "type": "tool_call", "tool_call_id": "look", "title": "Read: a.txt", "kind": "read", "status": "in_progress"},
            {"seq": 3, "type": "tool_call", "tool_call_id": "note", "title": "fleet: report_progress", "kind": "other",
             "status": "in_progress", "server": "fleet"},
            {"seq": 4, "type": "tool_call", "tool_call_id": "done", "title": "Bash: ls", "kind": "execute", "status": "in_progress"},
            {"seq": 5, "type": "tool_call_update", "tool_call_id": "done", "status": "completed"},
            {"seq": 6, "type": "tool_call", "tool_call_id": "edit", "title": "Edit: out.txt", "kind": "edit", "status": "in_progress"}])
        first = str(uuid.uuid4())
        code, body = self.control(tid, "pause", first)
        self.assertEqual((code, body["hold"]["state"], body["changed"], body["replayed"]), (200, "requested", True, False))
        hold = body["hold"]["id"]
        self.assertEqual(self.control(tid, "pause", first)[1]["replayed"], True)
        self.assertEqual(self.control(tid, "stop", first)[0], 409)          # one UUID, one command
        self.assertEqual(self.control(tid, "pause")[1]["changed"], False)    # already paused
        self.assertTrue(any("The owner paused" in t for t in self.said("manager")))
        self.assertTrue(self.tool("studio", "report_progress", tid, note="x")[1])
        self.assertIn("HELD", self.tool("studio", "list_my_tasks", tid)[0])
        self.assertFalse(self.tool("studio", "read_messages", tid)[1])
        hub.emit("studio", "say", "[hub] a message for the held task", task=tid)
        kinds = [e["kind"] for e in self.delivered("studio")]
        self.assertIn("control", kinds)
        self.assertNotIn("say", kinds)                                     # nothing is typed into a held session
        self.records(tid, [{"seq": 7, "type": "tool_call_update", "tool_call_id": "edit", "status": "failed"}])
        self.assertEqual(self.call("POST", "/helper/control/studio", {"hold": hold, "confirmed": True,
            "flushed": [{"session": SESSION, "last_seq": 9}]}, client=None)[0], 409)      # records first
        code, body = self.call("POST", "/helper/control/studio", {"hold": hold, "confirmed": True, "detail": "idle",
            "flushed": [{"session": SESSION, "last_seq": 7}]}, client=None)
        self.assertEqual((code, body["state"]), (200, "stopped"))
        self.assertNotIn("control", [e["kind"] for e in self.delivered("studio")])
        unknown = {o["tool_call_id"]: o for o in hub.q("SELECT * FROM outcomes WHERE task=?", (tid,))}
        self.assertEqual(set(unknown), {"send", "edit"})
        # The owner's hold keeps the task's own session away, so its requester gets the check, in one line that names
        # both, once (the owner, 23 November 2026: "this sohuld be automatically reattempted or reviewed by the
        # agents!"), and the owner's count and apps show nothing for it.
        before = len(self.said("manager"))
        hub.kv_set("turn_ended:manager", hub.now() - 10)               # it can have a turn: its helper reports them
        for _ in range(2):
            hub.outcome_check_sweep(hub.now())
        line, = self.said("manager")[before:]
        self.assertIn(f"these actions of T-{tid} (Send the note once, owner studio) took effect", line)
        self.assertIn("studio cannot check them: it is paused by the owner. The check is yours, as its requester.", line)
        self.assertTrue(all(f"O-{o['id']} {o['title']}" in line for o in unknown.values()))
        self.assertIn(f'resolve_outcome(task_id="T-{tid}"', line)
        self.assertIn(f'read the service if you hold its access, or give studio, which holds it, a task to look: '
                      f'create_task(follows="T-{tid}"); the check stays yours while that task is open.', line)
        self.assertEqual({(o["checker"], o["told"] is not None) for o in hub.q("SELECT * FROM outcomes WHERE task=?",
                                                                                 (tid,))}, {("manager", True)})
        self.assertEqual(hub.owner_count(), 0)
        code, body = self.control(tid, "resume")
        self.assertEqual(code, 409)
        self.assertIn("unknown outcomes", body["error"])
        text, err = hub.call_tool("manager", "resolve_outcome", {"task_id": f"T-{tid}", "outcome_id":
                                  f"O-{unknown['send']['id']}", "finding": "not_done", "evidence": "the outbox is empty"})
        self.assertFalse(err, text)
        self.assertEqual(text, f"O-{unknown['send']['id']}: not_done. Still to check: O-{unknown['edit']['id']}.")
        self.assertEqual(self.settle(unknown["send"]["id"], "done")[0], 409)            # settled once
        self.assertTrue(self.tool("vps", "resolve_outcome", tid, outcome_id=f"O-{unknown['edit']['id']}",
                                  finding="done", evidence="x")[1])                    # neither its agent nor its requester
        # a flag on the manager's session, or its helper away, is no lasting fact: the check waits for its turn; a
        # manager whose helper reports no turn end at all leaves the other one to the owner
        hub.kv_set("mgr_flag_kind", "down")
        hub.q("UPDATE agents SET last_seen=? WHERE name='manager'", (hub.now() - 3600,))
        hub.outcome_check_sweep(hub.now())
        self.assertEqual(hub.q1("SELECT checker FROM outcomes WHERE id=?", (unknown["edit"]["id"],))["checker"],
                         "manager")
        hub.kv_set("mgr_flag_kind", None)
        hub.kv_set("turn_ended:manager", None)
        hub.outcome_check_sweep(hub.now())
        self.assertEqual((hub.q1("SELECT checker FROM outcomes WHERE id=?", (unknown["edit"]["id"],))["checker"],
                          hub.owner_count()), ("owner", 1))
        self.assertEqual(self.control(tid, "resume")[0], 409)                          # one is still unknown
        code, body = self.control(tid, "resume_check")
        self.assertEqual((code, body["resumed_with"], body["hold"]["state"]), (200, "new session", "released"))
        task = hub.q1("SELECT * FROM tasks WHERE id=?", (tid,))
        self.assertEqual((task["attempt"], task["restarts"]), (2, 0))
        start = self.said("studio", "task")[-1]
        self.assertIn("resolve_outcome", start)
        self.assertIn("Bash: curl outbox: not done", start)
        text, err = self.tool("studio", "deliver_result", tid, outcome="completed", what_was_done="sent",
                              where_output_is="outbox", how_checked="count")
        self.assertTrue(err and "resolve_outcome" in text)
        text, err = self.tool("studio", "resolve_outcome", tid, outcome_id=f"O-{unknown['edit']['id']}", finding="done",
                              evidence="the file has the line")
        self.assertFalse(err)
        self.assertIn("No unknown outcomes", text)
        self.assertFalse(self.tool("studio", "deliver_result", tid, outcome="completed", what_was_done="sent",
                                   where_output_is="outbox", how_checked="count")[1])
        self.assertTrue(any("resumed T-" in t for t in self.said("manager")))
        self.assertEqual(hub.leak_scan(), [])

    def test_resume_types_into_a_live_paused_session(self):
        tid = self.task()
        hold = self.control(tid, "pause")[1]["hold"]["id"]
        self.alive("studio", f"T-{tid}")
        self.call("POST", "/helper/control/studio", {"hold": hold, "confirmed": True, "flushed": []}, client=None)
        code, body = self.control(tid, "resume")
        self.assertEqual((code, body["resumed_with"]), (200, "message to its session"))
        self.assertEqual(hub.q1("SELECT attempt FROM tasks WHERE id=?", (tid,))["attempt"], 1)
        self.assertIn(f"T-{tid} is resumed by the owner", self.said("studio")[-1])
        self.assertIn("say", [e["kind"] for e in self.delivered("studio")])
        self.assertEqual(self.control(tid, "resume")[0], 409)                          # nothing is held now

    def test_a_background_command_is_the_unknown_outcome_and_its_wait_is_not(self):
        tid = self.task(owner="vps")
        self.records(tid, [
            {"seq": 1, "type": "tool_call", "tool_call_id": "c1", "title": "exec: start", "kind": "execute", "status": "in_progress"},
            {"seq": 2, "type": "tool_call_update", "tool_call_id": "c1", "status": "completed"},
            {"seq": 3, "type": "tool_call", "tool_call_id": "proc-94316", "title": "Shell (background): sleep 90 && curl",
             "kind": "execute", "status": "in_progress"},
            {"seq": 4, "type": "tool_call", "tool_call_id": "c2", "title": "Wait: background session 94316", "kind": "read",
             "status": "in_progress"}], agent="vps")
        hold = self.control(tid, "pause")[1]["hold"]["id"]
        self.records(tid, [{"seq": 5, "type": "tool_call_update", "tool_call_id": "c2", "status": "completed", "interrupted": True},
                           {"seq": 6, "type": "result", "stop_reason": "cancelled"}], agent="vps")
        self.call("POST", "/helper/control/vps", {"hold": hold, "confirmed": True, "ran": True,
                                                  "flushed": [{"session": SESSION, "last_seq": 6}]}, client=None)
        rows = hub.q("SELECT tool_call_id, title, state FROM outcomes WHERE task=?", (tid,))
        self.assertEqual([tuple(r) for r in rows], [("proc-94316", "Shell (background): sleep 90 && curl", "unknown")])

    def test_ended_processes_that_no_open_call_explains_are_one_unknown_outcome(self):
        explained, bare = self.task(owner="vps"), self.task()
        self.records(explained, [{"seq": 1, "type": "tool_call", "tool_call_id": "proc-94316", "kind": "execute",
                                  "title": "Shell (background): sleep 90 && curl", "status": "in_progress"}], agent="vps")
        # Claude Code's Bash with run_in_background: the call completes at once, its command still runs
        self.records(bare, [{"seq": 1, "type": "tool_call", "tool_call_id": "toolu_bg", "title": "Bash: sleep 90 && curl",
                             "kind": "execute", "status": "in_progress"},
                            {"seq": 2, "type": "tool_call_update", "tool_call_id": "toolu_bg", "status": "completed"}])
        holds = {}
        for tid, agent in ((explained, "vps"), (bare, "studio")):
            holds[tid] = self.control(tid, "pause")[1]["hold"]["id"]
            for wrong in (-1, "2", True):
                self.assertEqual(self.call("POST", f"/helper/control/{agent}", {"hold": holds[tid], "confirmed": True,
                                                                               "ended": wrong}, client=None)[0], 400)
            self.call("POST", f"/helper/control/{agent}", {"hold": holds[tid], "confirmed": True, "ran": True, "ended": 2,
                                                          "flushed": []}, client=None)

        def rows(tid):
            return [tuple(r) for r in hub.q("SELECT tool_call_id, title, kind, state FROM outcomes WHERE task=? ORDER BY id", (tid,))]
        title = "The stop ended {} running command process(es); check what they did"
        self.assertEqual(rows(explained), [("proc-94316", "Shell (background): sleep 90 && curl", "execute", "unknown")])
        self.assertEqual(rows(bare), [(f"ended-{holds[bare]}", title.format(2), "other", "unknown")])
        self.assertEqual(self.control(bare, "resume")[0], 409)                         # Resume needs a check
        # A later hold of the same attempt: the call that the first hold recorded explains no newly ended process.
        self.assertEqual(self.settle(hub.q1("SELECT id FROM outcomes WHERE task=?", (explained,))["id"], "not_done")[0], 200)
        self.alive("vps", f"T-{explained}")
        self.assertEqual(self.control(explained, "resume")[1]["resumed_with"], "message to its session")
        again = self.control(explained, "pause")[1]["hold"]["id"]
        self.call("POST", "/helper/control/vps", {"hold": again, "confirmed": True, "ran": True, "ended": 1, "flushed": []},
                  client=None)
        self.assertEqual(rows(explained)[1:], [(f"ended-{again}", title.format(1), "other", "unknown")])
        self.assertEqual(self.control(explained, "resume")[0], 409)

    def test_file_change_and_subagent_fields_are_kept_by_the_allowlist(self):
        tid = self.task()
        long_id = "toolu_A/" + "n" * 150 + "/x1"
        self.records(tid, [
            {"seq": 1, "type": "tool_call", "tool_call_id": "toolu_A", "title": "Agent: check", "kind": "other",
             "status": "in_progress", "subagent": {"name": "general-purpose", "secret": "x"}},
            {"seq": 2, "type": "tool_call", "tool_call_id": long_id, "title": "Edit: a.txt", "kind": "edit",
             "status": "completed", "parent": "toolu_A", "locations": [{"path": "a.txt"}] * 30,
             "changes": [{"path": "a.txt", "action": "modify", "added": 2, "removed": True, "text": "secret body"},
                         {"path": "b.txt", "action": "rename"}] + [{"path": f"f{n}", "action": "add", "added": 1, "removed": 0}
                                                                  for n in range(60)]},
            {"seq": 3, "type": "tool_call", "tool_call_id": "r1", "title": "Read: a", "kind": "read", "status": "completed",
             "changes": [{"path": "a.txt", "action": "modify", "added": 1, "removed": 0}]},
            {"seq": 4, "type": "agent_message", "text": "child says", "parent": "toolu_A"}])
        events = {e["seq"]: e for e in self.call("GET", f"/ui/tasks/{tid}/events?db=gen1")[1]["events"]}
        self.assertEqual(events[1]["subagent"], {"name": "general-purpose"})
        self.assertEqual(events[2]["tool_call_id"], long_id)
        self.assertEqual((events[2]["parent"], len(events[2]["locations"]), len(events[2]["changes"])), ("toolu_A", 20, 50))
        self.assertEqual(events[2]["changes"][0], {"path": "a.txt", "action": "modify", "added": 2, "removed": None})
        self.assertNotIn("secret body", json.dumps(events))
        self.assertNotIn("changes", events[3])                 # only edit, delete and move calls carry changes
        self.assertEqual(events[4]["parent"], "toolu_A")
        features = self.call("GET", "/ui/state")[1]["ui_features"]
        self.assertTrue({"file_changes", "subagents"} <= set(features))

    def test_a_subagents_open_calls_take_part_in_unknown_outcomes(self):
        tid = self.task()
        self.records(tid, [
            {"seq": 1, "type": "tool_call", "tool_call_id": "toolu_A", "title": "Agent: deploy", "kind": "other",
             "status": "in_progress", "subagent": {"name": "general-purpose"}},
            {"seq": 2, "type": "tool_call", "tool_call_id": "toolu_A/x1", "title": "Bash: curl outbox", "kind": "execute",
             "status": "in_progress", "parent": "toolu_A"},
            {"seq": 3, "type": "tool_call", "tool_call_id": "toolu_A/r1", "title": "Read: notes", "kind": "read",
             "status": "in_progress", "parent": "toolu_A"}])
        hold = self.control(tid, "pause")[1]["hold"]["id"]
        self.call("POST", "/helper/control/studio", {"hold": hold, "confirmed": True, "flushed": [], "ran": True}, client=None)
        rows = [r["tool_call_id"] for r in hub.q("SELECT tool_call_id FROM outcomes WHERE task=? ORDER BY id", (tid,))]
        self.assertEqual(rows, ["toolu_A", "toolu_A/x1"])

    def test_a_session_that_ran_without_records_is_unknown_as_a_whole(self):
        quiet, idle = self.task(), self.task()
        for tid, ran in ((quiet, True), (idle, False)):
            hold = self.control(tid, "stop")[1]["hold"]["id"]
            self.call("POST", "/helper/control/studio", {"hold": hold, "confirmed": True, "flushed": [], "ran": ran}, client=None)
        rows = hub.q("SELECT task, tool_call_id, state FROM outcomes ORDER BY id")
        self.assertEqual([tuple(r) for r in rows], [(quiet, "attempt-1", "unknown")])
        self.assertEqual(self.control(quiet, "resume")[0], 409)
        self.assertEqual(self.control(idle, "resume")[0], 200)

    def test_stop_upgrades_a_pause_and_an_unconfirmed_stop_can_be_asked_again(self):
        tid = self.task()
        pause = self.control(tid, "pause")[1]["hold"]
        stop = self.control(tid, "stop")[1]["hold"]
        self.assertEqual((stop["id"], stop["kind"], stop["state"]), (pause["id"], "stop", "requested"))
        controls = [e for e in self.delivered("studio") if e["kind"] == "control"]
        self.assertEqual([e["extra"]["action"] for e in controls], ["stop"])           # the pause request is stale
        code, body = self.call("POST", "/helper/control/studio", {"hold": stop["id"], "confirmed": False,
            "detail": "still working", "flushed": []}, client=None)
        self.assertEqual(body["state"], "not_confirmed")
        self.assertEqual(self.control(tid, "stop")[1]["hold"]["state"], "requested")
        self.assertEqual(self.call("POST", "/helper/control/vps", {"hold": stop["id"], "confirmed": True}, client=None)[0], 404)

    def test_a_hold_answers_a_waiting_permission_prompt_and_refuses_new_ones(self):
        tid = self.task()
        hub.ins("INSERT INTO prompts(task,agent,tool,input,key,created) VALUES(?,?,?,?,?,?)",
                (tid, "studio", "Bash", "make", "k", hub.now()))
        self.control(tid, "stop")
        self.assertEqual(hub.q1("SELECT decision, by FROM prompts WHERE task=?", (tid,))["decision"], "deny")
        code, body = self.call("POST", f"/hook/permission/studio/T-{tid}", {"tool_name": "Bash", "tool_input": {"command": "ls"},
                                                                            "generation": "gen1", "attempt": 1}, client=None)
        self.assertEqual(body["hookSpecificOutput"]["decision"]["behavior"], "deny")
        self.assertIn("stopped", body["hookSpecificOutput"]["decision"]["message"])

    def test_cancel_releases_the_hold_and_refusals_leave_no_record(self):
        tid = self.task()
        self.assertEqual(self.control(tid, "jump")[0], 400)
        self.assertEqual(self.call("POST", f"/ui/tasks/{tid}/control", dict(request_id="x", db="gen1", action="pause"))[0], 400)
        self.assertEqual(self.call("POST", f"/ui/tasks/{tid}/control", dict(request_id=str(uuid.uuid4()), db="old", action="pause"))[0], 409)
        self.assertEqual(self.call("POST", f"/ui/tasks/{tid}/control", dict(request_id=str(uuid.uuid4()), db="gen1", action="pause"), client="")[0], 400)
        self.assertEqual(self.control(99, "pause")[0], 404)
        self.assertEqual(self.control(tid, "pause", note=f"use {SECRET}")[0], 200)
        hub.t_cancel_task("manager", {"task_id": f"T-{tid}", "reason": "not needed"})
        self.assertEqual(hub.q1("SELECT state FROM holds WHERE task=?", (tid,))["state"], "released")
        self.assertEqual(self.control(tid, "pause")[0], 409)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM ui_controls")["n"], 1)

    # ---- 3. usage limits
    def test_a_usage_limit_holds_work_and_resumes_it_once(self):
        tid = self.task()
        self.alive("studio", f"T-{tid}")
        reset = hub.now() + 600
        limit = {"seq": 1, "type": "error", "code": "usage_limit", "message": "limit", "retryable": True, "resets_at": reset}
        self.records(tid, [limit])
        self.records(tid, [dict(limit, seq=2)])
        lim = hub.active_limit("studio")
        self.assertEqual((round(lim["until"]), lim["reset_known"]), (round(reset), 1))
        self.assertEqual(sum("reached its usage limit" in t for t in self.said("manager")), 1)
        state = self.call("GET", "/ui/state")[1]
        self.assertEqual(next(a for a in state["agents"] if a["name"] == "studio")["limit"]["until"], lim["until"])
        # The hub's own word about the limit is the one say that reaches a limited session: held until the reset it
        # would arrive stale, and it is what tells the session why it is about to go quiet. Nothing else passes.
        self.assertEqual([e["text"][:35] for e in self.delivered("studio") if e["kind"] == "say"],
                         ["[hub] You reached your usage limit."])
        hub.emit("studio", "say", "[hub] answer", task=tid)
        later = self.task()
        self.assertIn("usage limit", hub.t_create_task("manager", {"owner": "studio", "title": "x", "done_when": "y"}))
        kinds = [e["kind"] for e in self.delivered("studio")]
        self.assertNotIn("[hub] answer", [e["text"] for e in self.delivered("studio")])
        self.assertNotIn("task", kinds)
        hub.q("UPDATE tasks SET last_activity=0 WHERE id=?", (tid,))
        hub.tick()
        self.assertFalse(any("No activity" in t for t in self.said("studio")))      # no nudges while limited
        self.assertEqual(hub.q1("SELECT live_path FROM tasks WHERE id=?", (later,))["live_path"][:24], "waiting for studio's usa")
        hub.q("UPDATE agent_limits SET until=?", (hub.now() - 1,))
        hub.tick()
        self.assertIsNone(hub.active_limit("studio"))
        self.assertIn("[hub] answer", [e["text"] for e in self.delivered("studio")])   # held messages flow at the reset
        # plan C9: at the reset the hub reads the attempt at once: its idle session gets the resume message
        self.assertIn(f"Continue T-{tid}", self.said("studio")[-1])
        self.assertTrue(any("usage limit has reset" in t for t in self.said("manager")))
        before = len(self.said("studio"))
        hub.tick()
        self.assertEqual(len(self.said("studio")), before)                          # resumed one time only
        self.assertIn("task", [e["kind"] for e in self.delivered("studio")])

    # account_limits: a hold belongs to one agent, an allowance belongs to one account. studio and vps stand for the
    # live pair on one Codex account (vps and worker4): same provider account key, so one
    # allowance. The route and the runtime of each agent are its own; the account key is what groups them.
    def reading(self, agent, key, used, reset, labels=("codex / 7 days",), minutes=10080):
        hub.q("INSERT INTO agent_usage(name,data) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET data=excluded.data",
              (agent, json.dumps({"tokens": None, "limits": {
                  "collected_at": hub.now(), "source": "test", "plan": "pro", "account_key": key, "error": None,
                  "windows": [{"id": f"w{i}", "label": label, "used_percent": used, "resets_at": reset,
                               "window_minutes": minutes} for i, label in enumerate(labels)]}})))

    def shared(self, used=100, labels=("codex / 7 days",)):
        """studio and vps on one provider account, with a working task each and a live session each. Both read the
        same account, so both readings carry the same windows; the group takes the newest of them, as account_state
        does. Returns (the reset, studio's task, vps's task)."""
        later = hub.now() + 3600
        key = "openai:" + "a" * 32
        self.reading("studio", key, used, later, labels)
        self.reading("vps", key, 40, later, labels)
        mine, theirs = self.task(), self.task(owner="vps")
        self.alive("studio", f"T-{mine}")
        self.alive("vps", f"T-{theirs}")
        return later, mine, theirs

    def hit(self, tid, reset, agent="studio", seq=1):
        self.records(tid, [{"seq": seq, "type": "error", "code": "usage_limit", "resets_at": reset}], agent=agent)

    def test_a_limit_holds_every_agent_that_spends_the_same_allowance(self):
        """The defect the review measured (experiment S5): the advice layer already marked both agents limited and
        counted the shared account once, while the enforcement layer held only the agent whose session reported it.
        So create_task for the other was taken, its helper was handed the task, and the session started on a
        used-up account and failed on its first call -- which is when the hub first learned."""
        later, mine, theirs = self.shared()
        self.hit(mine, later)
        held = hub.active_limit("vps")
        self.assertEqual((round(held["until"]), held["reset_known"], held["route"], held["task"]),
                         (round(later), 1, "primary", None))
        self.assertEqual(hub.limit_source(held), "studio")                      # where it came from, on the row
        self.assertIsNone(hub.limit_source(hub.active_limit("studio")))          # the one that reported it
        # One message for the episode, and it names the other agent where the manager chooses who works.
        limits = [t for t in self.said("manager") if "reached its usage limit" in t]
        self.assertEqual(len(limits), 1)
        self.assertIn("vps spends the same provider allowance", limits[0])
        # vps's own live session is told, and the hub's own word reaches it although vps is held from this moment.
        self.assertTrue(any("A session of studio on the provider account you share" in e["text"]
                            for e in self.delivered("vps") if e["kind"] == "say"))
        # and every clock leaves the held agent alone, as it leaves the one that reported
        self.assertIn("is held until", hub.t_create_task("manager", {"owner": "vps", "title": "x", "done_when": "y"}))
        hub.q("UPDATE tasks SET last_activity=0 WHERE id=?", (theirs,))
        hub.tick()
        self.assertFalse(any("No activity" in t for t in self.said("vps")))
        self.assertIn("the account vps shares with studio",
                      hub.q1("SELECT live_path FROM tasks WHERE id=?", (theirs,))["live_path"])
        self.assertIn("YOUR ALLOWANCE is used up: a session of studio", hub.start_text("vps", theirs))

    def check_no_other_name(self, name, marked, step):
        """vps's task as a browser step, or as a person's session, while studio's session reaches the shared limit."""
        later, mine, theirs = self.shared()
        real = getattr(hub, name)
        with patch.object(hub, name, lambda tid, *a, **k: marked if tid == theirs else real(tid, *a, **k)):
            self.hit(mine, later)
            said = [e["text"] for e in self.delivered("vps") if e["kind"] == "say" and "usage limit" in e["text"]]
            line = [x for x in hub.start_text("vps", theirs).splitlines() if "YOUR ALLOWANCE" in x]
        self.assertTrue(said)
        self.assertFalse([x for x in said if "studio" in x])
        self.assertEqual(any("report_progress" in x for x in said), not step)
        self.assertTrue(line)
        self.assertNotIn("studio", line[0])
        self.assertEqual("report progress" in line[0].lower(), not step)       # a step has no report_progress

    def test_a_limit_names_no_other_agent_to_a_browser_step(self):
        """b5-privacy.md, R7b: a step's session reads no other agent's name in the shared limit's line or in its
        start's allowance line, and is not told to call report_progress, which it does not have. The bug: a step
        learns a colleague's name, which a stranger's page could make it send out (Chat and files' merge reader)."""
        self.check_no_other_name("browser_step", True, step=True)

    def test_a_limit_names_no_other_agent_to_a_persons_session(self):
        """The same for a session whose label is a person's while people.apart is on (R3)."""
        self.check_no_other_name("apart_task_person", 7, step=False)

    def test_a_limit_that_spreads_to_a_screen_route_holds_only_the_desktop_tasks_of_that_agent(self):
        """The owner, 24 November 2026: it is concerning that the fleet has wrong data about an agent. studio's own
        account is at 6%, and the Codex of its desktop spends vps's account. vps reaches
        its limit: the hold that spreads to studio is of its screen route, and holds its desktop task only. Its own
        task goes on and gets its messages, no app reads a limit of studio's, and the reset resumes only the desktop
        task. The bugs: a reader of the hold that does not look at its route (as active_limit was, by agent) holds
        all of studio's work and shows "Usage limit" on its row; a spread or a resume that does not look at it tells
        or starts studio's own task."""
        hub.TEAM["agents"]["studio"]["can"].append("screen")
        later, shared = hub.now() + 3600, "openai:" + "a" * 32
        self.reading("vps", shared, 100, later)
        self.reading("studio", "anthropic:" + "b" * 32, 6, later + 86400, labels=("7 days",))
        data = json.loads(hub.q1("SELECT data FROM agent_usage WHERE name='studio'")["data"])
        data["screen"] = {"limits": dict(data["limits"], account_key=shared, windows=[
            {"id": "w0", "label": "codex / 7 days", "used_percent": 40, "resets_at": later, "window_minutes": 10080}])}
        hub.q("UPDATE agent_usage SET data=? WHERE name='studio'", (json.dumps(data),))
        own, desk, theirs = self.task(), self.task(), self.task(owner="vps")
        hub.q("UPDATE tasks SET needs='screen' WHERE id=?", (desk,))
        self.alive("studio", f"T-{own}", f"T-{desk}")
        self.alive("vps", f"T-{theirs}")
        self.hit(theirs, later, agent="vps")
        self.assertIsNone(hub.active_limit("studio"))
        held = hub.active_limit("studio", "screen")
        self.assertEqual((held["route"], hub.limit_source(held), round(held["until"])), ("screen", "vps", round(later)))
        told = [t for t in self.said("manager") if "reached its usage limit" in t]
        self.assertEqual(len(told), 1)
        self.assertIn("studio's desktop tasks spend the same provider allowance, so the hub holds them", told[0])
        self.assertEqual([r["task"] for r in hub.q("SELECT task FROM events WHERE agent='studio' AND kind='say' AND "
                                                   "text LIKE '%A session of vps%'")], [desk])
        # no app reads a limit of studio's, and the manager is told none when it gives studio work of its own route;
        # each task's `limit` (owner API 1.330) is the hold that keeps it waiting, in the state and in the phone's and
        # the PC's readings: the desktop task's is the screen route's, the own task's none, vps's task its agent's
        state = self.call("GET", "/ui/state")[1]
        limits = {a["name"]: a["limit"] for a in state["agents"]}
        self.assertEqual((limits["studio"] is None, limits["vps"] is None), (True, False))
        self.assertIsNone(hub.mobile_agent("studio", hub.agents()["studio"])["limit"])
        phone = {t["id"]: t["limit"] for t in self.call("GET", "/ui/mobile")[1]["tasks"]}
        for tasks in ({t["id"]: t["limit"] for t in state["tasks"]}, phone):
            self.assertEqual([(tasks[t] or {}).get("until") for t in (desk, own, theirs)],
                             [held["until"], None, hub.active_limit("vps")["until"]])
        self.assertEqual(self.call("GET", f"/ui/mobile/task/{desk}")[1]["task"]["limit"]["until"], held["until"])
        note = hub.t_create_task("manager", {"owner": "studio", "title": "x", "done_when": "y"})
        self.assertNotIn("usage limit", note)
        self.assertNotIn("held until", note)
        hub.emit("studio", "say", "[hub] for its own task", task=own)
        hub.emit("studio", "say", "[hub] for its desktop task", task=desk)
        texts = [e["text"] for e in self.delivered("studio")]
        self.assertIn("[hub] for its own task", texts)
        self.assertNotIn("[hub] for its desktop task", texts)
        hub.tick()
        paths = {t: hub.q1("SELECT live_path FROM tasks WHERE id=?", (t,))["live_path"] for t in (own, desk)}
        self.assertEqual(paths[own], "live session")
        self.assertIn("the usage limit of the account studio shares with vps", paths[desk])
        # the reset: the desktop task, whose session is gone, starts again; the own task, which was not held, is told
        # nothing
        self.alive("studio", f"T-{own}")
        hub.q("UPDATE agent_limits SET until=?", (hub.now() - 1,))
        hub.tick()
        self.assertEqual([hub.q1("SELECT attempt FROM tasks WHERE id=?", (t,))["attempt"] for t in (own, desk)], [1, 2])
        self.assertFalse(any("usage limit has reset" in t for t in self.said("studio")))
        resets = [t for t in self.said("manager") if "has reset" in t]
        self.assertEqual(len(resets), 1)
        self.assertIn(f"studio's desktop tasks: T-{desk} (new session)", resets[0])

    def test_a_desktop_task_that_reaches_a_limit_holds_the_routes_that_spend_its_account(self):
        """A desktop task's limit holds the work of each route that spends the account that it ran on. A Codex agent's
        desktop task runs on its own runtime: its limit is the agent's own, also with no reading of its screen route
        (a review of 24 November 2026 found it held as its desktop tasks only, its own account spent). The desktop
        task of an agent whose screen route has an account of its own holds its desktop tasks only, and the manager
        reads them as such. An agent whose own route and screen route spend one account is held on both: when its
        own route leaves that account first, its own work resumes and its desktop task waits for the reset. The
        bugs: a route by the task's needs alone, or a Codex agent's desktop always on its own route, also when its
        two readings name two accounts; a spread that skips the reporting agent's own route (name != agent); a
        resume of a task that another hold still holds; the agent's own words for its desktop tasks."""
        later = hub.now() + 3600

        def screen(agent, key):
            data = json.loads(hub.q1("SELECT data FROM agent_usage WHERE name=?", (agent,))["data"])
            data["screen"] = {"limits": dict(data["limits"], account_key=key)}
            hub.q("UPDATE agent_usage SET data=? WHERE name=?", (json.dumps(data), agent))

        def desktop(owner):
            tid, own = self.task(owner=owner), self.task(owner=owner)
            hub.q("UPDATE tasks SET needs='screen' WHERE id=?", (tid,))
            self.alive(owner, f"T-{tid}", f"T-{own}")
            return tid, own
        hub.TEAM["agents"]["vps"]["can"].append("screen")          # a Codex agent, with no reading of its screen
        desk, own = desktop("vps")
        self.hit(desk, later, agent="vps")
        self.assertEqual(hub.active_limit("vps")["task"], desk)
        hub.emit("vps", "say", "[hub] for its own task", task=own)
        self.assertNotIn("[hub] for its own task", [e["text"] for e in self.delivered("vps")])
        self.reading("vps", "openai:" + "f" * 32, 40, later)        # its own account, and its desktop signed in by
        screen("vps", "openai:" + "9" * 32)                         # hand to another: the desktop is a route of its own
        self.assertEqual(hub.task_route(desk), "screen")
        self.reading("studio", "anthropic:" + "b" * 32, 6, later, labels=("7 days",))
        screen("studio", "openai:" + "c" * 32)                      # its desktop tasks: an account of their own
        desk, own = desktop("studio")
        self.hit(desk, later)
        self.assertIsNone(hub.active_limit("studio"))
        said = self.said("manager")[-1]
        self.assertIn("studio's desktop tasks reached the usage limit of their provider account", said)
        self.assertIn("its other work goes on", said)
        hub.TEAM["agents"]["w3"] = {"role": "worker", "runtime": "claude", "machine": "w3", "can": ["shell", "screen"]}
        self.reading("w3", "openai:" + "d" * 32, 40, later)
        screen("w3", "openai:" + "d" * 32)                          # its own route and its desktop: one account
        desk, own = desktop("w3")
        self.hit(desk, later, agent="w3")
        mine, desks = hub.active_limit("w3"), hub.active_limit("w3", "screen")
        self.assertEqual((mine["cause"], hub.limit_source(mine)), (desks["id"], None))
        self.assertIn("w3 reached its usage limit", self.said("manager")[-1])
        data = json.loads(hub.q1("SELECT data FROM agent_usage WHERE name='w3'")["data"])
        data["limits"]["account_key"] = "openai:" + "e" * 32        # its own route signs in to another account
        hub.q("UPDATE agent_usage SET data=? WHERE name='w3'", (json.dumps(data),))
        hub.limit_account("w3", hub.now())
        self.assertEqual([hub.q1("SELECT attempt FROM tasks WHERE id=?", (t,))["attempt"] for t in (own, desk)], [2, 1])
        self.assertFalse(any(f"Continue T-{desk}" in t for t in self.said("w3")))
        self.assertIn("w3's desktop tasks spend the account that reached the limit", self.said("manager")[-1])
        hub.q("UPDATE agent_limits SET until=? WHERE ended IS NULL", (hub.now() - 1,))
        hub.tick()
        self.assertTrue(any(f"Continue T-{desk}" in t for t in self.said("w3")))
        self.assertTrue(any("The usage limit of the account of w3's desktop tasks has reset" in t
                            for t in self.said("manager")))

    def test_a_window_that_is_one_models_share_of_an_account_holds_nobody_else(self):
        """The trap. A usage window can be scoped to one model -- the live hub shows "7 days (Fable)" on one login
        -- and a reported limit carries nothing but a reset time, so the hub cannot say which window a session hit.
        Holding the other agents on such an account would let one model's limit take the fleet down."""
        later, mine, _ = self.shared(labels=("7 days (Fable)",))
        self.hit(mine, later)
        self.assertIsNotNone(hub.active_limit("studio"))
        self.assertIsNone(hub.active_limit("vps"))                              # another model, same account
        said = [t for t in self.said("manager") if "reached its usage limit" in t][0]
        self.assertIn("The hub holds no other agent for it: this account reports a window that is one model's "
                      "share of it (\"7 days (Fable)\")", said)

    def test_an_account_whose_windows_the_hub_cannot_read_as_its_own_holds_nobody_else(self):
        """The same rule for the shapes that are not a scope suffix: one window for each of several provider limit
        ids, and an account reading with no window at all. Reading this wrongly must cost a hold that does not
        spread, never one that spreads too far."""
        later, mine, _ = self.shared(labels=("gpt-5 / 7 days", "gpt-5-codex / 7 days"))
        self.hit(mine, later)
        self.assertIsNone(hub.active_limit("vps"))
        self.assertIn("a window for each of gpt-5, gpt-5-codex",
                      [t for t in self.said("manager") if "reached its usage limit" in t][0])
        hub.q("DELETE FROM agent_limits")
        # The account's NEWEST reading decides for every route on it (account_state), so an account with no window
        # is one where no reading of it has one.
        for agent in ("studio", "vps"):
            hub.q("UPDATE agent_usage SET data=? WHERE name=?",
                  (json.dumps({"tokens": None, "limits": {"collected_at": hub.now(), "source": "test", "plan": "pro",
                                                          "account_key": "openai:" + "a" * 32, "windows": [],
                                                          "error": "No account limits were reported."}}), agent))
        self.hit(mine, later, seq=2)
        self.assertIsNone(hub.active_limit("vps"))
        self.assertIn("names no allowance window",
                      [t for t in self.said("manager") if "reached its usage limit" in t][-1])

    def test_one_reset_ends_the_whole_episode_once_and_costs_no_restart(self):
        """A held agent that never reported a limit of its own resumes exactly once, as the one that reported does,
        and the manager reads one message for the episode and not one for each agent. The new session is not
        counted, so a reset never spends one of the three session restarts."""
        later, mine, theirs = self.shared()
        self.hit(mine, later)
        hub.q("UPDATE agents SET alive=NULL, alive_ts=NULL WHERE name='vps'")       # its session died while held
        hub.q("UPDATE tasks SET last_activity=0 WHERE id IN (?,?)", (mine, theirs))   # neither went on by itself
        hub.q("UPDATE agent_limits SET until=?", (hub.now() - 1,))                  # plan C9: no grace after a reset
        hub.tick()
        self.assertIsNone(hub.active_limit("vps"))
        self.assertIsNone(hub.active_limit("studio"))
        resets = [t for t in self.said("manager") if "has reset" in t]
        self.assertEqual(len(resets), 1)                                            # one episode, one message
        self.assertIn("the provider account that studio and vps share has reset", resets[0])
        self.assertIn(f"vps: T-{theirs} (new session)", resets[0])
        t = hub.q1("SELECT attempt, restarts FROM tasks WHERE id=?", (theirs,))
        self.assertEqual((t["attempt"], t["restarts"]), (2, 0))                      # resumed, and no restart spent
        before = len(self.said("vps")), len(self.said("manager"))
        hub.tick()
        hub.tick()
        self.assertEqual((len(self.said("vps")), len(self.said("manager"))), before)  # resumed one time only

    def test_an_agent_that_now_uses_another_account_leaves_its_hold_at_once(self):
        """The owner's reason to change an agent's account is most often that its allowance is spent (20 November
        2026), and the hub's own advice says so. Before this, nothing ended the hold before the reset of the account
        that reached the limit: the agent's work waited, days for a weekly window, for an account it no longer used.
        A reading that names another account ends that agent's hold at once, and only its own: the agent that still
        spends the old account stays held. A session of the agent's that holds a command in the background is not cut
        off: it gets the message. vps and w3 still spend the old account: at its reset they resume once each, in one
        message for the rest of the episode, which does not name studio."""
        later, mine, theirs = self.shared()
        old, new = "openai:" + "a" * 32, "openai:" + "b" * 32
        hub.TEAM["agents"]["w3"] = {"role": "worker", "runtime": "codex", "machine": "w3", "can": ["shell"]}
        self.reading("w3", old, 40, later)
        third = self.task(owner="w3")
        deploy = self.task()                            # its session's command still runs in the background
        hub.q("INSERT OR REPLACE INTO attempts(task,attempt,created,reason,turn) VALUES(?,1,?,'created',?)",
              (deploy, hub.now(), json.dumps({"running": False, "turns": 1, "calls": {"c1": ["deploy", 5.0, True]}})))
        self.alive("studio", f"T-{mine}", f"T-{deploy}")
        self.hit(mine, later)
        self.assertEqual(hub.active_limit("studio")["account"], old)

        def reports(key, error="No account limits were reported."):
            limits = {"collected_at": hub.now(), "source": usage.LIMIT_SOURCES[hub.agents()["studio"]["runtime"]],
                      "plan": "pro", "account_key": key, "windows": [], "error": error}
            self.assertEqual(self.call("POST", "/helper/usage/studio", {"tokens": None, "limits": limits},
                                       client=None)[0], 200)
        reports(old, usage.SIGN_IN_REQUIRED)            # signed out of the old one: no account yet, and no end
        reports(new, usage.IDENTITY_CHANGED)            # an identity that is changing names none either
        self.assertIsNotNone(hub.active_limit("studio"))
        reports(new)                                    # signed in to another account
        self.assertIsNone(hub.active_limit("studio"))
        t = hub.q1("SELECT attempt, restarts FROM tasks WHERE id=?", (mine,))
        self.assertEqual((t["attempt"], t["restarts"]), (2, 0))      # a new session, which starts on that account
        self.assertEqual(hub.q1("SELECT attempt FROM tasks WHERE id=?", (deploy,))["attempt"], 1)   # not cut off
        self.assertIsNotNone(hub.active_limit("vps"))   # it still spends the account that reached the limit
        left = [x for x in self.said("manager") if "now uses another provider account" in x]
        self.assertEqual(len(left), 1)
        self.assertIn(f"T-{mine} (new session)", left[0])
        self.assertIn(f"T-{deploy} (message)", left[0])
        self.assertIn("vps and w3 spend the account that reached the limit", left[0])
        hub.q("UPDATE agents SET alive=NULL, alive_ts=NULL WHERE name='vps'")
        hub.q("UPDATE tasks SET last_activity=0 WHERE id IN (?,?)", (theirs, third))
        hub.q("UPDATE agent_limits SET until=? WHERE ended IS NULL", (hub.now() - 1,))
        hub.tick()
        self.assertIsNone(hub.active_limit("vps"))
        resets = [x for x in self.said("manager") if "has reset" in x]
        self.assertEqual(len(resets), 1)                # one message, and studio is not resumed a second time
        self.assertIn(f"the provider account that vps and w3 share has reset", resets[0])
        self.assertNotIn("studio", resets[0])
        self.assertEqual([hub.q1("SELECT attempt FROM tasks WHERE id=?", (t,))["attempt"] for t in (theirs, third)],
                         [2, 2])                        # each resumed one time

    def test_a_hold_that_recorded_no_account_leaves_only_after_a_sign_in(self):
        """A hold of a release before this one recorded no account. Its agent's next reading names one: with no
        sign-in on its machine since the hold began, that is the account that reached the limit, and the hold stays;
        after a sign-in, the account is a new one, and the hold of the owner's change of account ends."""
        later, mine, _ = self.shared()
        self.hit(mine, later)
        hub.q("UPDATE agent_limits SET account=NULL")
        hub.limit_account("studio", hub.now())
        self.assertEqual(hub.active_limit("studio")["account"], "openai:" + "a" * 32)
        hub.q("UPDATE agent_limits SET account=NULL")
        hub.q("INSERT INTO signin_jobs(agent,runtime,state,created,updated) VALUES('studio',?,'done',?,?)",
              (hub.agents()["studio"]["runtime"], hub.now(), hub.now()))
        hub.limit_account("studio", hub.now())
        self.assertIsNone(hub.active_limit("studio"))

    def test_a_better_reset_time_moves_every_agent_of_the_episode(self):
        """The rows of one episode carry one reset, so a later and better one moves all of them -- whichever of the
        two the second report comes in on. Otherwise a held agent would wake before the allowance did."""
        later, mine, theirs = self.shared()
        self.hit(mine, None)                                                        # no reset time: one hour
        self.assertEqual(round(hub.active_limit("vps")["until"] - hub.now()), 3600)
        self.hit(mine, later + 7200, seq=2)
        for agent in ("studio", "vps"):
            lim = hub.active_limit(agent)
            self.assertEqual((round(lim["until"]), lim["reset_known"]), (round(later + 7200), 1))

    def test_work_that_continued_by_itself_after_a_reset_is_not_resumed(self):
        tid = self.task()
        self.alive("studio", f"T-{tid}")
        self.records(tid, [{"seq": 1, "type": "error", "code": "usage_limit", "resets_at": hub.now() + 60}])
        hub.q("UPDATE agent_limits SET until=?", (hub.now() - 1,))
        self.records(tid, [{"seq": 2, "type": "user_message", "text": "Go on."}])   # its turn runs again by itself
        hub.tick()
        hub.tick()
        self.assertFalse(any(f"Continue T-{tid}" in t for t in self.said("studio")))
        self.assertTrue(any("nothing was waiting" in t for t in self.said("manager")))

    def test_the_managers_own_limit_is_told_to_the_owner_and_holds_its_signals(self):
        hub.know("manager")
        hub.emit("manager", "say", "[owner] a goal that must wait")
        hub.TEAM["addresses"]["hub"] = "127.0.0.2"                                  # the manager's machine is elsewhere
        self.assertEqual(self.call("POST", "/helper/limit/manager", {"resets_at": hub.now() + 900}, client=None)[0], 403)
        hub.TEAM["addresses"]["hub"] = "127.0.0.1"                                  # now the call comes from the manager's machine
        code, body = self.call("POST", "/helper/limit/manager", {"resets_at": hub.now() + 900}, client=None)
        self.assertEqual(code, 200)
        self.assertEqual(self.call("POST", "/helper/limit/manager", {"resets_at": "soon"}, client=None)[0], 400)
        self.assertEqual(self.said("manager"), ["[owner] a goal that must wait"])    # no message to the limited manager
        self.assertEqual(self.delivered("manager"), [])
        hub.q("UPDATE events SET created=? WHERE agent='manager'", (hub.now() - 1000,))
        hub.tick()
        self.assertEqual(hub.kv_get("mgr_flag_kind"), "limited")
        self.assertIn("usage limit", hub.kv_get("mgr_flag"))
        self.assertIn(hub.owner_clock(hub.active_limit("manager")["until"]), hub.kv_get("mgr_flag"))   # his zone
        self.assertEqual(sum("usage limit" in t for t in self.said("owner", "notify")), 1)
        state = self.call("GET", "/ui/state")[1]
        self.assertIsNotNone(next(a for a in state["agents"] if a["name"] == "manager")["limit"])
        hub.q("UPDATE agent_limits SET until=?", (hub.now() - 1,))
        hub.tick()
        self.assertIsNone(hub.kv_get("mgr_flag"))                                   # no false "silent" alarm at the reset
        self.assertEqual([e["kind"] for e in self.delivered("manager")], ["say"])

    def test_limit_without_reset_waits_one_hour_and_a_past_reset_holds_nothing(self):
        tid = self.task(owner="vps")
        self.records(tid, [{"seq": 1, "type": "error", "code": "usage_limit", "resets_at": hub.now() - 5}], agent="vps")
        self.assertIsNone(hub.active_limit("vps"))
        self.records(tid, [{"seq": 2, "type": "error", "code": "usage_limit", "resets_at": None}], agent="vps")
        lim = hub.active_limit("vps")
        self.assertAlmostEqual(lim["until"] - lim["since"], 3600, delta=2)
        self.assertEqual(lim["reset_known"], 0)
        self.hit(tid, hub.now() + 120, agent="vps", seq=3)
        self.assertEqual(hub.active_limit("vps")["until"], lim["until"])            # a second report shortens no hold
        reset = hub.now() + 7200
        self.hit(tid, reset, agent="vps", seq=4)
        self.assertEqual(round(hub.active_limit("vps")["until"]), round(reset))     # a later one replaces the guess

    # ---- a limit with no reset time (B-499): the hub's own time, which no single task may stretch over the others
    def pass_time(self, seconds):
        """The same as `seconds` of waiting: every hold of the record moves that far into the past."""
        hub.q("UPDATE agent_limits SET since=since-?, until=until-?, ended=ended-?", (seconds, seconds, seconds))

    def expire(self):
        """Wait until the open hold is over."""
        self.pass_time(hub.q1("SELECT MAX(until) m FROM agent_limits WHERE ended IS NULL")["m"] - hub.now() + 1)
        hub.end_limits(hub.now())

    def hold_hours(self, agent="studio"):
        lim = hub.active_limit(agent)
        return round((lim["until"] - lim["since"]) / 3600, 1) if lim else None

    def restart(self):
        """What a restart of the hub leaves: the database, and nothing of the process."""
        hub.DB.commit()
        hub.migrate()

    def resumed(self, tid):
        return hub.q1("SELECT count(*) n FROM events WHERE task=? AND kind IN ('say','task') AND text LIKE '%reset%' "
                      "AND text NOT LIKE '%no reset time%'", (tid,))["n"]

    def reaches(self, agent, tid):
        """How many resumes of this task its helper gets at its next poll: what the hub wrote and does not hold."""
        return sum(e["task"] == f"T-{tid}" and "has reset" in e["text"] for e in self.delivered(agent))

    def test_one_task_that_fails_each_time_never_holds_the_other_tasks_of_its_account(self):
        """The P0 that closed #356: after a hold with no reset time that change tried one task before all others. A
        task that failed for a reason of its own (its request was too large) was the first one tried after every
        hold, so the other tasks of the account waited for ever. Now all of them go on when a hold ends, whatever the
        failing one does, over a restart of the hub too: the same task's next limit holds that task and nothing else,
        so what the hub wrote for the others also reaches their helper."""
        _, bad, theirs = self.shared(used=40)
        beside = self.task()                                    # a second task of the failing task's own agent
        self.alive("studio", f"T-{bad}", f"T-{beside}")
        self.hit(bad, None)
        self.assertEqual((self.hold_hours("studio"), self.hold_hours("vps")), (1.0, 1.0))
        self.restart()
        self.expire()
        self.assertEqual((hub.active_limit("studio"), hub.active_limit("vps")), (None, None))
        self.assertEqual([self.resumed(t) for t in (bad, beside, theirs)], [1, 1, 1])               # all, at once
        # an error of the task's own is no usage limit: it begins no hold, whoever else works on the account
        self.records(bad, [{"seq": 2, "type": "error", "code": "invalid_request", "message": "Request too large."}])
        self.assertEqual((hub.active_limit("studio"), hub.active_limit("vps")), (None, None))
        # When its failure does read as a usage limit, time after time, and even before the helper asks for the resume
        # of the task beside it: that resume still comes, new work starts, and only the failing task waits its hour.
        for n in range(3, 8):
            self.restart()
            self.hit(bad, None, seq=2 * n)
            self.assertEqual([self.reaches("studio", bad), self.reaches("studio", beside), self.reaches("vps", theirs)],
                             [0, 1, 1], n)
            self.assertEqual((hub.active_limit("studio"), hub.active_limit("vps")), (None, None), n)
            for agent in ("studio", "vps"):
                self.assertNotIn("is held until",
                                 hub.t_create_task("manager", {"owner": agent, "title": "x", "done_when": "y"}))
            held = hub.task_limit(hub.q1("SELECT * FROM tasks WHERE id=?", (bad,)))
            self.assertEqual((round(held["until"] - held["since"]), held["task"]), (3600, bad))
            self.hit(bad, None, seq=2 * n + 1)                              # its hold is open: nothing new
            self.assertEqual(hub.q1("SELECT count(*) n FROM agent_limits WHERE ended IS NULL")["n"], 1)
            self.expire()
            self.assertEqual([self.resumed(t) for t in (bad, beside, theirs)], [n - 1, 1, 1], n)
            self.assertEqual(self.reaches("studio", bad), n - 1, n)
        alone = [t for t in self.said("manager") if "the hub holds only this task" in t]
        self.assertEqual((len(alone), f"T-{bad} (" in alone[0]), (1, True), alone)      # once in the day, by its name

    def test_the_repeated_limit_of_one_task_is_an_hour_whatever_the_others_met(self):
        """A task whose limit comes back alone waits one hour each time, also when the hold before was a longer one of
        another task (the review of #476: it took over that task's two hours), and also when another task meets a real
        limit in between: it knows itself again, and its next one holds nobody else."""
        _, mine, theirs = self.shared(used=40)

        def alone(tid, agent):
            lim = hub.task_limit(hub.q1("SELECT * FROM tasks WHERE id=?", (tid,)))
            return (hub.limit_route(lim), round(lim["until"] - lim["since"]), hub.active_limit("studio"),
                    hub.active_limit("vps")) == ("task", 3600, None, None) and lim["agent"] == agent
        self.hit(mine, None)
        self.expire()
        self.hit(theirs, None, agent="vps", seq=1)
        self.assertEqual((self.hold_hours("studio"), self.hold_hours("vps")), (2.0, 2.0))
        self.expire()
        self.hit(theirs, None, agent="vps", seq=2)
        self.assertTrue(alone(theirs, "vps"))
        # the other task's own limit in that hour is one of the account: it holds both agents, and both tasks go on
        # once each of their holds is over
        self.hit(mine, None, seq=2)
        self.assertEqual((self.hold_hours("studio"), self.hold_hours("vps")), (4.0, 4.0))
        self.pass_time(3700)
        hub.end_limits(hub.now())
        self.assertEqual(self.resumed(theirs), 2)                                   # its own hour is over, theirs not
        self.expire()
        self.assertEqual((self.resumed(mine), self.resumed(theirs)), (3, 3))
        self.hit(theirs, None, agent="vps", seq=3)
        self.assertTrue(alone(theirs, "vps"))

    def test_the_apps_say_which_task_waits_alone(self):
        """The apps read a task's wait from `limit` (owner API 1.330) and an agent's from its own: the hold of one task
        is on that task, with its time, and never on its agent or on the task beside it."""
        _, bad, _ = self.shared(used=40)
        beside = self.task()
        self.alive("studio", f"T-{bad}", f"T-{beside}")
        self.hit(bad, None)
        self.expire()
        self.hit(bad, None, seq=2)
        held, _ = hub.limit_reads(hub.q)
        rows = {t: hub.q1("SELECT * FROM tasks WHERE id=?", (t,)) for t in (bad, beside)}
        view = hub.held_task_limit(rows[bad], held)
        self.assertEqual((view["task"], round(view["until"] - view["since"]), view["reset_known"]), (bad, 3600, False))
        self.assertIsNone(hub.held_task_limit(rows[beside], held))
        self.assertEqual(hub.AgentReads().limits, {})
        self.assertEqual(hub.task_since({}, limits=hub.limit_reads(hub.q))[bad], view["since"])
        with self.assertRaisesRegex(hub.ToolError, f"T-{bad} waits after a usage limit until .* continues by itself"):
            hub.t_restart_task("manager", {"task_id": f"T-{bad}", "reason": "it stopped", "expected_attempt":
                                                 rows[bad]["attempt"], "request_id": "restart-alone-1"})

    def test_a_session_whose_limit_menu_stands_starts_again_when_its_own_hold_ends(self):
        """No line can be typed into the runtime's usage-limit menu, so such a session starts again after the hold
        (runtime gaps C1), also after a hold of that task alone."""
        _, bad, _ = self.shared(used=40)
        self.hit(bad, None)
        self.expire()
        self.hit(bad, None, seq=2)
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (bad,))
        self.assertFalse(hub.limit_menu_reset(t))
        hub.q("DELETE FROM agent_limits WHERE route IS NOT 'task'")         # only its own hold can say it
        self.expire()
        self.assertTrue(hub.limit_menu_reset(t))

    def test_an_open_reading_ends_the_repeated_hold_of_a_session_with_no_task(self):
        """The manager's session, and an owner chat's, report a limit with no task: nothing can wait alone for it but
        the agent, an hour, without the others of its account. The helper can send such a record twice (helper_limit):
        the next reading that shows the windows open ends that second hold too."""
        later, _, _ = self.shared(used=40)
        for n in range(2):
            hub.start_limit("studio", None)
            self.assertEqual((self.hold_hours("studio"), self.hold_hours("vps")), (1.0, None if n else 1.0))
            self.pass_time(120)
            hub.limit_reading("studio", {"collected_at": hub.now(), "error": None, "windows": [
                {"used_percent": 40, "resets_at": later}]}, hub.now())
            hub.end_limits(hub.now())
            self.assertEqual((hub.active_limit("studio"), hub.active_limit("vps")), (None, None), n)

    def test_a_limit_that_comes_back_for_another_task_is_held_longer_up_to_six_hours(self):
        """Another task that meets the limit less than an hour after a hold ended says that the account is still used
        up: 1, 2, 4 and then 6 hours, which a restart keeps, and an hour without a limit forgets."""
        _, mine, theirs = self.shared(used=40)
        for n, (tid, agent, hours) in enumerate(((mine, "studio", 1), (theirs, "vps", 2), (mine, "studio", 4),
                                                 (theirs, "vps", 6), (mine, "studio", 6)), 1):
            self.hit(tid, None, agent=agent, seq=n)
            self.assertEqual((self.hold_hours("studio"), self.hold_hours("vps")), (hours, hours), n)
            self.assertEqual(hub.active_limit(agent)["cause"], None)
            words = "one hour" if hours == 1 else f"{hours} hours"
            self.assertIn(f", {words} from now, because no reset time was given", self.said("manager")[-1])
            self.restart()
            self.expire()
        self.pass_time(3700)
        self.hit(theirs, None, agent="vps", seq=9)
        self.assertEqual((self.hold_hours("studio"), self.hold_hours("vps")), (1.0, 1.0))

    def test_two_reports_of_one_limit_are_one_limit(self):
        """Two tasks that meet the same limit in the same hour are no sign that it came back: each on a route that no
        hold of the other one reached (their accounts were not known to be one yet), or on the same route."""
        _, mine, theirs = self.shared(used=40)
        beside = self.task()
        self.hit(mine, None)
        self.hit(beside, None, seq=1)                       # the hold is open: nothing new
        self.assertEqual(hub.q1("SELECT count(*) n FROM agent_limits WHERE cause IS NULL")["n"], 1)
        self.assertEqual(self.hold_hours("studio"), 1.0)
        hub.q("DELETE FROM agent_limits WHERE agent='vps'")
        self.hit(theirs, None, agent="vps")
        self.assertEqual((self.hold_hours("studio"), self.hold_hours("vps")), (1.0, 1.0))

    def test_an_open_reading_ends_only_the_first_hold_with_no_reset_time(self):
        """A reading with every window open ends the first hold at once. When the limit came back after it, the windows
        were open and the work met the limit all the same: the next hold keeps its time, or each reading would end it
        and the work would meet the limit again, minute after minute. A reset in a reading still counts."""
        later, mine, theirs = self.shared(used=40)

        def read(used, reset):
            hub.limit_reading("studio", {"collected_at": hub.now(), "error": None, "windows": [
                {"used_percent": used, "resets_at": reset}]}, hub.now())
        for n, (tid, agent) in enumerate(((mine, "studio"), (theirs, "vps")), 1):
            self.hit(tid, None, agent=agent, seq=n)
            self.pass_time(120)
            until = hub.active_limit("studio")["until"]
            read(40, later)
            if n == 1:
                self.assertLessEqual(hub.active_limit("studio")["until"], hub.now())
                hub.end_limits(hub.now())
                self.assertEqual((hub.active_limit("studio"), hub.active_limit("vps")), (None, None))
        self.assertEqual((hub.active_limit("studio")["until"], hub.active_limit("vps")["until"]), (until, until))
        read(100, until - 600)                              # full, with its reset: that is the time, for all of them
        self.assertEqual((round(hub.active_limit("vps")["until"]), hub.active_limit("vps")["reset_known"]),
                         (round(until - 600), 1))

    def test_only_a_reading_from_after_the_limit_ends_a_hold_that_has_no_reset_time(self):
        """Plan C9: a hold with no reset time ends at the first usage reading that says more (limit_reading). The
        helper sends its last reading again with each report, and one from just before the limit shows every window
        open: it ended each new hold at once, so the session started, met the limit and was held again, until the
        next reading. A reset that has passed says nothing either, and the reading is of the primary runtime only.
        The readings by their time come as the helper's own report (POST /helper/usage), the route that hands the
        reading on. That time is of the helper's clock, which the hub takes up to 60 seconds ahead of its own: so a
        reading with a time less than that after the hold began can be from before it, and ends nothing."""
        def reading(collected, used, reset):
            return {"collected_at": collected, "error": None, "windows": [{"used_percent": used, "resets_at": reset}]}

        def reports(collected, used, reset):
            window = {"id": "w0", "label": "codex / 7 days", "used_percent": used, "resets_at": reset, "window_minutes": 10080}
            limits = {"collected_at": collected, "source": usage.LIMIT_SOURCES["codex"], "plan": "pro",
                      "account_key": "openai:" + "a" * 32, "windows": [window], "error": None}
            self.assertEqual(self.call("POST", "/helper/usage/vps", {"tokens": None, "limits": limits}, client=None)[0], 200)
        tid, screen = self.task(owner="vps"), self.task()
        hub.q("UPDATE tasks SET needs='screen' WHERE id=?", (screen,))
        hub.start_limit("vps", None, tid)
        hub.start_limit("studio", None, screen)             # the account of studio's screen runtime, not its own
        hub.q("UPDATE agent_limits SET since=since-120, until=until-120")               # two minutes ago, both
        since = hub.active_limit("vps")["since"]
        reports(since - 20, 99, since + 500)                                            # read before the limit
        reports(since + 30, 99, since + 500)                # and so can this one be, by a clock that is ahead
        hub.limit_reading("vps", reading(hub.now(), 100, since - 5), hub.now())         # a reset that has passed
        hub.limit_reading("studio", reading(hub.now(), 40, since + 500), hub.now())
        for agent, route in (("vps", "primary"), ("studio", "screen")):
            lim = hub.active_limit(agent, route)
            self.assertEqual((round(lim["until"] - lim["since"]), lim["reset_known"]), (3600, 0), agent)
        reports(hub.now(), 40, since + 500)                                             # read after it: open again
        self.assertLessEqual(hub.active_limit("vps")["until"], hub.now())

    # ---- 4. live paths
    def test_a_task_with_an_offline_helper_is_reported_once(self):
        tid = self.task()
        self.alive("studio", seen=1000)
        # silence counts from the hub's own start at the earliest (plan C2): this hub has run for a day
        patcher = patch.object(hub, "STARTED", hub.now() - 86400)
        patcher.start()
        self.addCleanup(patcher.stop)
        hub.tick()
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (tid,))
        self.assertIsNone(t["live_path"])
        # in the owner's words: the agent as he names it, its silence, and no "helper" (T-37)
        self.assertRegex(t["stalled_reason"], r"^Studio has been silent since \d\d:\d\d$")
        hub.tick()
        said = self.said("manager")
        # plan C10: told at the label flip, once; the manager's notice of the machine names the task, so it gets no
        # notice of its own about it
        self.assertEqual(sum("has no live path" in t for t in said), 0)
        self.assertEqual(sum("studio's machine went offline" in t and f"T-{tid}" in t for t in said), 1)
        self.assertEqual(hub.q1("SELECT stall_told FROM tasks WHERE id=?", (tid,))["stall_told"], 1)
        self.alive("studio", f"T-{tid}")
        hub.tick()
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (tid,))
        self.assertEqual((t["live_path"], t["stalled_since"], t["stall_told"]), ("live session", None, 0))
        state = self.call("GET", "/ui/state")[1]
        self.assertEqual(next(x for x in state["tasks"] if x["id"] == tid)["live_path"], "live session")

    def test_a_vanished_session_restarts_but_a_waiting_question_does_not(self):
        lost = self.task()
        asking = self.task(state="input-required")
        hub.ins("INSERT INTO questions(task,asker,requester,text,asked) VALUES(?,?,?,?,?)",
                (asking, "studio", "manager", "Which label?", hub.now()))
        self.alive("studio", "T-999")
        hub.tick()
        self.assertIsNotNone(hub.q1("SELECT missing_since FROM tasks WHERE id=?", (lost,))["missing_since"])
        hub.q("UPDATE tasks SET missing_since=? WHERE id=?", (hub.now() - 40, lost))
        hub.tick()
        lost_t, asking_t = (hub.q1("SELECT * FROM tasks WHERE id=?", (i,)) for i in (lost, asking))
        self.assertEqual((lost_t["attempt"], lost_t["restarts"]), (2, 1))
        self.assertEqual(hub.q1("SELECT reason FROM attempts WHERE task=? AND attempt=2", (lost,))["reason"], "restart")
        self.assertEqual((asking_t["attempt"], asking_t["live_path"]), (1, "waiting for the answer to Q-1"))

    def lose_the_session(self, tid, lived):
        """The session of task `tid` has gone, and it had lived `lived` seconds when it went. One tick then decides.
        `missing_since` is the tick that first saw the session gone, which the hub writes itself; these rows put it
        40 seconds back, so the 30-second wait of liveness is over on this tick."""
        gone = hub.now() - 40
        hub.q("UPDATE tasks SET started=?, missing_since=? WHERE id=?", (gone - lived, gone, tid))
        hub.tick()
        return tuple(hub.q1("SELECT attempt, restarts FROM tasks WHERE id=?", (tid,)))

    def told_it_gave_up(self):
        return [t for t in self.said("manager") if "no running session" in t]

    def test_a_session_that_lived_long_is_restarted_and_spends_none_of_the_three(self):
        """The resilience review's S3b (20 October 2026): a session that lives 20 hours and is then lost, four times
        in a row, used the whole budget and got "no running session after 3 restarts" at 80 hours with no recovery.
        Three machine reboots over three days did the same, and one usage-limit episode could cost a restart (S4).
        Three is a crash-loop brake, so only a session that died young spends one of them."""
        tid = self.task()
        self.alive("studio", "T-999")               # its helper is online and lists no window of this task
        for n in range(4):
            self.assertEqual(self.lose_the_session(tid, 20 * 3600), (n + 2, 0))
        self.assertEqual([r["reason"] for r in hub.q("SELECT reason FROM attempts WHERE task=? ORDER BY attempt", (tid,))],
                         ["created"] + ["restart"] * 4)
        self.assertEqual(self.told_it_gave_up(), [])
        self.assertIn("not counted: it was not a crash loop", " ".join(r["what"] for r in hub.q("SELECT what FROM log")))

    def test_a_session_that_dies_young_three_times_is_stopped_and_reported_once(self):
        """The case that must not regress. A session that dies in seconds is a crash loop: three of those and the
        hub gives up, tells the requester once, and starts no session again -- for ever, however long it sits."""
        tid = self.task()
        self.alive("studio", "T-999")
        for n in range(hub.SESSION_RESTARTS):
            self.assertEqual(self.lose_the_session(tid, 20), (n + 2, n + 1))
        for _ in range(3):
            self.assertEqual(self.lose_the_session(tid, 20), (hub.SESSION_RESTARTS + 1, hub.SESSION_RESTARTS + 1))
        told, = self.told_it_gave_up()
        self.assertIn("This one was lost within 10 minutes of its own start", told)
        self.assertIn("studio's runtime may be signed out, or its session may be failing to start", told)

    def test_a_long_life_is_forgiven_once_and_not_for_ever(self):
        """The bound is not escaped by living long once: the session that replaces a long-lived one is lost young
        when it never comes up, so the budget takes that loss and three failed starts still stop the task."""
        tid = self.task()
        self.alive("studio", "T-999")
        self.assertEqual(self.lose_the_session(tid, 20 * 3600), (2, 0))
        for n in range(hub.SESSION_RESTARTS):
            self.assertEqual(self.lose_the_session(tid, 50), (n + 3, n + 1))
        self.assertEqual(self.lose_the_session(tid, 50), (hub.SESSION_RESTARTS + 2, hub.SESSION_RESTARTS + 1))
        self.assertEqual(len(self.told_it_gave_up()), 1)

    def test_the_stalled_mark_puts_a_task_on_the_stuck_list_until_a_new_attempt(self):
        """Plan C9: no silence clock. A task whose requester was told after two empty turn ends (nudge_level 2) is on
        the owner's stuck rung (tasks_stuck, version 1.35) until an event; a new attempt is one."""
        tid = self.task()
        hub.q("UPDATE tasks SET nudge_level=2, nudged_at=? WHERE id=?", (hub.now() - 3 * 3600, tid))
        hub.stuck_told(tid, hub.emit("manager", "say", f"[hub] T-{tid} ended two turns in a row.", task=tid))
        hub.kv_set("turn_ended:manager", hub.now() + 1)        # plan C10: the manager had a turn and did not read it
        line, = hub.tasks_stuck(hub.now())
        self.assertIn(f"T-{tid} (Send the note once, owner studio) ended two turns in a row with nothing waiting",
                      line[1])
        self.alive("studio", "T-999")
        self.assertEqual(self.lose_the_session(tid, 20 * 3600), (2, 0))
        self.assertEqual(hub.q1("SELECT nudge_level FROM tasks WHERE id=?", (tid,))["nudge_level"], 0)
        self.assertEqual(hub.tasks_stuck(hub.now()), [])

    def test_held_tasks_have_a_live_path_and_get_no_nudges(self):
        tid = self.task()
        self.control(tid, "pause")
        self.alive("studio", seen=1000)
        hub.q("UPDATE tasks SET last_activity=0 WHERE id=?", (tid,))
        hub.tick()
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (tid,))
        self.assertEqual((t["live_path"], t["nudge_level"]), ("paused by the owner", 0))
        self.assertIn("HELD: paused by the owner", hub.overview_text(hub.OWNER_VIEW))

    # ---- 5. task start
    def records_of_new_tasks(self):
        return [hub.q1(f"SELECT count(*) AS n FROM {table}")["n"] for table in ("tasks", "attempts", "events")]

    def test_a_new_task_its_first_attempt_and_its_start_event_are_written_together(self):
        text, error = hub.call_tool("manager", "create_task", {"owner": "studio", "title": "Send the note once",
                                                               "done_when": "outbox has it", "needs": "browser"})
        self.assertFalse(error, text)
        t = hub.q1("SELECT * FROM tasks")
        self.assertEqual(text, f"Created T-{t['id']} for studio. Note: studio's helper has not checked in recently.")
        self.assertEqual((t["owner"], t["requester"], t["state"], t["attempt"], t["last_activity"]),
                         ("studio", "manager", "submitted", 1, t["created"]))
        self.assertEqual([tuple(r) for r in hub.q("SELECT task, attempt, created, reason FROM attempts")],
                         [(t["id"], 1, t["created"], "created")])
        e = hub.q1("SELECT * FROM events")
        self.assertEqual((e["agent"], e["kind"], e["task"], e["text"], e["created"]),
                         ("studio", "task", t["id"], hub.start_text("studio", t["id"]), t["created"]))
        self.assertEqual(json.loads(e["extra"]), {"needs": "browser", "resume": False, "attempt": 1, "generation": "gen1"})
        self.assertEqual(self.records_of_new_tasks(), [1, 1, 1])
        self.assertEqual([x["kind"] for x in self.delivered("studio")], ["task"])

    def test_a_failed_later_write_leaves_no_task_attempt_or_start_event(self):
        class FailAt:
            """hub.DB with one failing INSERT: an interruption between the writes of a new task."""
            def __init__(self, db, table):
                self.db, self.table = db, table

            def execute(self, sql, *args):
                if sql.startswith(f"INSERT INTO {self.table}("):
                    raise sqlite3.OperationalError("disk I/O error")
                return self.db.execute(sql, *args)

            def __getattr__(self, name):
                return getattr(self.db, name)

        args = {"owner": "studio", "title": "Send the note once", "done_when": "outbox has it"}
        for table in ("attempts", "events"):
            with self.subTest(table=table), patch.object(hub, "DB", FailAt(hub.DB, table)):
                with self.assertRaises(sqlite3.OperationalError):
                    hub.call_tool("manager", "create_task", args)
                self.assertFalse(hub.DB.in_transaction)
                self.assertEqual(self.records_of_new_tasks(), [0, 0, 0])
        text, error = hub.call_tool("manager", "create_task", args)     # the next write commits nothing left over
        self.assertFalse(error, text)
        self.assertEqual(self.records_of_new_tasks(), [1, 1, 1])
        self.assertEqual([tuple(r) for r in hub.q("SELECT t.state, a.reason, e.kind FROM tasks t JOIN attempts a "
                                                  "ON a.task=t.id JOIN events e ON e.task=t.id")],
                         [("submitted", "created", "task")])


# ---------------------------------------------------------------- the sessions' runners (architecture item R18)

# A stand-in for `codex app-server --stdio`: it writes each line that it got into STAND_LOG and answers a thread and its
# turns. A turn's words choose it: SLOW waits for turn/interrupt, ASK asks an approval first, STEER is long enough for a
# line to come while it runs.
CODEX_STAND_IN = r'''
import json, os, sys, threading, time
log = open(os.environ["STAND_LOG"], "a")
def note(kind, **f):
    log.write(json.dumps(dict(f, kind=kind)) + "\n"); log.flush()
note("argv", argv=sys.argv[1:], env=sorted(os.environ))
lock, interrupted, answers, turns = threading.Lock(), threading.Event(), {}, [0]
def send(m):
    with lock:
        sys.stdout.write(json.dumps(m) + "\n"); sys.stdout.flush()
def turn(text, tid):
    if "SLOW" in text:
        interrupted.wait(30); interrupted.clear()
        send({"method": "turn/completed", "params": {"threadId": "thr-1", "turn": {"id": tid, "status": "interrupted"}}})
        return
    if "ASK" in text:
        send({"id": 900, "method": "item/commandExecution/requestApproval",
              "params": {"threadId": "thr-1", "turnId": tid, "command": "ls"}})
        while 900 not in answers:
            time.sleep(0.02)
    if "STEER" in text:
        time.sleep(0.4)
    send({"method": "item/completed", "params": {"threadId": "thr-1", "item": {"type": "agentMessage", "text": "done"}}})
    send({"method": "turn/completed", "params": {"threadId": "thr-1", "turn": {"id": tid, "status": "completed"}}})
for line in sys.stdin:
    m = json.loads(line)
    note("stdin", msg=m)
    method = m.get("method")
    if m.get("id") == 1:
        send({"id": 1, "result": {}})
    elif method in ("thread/start", "thread/resume"):
        send({"id": m["id"], "result": {"thread": {"id": "thr-1"}, "model": m["params"].get("model")}})
    elif method == "turn/start":
        turns[0] += 1
        tid = "turn-%d" % turns[0]
        send({"id": m["id"], "result": {"turn": {"id": tid}}})
        threading.Thread(target=turn, args=(m["params"]["input"][0]["text"], tid), daemon=True).start()
    elif method == "turn/interrupt":
        interrupted.set()
        send({"id": m["id"], "result": {}})
    elif "method" not in m and "id" in m:
        answers[m["id"]] = m
'''
SESSION_A = "3c9d1f0e-5b7a-4e21-9a6d-0f4b2c8e7a11"
# Fleet's own start forms (lifecycle.start_forms), as a team.json gives them: every fleet's own, not this checkout's
CLAUDE_WORKER = {"role": "worker", "runtime": "claude", "machine": "mac-studio", "can": ["shell"],
                 "start": "claude --permission-mode dontAsk {chrome} {settings} {prompt}", "allow": ["mcp__fleet__*"],
                 "model": "claude-sonnet-5-5"}
CLAUDE_MANAGER = {"role": "manager", "runtime": "claude", "machine": "hub", "can": [],
                  "start": "claude --permission-mode bypassPermissions --tools default {settings} {prompt}"}
CODEX_WORKER = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"], "model": "gpt-test",
                "start": "codex --no-daemon --sandbox danger-full-access --ask-for-approval never {prompt}"}
ALLOW = {"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": {"behavior": "allow"}}}


class StandInHub(BaseHTTPRequestHandler):
    """The hub's routes that a runner calls itself: its activity and a permission, which it allows."""
    calls = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        type(self).calls.append((self.path, json.loads(body or b"{}")))
        answer = json.dumps(ALLOW if self.path.startswith("/hook/permission/") else {}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def log_message(self, *_):
        pass


class RunnerSessions(unittest.TestCase):
    """The helper drives each session through its runner (architecture item R18): Claude Code in claude_runner.py and
    Codex in screen_runner.py (an ACP program in acp_runner.py: test_acp_runner.InboxControl). Each start command here
    is the one that fleet.py makes, run as a window runs it, against a stand-in program on PATH; each line, steer and
    cancel is the helper's own call (send_line, Helper.interrupt), and its watch (Helper.watch_runners) reads the
    runners' states. No call of tmux reads a screen or types a key (test_claude_runner.Keys), a task's prompt reaches
    its program whole, and a task's first turn starts at once."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="fleet-runners-")
        self.addCleanup(subprocess.run, ["rm", "-rf", self.dir])
        self.bin, self.log = os.path.join(self.dir, "bin"), os.path.join(self.dir, "stand.log")
        os.makedirs(self.bin)
        for name, text in (("claude", CLAUDE_STAND_IN), ("codex", CODEX_STAND_IN)):
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write(f"#!{sys.executable}\n" + text)
            os.chmod(path, 0o700)
        StandInHub.calls = []
        self.hub = ThreadingHTTPServer(("127.0.0.1", 0), StandInHub)
        threading.Thread(target=self.hub.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.hub.server_close)
        self.addCleanup(self.hub.shutdown)
        url = f"http://127.0.0.1:{self.hub.server_port}"
        for target, name, value in ((fleet, "HUB", url), (fleet, "team_catalog", lambda: {})):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], STAND_LOG=self.log,
                        FLEET_HUB=url)
        self.env.pop("FLEET_SESSION_TOKEN", None)

    def start(self, window, command):
        """Run a window's start command as tmux runs it, with the helper's reset of its runner's folder first."""
        runner_io.reset(fleet.runner_folder("studio", window))
        proc = subprocess.Popen(["/bin/sh", "-c", fleet.in_checkout(command)], env=self.env, cwd=fleet.KIT,
                                stdout=subprocess.DEVNULL, start_new_session=True)

        def end():
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(5)
        self.addCleanup(end)
        return proc

    def notes(self, kind="stdin"):
        """The stand-ins' notes of one kind, or of every kind (None), in their order."""
        try:
            with open(self.log) as f:
                return [json.loads(line) for line in f if line.strip() and kind in (None, json.loads(line)["kind"])]
        except FileNotFoundError:
            return []

    def prompts(self):
        """The prompts that the stand-ins got, in order: Claude's user messages and Codex's turns."""
        out = []
        for row in self.notes():
            msg = row["msg"]
            if msg.get("type") == "user":
                out.append(msg["message"]["content"])
            elif msg.get("method") == "turn/start":
                out.append(msg["params"]["input"][0]["text"])
        return out

    def state(self, window, agent="studio"):
        return fleet.runner_state(agent, window) or {}

    def helper(self, agent, windows):
        return control_helper(self, agent, windows)

    def claude_task(self, **kw):
        return fleet.session_command("studio", CLAUDE_WORKER, "Your task is T-7.", task="T-7", needs="none", attempt=1,
                                     generation="g", session=SESSION_A, token="tok", **kw)

    def test_a_claude_task_takes_its_first_turn_at_once_and_its_lines_steers_and_cancel_with_no_key(self):
        command = self.claude_task()
        helper, keys = self.helper("studio", {"T-7": command})
        began = time.monotonic()
        self.start("T-7", command)
        until(lambda: self.prompts())
        # cold start to first turn: the helper's line for the task is its first turn, with no wait for a screen
        self.assertLess(time.monotonic() - began, 1.5)
        self.assertEqual(self.prompts(), ['New fleet messages. Call read_messages(task_id="T-7") now.'])
        until(lambda: self.state("T-7").get("state") == "idle")
        helper.watch_runners()
        self.assertEqual(helper.screens["T-7"]["class"], "idle")
        self.assertEqual(fleet.send_line("studio", "T-7", "WAIT for the next step"), "typed")
        log = runner_io.log_path("studio", "T-7", fleet.HOME)
        until(lambda: [r["kind"] for r in runner_io.read_log(log)].count("took") == 2)   # Claude Code took it
        self.assertEqual(fleet.send_line("studio", "T-7", "steer: use the other branch"), "typed")   # mid-turn
        until(lambda: self.state("T-7").get("turns") == 3 and self.state("T-7").get("state") == "idle")
        self.assertEqual(self.prompts()[1:], ["WAIT for the next step", "steer: use the other branch"])
        # the program had the steer before the turn that ran ended: no runner held it for the turn's end
        notes = [r for r in self.notes(None) if r["kind"] in ("stdin", "result")]
        got = next(n for n, r in enumerate(notes) if r["kind"] == "stdin" and
                   (r["msg"].get("message") or {}).get("content") == "steer: use the other branch")
        self.assertLess(got, next(n for n, r in enumerate(notes) if r["kind"] == "result" and
                                  r["text"] == "WAIT for the next step"))
        fleet.send_line("studio", "T-7", "SLOW work")
        until(lambda: self.state("T-7").get("state") == "running")
        # chat_stop and a Pause: a cancel, and the session stays for the next line
        self.assertEqual(helper.interrupt("T-7"), (True, "interrupted; its runner says that the turn ended"))
        self.assertEqual(helper.interrupt_keys, 1)
        self.assertEqual(self.state("T-7")["cancels"], 1)
        fleet.send_line("studio", "T-7", "ASK before you list")
        until(lambda: self.state("T-7").get("turns") == 5)
        # the permission request went to the task's requester, by the route of the PermissionRequest hook
        asked = [body for path, body in StandInHub.calls if path == "/hook/permission/studio/T-7"]
        self.assertEqual(asked[0]["tool_name"], "Bash")
        self.assertEqual(len(self.notes("argv")), 1, "one program for every turn")
        self.assertNotIn("FLEET_SESSION_TOKEN", self.notes("argv")[0]["env"])
        self.assertFalse([c for c in keys.calls if c[0] in ("capture-pane", "send-keys")])
        # the session's own log, as `fleet.py logs` prints it
        shown = subprocess.run([sys.executable, os.path.join(fleet.KIT, "fleet.py"), "logs", "studio", "T-7"],
                               env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(shown.returncode, 0, shown.stderr)
        for word in ("prompt", "cancel", "permission", "result"):
            self.assertIn(word, shown.stdout)
        self.assertIn("WAIT for the next step", shown.stdout)

    def test_a_300_kib_first_prompt_reaches_claude_and_codex_whole(self):
        """Until R18 a first prompt was one argument, whose middle fit_argument cut at 128 KiB on Linux."""
        prompt = "START\n" + "".join(f"line {n:06d}: words of the brief, é 中\n" for n in range(8000)) + "END"
        self.assertGreater(len(prompt.encode()), 300 * 1024)
        self.start("manager", fleet.session_command("manager", CLAUDE_MANAGER, prompt, session=SESSION_A, token="tok"))
        until(lambda: self.prompts())
        self.assertEqual(self.prompts(), [prompt])
        self.start("T-9", fleet.session_command("vps", CODEX_WORKER, prompt, task="T-9", needs="none", attempt=1,
                                                generation="g", session=SESSION_A, token="tok"))
        until(lambda: len(self.prompts()) == 2)
        self.assertEqual(self.prompts()[1], prompt)

    def test_a_codex_task_runs_in_the_app_server_with_its_policy_and_takes_lines_and_a_cancel(self):
        command = fleet.session_command("vps", CODEX_WORKER, "Do T-9.", task="T-9", needs="none", attempt=1, generation="g",
                                        session=SESSION_A, token="tok")
        helper, keys = self.helper("vps", {"T-9": command})
        self.start("T-9", command)
        until(lambda: self.state("T-9", "vps").get("state") == "idle")
        start = next(r["msg"]["params"] for r in self.notes() if r["msg"].get("method") == "thread/start")
        # the agent's own start policy and rules, and a saved thread whose rollout its id names (no marker)
        self.assertEqual((start["sandbox"], start["approvalPolicy"], start["ephemeral"]),
                         ("danger-full-access", "never", False))
        # its sub-agents stay its own (RULES.md), as in its terminal session: neither its thread nor its process
        # turns them off
        self.assertNotIn("features.multi_agent", start["config"])
        self.assertNotIn("features.multi_agent=false", self.notes("argv")[0]["argv"])
        self.assertTrue(start["developerInstructions"].startswith(fleet.rules_text()[:200]))
        self.assertEqual(self.prompts(), ["Do T-9."])
        self.assertEqual(fleet.send_line("vps", "T-9", "SLOW work"), "typed")
        until(lambda: self.state("T-9", "vps").get("state") == "running")
        fleet.send_line("vps", "T-9", "steer: one more thing")     # waits for the turn's end
        self.assertEqual(helper.interrupt("T-9"), (True, "interrupted; its runner says that the turn ended"))
        self.assertIn({"method": "turn/interrupt"}, [{"method": r["msg"].get("method")} for r in self.notes()])
        fleet.send_line("vps", "T-9", "after the stop")
        until(lambda: "after the stop" in self.prompts())
        self.assertNotIn("steer: one more thing", self.prompts(), "a cancel drops what waited")
        self.assertEqual(len(self.notes("argv")), 1)
        self.assertFalse([c for c in keys.calls if c[0] in ("capture-pane", "send-keys")])
        with open(os.path.join(fleet.HOME, f"screen-{SESSION_A}.jsonl")) as f:
            self.assertIn('"fleet/thread"', f.read())


if __name__ == "__main__":
    unittest.main()
