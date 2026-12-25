"""R12 of the architecture plan of 1 December 2026: the hub's long waits sleep until their own rows change, and read
nothing while nothing changes (WaitTopics in hub.py).

A helper's poll of its events (GET /events/<agent>, also with delivery=1), the bridge's poll of the chat apps' queue
(GET /bridge/out), a hook that waits for the decision of its permission prompt (POST /hook/permission) and a tool call
that waits for its helper's job (job_wait) read their rows again every 0.3 or 0.5 seconds: forty such waits made about
a hundred reads a second, each under the hub's lock, on a hub where nothing happened, and a change waited for up to
half a second until its reader saw it. Each check here breaks if a wait goes back to a clock: the idle hub reads rows,
an answer comes a poll's step late, or a stop waits for that step.

Run: python3 test_event_wakeups.py"""
import hashlib
import json
import math
import sqlite3
import statistics
import threading
import time
import unittest
import uuid
from unittest.mock import patch

import hub
import leftovers
import test_ui_api

WORKERS = 12            # w0..w11, each on a machine of its own: an agent alone on its machine needs no agent key
BRIDGE = "test-bridge-key"
LOGIN = "bws://0b7d5a8e-3c1f-4e2a-9d6b-1f2e3d4c5b6a"
IDLE = 5.0              # seconds in which forty parked waits must read nothing
WAIT = 12               # seconds that each of those waits waits


def setUpModule():
    leftovers.scratch_home()


def load_tests(loader, _tests, _pattern):
    """Only this file's own checks: Wakeups inherits OwnerAPI's helpers, not its tests."""
    suite = unittest.TestSuite(Wakeups(name) for name in Wakeups.__dict__ if name.startswith("test_"))
    suite.addTests(loader.loadTestsFromTestCase(ConnectionTopics))
    return suite


class Wakeups(test_ui_api.OwnerAPI):
    patience = WAIT + 3

    def setUp(self):
        super().setUp()
        hub.TEAM = {"hub": {"machine": "hub", "port": 8765},
                    "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2",
                                  **{f"m{i}": f"127.0.0.{10 + i}" for i in range(WORKERS)}},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                               **{f"w{i}": {"role": "worker", "runtime": "claude", "machine": f"m{i}",
                                            "can": ["shell", "browser"]} for i in range(WORKERS)}}}
        hub.kv_set("bridge_key_sha256", hashlib.sha256(BRIDGE.encode()).hexdigest())
        for p in (patch.dict(hub.CFG, {"job_wait": WAIT}), patch.object(hub, "HOOK_POLL", WAIT),
                  patch.object(hub, "guard"), patch.object(hub, "login_refusal", return_value=None),
                  patch.object(hub, "DELIVERY_GATHER", 0.5)):      # so that `settled` waits half a second
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(hub.STOPPING.clear)
        self.threads = []

    def tearDown(self):
        self.join()             # before OwnerAPI closes the records that a waiting tool call reads at its end
        super().tearDown()

    def join(self):
        for thread in self.threads:
            thread.join(WAIT + 5)

    # ---- the waits, each in a thread of its own, with its answer and the moment that it came
    def start(self, fn):
        got = {}

        def run():
            got["answer"] = fn()
            got["at"] = time.perf_counter()
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.threads.append(thread)
        return got

    def events(self, agent, delivery=False, after=0):
        path = f"/events/{agent}?after={after}&wait={WAIT}" + ("&delivery=1" if delivery else "")
        source = hub.address_of(agent)
        return self.start(lambda: self.request(path, headers={"X-Test-Source": source}))

    def bridge(self):
        return self.start(lambda: self.request(f"/bridge/out?wait={WAIT}&files=1", headers={
            "X-Test-Source": "127.0.0.2", "Authorization": f"Bearer {BRIDGE}"}))

    def task(self, owner):
        text = hub.t_create_task("manager", {"owner": owner, "title": "Wait for a change", "done_when": "it came"})
        tid = int(text.split()[1][2:].rstrip("."))
        hub.q("UPDATE tasks SET state='working', started=? WHERE id=?", (hub.now(), tid))
        return tid

    def hook(self, agent, tid, command):
        body = {"tool_name": "Bash", "tool_input": {"command": command}, "generation": "test-generation",
                "attempt": 1, "poll": True}
        source = hub.address_of(agent)
        return self.start(lambda: self.request(f"/hook/permission/{agent}/T-{tid}", body, {
            "Content-Type": "application/json", "X-Test-Source": source}))

    def job(self, agent, tid):
        return self.start(lambda: hub.call_tool(agent, "sign_in", {"login": LOGIN, "task_id": f"T-{tid}"},
                                                context=("test-generation", f"T-{tid}", "1")))

    def parked(self, n, settled=False):
        """Until n waits sleep: on a hub with WaitTopics by its count, else for one step of a poll. settled: also past
        the round that a change before them asked for, which a delivery runs DELIVERY_GATHER after its last one."""
        topics = getattr(hub, "TOPICS", None)
        if topics is None:
            time.sleep(0.6)
            return
        deadline = time.monotonic() + 5
        while topics.waiting() < n and time.monotonic() < deadline:
            time.sleep(0.005)
        if settled:
            time.sleep(hub.DELIVERY_GATHER + 0.1)
        self.assertGreaterEqual(topics.waiting(), n)

    def test_forty_parked_waits_read_no_row_while_nothing_changes(self):
        """The hub's own load while helpers, the bridge, hooks and tool calls wait for news that does not come: not one
        statement on its records, and almost no processor time. A wait that reads its rows on a clock fails here."""
        hooks, jobs = self.task("w10"), self.task("w11")
        hub.kv_set("release_waits", json.dumps({"revision": "test", "since": hub.now()}))
        waits = [self.events(f"w{i % 5}") for i in range(10)]                    # the helpers' plain polls
        waits += [self.events(f"w{5 + i % 5}", delivery=True) for i in range(10)]   # and their deliveries
        waits += [self.bridge() for _ in range(10)]
        waits += [self.hook("w10", hooks, f"make step-{i}") for i in range(5)]
        waits += [self.job("w11", jobs) for _ in range(5)]
        self.parked(len(waits), settled=True)
        ran = []
        hub.DB.set_trace_callback(ran.append)
        cpu = time.process_time()
        try:
            time.sleep(IDLE)
        finally:
            cpu = time.process_time() - cpu
            hub.DB.set_trace_callback(None)
        self.assertEqual(ran, [])
        self.assertLess(cpu, 0.1 * IDLE, "processor seconds of the whole test process while forty waits slept")
        hub.STOPPING.set()
        hub.q("UPDATE jobs SET finished=?, ok=1, result='signed in' WHERE finished IS NULL", (hub.now(),))
        self.join()
        self.assertEqual({got["answer"][0] for got in waits[:35]}, {200})        # each at its own end, with nothing
        self.assertEqual({got["answer"][1].get("pending") for got in waits[30:35]}, {True})
        self.assertEqual({got["answer"] for got in waits[35:]}, {("signed in", False)})

    def test_a_change_reaches_its_waiting_reader_within_milliseconds(self):
        """The moment an event, an item for the chat apps, a permission's decision or a helper's report lands, the call
        that waits for it answers. Event and job wake times must stay below 15 ms at the median and p95."""
        took = {}

        def timed(kind, wait, land, check):
            for _ in range(20 if kind in ("events", "delivery", "job") else 4):
                got = wait()
                self.parked(1)
                # SQLite traces COMMIT before it returns, so this also charges the write's commit time.
                committed = []
                hub.DB.set_trace_callback(lambda sql: committed.append(time.perf_counter()) if sql == "COMMIT" else None)
                try:
                    land()
                    self.join()
                finally:
                    hub.DB.set_trace_callback(None)
                check(got["answer"])
                self.assertTrue(committed)
                took.setdefault(kind, []).append(got["at"] - committed[0])

        def news(answer):
            self.assertEqual(answer[0], 200, answer)
            self.assertEqual([e["text"] for e in answer[1]["events"]], ["Here is news."])
            hub.q("UPDATE events SET read_at=? WHERE read_at IS NULL", (hub.now(),))     # read: the next one waits
        timed("events", lambda: self.events("w0", after=hub.q1("SELECT COALESCE(MAX(id),0) m FROM events")["m"]),
              lambda: hub.emit("w0", "say", "Here is news."), news)
        timed("delivery", lambda: self.events("manager", delivery=True),
              lambda: hub.emit("manager", "say", "Here is news."), news)

        def queued():
            with hub.transaction():
                hub.chat_queue("typing", "discord-studio", hub.now(), chat="dm-1", seconds=60)

        def given(answer):
            self.assertEqual(answer[0], 200, answer)
            self.assertEqual([i["kind"] for i in answer[1]["items"]], ["typing"])
        timed("bridge", self.bridge, queued, given)

        asks = self.task("w10")

        def decided():
            pid = hub.q1("SELECT id FROM prompts ORDER BY id DESC LIMIT 1")["id"]
            text, error = hub.call_tool("manager", "decide_permission", {"prompt_id": f"P-{pid}",
                                                                          "decision": "allow"})
            self.assertFalse(error, text)

        def allowed(answer):
            self.assertEqual(answer[0], 200, answer)
            self.assertEqual(answer[1]["hookSpecificOutput"]["decision"], {"behavior": "allow"})
        timed("hook", lambda: self.hook("w10", asks, f"make step-{uuid.uuid4().hex[:6]}"), decided, allowed)

        jobs = self.task("w11")

        def reported():
            jid = hub.q1("SELECT id FROM jobs WHERE agent='w11' ORDER BY id DESC LIMIT 1")["id"]
            code, body = self.request(f"/helper/job/w11/{jid}", {"ok": True, "text": "signed in"}, {
                "Content-Type": "application/json", "X-Test-Source": hub.address_of("w11")})
            self.assertEqual(code, 200, body)
        timed("job", lambda: self.job("w11", jobs), reported,
              lambda answer: self.assertEqual(answer, ("signed in", False)))

        for kind, times in took.items():
            ms = sorted(t * 1000 for t in times)
            self.assertLess(statistics.median(ms), 15, (kind, ms))
            self.assertLess(ms[math.ceil(0.95 * len(ms)) - 1], 15 if kind in ("events", "delivery", "job") else 50,
                            (kind, ms))

    def test_rows_wake_their_waits_at_their_commit_by_any_route_and_never_at_a_rollback(self):
        """A topic moves only once its rows are there for every reader: a wait that woke inside the transaction would
        read nothing, wait again past the count, and miss the commit. A rollback moves nothing, and a raw statement of
        any caller wakes a wait as the hub's own writers do (the triggers of topics_wire)."""
        tid = self.task("w11")
        jid = hub.ins("INSERT INTO jobs(agent,task,kind,login,target,created) VALUES('w11',?,'signin',?,'',?)",
                      (tid, LOGIN, hub.now()))
        topic = f"job:{jid}"
        before = hub.TOPICS.seq(topic)
        with self.assertRaises(RuntimeError), hub.transaction():
            hub.DB.execute("UPDATE jobs SET finished=?, ok=1 WHERE id=?", (hub.now(), jid))
            raise RuntimeError("the transaction ends with an error")
        self.assertEqual(hub.TOPICS.seq(topic), before)
        with hub.transaction():
            hub.DB.execute("UPDATE jobs SET finished=?, ok=1, result='done' WHERE id=?", (hub.now(), jid))
            self.assertEqual(hub.TOPICS.seq(topic), before)         # not yet: the row is not there for others
        self.assertGreater(hub.TOPICS.seq(topic), before)
        hub.q("UPDATE jobs SET finished=NULL WHERE id=?", (jid,))
        reread = threading.Event()
        hub.DB.set_trace_callback(lambda sql: reread.set() if hub.STOPPING.is_set() and
                                  sql.startswith("SELECT finished, unknown FROM jobs") else None)
        try:
            waits = self.start(lambda: hub.job_wait(jid, hub.now() + WAIT, False))
            self.parked(1)
            hub.STOPPING.set()
            self.assertTrue(reread.wait(0.5))    # the stop woke a legacy wait too
            self.parked(1)                      # it still needs the actual result
            self.assertNotIn("answer", waits)
        finally:
            hub.DB.set_trace_callback(None)
        began = time.perf_counter()
        hub.q("UPDATE jobs SET finished=? WHERE id=?", (hub.now(), jid))      # a raw write, through no helper of jobs
        self.join()
        self.assertLess(waits["at"] - began, 0.05)

    def test_the_bridge_drains_expired_items_one_batch_for_each_hold_of_the_lock(self):
        """A bridge that comes back after an outage finds a backlog of expired typing items before a live one. The
        same call gives the live item, and LOCK is free between two batches of 50, for the hub's writers and for its
        stop: a stop that came during a batch answers after that batch."""
        with hub.transaction():
            for _ in range(120):
                hub.chat_queue("typing", "test", hub.now() - 10, seconds=1)
            live = hub.chat_queue("typing", "test", hub.now(), seconds=60)
        steps, depth = [], threading.local()

        def enter(lock, _real=hub.TeamLock.__enter__):
            got = _real(lock)
            depth.n = getattr(depth, "n", 0) + 1
            return got

        def leave(lock, *exc, _real=hub.TeamLock.__exit__):
            depth.n -= 1
            if not depth.n and getattr(depth, "bridge", False):
                steps.append("free")        # this thread holds LOCK no more
            return _real(lock, *exc)

        def batch(*args, _real=hub.chat_batch, **kwargs):
            depth.bridge = True
            steps.append("batch")
            return _real(*args, **kwargs)
        bridge = {"X-Test-Source": "127.0.0.2", "Authorization": f"Bearer {BRIDGE}"}
        began = time.perf_counter()
        with patch.object(hub.TeamLock, "__enter__", enter), patch.object(hub.TeamLock, "__exit__", leave), \
                patch.object(hub, "chat_batch", batch):
            status, body = self.request("/bridge/out?wait=1&files=1", headers=bridge)
        elapsed = time.perf_counter() - began
        self.assertEqual((status, [item["id"] for item in body["items"]]), (200, [live]))
        self.assertEqual((steps[:6], steps.count("batch")), (["batch", "free"] * 3, 3))
        self.assertLess(elapsed, 0.050)
        with hub.transaction():
            for _ in range(120):
                hub.chat_queue("typing", "test", hub.now() - 10, seconds=1)
        stops = []

        def stopped(*args, _real=hub.chat_batch, **kwargs):
            hub.STOPPING.set()                      # the stop comes while this batch runs
            stops.append(args)
            return _real(*args, **kwargs)
        with patch.object(hub, "chat_batch", stopped):
            status, body = self.request("/bridge/out?wait=1&files=1", headers=bridge)
        self.assertEqual((status, body["items"], len(stops)), (200, [], 1))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM chat_out WHERE state='queued'")["n"], 70)

    def traced_delivery(self, agent):
        """GET /events/<agent>?delivery=1 on a WAL database: (its answer, the reader's statements in the snapshot of a
        round (delivery_rows), the reader's others, the writer's). Since R13 the reads of one row with no LOCK
        (db_read: kv_get, agent_key, helper_features) take the same read connection between two snapshots."""
        self.assertTrue(hub.wal_on()[0])
        hub.readers_for(self.path)
        self.addCleanup(hub.readers_for, None)
        conn, turn = hub.reader()
        reads, writer, snapshot = [], [], []
        conn.set_trace_callback(reads.append)
        hub.reader_back(conn, turn)
        hub.DB.set_trace_callback(writer.append)

        def rows(agent, worker, _real=hub.delivery_rows):
            start = len(reads)
            try:
                return _real(agent, worker)
            finally:
                snapshot.extend(reads[start:])
                del reads[start:]
        try:
            with patch.object(hub, "delivery_rows", rows):
                status, body = self.request(f"/events/{agent}?delivery=1&wait=0", source=hub.address_of(agent))
        finally:
            hub.DB.set_trace_callback(None)
            conn.set_trace_callback(None)
        self.assertEqual(status, 200, body)
        selects = lambda sqls: [sql for sql in sqls if sql.startswith("SELECT") and "sqlite_master" not in sql]
        return body, selects(snapshot), selects(reads), writer

    def test_a_delivery_reads_each_row_once_in_its_snapshot(self):
        """A worker's delivery with six messages of one take-over in a conversation's task, deposits, withdrawals and
        jobs reads them all in two statements of one WAL snapshot (the events, then their tasks), and neither the writer
        nor a read with no LOCK (db_read) gets a read for each event: one check at the handoff reads the rows that
        close (delivery_still_due). An id counts as SQLite's `id=?` finds it ("7", " +7 ", "7.0", "7e0", 7.0), and a
        held take-over keeps its messages back."""
        tid = self.task("w1")
        hub.q("UPDATE tasks SET source_message=1, source_conversation=23 WHERE id=?", (tid,))
        t0 = hub.now()
        for jid in (1, 7):
            hub.q("INSERT INTO jobs(id,agent,kind,created) VALUES(?,'w1','signin',?)", (jid, t0))
        self.assertEqual([r["id"] for r in hub.rows_in("SELECT id FROM jobs WHERE id IN ({})",
                                                       (True, " 0007 ", "７", "7e0", 7.0))], [7])
        jobs = [hub.emit("w1", "signin", "Open", extra={"job": value}) for value in ("7", " +7 ", "7.0", "7e0", 7.0)]
        for value in (True, "７", "0" * 100 + "8", "7.5", "1_7"):
            hub.emit("w1", "signin", "Invalid or closed", extra={"job": value})
        carried = []
        for table, kind in (("deposits", "deposit"), ("withdrawals", "withdraw")):
            for finished in (None, None, None, t0, t0, t0):
                columns = ("login,machine,agent,recipient,sha256,request_id,created,finished" if kind == "deposit"
                           else "login,machine,agent,created,finished")
                values = ((LOGIN, "m1", "w1", "w1", "0" * 64, uuid.uuid4().hex, t0, finished) if kind == "deposit"
                          else (LOGIN, "m1", "w1", t0, finished))
                row = hub.ins(f"INSERT INTO {table}({columns}) VALUES({','.join('?' * len(values))})", values)
                event = hub.emit("w1", kind, "Carry it", extra={kind: row})
                if finished is None:
                    carried.append(event)
        held = hub.emit("w1", "takeover_close", "The take-over of N-6 ends", extra={"need": 6})
        say = lambda need: hub.ins(hub.EVENT, ("w1", "say", tid, "His answer", hub.now(), json.dumps({"takeover": need})))
        answers = [say(5) for _ in range(6)]
        for _ in range(6):
            say(6)                  # its sharing has not stopped yet (takeover_close, no ack)
        body, reads, others, writer = self.traced_delivery("w1")
        self.assertEqual(sorted(e["id"] for e in body["events"] if e["kind"] != "task"),       # and the task's start
                         sorted([*jobs, *carried, held, *answers]))
        self.assertEqual({e["window"] for e in body["events"] if e["kind"] == "say"}, {"C-23"})
        self.assertEqual(len(reads), 2, reads)
        self.assertIn("FROM tasks WHERE id IN", reads[1])
        # the trace gives each statement with its values in place of its ?
        per_event = ("FROM deposits WHERE id=", "FROM withdrawals WHERE id=", "FROM jobs WHERE id=",
                     "AND kind='takeover_close' AND helper_ack IS NULL", "source_conversation, source_message FROM tasks")
        handoff = [sql for sql in writer if "delivery_match" in sql]
        self.assertEqual([sql for sql in writer + others
                          if sql not in handoff and any(one in sql for one in per_event)], [])
        self.assertEqual(len(handoff), 1, writer)

    def test_a_sign_in_that_ends_after_the_snapshot_is_not_handed_out(self):
        """expire_logins can end a sign-in while a delivery's round goes on from its snapshot. The handoff reads it
        again under LOCK, so a helper never gets a sign-in that is over: it would sign its runtime out first."""
        t0 = hub.now()
        logins = [hub.ins("INSERT INTO signin_jobs(agent,runtime,state,created,updated) VALUES('manager','claude',"
                          "'starting',?,?)", (t0, t0)) for _ in range(2)]
        events = [hub.emit("manager", "login", "Use another account", extra={"login": lid}) for lid in logins]

        def snapshot_then_end(agent, worker, _real=hub.delivery_rows):
            got = _real(agent, worker)
            hub.q("UPDATE signin_jobs SET state='failed', updated=? WHERE id=?", (hub.now(), logins[1]))
            return got
        with patch.object(hub, "delivery_rows", snapshot_then_end):
            status, body = self.request("/events/manager?delivery=1&wait=0", source=hub.address_of("manager"))
        self.assertEqual(status, 200, body)
        self.assertEqual([e["id"] for e in body["events"] if e["kind"] == "login"], [events[0]])

    def test_the_counts_stay_bounded_and_a_count_that_left_still_wakes_its_waiter(self):
        """A hub that ran a million jobs keeps no count for each of them: the oldest counts leave, except those that a
        thread waits on, and a wait that read a count before it left still ends at its topic's next bump."""
        topics = hub.WaitTopics(kept=8)
        since = topics.seq("job:1")
        topics.bump("job:1")
        early = topics.seq("job:1")
        for n in range(2, 1000):
            topics.bump(f"job:{n}")
        self.assertLessEqual(len(topics.counts), 8)
        self.assertNotIn("job:1", topics.counts)
        self.assertGreaterEqual(topics.seq("job:1"), early)          # a count that left never reads lower
        self.assertEqual(topics.wait(("job:1",), since, 5), topics.seq("job:1"))     # it moved: no wait at all
        woke, late = threading.Event(), topics.seq("job:1")
        waiter = threading.Thread(target=lambda: (topics.wait(("job:1",), late, 5), woke.set()), daemon=True)
        waiter.start()
        self.threads.append(waiter)
        deadline = time.monotonic() + 5
        while not topics.waiting() and time.monotonic() < deadline:
            time.sleep(0.005)
        for n in range(1000, 1100):                 # other topics, and counts that leave meanwhile
            topics.bump(f"job:{n}")
        self.assertFalse(woke.wait(0.05))
        topics.bump("job:1")
        self.assertTrue(woke.wait(1))
        self.assertEqual((topics.waiters, len(topics.counts) <= 8), ({}, True))

        topics = hub.WaitTopics()
        keys = tuple(f"job:{i}" for i in range(4100))
        got = self.start(lambda: topics.wait(keys, 0, WAIT))
        deadline = time.monotonic() + 1
        while not topics.waiting() and time.monotonic() < deadline:
            time.sleep(0.001)
        self.assertEqual(topics.waiting(), 1)
        topics.bump(*keys)        # all counts have an active waiter during this bump
        self.join()
        self.assertEqual(got["answer"], 4100)
        self.assertLessEqual(len(topics.counts), 4096)

    def test_a_stop_of_the_hub_answers_every_parked_wait_at_once(self):
        """A restart in place waits for the open requests (calls_drained), so each long wait that a stop ends answers
        the moment STOPPING is set: a helper's poll and delivery, the bridge, a polling hook, and a tool call whose job
        goes on by itself."""
        with patch.object(hub, "helper_features", return_value={hub.JOB_RUNS}), \
                patch.object(hub, "JOB_CALL_WAIT", WAIT):
            jobs, asks = self.task("w11"), self.task("w10")
            waits = [self.events("w0"), self.events("w5", delivery=True), self.bridge(),
                     self.hook("w10", asks, "make stop"), self.events("w1"), self.events("w6", delivery=True),
                     self.bridge(), self.job("w11", jobs)]
            self.parked(len(waits))
            began = time.perf_counter()
            hub.STOPPING.set()
            self.join()
        self.assertEqual([round(got["at"] - began, 3) for got in waits if got["at"] - began > 0.1], [])
        self.assertEqual([got["answer"][0] for got in waits[:7]], [200] * 7)
        self.assertEqual(waits[3]["answer"][1], {"pending": True, "prompt": "P-1"})
        self.assertIn("Still running on this machine", waits[7]["answer"][0])


class ConnectionTopics(unittest.TestCase):
    def setUp(self):
        name = f"file:{uuid.uuid4().hex}?mode=memory&cache=shared"
        self.a, self.b = (sqlite3.connect(name, uri=True) for _ in range(2))
        for db in (self.a, self.b):
            self.addCleanup(db.close)
        self.a.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, agent TEXT)")
        for p in (patch.object(hub, "DB", self.a), patch.object(hub, "TOPICS", hub.WaitTopics()),
                  patch.dict(hub.WIRED), patch.dict(hub.CHANGE)):
            p.start()
            self.addCleanup(p.stop)

    def test_a_raw_write_on_a_writer_that_is_not_wired_still_wakes_its_waiter(self):
        """A writer opened another way than main's (a test's, a restore's) can take a raw DB.execute before any q():
        no trigger names what it wrote, so its commit moves every topic and counts one change, and wires it. From then
        on a write moves its own topic only."""
        before = (hub.TOPICS.seq("agent:raw"), hub.CHANGE["state"])
        self.a.execute("INSERT INTO events VALUES(1,'raw')")
        with hub.LOCK:
            hub.commit()
        self.assertGreater(hub.TOPICS.seq("agent:raw"), before[0])
        self.assertEqual((hub.CHANGE["state"], hub.WIRED["db"]), (before[1] + 1, self.a))
        other = hub.TOPICS.seq("agent:other")
        hub.q("INSERT INTO events VALUES(2,'next')")
        self.assertEqual(hub.TOPICS.seq("agent:other"), other)
        self.assertGreater(hub.TOPICS.seq("agent:next"), other)

    def test_reopened_writer_and_two_connections_publish_only_their_own_commits(self):
        hub.q("INSERT INTO events VALUES(1,'first')")        # no migrate
        self.assertGreater(hub.TOPICS.seq("agent:first"), 0)
        with patch.object(hub, "DB", self.b):
            hub.q("INSERT INTO events VALUES(2,'reopened')")
            self.assertGreater(hub.TOPICS.seq("agent:reopened"), 0)
            self.a.execute("INSERT INTO events VALUES(3,'pending')")
            hub.q("SELECT 1")
            with hub.LOCK:
                hub.rollback()
            self.assertEqual(hub.TOPICS.seq("agent:pending"), 0)
        with hub.LOCK:
            hub.commit()
        self.assertGreater(hub.TOPICS.seq("agent:pending"), 0)
        self.assertEqual(self.b.execute("SELECT agent FROM events WHERE id=3").fetchone()[0], "pending")

    def test_failed_statement_raw_rollback_and_savepoint_publish_only_surviving_rows(self):
        hub.topics_wire(self.a)
        hub.q("SELECT 1")
        before = hub.TOPICS.seq("agent:discard", hub.EVERY_AGENT)
        fail = "INSERT INTO events VALUES(2,'discard'),(2,'duplicate')"
        for finish in ("read", "rollback"):
            with self.assertRaises(sqlite3.IntegrityError):
                hub.q(fail)
            if finish == "rollback":
                with hub.LOCK:
                    hub.rollback()
            hub.q("SELECT 1")
            self.assertEqual(hub.TOPICS.seq("agent:discard", hub.EVERY_AGENT), before)
        self.a.execute("INSERT INTO events VALUES(2,'discard')")
        self.a.rollback()
        hub.q("SELECT 1")
        self.assertEqual(hub.TOPICS.seq("agent:discard", hub.EVERY_AGENT), before)
        with hub.transaction():
            self.a.execute("INSERT INTO events VALUES(1,'keep')")
            with self.assertRaises(sqlite3.IntegrityError):
                hub.q(fail)
            self.a.execute("SAVEPOINT inner_write")
            self.a.execute("INSERT INTO events VALUES(2,'discard')")
            self.a.execute("ROLLBACK TO inner_write")
            self.a.execute("RELEASE inner_write")
        self.assertEqual(hub.TOPICS.seq("agent:discard"), 0)
        self.assertGreater(hub.TOPICS.seq("agent:keep"), 0)
        self.assertEqual(list(self.a.execute("SELECT agent FROM events")), [("keep",)])

    def test_a_transaction_whose_writes_were_all_undone_counts_no_change(self):
        """Every write of a transaction rolled back to its savepoint, and a multi-row statement that failed and was
        caught, leave no row: the commit wakes no delivery (EVERY_AGENT) and no app (CHANGE), and neither does a later
        SELECT 1. A thousand ROLLBACK TO leave no pending topic of the connection, not a thousand."""
        hub.q("SELECT 1")
        state = lambda: (hub.TOPICS.seq(hub.EVERY_AGENT, "agent:gone-0", "agent:gone"), hub.CHANGE["state"])
        before = state()
        with hub.transaction():             # its BEGIN IMMEDIATE since R13 (write_tx)
            self.a.execute("SAVEPOINT inner_write")
            for n in range(1000):
                self.a.execute("INSERT INTO events VALUES(?, ?)", (10 + n, f"gone-{n}"))
                self.a.execute("ROLLBACK TO inner_write")
            self.a.execute("RELEASE inner_write")
            with self.assertRaises(sqlite3.IntegrityError):
                self.a.execute("INSERT INTO events VALUES(2,'gone'),(2,'duplicate')")
            self.assertEqual(hub.TOPICS.pending(self.a), set())
        hub.q("SELECT 1")
        self.assertEqual(state(), before)
        self.assertEqual((hub.TOPICS.pending(self.a), self.a.execute("SELECT COUNT(*) FROM events").fetchone()[0]),
                         (set(), 0))

    def test_a_commit_that_wrote_only_to_a_table_without_triggers_wakes_nothing_as_before(self):
        """A table that has no trigger on this connection (one made after its wiring, until migrate wires it again;
        a virtual table and the journal's own tables never have one): its write leaves no pending topic, an empty set
        and not None, and its commit moves no topic and counts no change. A commit's broad wake-up comes from a
        connection that is not wired whole (exact), never from the pending topics."""
        hub.q("SELECT 1")                               # wires the writer: events has its triggers
        hub.q("CREATE TABLE late(x)")                   # after the wiring: no trigger on this connection
        self.assertEqual(hub.WIRED["db"], self.a)
        state = lambda: (hub.TOPICS.seq(hub.EVERY_AGENT, "agent:any"), hub.CHANGE["state"])
        before = state()
        with hub.LOCK:
            self.a.execute("INSERT INTO late VALUES(1)")
            self.assertEqual(hub.TOPICS.pending(self.a), set())
            hub.commit()
        self.assertEqual((state(), self.a.execute("SELECT COUNT(*) FROM late").fetchone()[0]), (before, 1))

    def test_each_connection_counts_only_its_own_commit(self):
        """Two writers count apart: B's SELECT 1 while A's task update is open moves nothing, A's commit counts its
        change, and so does B's own task update after it. No count is shared between them, so neither can hide the
        other's change (a table with no topic of its own: the mark of a changed row)."""
        self.a.execute("CREATE TABLE tasks(id INTEGER PRIMARY KEY, state TEXT)")
        hub.q("INSERT INTO tasks VALUES(1,'working')")
        self.a.execute("UPDATE tasks SET state='done' WHERE id=1")     # A's write, open
        state = lambda: (hub.TOPICS.seq(hub.EVERY_AGENT), hub.CHANGE["state"])
        before = state()
        with patch.object(hub, "DB", self.b):
            hub.q("SELECT 1")
        self.assertEqual(state(), before)
        with hub.LOCK:
            hub.commit()
        after = state()
        self.assertEqual((after[0] > before[0], after[1]), (True, before[1] + 1))
        with patch.object(hub, "DB", self.b):
            hub.q("UPDATE tasks SET state='again' WHERE id=1")
            self.assertEqual(hub.WIRED["db"], self.b)
        self.assertEqual((state()[0] > after[0], state()[1]), (True, after[1] + 1))

    def test_refused_commit_discards_its_topics_and_a_retry_can_wake(self):
        hub.q("PRAGMA foreign_keys=ON")
        hub.q("CREATE TABLE child(parent REFERENCES events(id) DEFERRABLE INITIALLY DEFERRED)")
        before = hub.TOPICS.seq("agent:discard", hub.EVERY_AGENT)
        with self.assertRaises(sqlite3.IntegrityError), hub.committed():
            self.a.execute("INSERT INTO events VALUES(1,'discard')")
            self.a.execute("INSERT INTO child VALUES(2)")
        hub.q("SELECT 1")
        self.assertEqual(hub.TOPICS.seq("agent:discard", hub.EVERY_AGENT), before)
        self.assertEqual(self.a.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        with hub.committed():
            self.a.execute("INSERT INTO events VALUES(1,'keep')")
            self.a.execute("INSERT INTO child VALUES(1)")
        self.assertGreater(hub.TOPICS.seq("agent:keep"), 0)

    def test_wiring_failure_for_an_existing_table_reaches_the_log(self):
        self.a.set_authorizer(lambda op, *args: sqlite3.SQLITE_DENY if op == sqlite3.SQLITE_CREATE_TEMP_TRIGGER
                              else sqlite3.SQLITE_OK)
        with patch.object(hub, "log") as logged, patch("builtins.print"):
            hub.q("SELECT 1")
        errors = hub.WIRED["errors"]
        self.assertEqual(len(errors), 1, errors)      # one line for each table: only events exists
        self.assertTrue(errors[0].startswith("topic triggers on events: hub_wake_0: "), errors)
        self.assertEqual(errors[0].count(": not authorized"), 5, errors)     # two topics and three marks of a row
        logged.assert_called_once_with("hub", errors[0])
        hub.q("INSERT INTO events VALUES(1,'refused')")         # no trigger: every topic moves (commit)
        self.assertGreater(hub.TOPICS.seq("agent:other"), 0)
        # a callback that allows all: on Python 3.10 set_authorizer(None) left SQLite refusing each statement
        self.a.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
        self.assertEqual(hub.topics_wire(self.a, again=True), ())
        other = hub.TOPICS.seq("agent:other")
        hub.q("INSERT INTO events VALUES(2,'repaired')")
        self.assertEqual(hub.TOPICS.seq("agent:other"), other)
        self.assertGreater(hub.TOPICS.seq("agent:repaired"), other)


if __name__ == "__main__":
    unittest.main()
