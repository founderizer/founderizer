"""R13 of the architecture plan of 1 December 2026: one writer at a time, reads that wait for no writer, and a pass of
the timers that holds the hub's lock one step at a time (write_tx, db_read and tick_slice in the hub).

Until R13 each read through q() committed under LOCK, and inside a transaction it was refused; a transaction inside a
transaction was refused; an owner command's write let go of LOCK in the middle of its stack to run its git
(KitOutside), and took it back after; and tick() held LOCK across all of its steps, so that a tool call, a helper's
poll or an owner command that came during a pass waited for the whole pass. Each check here breaks if one of those
comes back. R13's first round let a step of the pass write team.json in the middle of an owner command's turn, which
then went over it, and let a block that went past an error that ended its transaction commit its second half alone:
Turn and Nesting break if either comes back.

Run: python3 test_db_concurrency.py"""
import ast
import collections
import gc
import json
import os
import sqlite3
import threading
import time
import unittest
import urllib.request
import uuid
from unittest.mock import Mock, patch

import hub
import leftovers
import test_config_ref
import test_ui_api
from leftovers import hub_source

HOLD_MOST = 0.050       # seconds: the longest hold of LOCK, by any thread, in a pass of the timers under load (one
                        # COMMIT's fsync took 26.2 ms in a test server's container)
READERS = 8             # reads at one time while a writer holds LOCK
PASSES = 5              # passes of the timers under load, and each one counts


def setUpModule():
    leftovers.scratch_home()


def load_tests(loader, _tests, _pattern):
    """Only this file's own checks: its classes inherit OwnerAPI's helpers, not its tests."""
    suite = unittest.TestSuite()
    for cls in (Shape, Nesting, Repair, Reads, Pass, Turn):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class Holds:
    """hub.LOCK as it is, which keeps each outermost hold of each thread: [(thread, its start, seconds)]."""

    def __init__(self, lock):
        self.lock, self.mine, self.held = lock, threading.local(), []

    def acquire(self, blocking=True, timeout=-1):
        got = self.lock.acquire(blocking, timeout)
        if got:
            depth = getattr(self.mine, "depth", 0)
            if not depth:
                self.mine.began = time.perf_counter()
            self.mine.depth = depth + 1
        return got

    def release(self):
        self.mine.depth -= 1
        if not self.mine.depth:
            self.held.append((threading.get_ident(), self.mine.began, time.perf_counter() - self.mine.began))
        self.lock.release()

    __enter__ = acquire

    def __exit__(self, *exc):
        self.release()

    def _is_owned(self):
        return self.lock._is_owned()

    def __getattr__(self, name):        # give_way and waiting, as the hub's own lock has them
        return getattr(self.lock, name)


# ---------------------------------------------------------------- the hub's code as text

class Shape(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tree = ast.parse(hub_source())
        cls.defs = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        cls.code = tree

    def test_no_code_lets_go_of_the_lock_in_the_middle_of_its_stack(self):
        """KitOutside let go of LOCK at each depth that an owner command's thread held it, ran the git of its write, and
        took LOCK back: each frame above it believed that it still held LOCK, and what it had read under LOCK could
        change under it. An owner command whose git runs outside LOCK now runs its act in the turn alone (kit_turn).
        Only the stop's drain takes LOCK by hand, and nothing gives it back by hand."""
        self.assertNotIn("KitOutside", self.defs)
        by_hand = [f"line {n.lineno}: {ast.unparse(n)}" for n in ast.walk(self.code) if isinstance(n, ast.Call)
                   and isinstance(n.func, ast.Attribute) and n.func.attr == "release"
                   and ast.unparse(n.func.value) == "LOCK"]
        self.assertEqual(by_hand, [])

    def test_the_pass_of_the_timers_holds_no_lock_around_its_steps_and_reads_first_what_each_step_reads(self):
        """tick() takes LOCK in no block of its own: each step takes it in tick_slice. A step with a read of its own
        rows first (when) does nothing when that read finds no row, so that the read never skips work that the sweep
        would have done: the sweep's last statement is its one loop over that same read, or it returns at once when
        that read finds none (with or without LIMIT 1). Before it, only an empty value or a return while an owner's
        write runs (kit_flying)."""
        tick = self.defs["tick"]
        self.assertEqual([n.lineno for n in ast.walk(tick) if isinstance(n, ast.With) and
                          any("LOCK" in ast.unparse(i.context_expr) for i in n.items)], [])
        calls = [c for c in ast.walk(tick) if isinstance(c, ast.Call) and getattr(c.func, "id", None) == "step"]
        self.assertGreater(len(calls), 50)
        self.assertIn("tick_slice", {n.id for n in ast.walk(tick) if isinstance(n, ast.Name)})
        read_first = {ast.unparse(c.args[0]): next(k.value for k in c.keywords if k.arg == "when")
                      for c in calls if any(k.arg == "when" for k in c.keywords)}
        self.assertGreaterEqual(len(read_first), 16)
        for sweep, when in sorted(read_first.items()):
            with self.subTest(sweep=sweep):
                self.assertTrue(idle_without(self.defs[sweep], when), ast.unparse(self.defs[sweep]))


def idle_without(sweep, when):
    """True when the function `sweep` (its tree) writes nothing unless the read `when` (its words and its values, as
    tick's step gives them) finds a row."""
    words, values = ast.unparse(when.elts[0]), ast.unparse(when.elts[1])

    def the_read(node):             # q(<the words>, <the values>), or a read of one row of them, or with LIMIT 1
        return isinstance(node, ast.Call) and getattr(node.func, "id", None) in READS and bool(node.args) and \
            ast.unparse(node.args[0]) in (words, f"{words} + ' LIMIT 1'") and \
            ([ast.unparse(a) for a in node.args[1:]] or ["()"]) == [values]

    def returns(node):              # if <test>: return
        return isinstance(node, ast.If) and not node.orelse and len(node.body) == 1 and \
            isinstance(node.body[0], ast.Return) and node.body[0].value is None
    body = [b for b in sweep.body if not (isinstance(b, ast.Expr) and isinstance(b.value, ast.Constant))]
    for at, b in enumerate(body):
        if isinstance(b, ast.For) and the_read(b.iter):
            return at == len(body) - 1
        if returns(b):
            tests = b.test.values if isinstance(b.test, ast.BoolOp) and isinstance(b.test.op, ast.Or) else [b.test]
            if any(isinstance(t, ast.UnaryOp) and isinstance(t.op, ast.Not) and the_read(t.operand) for t in tests):
                return True
            if ast.unparse(b.test) == "kit_flying()":
                continue
        elif isinstance(b, ast.Assign) and len(b.targets) == 1 and isinstance(b.targets[0], ast.Name):
            if the_read(b.value):           # rows = q(...), then: if not rows: return
                after = body[at + 1] if at + 1 < len(body) else None
                return after is not None and returns(after) and ast.unparse(after.test) == f"not {b.targets[0].id}"
            if ast.unparse(b.value) in ("set()", "{}", "[]"):
                continue
        return False
    return False


READS = ("q", "q1", "read_row", "read_rows", "db_read", "db_read_one")


# ---------------------------------------------------------------- a write inside a write

class Nesting(test_ui_api.OwnerAPI):
    """write_tx() inside write_tx() is a savepoint of the outer one, and q, ins and kv_set inside one join it."""

    EVENT = "INSERT INTO events(agent,kind,text,created) VALUES('manager','say',?,?)"

    def counts(self):
        """(the count of the manager's topic, the count of the chat apps' topic, the change token, the count of the
        topic of every agent, which each change of the state moves)."""
        return (hub.TOPICS.seq("agent:manager"), hub.TOPICS.seq("bridge"), hub.change_token(),
                hub.TOPICS.seq(hub.EVERY_AGENT))

    def test_an_error_inside_a_nested_write_takes_back_its_rows_and_their_news_alone(self):
        """The inner block's error takes back the inner rows and nothing of the outer block's, which commits; a wait on
        the inner rows' topic does not wake for rows that are gone, and the outer rows' topic moves at the commit."""
        manager, bridge = self.counts()[:2]
        woke = []
        waiter = threading.Thread(target=lambda: woke.append(hub.TOPICS.wait(["agent:manager"], manager, 2)),
                                  daemon=True)
        waiter.start()
        with hub.write_tx():
            hub.kv_set("chat_apps_paused", "1")                 # the outer block's row: the topic "bridge"
            with self.assertRaises(ValueError):
                with hub.write_tx():
                    hub.ins(self.EVENT, ("the inner row", hub.now()))
                    hub.q("UPDATE kv SET v='2' WHERE k='chat_apps_paused'")
                    raise ValueError("the inner block fails")
            self.assertIsNone(hub.q1("SELECT 1 FROM events WHERE text='the inner row'"))
            self.assertEqual(hub.kv_get("chat_apps_paused"), "1")
            self.assertEqual(self.counts()[:2], (manager, bridge))     # nothing moves before the commit
        waiter.join(5)
        self.assertEqual(woke, [manager])                       # the wait ran to its end: no news of the inner rows
        self.assertGreater(hub.TOPICS.seq("bridge"), bridge)
        self.assertEqual((hub.kv_get("chat_apps_paused"), hub.q1("SELECT 1 FROM events WHERE text='the inner row'")),
                         ("1", None))
        self.assertFalse(hub.DB.in_transaction)
        before = self.counts()                  # a block whose only writes went with its nested error changed nothing
        with hub.write_tx():
            with self.assertRaises(ValueError):
                with hub.write_tx():
                    hub.ins(self.EVENT, ("the inner row", hub.now()))
                    raise ValueError("the inner block fails")
        self.assertEqual(self.counts(), before)

    def test_an_error_of_the_outer_write_takes_back_both_and_counts_no_change(self):
        """A nested block that ended well lands with the outer block's commit, or goes with its rollback: no row, no
        wake-up and no change of the state that the apps read."""
        before = self.counts()
        with self.assertRaises(ValueError):
            with hub.write_tx():
                hub.kv_set("chat_apps_paused", "1")
                with hub.write_tx():
                    hub.ins(self.EVENT, ("the inner row", hub.now()))
                raise ValueError("the outer block fails")
        self.assertEqual(self.counts(), before)
        self.assertEqual((hub.kv_get("chat_apps_paused"), hub.q1("SELECT 1 FROM events WHERE text='the inner row'")),
                         (None, None))
        with hub.write_tx():                    # and the next one writes as usual
            with hub.write_tx():
                hub.ins(self.EVENT, ("the inner row", hub.now()))
        self.assertGreater(hub.TOPICS.seq("agent:manager"), before[0])

    def test_a_block_that_goes_past_an_error_that_ended_its_transaction_commits_nothing(self):
        """SQLite ends the whole transaction on some errors and takes back what the block wrote before it: a full disk
        (SQLITE_FULL) when its cache spills, and here RAISE(ROLLBACK) of a trigger, which does it every time. A block
        that goes past such an error commits none of its writes, and says so: until R13's second round a write_tx()
        inside it began a new transaction, and so did a plain write after it, and the end of the block committed the
        writes after the error alone (the first reader's finding 5)."""
        hub.DB.execute("CREATE TEMP TABLE r13_end(x)")
        hub.DB.execute("CREATE TEMP TRIGGER r13_end_all BEFORE INSERT ON r13_end BEGIN "
                       "SELECT RAISE(ROLLBACK, 'SQLite ends the transaction'); END")
        try:
            for nested in (True, False):
                with self.subTest(nested=nested):
                    with self.assertRaises(RuntimeError) as caught:
                        with hub.write_tx():
                            hub.kv_set("r13 before", "1")
                            with self.assertRaises(sqlite3.IntegrityError):     # and the block goes past the error
                                hub.DB.execute("INSERT INTO r13_end VALUES(1)")
                            if nested:
                                with self.assertRaises(RuntimeError):
                                    with hub.write_tx():
                                        hub.kv_set("r13 after", "1")
                            else:
                                hub.kv_set("r13 after", "1")
                    self.assertEqual(str(caught.exception), hub.TX_LOST)
                    self.assertFalse(hub.DB.in_transaction)
                    self.assertEqual([hub.kv_get("r13 before"), hub.kv_get("r13 after")], [None, None])
                    hub.kv_set("r13 next", "1")         # and the next write goes on as usual
                    self.assertEqual(hub.kv_get("r13 next"), "1")
        finally:
            hub.DB.execute("DROP TABLE temp.r13_end")

    def test_a_read_commits_nothing_and_a_write_outside_a_transaction_commits_at_once(self):
        """Until R13 each read through q committed under LOCK (and counted its change). A write outside a transaction
        still commits at once, also the rows that a plain DB.execute of its thread left open before it."""
        with patch.object(hub, "commit", wraps=hub.commit) as commits:
            hub.q("SELECT COUNT(*) FROM tasks")
            hub.q1("SELECT 1")
            hub.kv_get("db_id")
            self.assertEqual(commits.call_count, 0)
            hub.kv_set("written", "1")
            self.assertEqual(commits.call_count, 1)
            with hub.LOCK:
                hub.DB.execute("INSERT INTO kv(k,v) VALUES('left open','1')")
                hub.q("SELECT 1")
            self.assertEqual(commits.call_count, 2)
        self.assertFalse(hub.DB.in_transaction)
        self.assertEqual(hub.kv_get("left open"), "1")


# ---------------------------------------------------------------- an index in older words

class Repair(test_ui_api.OwnerAPI):
    """migrate() on records whose tables came from SCHEMA as one script, as a test's own do (OwnerAPI.connect)."""

    def test_migrate_makes_a_partial_index_of_schema_again_in_its_own_words(self):
        """An index of SCHEMA that the records keep in other words (IF NOT EXISTS kept the first ones for ever) is made
        again in SCHEMA's words, and only once. test_schema_guard holds the same for a release's start."""
        hub.DB.execute("DROP INDEX task_follows")
        hub.DB.execute("CREATE INDEX task_follows ON tasks(follows) WHERE follows > 0")
        hub.DB.commit()
        self.assertEqual(hub.migrate(), [])
        words = hub.q1("SELECT sql FROM sqlite_master WHERE name='task_follows'")["sql"]
        self.assertEqual(hub.index_words(words), "CREATE INDEX task_follows ON tasks(follows) WHERE follows IS NOT NULL")
        self.assertEqual(hub.migrate(), [])
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM log WHERE what LIKE 'the index task_follows %'")["n"], 1)


# ---------------------------------------------------------------- reads with no lock

class Reads(test_ui_api.OwnerAPI):
    """db_read on records in WAL mode with read connections of their own, as main() opens them."""

    def setUp(self):
        super().setUp()
        self.assertEqual(hub.wal_on(), (True, None))
        hub.readers_for(self.path)
        self.addCleanup(hub.readers_for, None)

    def test_reads_at_one_time_wait_for_no_writer_and_read_what_is_committed(self):
        """READERS reads at one moment, while another thread holds LOCK in an open write_tx: each answers, with the
        value that was committed, and none waits for the writer. After its commit they read its value."""
        hub.kv_set("r13", "before")
        inside, finish = threading.Event(), threading.Event()

        def write():
            with hub.write_tx():
                hub.kv_set("r13", "after")
                inside.set()
                finish.wait(30)
        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        self.addCleanup(writer.join, 30)
        self.addCleanup(finish.set)
        self.assertTrue(inside.wait(10))
        got, together = [], threading.Barrier(READERS)

        def read():
            together.wait(10)
            got.append(hub.db_read_one("SELECT v FROM kv WHERE k='r13'")["v"])
        readers = [threading.Thread(target=read, daemon=True) for _ in range(READERS)]
        for thread in readers:
            thread.start()
        for thread in readers:
            thread.join(10)
        self.assertEqual(got, ["before"] * READERS)
        self.assertTrue(writer.is_alive())          # all of them while the writer held LOCK
        finish.set()
        writer.join(10)
        self.assertEqual(hub.db_read_one("SELECT v FROM kv WHERE k='r13'")["v"], "after")
        self.assertLessEqual(len(hub.READERS["idle"]), hub.READERS_KEPT)

    def test_a_writer_reads_its_own_rows_and_another_thread_reads_what_is_committed(self):
        """A thread inside its own write_tx reads the rows that it has not committed yet; meanwhile another thread's
        read gives what was committed, and does not wait for the commit."""
        other = []
        with hub.write_tx():
            hub.kv_set("r13", "mine")
            self.assertEqual(hub.db_read_one("SELECT v FROM kv WHERE k='r13'")["v"], "mine")
            reader = threading.Thread(target=lambda: other.append(hub.db_read_one("SELECT v FROM kv WHERE k='r13'")),
                                      daemon=True)
            reader.start()
            reader.join(10)
            self.assertEqual(other, [None])
        self.assertEqual(hub.db_read_one("SELECT v FROM kv WHERE k='r13'")["v"], "mine")

    def test_records_with_no_read_connection_are_read_through_the_hub_s_own(self):
        """Records in memory, or in a file that is not in WAL mode, get no read connection (readers_for): a connection
        of its own to ":memory:" opens another database, an empty one, whose read fails or finds nothing."""
        hub.kv_set("r13", "kept")
        memory = sqlite3.connect(":memory:", check_same_thread=False)
        memory.row_factory = sqlite3.Row
        self.addCleanup(memory.close)
        hub.DB.backup(memory)
        with patch.object(hub, "DB", memory):
            hub.readers_for(":memory:")
            self.assertIsNone(hub.READERS["path"])
            self.assertEqual(hub.db_read_one("SELECT v FROM kv WHERE k='r13'")["v"], "kept")
        hub.DB.execute("PRAGMA journal_mode=DELETE").fetchone()
        hub.readers_for(self.path)
        self.assertIsNone(hub.READERS["path"])
        self.assertEqual(hub.db_read_one("SELECT v FROM kv WHERE k='r13'")["v"], "kept")

    def test_integrity_check_stays_ok_after_fts5_writes_on_wal_readers(self):
        """PRAGMA quick_check runs on a fresh read connection rather than a pooled WAL reader: FTS5 writes to
        knowledge_fts, memory_fts and history_fts between two six-hourly checks never trigger SQLite's stale-cache
        false positive 'malformed inverted index'."""
        self.addCleanup(hub.INTEGRITY_CHECKED.__setitem__, 0, None)
        self.assertTrue(hub.KNOWLEDGE_FTS[0])
        self.assertTrue(hub.MEMORY_FTS[0])
        self.assertTrue(hub.HISTORY_FTS[0])
        with hub.write_tx():
            hub.DB.execute("INSERT INTO knowledge_fts(path, blob, title, body) VALUES('knowledge/owner/a.md','1','A','alpha')")
            mid = hub.DB.execute("INSERT INTO memories(agent,kind,text,prevents,about,created,request_id) "
                                 "VALUES('manager','lesson','alpha','beta','gamma',1.0,'req-1')").lastrowid
            hub.DB.execute("INSERT INTO memory_fts(rowid,text,prevents,about) VALUES(?,?,?,?)",
                           (mid, "alpha", "beta", "gamma"))
            hub.DB.execute("INSERT INTO history_fts(rowid,text,agent) VALUES(1,'alpha beta','a1')")
        t0 = 1_800_000_000.0
        hub.integrity_check(t0)
        self.assertEqual(hub.kv_get("integrity"), "ok")
        with hub.write_tx():
            hub.DB.execute("INSERT INTO knowledge_fts(path, blob, title, body) VALUES('knowledge/owner/b.md','2','B','delta')")
        hub.integrity_check(t0 + hub.INTEGRITY_EVERY + 1)
        self.assertEqual(hub.kv_get("integrity"), "ok")
        with hub.write_tx():
            for i in range(2, 40):
                hub.DB.execute("INSERT INTO knowledge_fts(path, blob, title, body) VALUES(?,?,?,?)",
                               (f"knowledge/owner/f{i}.md", str(i), f"T{i}", f"word{i} common"))
                mid = hub.DB.execute("INSERT INTO memories(agent,kind,text,prevents,about,created,request_id) "
                                     "VALUES('manager','lesson',?,?,?,?,?)",
                                     (f"mem {i} common", "p", "a", float(i), f"req-{i}")).lastrowid
                hub.DB.execute("INSERT INTO memory_fts(rowid,text,prevents,about) VALUES(?,?,?,?)",
                               (mid, f"mem {i} common", "p", "a"))
                hub.DB.execute("INSERT INTO history_fts(rowid,text,agent) VALUES(?,?,?)",
                               (i, f"hist {i} common", "a1"))
            hub.DB.execute("INSERT INTO knowledge_fts(knowledge_fts) VALUES('optimize')")
            hub.DB.execute("INSERT INTO memory_fts(memory_fts) VALUES('optimize')")
            hub.DB.execute("INSERT INTO history_fts(history_fts) VALUES('optimize')")
        hub.integrity_check(t0 + 2 * hub.INTEGRITY_EVERY + 2)
        self.assertEqual(hub.kv_get("integrity"), "ok")

    def test_integrity_check_uses_a_fresh_closed_connection_and_never_touches_the_pool_or_snap(self):
        """A pooled reader in READERS['idle'] and SNAP.conn never execute PRAGMA quick_check; integrity_check opens
        one fresh read connection, leaves READERS['idle'] holding the same objects, and closes the fresh connection."""
        self.addCleanup(hub.INTEGRITY_CHECKED.__setitem__, 0, None)
        hub.db_read_one("SELECT 1")
        self.assertTrue(hub.READERS["idle"])
        pooled_ids = [id(c) for c in hub.READERS["idle"]]
        pooled_sql = []
        for conn in hub.READERS["idle"]:
            conn.set_trace_callback(pooled_sql.append)
            self.addCleanup(conn.set_trace_callback, None)
        opened = []
        real_connect = sqlite3.connect

        def spy_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            opened.append(conn)
            return conn

        with patch.object(hub.sqlite3, "connect", side_effect=spy_connect):
            hub.integrity_check(1_800_000_000.0)
        self.assertEqual(hub.kv_get("integrity"), "ok")
        self.assertEqual([s for s in pooled_sql if "quick_check" in s.lower()], [])
        self.assertEqual([id(c) for c in hub.READERS["idle"]], pooled_ids)
        self.assertEqual(len(opened), 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            opened[0].execute("SELECT 1")
        # Even if SNAP.conn holds a pooled reader, integrity_read never runs quick_check on SNAP.conn.
        snap_sql = []
        snap_conn = hub.READERS["idle"][0]
        snap_conn.set_trace_callback(snap_sql.append)
        hub.SNAP.conn = snap_conn
        try:
            self.assertEqual(hub.integrity_read(), ["ok"])
        finally:
            hub.SNAP.conn = None
            snap_conn.set_trace_callback(None)
        self.assertEqual([s for s in snap_sql if "quick_check" in s.lower()], [])

    def test_integrity_check_runs_quick_check_without_holding_lock(self):
        """PRAGMA quick_check reaches SQLite on its fresh connection while another thread holds LOCK in write_tx."""
        self.addCleanup(hub.INTEGRITY_CHECKED.__setitem__, 0, None)
        checked = threading.Event()
        real_connect = sqlite3.connect

        def spy_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            conn.set_trace_callback(lambda s: checked.set() if "quick_check" in s.lower() else None)
            return conn

        done = []

        def run():
            with patch.object(hub.sqlite3, "connect", side_effect=spy_connect):
                hub.integrity_check(1_800_000_000.0)
            done.append(True)

        with hub.write_tx():
            hub.kv_set("r13", "holding")
            worker = threading.Thread(target=run, daemon=True)
            worker.start()
            self.addCleanup(worker.join, 10)
            self.assertTrue(checked.wait(10))
            self.assertEqual(done, [])          # quick_check ran without LOCK; write_tx waits for LOCK after it
        worker.join(10)
        self.assertEqual(done, [True])
        self.assertEqual(hub.kv_get("integrity"), "ok")

    def test_integrity_check_error_closes_connection_and_leaves_state_unchanged(self):
        """A failure during PRAGMA quick_check closes its fresh connection, keeps READERS['idle'] and kv untouched,
        and makes this process wait INTEGRITY_EVERY before its next try; an open failure falls back to DB under LOCK."""
        self.addCleanup(hub.INTEGRITY_CHECKED.__setitem__, 0, None)
        t0 = 1_800_000_000.0
        old_at = t0 - hub.INTEGRITY_EVERY - 10
        hub.kv_set("integrity", "ok")
        hub.kv_set("integrity_at", old_at)
        hub.INTEGRITY_CHECKED[0] = None
        hub.db_read_one("SELECT 1")
        pooled_ids = [id(c) for c in hub.READERS["idle"]]
        real_connect = sqlite3.connect
        raw_conns = []

        class FailingConn:
            def __init__(self, inner):
                self._inner = inner

            def execute(self, sql, *args):
                if "quick_check" in sql.lower():
                    raise sqlite3.DatabaseError("simulated corruption")
                return self._inner.execute(sql, *args)

            def close(self):
                self._inner.close()

        def failing_connect(*args, **kwargs):
            inner = real_connect(*args, **kwargs)
            raw_conns.append(inner)
            return FailingConn(inner)

        with patch.object(hub.sqlite3, "connect", side_effect=failing_connect):
            with self.assertRaises(sqlite3.DatabaseError):
                hub.integrity_check(t0)
        self.assertEqual(len(raw_conns), 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            raw_conns[0].execute("SELECT 1")
        self.assertEqual([id(c) for c in hub.READERS["idle"]], pooled_ids)
        self.assertEqual(hub.kv_get("integrity"), "ok")
        self.assertEqual(float(hub.kv_get("integrity_at")), old_at)
        self.assertEqual(hub.INTEGRITY_CHECKED, [hub.DB, t0])
        # The try that raised waits INTEGRITY_EVERY in this process: the next tick opens nothing, though the stored
        # stamp is old.
        with patch.object(hub.sqlite3, "connect", side_effect=failing_connect):
            hub.integrity_check(t0 + 5)
        self.assertEqual(len(raw_conns), 1)
        # Open error falls back to DB under LOCK and completes cleanly.
        t1 = t0 + hub.INTEGRITY_EVERY
        with patch.object(hub.sqlite3, "connect", side_effect=sqlite3.OperationalError("cannot open")):
            hub.integrity_check(t1)
        self.assertEqual(hub.kv_get("integrity"), "ok")
        self.assertEqual(float(hub.kv_get("integrity_at")), t1)
        self.assertEqual(hub.INTEGRITY_CHECKED, [hub.DB, None])

    def test_a_records_file_that_is_not_there_is_never_made_again_empty(self):
        """When the readers' path names no file, the fresh read-only connection cannot open it: the check falls back
        to DB under LOCK, gives DB's own answer, and no empty file appears at that path to pass the check."""
        self.assertIs(hub.READERS["db"], hub.DB)
        missing = os.path.join(os.path.dirname(self.path), "moved-away.db")
        self.assertFalse(os.path.exists(missing))
        with patch.dict(hub.READERS, {"path": missing}):
            self.assertEqual(hub.integrity_read(), ["ok"])
        self.assertFalse(os.path.exists(missing))

    def test_a_check_that_keeps_raising_is_never_read_at_each_pass_whatever_the_stamp(self):
        """A check that raises keeps the stored result and stamp, and this process tries again only INTEGRITY_EVERY
        later: for a failure stored before start (the first-pass recheck), a stamp in the future (with "ok" or with a
        failure), and an old stamp. The next ticks read nothing; a later pass tries again (a bound, not a stop)."""
        self.addCleanup(hub.INTEGRITY_CHECKED.__setitem__, slice(None), [None, None])
        t0 = 1_800_000_000.0
        cases = (("row 3 missing from index", t0 - 60),
                 ("ok", t0 + 3600),
                 ("row 3 missing from index", t0 + 3600),
                 ("ok", t0 - hub.INTEGRITY_EVERY - 10))
        for stored, at in cases:
            with self.subTest(stored=stored, at=at - t0):
                calls = []

                def failing_read():
                    calls.append(True)
                    raise sqlite3.DatabaseError("database disk image is malformed")

                hub.INTEGRITY_CHECKED[:] = [None, None]
                hub.kv_set("integrity", stored)
                hub.kv_set("integrity_at", at)
                with patch.object(hub, "integrity_read", side_effect=failing_read):
                    with self.assertRaises(sqlite3.DatabaseError):
                        hub.integrity_check(t0)
                    self.assertEqual(len(calls), 1)
                    hub.integrity_check(t0 + 5)
                    hub.integrity_check(t0 + 10)
                    self.assertEqual(len(calls), 1)
                    self.assertEqual(hub.kv_get("integrity"), stored)
                    self.assertEqual(float(hub.kv_get("integrity_at")), at)
                    with self.assertRaises(sqlite3.DatabaseError):
                        hub.integrity_check(t0 + 2 * hub.INTEGRITY_EVERY)
                    self.assertEqual(len(calls), 2)

    def test_integrity_check_fallback_without_wal_readers_and_in_memory(self):
        """With WAL readers off or an in-memory database, integrity_check falls back to DB under LOCK."""
        self.addCleanup(hub.INTEGRITY_CHECKED.__setitem__, 0, None)
        t0 = 1_800_000_000.0
        hub.readers_for(None)
        hub.integrity_check(t0)
        self.assertEqual(hub.kv_get("integrity"), "ok")
        memory = sqlite3.connect(":memory:", check_same_thread=False)
        memory.row_factory = sqlite3.Row
        self.addCleanup(memory.close)
        hub.DB.backup(memory)
        with patch.object(hub, "DB", memory):
            hub.readers_for(":memory:")
            hub.kv_set("integrity", "stored error")
            hub.kv_set("integrity_at", t0 - 60)
            hub.integrity_check(t0)
            self.assertEqual(hub.kv_get("integrity"), "ok")

    def test_integrity_check_start_recheck_future_stamp_and_backward_clock(self):
        """A failure stored before start or restore is rechecked on the first pass (waking apps via state), a stored
        'ok' is not rechecked early, a future stamp runs once, and a backward clock after a failure never loops."""
        self.addCleanup(hub.INTEGRITY_CHECKED.__setitem__, 0, None)
        t0 = 1_800_000_000.0
        calls = []
        reply = [["ok"]]

        def fake_read():
            calls.append(True)
            return list(reply[0])

        with patch.object(hub, "integrity_read", side_effect=fake_read):
            # Stored "ok" before this process checked DB: no early check.
            hub.INTEGRITY_CHECKED[0] = None
            hub.kv_set("integrity", "ok")
            hub.kv_set("integrity_at", t0 - 60)
            hub.integrity_check(t0)
            self.assertEqual(len(calls), 0)

            # Failure stored before start: first pass checks immediately, clears to "ok", and bumps state change token.
            hub.INTEGRITY_CHECKED[0] = None
            hub.kv_set("integrity", "malformed inverted index for FTS5 table main.knowledge_fts")
            hub.kv_set("integrity_at", t0 - 60)
            before_state = int(hub.change_token().split(".")[1])
            hub.integrity_check(t0)
            self.assertEqual(len(calls), 1)
            self.assertEqual(hub.kv_get("integrity"), "ok")
            self.assertEqual(float(hub.kv_get("integrity_at")), t0)
            self.assertGreater(int(hub.change_token().split(".")[1]), before_state)

            # Failure stored in a restored DB (new DB object while INTEGRITY_CHECKED holds the old DB): first pass clears.
            restored = sqlite3.connect(":memory:", check_same_thread=False)
            restored.row_factory = sqlite3.Row
            self.addCleanup(restored.close)
            hub.DB.backup(restored)
            with patch.object(hub, "DB", restored):
                hub.kv_set("integrity", "malformed inverted index")
                hub.kv_set("integrity_at", t0 - 60)
                hub.integrity_check(t0)
                self.assertEqual(len(calls), 2)
                self.assertEqual(hub.kv_get("integrity"), "ok")
            # Restore hub.INTEGRITY_CHECKED to None before testing in-process failure on hub.DB.
            hub.INTEGRITY_CHECKED[0] = None

            # Failure found in this process: next pass inside INTEGRITY_EVERY does not recheck.
            reply[0] = ["row 3 missing from index"]
            hub.kv_set("integrity_at", t0 - hub.INTEGRITY_EVERY - 1)
            hub.integrity_check(t0)
            self.assertEqual(len(calls), 3)
            self.assertEqual(hub.kv_get("integrity"), "row 3 missing from index")
            self.assertIs(hub.INTEGRITY_CHECKED[0], hub.DB)
            hub.integrity_check(t0 + 5)
            self.assertEqual(len(calls), 3)

            # Clock jumps backward after a failure: runs once to restamp, then skips on the next pass (no loop).
            hub.integrity_check(t0 - 100)
            self.assertEqual(len(calls), 4)
            self.assertEqual(float(hub.kv_get("integrity_at")), t0 - 100)
            hub.integrity_check(t0 - 95)
            self.assertEqual(len(calls), 4)

            # Future stamp on "ok": runs once to restamp, then skips on the next pass.
            reply[0] = ["ok"]
            hub.kv_set("integrity", "ok")
            hub.kv_set("integrity_at", t0 + 3600)
            hub.integrity_check(t0)
            self.assertEqual(len(calls), 5)
            self.assertEqual(float(hub.kv_get("integrity_at")), t0)
            hub.integrity_check(t0 + 5)
            self.assertEqual(len(calls), 5)

    # Stored stamps that are no finite number: a restored or hand-edited database, or a write of another version.
    BAD_STAMPS = ("abc", " ", "1.0.0", "12:00", "nan", "NaN", "inf", "-inf", "1e999", "-1e999")

    def test_a_stored_stamp_that_is_no_finite_number_is_no_stamp(self):
        """integrity_check reads a stamp that is no finite number as no stamp: it raises nothing, runs the check once
        and stores a good stamp, so the next pass inside INTEGRITY_EVERY reads nothing. With a stored "ok", in a
        process that checked DB already and in one that did not."""
        self.addCleanup(hub.INTEGRITY_CHECKED.__setitem__, slice(None), [None, None])
        t0 = 1_800_000_000.0
        calls = []

        def fake_read():
            calls.append(True)
            return ["ok"]

        for bad in self.BAD_STAMPS:
            for checked in (hub.DB, None):
                with self.subTest(stamp=bad, checked=checked is not None):
                    calls.clear()
                    hub.INTEGRITY_CHECKED[:] = [checked, None]
                    hub.kv_set("integrity", "ok")
                    hub.kv_set("integrity_at", bad)
                    with patch.object(hub, "integrity_read", side_effect=fake_read):
                        hub.integrity_check(t0)
                        self.assertEqual(len(calls), 1)
                        self.assertEqual(hub.kv_get("integrity_at"), str(t0))
                        self.assertEqual(hub.kv_get("integrity"), "ok")
                        hub.integrity_check(t0 + 5)
                        self.assertEqual(len(calls), 1)

    def test_the_health_page_reads_a_stamp_that_is_no_finite_number_as_none(self):
        """health_view and GET /ui/health answer with the check's result and no time for a stamp that is no finite
        number: no exception, and no NaN or Infinity in the JSON, which the apps cannot read. The warning of a stored
        failure keeps its words."""
        def strict(constant):
            raise AssertionError(f"{constant} in the health answer")

        for bad in self.BAD_STAMPS:
            for result in ("ok", "row 3 missing from index"):
                with self.subTest(stamp=bad, result=result):
                    hub.kv_set("integrity", result)
                    hub.kv_set("integrity_at", bad)
                    view = hub.health_view()
                    self.assertEqual(view["hub"]["integrity"], {"result": result, "at": None})
                    warned = [w for w in view["warnings"] if w["kind"] == "integrity"]
                    if result == "ok":
                        self.assertEqual(warned, [])
                    else:
                        self.assertEqual(len(warned), 1)
                        self.assertEqual((warned[0]["detail"], warned[0]["fix"]),
                                         ("The database check found: row 3 missing from index",
                                          "Tell us. Nothing on your side repairs these records, and a copy of records "
                                          "that fail this check is refused by a restore."))
                    asked = urllib.request.Request(self.base + "/ui/health?db=test-generation",
                                                   headers={"X-Fleet-Client": "founderizer-swift/1/test"})
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open(asked, timeout=self.patience) as answer:     # as OwnerAPI.request, strict JSON
                        self.assertEqual(answer.status, 200)
                        body = json.loads(answer.read(), parse_constant=strict)
                    self.assertEqual(body["hub"]["integrity"], {"result": result, "at": None})
        hub.kv_set("integrity_at", "1799999990.5")              # a good stamp still reads as its time
        self.assertEqual(hub.health_view()["hub"]["integrity"]["at"], 1799999990.5)


# ---------------------------------------------------------------- the timers' pass

class Pass(test_ui_api.OwnerAPI):
    """tick() on a hub with work: six workers with tasks, on records in WAL mode with read connections, as main()
    opens them. The first pass makes the one-time catch-up of a new hub (the history's first pass), so each check
    reads the passes after it. That catch-up stops at HISTORY_STEP too: on a slow host it leaves a part of the 180 tasks
    below, and the passes after it take them."""

    def setUp(self):
        super().setUp()
        self.assertEqual(hub.wal_on(), (True, None))
        hub.readers_for(self.path)
        self.addCleanup(hub.readers_for, None)
        self.addCleanup(hub.STOPPING.clear)
        self.faults = []
        for p in (patch.dict(hub.CFG, {"silence": 180, "question_wait": 120, "manager_silence": 120, "stop_after": 60,
                                       "offline_after": 90, "tick": 5}),
                  patch.object(hub, "print_fault", lambda *a, **k: self.faults.append(a))):
            p.start()
            self.addCleanup(p.stop)
        hub.TEAM = {"hub": {"machine": "hub", "port": 8765},
                    "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2",
                                  **{f"m{i}": f"127.0.0.{10 + i}" for i in range(6)}},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                               **{f"w{i}": {"role": "worker", "runtime": "claude", "machine": f"m{i}",
                                            "can": ["shell"]} for i in range(6)}}}
        for i in range(6):
            hub.touch(f"w{i}")
            for n in range(30):
                hub.ins("INSERT INTO tasks(title,owner,requester,state,created) VALUES('A task',?,'manager',?,?)",
                        (f"w{i}", "working" if n < 3 else "completed", hub.now()))
        hub.tick()
        test_ui_api.check_ends()            # its check of the database is no part of the passes after it

    def test_each_pass_under_load_holds_the_lock_less_than_50_ms_at_a_time(self):
        """While the owner's app reads the state again at each change, two sessions read their tasks, one writes its
        progress and owner commands write, each pass of the timers holds LOCK one step at a time, and in each pass no
        thread holds it for 50 ms or more: the pass's own steps, the writers and the moments of the state's reads.
        Every pass counts, not the quietest one (R13's first reader, finding 3). Until R13 a pass held LOCK across its
        about 60 steps, and each read of a session waited for it. Under this load the longest step (liveness) holds it
        for 2 to 8 ms on a Mac: each read in a hold gives the other threads their turn of the interpreter. The
        collector of the process waits for the passes, so that its pauses are not taken for holds of the hub's."""
        tid = hub.q1("SELECT id FROM tasks WHERE owner='w0' AND state='working'")["id"]
        stop, done, failed = threading.Event(), collections.Counter(), []

        def state():                    # the owner's app: GET /ui/state, whose moment takes LOCK (state_moment)
            self.assertEqual(self.request()[0], 200)

        def reads():                    # a session's reads of its task and of the hub's keys, with no LOCK
            hub.get_task(tid)
            hub.kv_get("db_id")
            hub.db_read("SELECT * FROM tasks WHERE owner='w1' AND state='working'")

        def progress():                 # report_progress's step under LOCK
            with hub.LOCK:
                hub.progress_note("w0", tid, "One more step of the work.")

        def command():                  # an owner command: its receipt and its act
            self.assertEqual(hub.command_run("r13/label", str(uuid.uuid4()), "founderizer-swift/1/test",
                                             "test-generation", {"text": "A label."},
                                             lambda body: hub.kv_set("r13 label", body["text"]) or {})[0], 200)

        def load(name, work):
            while not stop.is_set():
                try:
                    work()
                except Exception as e:      # told in the test's own thread, below
                    failed.append((name, e))
                    return
                done[name] += 1
                time.sleep(0.002)
        watched = Holds(hub.LOCK)
        with patch.object(hub, "LOCK", watched):
            threads = [threading.Thread(target=load, args=(name, work), name=name, daemon=True)
                       for name, work in (("state", state), ("reads 1", reads), ("reads 2", reads),
                                          ("progress", progress), ("command", command))]
            for thread in threads:
                thread.start()
            gc.collect()
            gc.disable()
            try:
                while min(done[t.name] for t in threads) < 1 and not failed:      # each load runs before the passes
                    time.sleep(0.01)
                passes, before = [], dict(done)
                for _ in range(PASSES):
                    began = time.perf_counter()
                    hub.tick()
                    passes.append((began, time.perf_counter()))
            finally:
                gc.enable()
                stop.set()
                for thread in threads:
                    thread.join(30)
        self.assertEqual(failed, [])
        self.assertEqual(self.faults, [])           # each step ran whole: a step that raised would be quick
        self.assertTrue(all(done[t.name] > before[t.name] for t in threads), (before, done))
        me = threading.get_ident()
        for n, (began, ended) in enumerate(passes):
            with self.subTest(n=n):
                inside = [(thread, seconds) for thread, start, seconds in watched.held
                          if start <= ended and start + seconds >= began]
                self.assertGreater(len([1 for thread, _ in inside if thread == me]), 40)     # a hold for each step
                self.assertTrue(any(thread != me for thread, _ in inside))      # and the load's own, beside them
                self.assertLess(max(seconds for _, seconds in inside), HOLD_MOST,
                                sorted(seconds for _, seconds in inside)[-5:])

    def test_a_pass_that_indexes_a_backlog_of_the_history_holds_the_lock_one_index_step_at_a_time(self):
        """The history's step of a pass (history_sweep) indexes for up to HISTORY_STEP (50 ms), one transaction at a
        time, each of which takes LOCK, and takes no new row past HISTORY_HOLD (20 ms) of its hold: the pass runs it
        with no hold of its own. Until R13's second round the pass's hold covered all of it: about 40 ms of 3,000 notes
        on a Mac, under HOLD_MOST, so the backlog here outlasts HISTORY_STEP, and a hold of all of it is HOLD_MOST or
        more on any machine. Until 24 December 2026 one transaction was that hold on a slow host, where the 400 notes
        that it takes at most (HISTORY_CHUNK) last longer than HISTORY_STEP. How many notes a pass takes is the speed
        of the host, so no number of them is asked here, only that the pass used its time: test_history.Indexing holds
        that a pass goes on in several holds."""
        tid = hub.q1("SELECT id FROM tasks WHERE owner='w0' AND state='working'")["id"]
        self.assertTrue(hub.history_catch_up())         # what the set-up left, so that only the notes wait
        before = hub.q1("SELECT COUNT(*) n FROM history")["n"]
        with hub.write_tx():
            hub.DB.executemany("INSERT INTO notes(task,agent,ts,text) VALUES(?,'w0',?,?)",
                               [(tid, hub.now(), f"Step {n} of the work on the certificate.") for n in range(12000)])
        catch_up, lasted = hub.history_catch_up, []

        def timed(budget):
            began = time.monotonic()
            done = catch_up(budget)
            lasted.append(time.monotonic() - began)
            return done
        watched = Holds(hub.LOCK)
        with patch.object(hub, "LOCK", watched), patch.object(hub, "history_catch_up", timed):
            hub.tick()
        self.assertEqual(self.faults, [])
        self.assertGreater(hub.q1("SELECT COUNT(*) n FROM history")["n"], before)       # the pass took notes
        self.assertGreater(hub.history_behind(), 0)     # and stopped at its budget, not at the backlog's end
        self.assertGreaterEqual(min(lasted), hub.HISTORY_STEP)      # and not before it, on any host
        self.assertLessEqual(HOLD_MOST, hub.HISTORY_STEP)
        self.assertLess(max(seconds for _, _, seconds in watched.held), HOLD_MOST,
                        sorted(seconds for _, _, seconds in watched.held)[-5:])

    def test_a_write_during_a_pass_waits_for_one_step_and_not_for_the_pass(self):
        """A helper's poll, a tool call or an owner command that comes while a step runs takes LOCK when that step
        ends, before the steps after it (TeamLock.give_way): here the pass's first step takes 0.3 s, and the write is
        in the records when the pass's last step reads them."""
        began, landed, write = threading.Event(), [], "a write during the pass"

        def first(t0):
            began.set()
            time.sleep(0.3)

        def last(t0):
            landed.append(hub.q1("SELECT 1 FROM log WHERE what=?", (write,)) is not None)
        with patch.object(hub, "end_limits", first), patch.object(hub, "tick_changes", last):
            ticking = threading.Thread(target=hub.tick, daemon=True)
            ticking.start()
            self.assertTrue(began.wait(10))
            hub.ins("INSERT INTO log(ts,agent,what) VALUES(?,'hub',?)", (hub.now(), write))
            ticking.join(30)
        self.assertEqual(landed, [True])

    def test_a_stop_ends_the_pass_at_the_next_step_with_no_heartbeat(self):
        """A hub that stops runs no more steps of the pass that runs, and does not say that the pass was whole."""
        ran = []

        def first(t0):
            ran.append("the first step")
            hub.STOPPING.set()
        hub.kv_set("tick_ok", None)
        with patch.object(hub, "end_limits", first), \
                patch.object(hub, "tick_changes", lambda t0: ran.append("the last step")):
            hub.tick()
        self.assertEqual((ran, hub.kv_get("tick_ok")), (["the first step"], None))

    def tried(self, at, during=lambda: None):
        """A pass whose step `at` begins a release's restart in place while a request stays open (restart_in_place,
        and after_serving in a thread, as main() runs it): (the steps that ran, the heartbeat, what after_serving
        gave). `during` runs in that thread before after_serving."""
        ran, back = [], []
        server = Mock()

        def stop():
            during()
            back.append(hub.after_serving(server))
        serving = threading.Thread(target=stop, daemon=True)

        def step(name):
            def run(t0):
                ran.append(name)
                if name == at:
                    self.assertTrue(hub.restart_in_place())
                    serving.start()
            return run

        def put_back():
            serving.join(30)
            hub.STOPPING.clear()
            hub.SWITCH_BACK.clear()
            hub.SERVING.update(server=None, exec=False, exit=False, cut=False, held_at=None)
        self.addCleanup(put_back)
        hub.SERVING["server"] = server
        hub.kv_set("tick_ok", None)
        with patch.object(hub, "end_limits", step("the first step")), \
                patch.object(hub, "tick_changes", step("the last step")), \
                patch.object(hub, "owner_work_changes", lambda: None), patch.object(hub, "CALLS_OPEN", [1]):
            hub.tick()
            serving.join(30)
        return ran, hub.kv_get("tick_ok"), back

    def test_a_restart_that_serves_on_does_not_end_the_pass(self):
        """T-14779: each try of a release's restart in place that found a request still open ended the pass that ran,
        so on a busy hub no pass came to its end, its last steps did not run, and after TICK_WARN seconds the hub said
        that its timers had stopped. The pass now waits for the end of the try and goes on, also in its last step."""
        for at in ("the first step", "the last step"):
            with self.subTest(at=at):
                ran, beat, back = self.tried(at)
                self.assertEqual((ran, back), (["the first step", "the last step"], [False]))
                self.assertIsNotNone(beat)

    def test_a_stop_or_a_cut_during_a_try_still_ends_the_pass(self):
        """The pass waits only for a try that can serve on: a SIGTERM, a restart that cuts, and a try with no end in
        TRY_WAIT seconds each end it at the first step that finds them, with no heartbeat. The try ends after 5
        seconds in each case, so a pass that still waited then goes on, and the case fails."""
        for name, state, most in (("a stop", {"exit": True}, 60), ("a cut", {"cut": True}, 60), ("no end", {}, 0.2)):
            with self.subTest(name), patch.object(hub, "after_serving", return_value=None), \
                    patch.object(hub, "TRY_WAIT", most):
                late = threading.Timer(5, hub.STOPPING.clear)
                late.start()
                try:
                    ran, beat, _ = self.tried("the first step", lambda: hub.SERVING.update(state))
                finally:
                    late.cancel()
                    late.join()
                    hub.STOPPING.clear()
                    hub.SERVING.update(server=None, exec=False, exit=False, cut=False, held_at=None)
                self.assertEqual((ran, beat), (["the first step"], None))

    def test_a_pass_that_skipped_a_step_runs_no_later_one_and_gives_no_heartbeat(self):
        """T-14779 (Hugo's P1 on #388): the wait for a try ended after TRY_WAIT seconds and skipped one step, and the
        next step waited again: when the try ended then, the steps after it ran and the heartbeat said that the pass
        was whole."""
        ran = []

        def first(t0):
            hub.SERVING["exec"] = True
            hub.STOPPING.set()

        def ends():                     # the first wait ends with no end of the try, which ends just after it
            given = real()
            hub.STOPPING.clear()
            return given
        real = hub.pass_ends
        self.addCleanup(hub.SERVING.update, exec=False)
        hub.kv_set("tick_ok", None)
        with patch.object(hub, "end_limits", first), patch.object(hub, "TRY_WAIT", 0.2), \
                patch.object(hub, "pass_ends", ends), patch.object(hub, "liveness", lambda t0: ran.append("liveness")), \
                patch.object(hub, "tick_changes", lambda t0: ran.append("the last step")):
            hub.tick()
        self.assertEqual((ran, hub.kv_get("tick_ok")), ([], None))


# ---------------------------------------------------------------- an owner command's turn against the timers' pass

class Turn(test_config_ref.ConfigRef):
    """An owner command whose git runs with no LOCK held (ui_command `unlocked`, which runs its act in kit_turn), beside
    the steps of the timers' pass, which hold LOCK and not the turn of the hub's writes (KIT): on a repository in the
    shape of the configuration ref (test_config_ref)."""

    def test_a_sweep_during_an_owner_command_loses_no_change_of_team_json(self):
        """An owner command in its turn holds no LOCK from its read of team.json to its commit, nor from its commit to
        its apply_team. A tick step that writes team.json in that time (default_access_sweep, which gives an agent its
        vault, and marks it given) made its commit, and the owner's commit, made from the team that it read before,
        then went over it: the vault was gone from team.json and from the team in memory, and the mark kept the sweep
        from giving it again (R13's second read, B1). The whole turn is a flight (kit_flying): the sweep waits for its
        next pass, and a writer that holds LOCK alone and does not ask is refused (KIT_BUSY)."""
        key = "age1" + "q" * 58
        hub.kv_set("default_desktop:vps", 1)        # the vault alone is this agent's default to give
        _, current, _ = hub.team_view(hub.kit_revision(fresh=True))
        read, go, owner, done = threading.Event(), threading.Event(), [], []
        real_view = hub.team_view

        def team_view(rev):             # the owner command stops after its read of team.json
            seen = real_view(rev)
            if threading.get_ident() in owner and not read.is_set():
                read.set()
                go.wait(30)
            return seen

        def command():
            owner.append(threading.get_ident())
            try:
                with hub.kit_turn():
                    done.append(hub.save_agent_settings("vps", {"can": ["shell", "web"], "base_sha256": current}))
            except BaseException as e:
                done.append(e)
        with patch.object(hub, "team_view", team_view), \
                patch.object(hub, "vault_grant", lambda name, team, t0=None: {"ready": True}), \
                patch.object(hub, "offered_store", lambda team, machine, t0=None: key), \
                patch.dict(hub.DEFAULT_ACCESS, {"at": 0.0, "retry": {}}):
            thread = threading.Thread(target=command, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 30)
            self.addCleanup(go.set)
            self.assertTrue(read.wait(30))
            hub.tick_slice(hub.default_access_sweep, hub.now())     # a step of the pass: LOCK, and no turn
            with hub.LOCK, self.assertRaises(hub.KitFault) as caught:      # a writer of LOCK alone that does not ask
                hub.commit_kit_file("team.json", self.team_bytes(title="Ops"), "A writer that holds LOCK alone")
            self.assertEqual(caught.exception.status, 409)
            go.set()
            thread.join(30)
            self.assertNotIsInstance(done[0], BaseException)
            hub.tick_slice(hub.default_access_sweep, hub.now())     # the next pass, after the command
        kept = json.loads((self.kit / "team.json").read_text())["agents"]["vps"]
        self.assertEqual((kept["can"], kept.get("vault")), (["shell", "web"], "broker"))
        self.assertEqual((hub.agents()["vps"]["can"], hub.agents()["vps"].get("vault")), (["shell", "web"], "broker"))
        self.assertEqual(hub.kit_revision(fresh=True), self.ref(hub.CONFIG_BRANCH))
        self.assertIsNone(hub.FLIGHT["thread"])


if __name__ == "__main__":
    unittest.main()
