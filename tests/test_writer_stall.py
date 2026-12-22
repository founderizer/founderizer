"""The main hub stopped answering on 14 December 2026 from 20:28 to 20:37 UTC: its 42 threads all waited on a futex,
its stall watch said nothing more after 20:27:58, SIGTERM was not handled, and systemd killed it after 15 s.

That is the deadlock of Python's interpreter lock with SQLite's own lock of one connection. The hub's writer runs
Python inside SQLite: hub_topic, the function of the topic triggers (topics_wire). A write whose trigger calls it
holds the connection's SQLite lock and waits for the interpreter lock to run the function; a call on the same
connection from a thread that does not hold LOCK (a statement's start) holds the interpreter lock and waits for the
SQLite lock. Neither gives way, and no other thread of Python runs again: not the accept loop, not the stall watch,
not the signal handler.

The scene runs in a child process with a time limit: a process in that deadlock cannot say that it failed, nor end.
Before the limit, faulthandler writes the stack of each of the child's threads, which needs no interpreter lock, and
ends it: a failure names where the writer and the other thread stood.

Run: python3 test_writer_stall.py"""
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import unittest

import hub
import leftovers

SCENE_SECONDS = 3       # how long the two threads go on
DUMP = 20               # seconds after the threads' start at which the child writes every thread's stack and ends
#                         (it ends in about SCENE_SECONDS)
LIMIT = 30              # seconds after which the child is taken as stopped, if even that did not end it

SCENE = textwrap.dedent("""
    import faulthandler, os, sqlite3, sys, threading, time
    sys.path.insert(0, {here!r})
    import hub
    hub.DB = sqlite3.connect({path!r}, check_same_thread=False)      # as the hub's start opens it (main)
    hub.DB.row_factory = sqlite3.Row
    hub.DB.execute("PRAGMA journal_mode=WAL")
    hub.DB.executescript(hub.SCHEMA)
    hub.ensure_topics_wired()
    stop = time.monotonic() + {seconds}
    ROWS = ("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<500) "
            "INSERT INTO events(agent, kind, created) SELECT 'ada', 'note', x FROM n")

    def writer():                       # a write under LOCK, as every write of the hub
        while time.monotonic() < stop:
            with hub.LOCK:
                hub.execute_committed(ROWS, ())

    def other():                        # {other}
        while time.monotonic() < stop:
            {call}

    threads = [threading.Thread(target=writer, name="writer", daemon=True),
               threading.Thread(target=other, name="other", daemon=True)]
    faulthandler.dump_traceback_later({dump}, exit=True)       # each thread's stack to stderr, then the end
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    faulthandler.cancel_dump_traceback_later()
    print("ended")
""")


def scene(other, call):
    """(ended, what the child said): the scene of a writer and one other thread, in a child process."""
    with tempfile.TemporaryDirectory() as folder:
        code = SCENE.format(here=leftovers.ROOT, path=os.path.join(folder, "records.db"), seconds=SCENE_SECONDS,
                            other=other, call=call, dump=DUMP)
        try:
            done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=LIMIT,
                                  cwd=folder)
        except subprocess.TimeoutExpired:
            return False, f"no end after {LIMIT} s"
        return done.returncode == 0 and "ended" in done.stdout, (done.stdout + done.stderr)[-6000:]


class WriterStall(unittest.TestCase):
    def test_a_statement_on_the_writer_beside_a_write_with_its_topic_triggers_never_stops_the_hub(self):
        """The hub's process, as it stopped on 14 December 2026: a write whose triggers run, and a statement on the
        same connection from a thread that does not hold LOCK. Both end, whatever the order of their steps."""
        ended, said = scene("a statement on the writer, outside LOCK", "hub.DB.execute('SELECT 1').fetchall()")
        self.assertTrue(ended, f"the hub's process stopped: {said}")

    def test_a_stopped_scene_names_both_threads(self):
        """The scene's own check: a child that cannot end writes the stack of its writer and of the other thread
        (faulthandler), so that a failure of the check above says where each one waited. Both stand still by then, as
        in the deadlock: faulthandler reads a stack without the interpreter lock, and the stack of a writer that still
        ran could end the child in the middle of the dump, before the writer's name."""
        global DUMP
        kept = DUMP
        DUMP = 1
        try:
            ended, said = scene("a thread that never ends, nor lets the writer's next write end",
                                "hub.execute_committed = lambda *a: time.sleep(60); time.sleep(60)")
        finally:
            DUMP = kept
        self.assertFalse(ended)
        self.assertRegex(said, r"(?s)in writer.*in other|in other.*in writer")

    def test_the_writer_runs_no_python_inside_sqlite(self):
        """The cause, whoever calls the writer outside LOCK: the wiring of the writer gives SQLite no function of
        Python, whatever its name, and no trigger calls one, so a write never waits for the interpreter lock while it
        holds SQLite's."""
        functions = lambda c: {r[0] for r in c.execute("SELECT name FROM pragma_function_list")}
        plain = sqlite3.connect(":memory:")
        own = functions(plain)          # SQLite's own and its extensions' functions
        plain.close()
        db = sqlite3.connect(":memory:", check_same_thread=False)
        db.executescript(hub.SCHEMA)
        kept = hub.WIRED["db"], hub.WIRED["errors"]
        try:
            hub.topics_wire(db)
            added = sorted(functions(db) - own)
            triggers = db.execute("SELECT name, sql FROM sqlite_temp_master WHERE type='trigger'").fetchall()
        finally:
            hub.WIRED.update(db=kept[0], errors=kept[1])
            db.close()
        self.assertTrue(triggers, "the writer has its topic triggers")
        calls = sorted(name for name, body in triggers
                       if any(re.search(rf"\b{re.escape(f)}\s*\(", body, re.I) for f in added))
        self.assertEqual((0, []), (len(calls), added),
                         f"{len(calls)} of {len(triggers)} triggers call Python inside SQLite, such as "
                         f"{', '.join(calls[:3])}")


if __name__ == "__main__":
    unittest.main()
