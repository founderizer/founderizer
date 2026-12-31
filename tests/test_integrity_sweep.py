"""The check of the whole database, each six hours, holds no pass of the timers (integrity_sweep in the hub).

The check reads the whole records file: 35 to 100 seconds for 3.5 GB in December 2026. As a step of the timers' pass, it
held every reminder, rule, duty and restart for that time, and when it took longer than TICK_WARN, the hub said that its
timers had stopped and that its server needs a restart, which only made the check begin again. Here a check takes as
long as the test lets it, and each pass is the hub's own tick(), on records as main() opens them.

In-process hub; no helper, no AI call and no network
beyond 127.0.0.1."""
import sqlite3
import threading
import time
import unittest
from unittest.mock import patch

import hub
import leftovers
import test_ui_api

T0 = 1_800_000_000.0        # the hub's clock at the first pass of a test
MOST = 30                   # seconds: a pass takes a tenth of one, and a pass that takes this long waits for the check


def setUpModule():
    leftovers.scratch_home()


def load_tests(loader, _tests, _pattern):
    """Only this file's own checks: the class inherits OwnerAPI's helpers, not its tests."""
    return unittest.TestSuite(LongCheck(name) for name in LongCheck.__dict__ if name.startswith("test_"))


class LongCheck(test_ui_api.OwnerAPI):
    def setUp(self):
        super().setUp()
        self.open_records()
        self.addCleanup(hub.readers_for, None)
        hub.TEAM["hub"] = {"machine": "hub", "port": 8765}
        self.clock, self.result, self.faults = T0, None, []
        self.checks, self.passes = [], []                       # the threads of the checks, and of the passes
        self.began, self.may_end = threading.Event(), threading.Event()
        self.real_read = hub.integrity_read
        for p in (patch.object(hub, "now", lambda: self.clock), patch.object(hub, "integrity_read", self.read),
                  patch.object(hub, "print_fault", lambda: self.faults.append(threading.current_thread())),
                  patch.dict(hub.CFG, {"silence": 180, "question_wait": 120, "manager_silence": 120, "stop_after": 60,
                                       "offline_after": 90, "tick": 5})):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self.may_end.set()                  # a check that still waits ends before its records close, and a pass too
        for thread in self.checks + self.passes:
            thread.join(MOST)
        super().tearDown()

    def open_records(self):
        """The records in WAL mode with read connections, as main() opens them."""
        self.assertEqual(hub.wal_on(), (True, None))
        hub.readers_for(self.path)

    def read(self):
        """integrity_read of a large file: it takes until the test lets it end (may_end). Then the hub's own one reads
        the test's records, unless the test says what comes of it (result)."""
        self.checks.append(threading.current_thread())
        self.began.set()
        self.may_end.wait(4 * MOST)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result or self.real_read()

    def a_pass(self, at):
        """One real pass of the timers, `at` seconds after T0, to its end. It has a thread here, so that a pass that
        waits for the check fails the test, and does not hold it. The thread is no daemon, because a thread that it
        starts takes that from it: the check's own must say it for itself. tearDown ends both."""
        self.clock = T0 + at
        thread = threading.Thread(target=hub.tick, daemon=False)
        self.passes.append(thread)
        thread.start()
        thread.join(MOST)
        self.assertFalse(thread.is_alive(), "this pass of the timers waits for the check of the database")
        self.assertEqual(float(hub.kv_get("tick_ok")), self.clock)          # and it says that it was whole

    def a_check_begins(self, at):
        """A pass that starts a check, which runs from here on."""
        self.began.clear()
        self.may_end.clear()
        self.a_pass(at)
        self.assertTrue(self.began.wait(MOST))

    def the_check_ends(self):
        self.may_end.set()
        self.checks[-1].join(MOST)
        self.assertFalse(self.checks[-1].is_alive())

    def stored(self):
        return hub.kv_get("integrity"), hub.stored_time(hub.kv_get("integrity_at"))

    def test_the_timers_go_on_while_a_long_check_runs_and_its_result_is_stored_at_its_end(self):
        self.a_check_begins(0)
        for at in (5, hub.TICK_WARN + 5, 2 * hub.TICK_WARN + 5):
            due = hub.ins("INSERT INTO reminders(due,note,done,agent,created) VALUES(?,'Look again.',0,'manager',?)",
                          (T0 + at, T0))
            self.a_pass(at)
            self.assertEqual(hub.q1("SELECT fired FROM reminders WHERE id=?", (due,))["fired"], T0 + at)
            code, health = self.request("/ui/health?db=test-generation")
            self.assertEqual((code, health["hub"]["integrity"]), (200, {"result": None, "at": None}))
            self.assertNotIn("timers_stalled", [w["kind"] for w in health["warnings"]])
        self.assertTrue(self.checks[0].daemon)          # the hub's process never waits for it at its end
        self.the_check_ends()
        self.assertEqual(self.stored(), ("ok", T0))     # with the time of the pass that started it
        self.assertEqual((len(self.checks), self.faults), (1, []))

    def test_one_check_runs_at_a_time_however_long_it_takes(self):
        """A check is due by its stamps in each of these passes but the first: six hours after the start of the one that
        runs, and at a clock that went back."""
        self.a_check_begins(0)
        for at in (5, hub.INTEGRITY_EVERY, 2 * hub.INTEGRITY_EVERY, -60, -55):
            self.a_pass(at)
        self.the_check_ends()
        self.assertEqual((len(self.checks), self.stored()), (1, ("ok", T0)))
        with patch.object(hub, "integrity_check") as check:         # none is due: no thread is started for nothing
            self.a_pass(hub.INTEGRITY_EVERY - 1)
        self.assertEqual(check.mock_calls, [])
        self.a_check_begins(hub.INTEGRITY_EVERY)                    # the one that ended holds back no later one
        self.the_check_ends()
        self.assertEqual((len(self.checks), self.stored()), (2, ("ok", T0 + hub.INTEGRITY_EVERY)))

    def test_two_passes_at_one_time_start_one_check(self):
        """A thread reads the stored result last before it begins a check. Here it goes on when a second one has read it
        too, so two that can begin at one moment do so in each run of this test. It goes on alone when it holds LOCK and
        the other one waits for it, or when no other one is left."""
        kv_get, looks, both, end = hub.kv_get, [], threading.Barrier(2), time.monotonic() + MOST

        def coming():
            """The passes and the checks that can still begin to read the records."""
            checks = [t for t in threading.enumerate() if t.name == "integrity-check"]
            return [t for t in self.passes + checks if t.is_alive() and t not in self.checks]

        def alone():
            return len(coming()) < 2 or (hub.LOCK._is_owned() and hub.LOCK.waiting) or time.monotonic() > end

        def read(key, default=None):
            value = kv_get(key, default)
            if key == "integrity":
                looks.append(key)
                place = len(looks)
                while place % 2 and len(looks) == place and not alone():
                    time.sleep(0.01)
            return value

        def one():
            both.wait(MOST)                     # both passes run before the first one begins
            hub.tick()
        with patch.object(hub, "kv_get", read):
            self.passes += [threading.Thread(target=one, daemon=True) for _ in range(2)]
            for thread in self.passes:
                thread.start()
            while coming() and time.monotonic() < end:
                time.sleep(0.01)
        self.assertEqual(len(self.checks), 1)

    def test_a_check_that_raises_after_its_pass_is_one_fault_and_stores_nothing(self):
        """The first pass checks a stored failure again, whatever its stamp. A check that raises leaves the stored
        result and stamp, and this process tries again only INTEGRITY_EVERY after it."""
        before = "malformed inverted index for FTS5 table main.memory_fts", T0 - 60
        hub.kv_set("integrity", before[0])
        hub.kv_set("integrity_at", before[1])
        self.result = sqlite3.DatabaseError("a made-up error")
        self.a_check_begins(0)
        self.a_pass(5)
        self.assertEqual(self.faults, [])
        self.the_check_ends()
        self.assertEqual((self.faults, self.stored()), (self.checks, before))
        for at in (10, hub.INTEGRITY_EVERY - 1):
            self.a_pass(at)
        self.assertEqual(len(self.checks), 1)
        self.result = None
        self.a_check_begins(hub.INTEGRITY_EVERY)
        self.the_check_ends()
        self.assertEqual((len(self.faults), self.stored()), (1, ("ok", T0 + hub.INTEGRITY_EVERY)))

    def test_a_check_of_records_that_the_hub_left_stores_nothing_in_its_new_ones(self):
        """The records are another file at the check's end, and the first one is closed: its result is not theirs, and
        they have a check of their own at the next pass."""
        self.result = ["row 3 missing from index"]
        self.a_check_begins(0)
        first, self.path = hub.DB, self.tmp.name + "/second.db"
        self.connect()
        self.open_records()
        first.close()
        self.a_pass(5)
        self.the_check_ends()
        self.assertEqual((len(self.checks), self.stored(), self.faults), (1, (None, None), []))
        self.result = None
        self.a_check_begins(10)
        self.the_check_ends()
        self.assertEqual((len(self.checks), self.stored()), (2, ("ok", T0 + 10)))


if __name__ == "__main__":
    unittest.main()
