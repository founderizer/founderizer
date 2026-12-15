"""The hub's word to systemd (sd_notify): READY=1, WATCHDOG=1 only while the hub works, and nothing without systemd.

A real notify socket stands in for systemd's: a datagram socket of the test's own, named in NOTIFY_SOCKET.

Run: python3 test_sd_watchdog.py"""
import os
import socket
import tempfile
import threading
import time
import unittest

import hub


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Lock:
    """A lock as the hub's (TeamLock): a take that never waits, and the time of its last release in `freed`."""
    def __init__(self, clock):
        self.clock, self.held, self.freed, self.takes = clock, False, 0.0, 0

    def acquire(self, blocking=True):
        assert blocking is False, "the pinger never waits for the lock"
        self.takes += 1
        if self.held:
            return False
        self.held = True
        return True

    def release(self):
        self.held = False
        self.freed = self.clock()


class Systemd:
    """A notify socket: what the hub sent to it, one datagram each."""
    def __init__(self, test):
        folder = tempfile.mkdtemp()
        test.addCleanup(lambda: os.path.isdir(folder) and (os.unlink(self.path), os.rmdir(folder)))
        self.path = os.path.join(folder, "notify")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(self.path)
        self.sock.settimeout(2)
        test.addCleanup(self.sock.close)

    def said(self):
        return self.sock.recv(4096).decode()


class Notify(unittest.TestCase):
    def test_no_notify_socket_is_a_no_op(self):
        """Type=simple, a hub by hand and every test: nothing is sent, and no pinger starts."""
        env = {"WATCHDOG_USEC": "90000000"}
        self.assertEqual((hub.sd_notify("READY=1", env), hub.sd_ready(env), hub.sd_before_exec(env)),
                         (False, False, False))
        self.assertIsNone(hub.sd_watchdog_start(lambda: 0, Lock(Clock()), env))

    def test_ready_sets_the_units_watchdog_again_after_an_exec(self):
        """READY=1 with WATCHDOG_USEC from the environment that systemd set (never a number of the hub's own), and
        before an exec the start's longer time."""
        systemd = Systemd(self)
        env = {"NOTIFY_SOCKET": systemd.path, "WATCHDOG_USEC": "90000000", "WATCHDOG_PID": str(os.getpid())}
        self.assertTrue(hub.sd_before_exec(env))
        self.assertEqual(systemd.said(), "WATCHDOG_USEC=1800000000\nWATCHDOG=1")
        self.assertTrue(hub.sd_ready(env))
        self.assertEqual(systemd.said(), "READY=1\nWATCHDOG_USEC=90000000\nWATCHDOG=1")

    def test_ready_without_a_watchdog_says_only_ready(self):
        systemd = Systemd(self)
        env = {"NOTIFY_SOCKET": systemd.path}
        self.assertTrue(hub.sd_ready(env))
        self.assertEqual(systemd.said(), "READY=1")
        self.assertFalse(hub.sd_before_exec(env))
        self.assertIsNone(hub.sd_watchdog_start(lambda: 0, Lock(Clock()), env))

    def test_a_watchdog_of_another_process_is_not_this_ones(self):
        env = {"NOTIFY_SOCKET": "/nowhere", "WATCHDOG_USEC": "90000000", "WATCHDOG_PID": str(os.getpid() + 1)}
        self.assertIsNone(hub.sd_watchdog_usec(env))

    def test_a_socket_name_that_is_no_path_is_a_no_op(self):
        self.assertFalse(hub.sd_notify("READY=1", {"NOTIFY_SOCKET": "vsock:2:999"}))


class Pings(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.lock = Lock(self.clock)
        self.turn = [self.clock.now]
        self.pinger = hub.WatchdogPinger(lambda: self.turn[0], self.lock, 15, clock=self.clock)

    def test_a_working_hub_pings(self):
        self.clock.now += 100
        self.turn[0] = self.clock.now - 1
        self.lock.freed = self.clock.now - 5
        self.assertTrue(self.pinger.alive())
        self.assertEqual(self.lock.takes, 0, "a release seen is progress: no take of the pinger's own")

    def test_an_accept_loop_that_stopped_turning_stops_the_pings(self):
        self.clock.now += hub.WATCHDOG_TURN_MOST + 1
        self.assertFalse(self.pinger.alive())

    def test_no_turn_yet_is_no_ping(self):
        self.turn[0] = None
        self.assertFalse(self.pinger.alive())

    def test_an_idle_hub_pings_by_its_own_take_of_the_lock(self):
        self.clock.now += hub.WATCHDOG_LOCK_MOST + 30
        self.turn[0] = self.clock.now
        self.assertTrue(self.pinger.alive())
        self.assertEqual((self.lock.takes, self.lock.held), (1, False))

    def test_a_lock_held_for_ever_stops_the_pings_without_a_wait(self):
        """A thread that holds the lock and never lets go: the loop still turns, the pinger's take that does not
        wait fails, and no ping goes."""
        self.lock.held = True
        self.clock.now += hub.WATCHDOG_LOCK_MOST + 1
        self.turn[0] = self.clock.now
        self.assertFalse(self.pinger.alive())
        self.lock.release()             # it lets go: progress again
        self.assertTrue(self.pinger.alive())

    def test_a_thread_that_holds_the_hubs_lock_for_ever_and_takes_it_again_inside_stops_the_pings(self):
        """The hub's own lock (TeamLock), which a thread that holds it takes again inside (q, ins, read_rows): only
        the release that frees it is progress. A thread that holds it for ever and takes it again and again inside
        keeps `freed` where it was, so no ping goes; when it lets go, the pings come back."""
        lock = hub.TeamLock()
        holding, inner, done = threading.Event(), threading.Event(), threading.Event()

        def holder():
            with lock:
                holding.set()
                for _ in range(3):
                    with lock:          # a take from inside, as each q/q1/ins under LOCK
                        pass
                    lock.acquire()
                    lock.release()
                inner.set()
                done.wait(5)
        thread = threading.Thread(target=holder, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(done.set)
        self.assertTrue(holding.wait(5) and inner.wait(5))
        pinger = hub.WatchdogPinger(lambda: time.monotonic(), lock, 15)
        pinger.taken = 0.0                  # its start is long ago
        self.assertEqual(lock.freed, 0.0, "a release from inside is no progress")
        self.assertFalse(pinger.alive())
        done.set()
        thread.join(5)
        self.assertGreater(lock.freed, 0.0)
        self.assertTrue(pinger.alive())

    def test_the_pinger_sends_watchdog_while_alive_and_nothing_when_not(self):
        sent = []
        pinger = hub.WatchdogPinger(lambda: self.turn[0], self.lock, 0.01, send=sent.append, clock=self.clock)
        alive = threading.Event()
        pinger.alive = lambda: alive.is_set()
        thread = threading.Thread(target=pinger.run, daemon=True)
        thread.start()
        try:
            threading.Event().wait(0.1)
            self.assertEqual(sent, [])
            alive.set()
            for _ in range(200):
                if sent:
                    break
                threading.Event().wait(0.01)
            self.assertEqual(set(sent), {"WATCHDOG=1"})
        finally:
            pinger.stop.set()
            thread.join(2)

    def test_start_pings_a_real_socket_at_a_sixth_of_the_period(self):
        systemd = Systemd(self)
        env = {"NOTIFY_SOCKET": systemd.path, "WATCHDOG_USEC": "60000"}      # 60 ms: a ping every 10 ms
        lock = Lock(Clock())
        thread = hub.sd_watchdog_start(lambda: time.monotonic(), lock, env)
        try:
            self.assertAlmostEqual(thread.pinger.period, 0.01)
            self.assertEqual(systemd.said(), "WATCHDOG=1")
        finally:
            thread.pinger.stop.set()
            thread.join(2)


if __name__ == "__main__":
    unittest.main()
