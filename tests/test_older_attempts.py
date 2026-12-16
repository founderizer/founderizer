"""At a new start of a task's attempt, the sessions of its earlier attempts end, also when tmux no longer lists their
window or did not carry out its close; nothing of the current attempt, a later one, another hub generation or another
task ends, nor a process whose attempt is not known. Only pinned processes get a signal, each checked again right
before it. A stop does what it did before (no cleanup of attempts).

16 December 2026, worker-4: five sessions of older attempts and ended tasks still ran beside the new ones and pushed
the shared memory into swap. Real stand-in processes with the session's own environment; a stand-in tmux; no hub,
no runtime and no AI call."""
import ctypes
import errno
import io
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import fleet
from leftovers import scratch_home

WORKER = {"role": "worker", "runtime": "claude", "machine": "worker-4", "can": ["shell"],
          "start": "claude --permission-mode bypassPermissions --tools default {settings} {prompt}"}
SLEEP = "import time; time.sleep(120)"
# holds the lock of argv[1], then writes argv[2]: the later attempt's work that the old one waits for
LOCKER = "import fcntl, sys, time; f = open(sys.argv[1], 'w'); fcntl.flock(f, fcntl.LOCK_EX); " \
         "open(sys.argv[2], 'w').close(); time.sleep(120)"


def setUpModule():
    scratch_home()


@unittest.skipUnless(os.path.isdir("/proc"), "reads each process's environment from /proc")
class OlderAttempts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fleet-older-attempts-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.windows, self.attempt_of = [], {}

        def tmux(*args, **_):
            if args[0] == "list-windows":
                return subprocess.CompletedProcess(args, 0, "".join(f"{w}\n" for w in ["home", *self.windows]), "")
            if args[0] == "show-options":
                return subprocess.CompletedProcess(args, 0, self.attempt_of.get(args[-2].rpartition(":=")[2], ""), "")
            if args[0] == "kill-window":
                self.windows.remove(args[args.index("-t") + 1].rpartition(":=")[2])
            return subprocess.CompletedProcess(args, 0, "", "")
        for p in (patch.object(fleet, "tmux", side_effect=tmux),
                  patch.object(fleet, "HOME", os.path.join(self.tmp, ".fleet")),
                  patch.object(fleet, "SESSIONS", os.path.join(self.tmp, ".fleet", "sessions")),
                  patch.object(fleet, "http", return_value=(200, {})),
                  patch.object(fleet, "steps_end", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        self.helper = self.new_helper()

    def new_helper(self):
        """A helper as it is after a restart: no window that it started, no attempt that it remembers."""
        helper = fleet.Helper("worker-4", WORKER)
        self.said = []
        helper.say = self.said.append
        helper.start = lambda *a, **k: None
        helper.report_start = lambda *a, **k: None
        return helper

    def run_as(self, task, generation, attempt, code=SLEEP, *args):
        """A stand-in for one session's process: the environment that its start gives (session_command)."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("FLEET_")}
        env.update({"FLEET_TASK": task, "FLEET_GENERATION": generation})
        if attempt is not None:
            env["FLEET_ATTEMPT"] = attempt
        proc = subprocess.Popen([sys.executable, "-I", "-c", code, *args], env=env, stdin=subprocess.DEVNULL)
        self.addCleanup(lambda: (proc.kill(), proc.wait()))
        return proc

    def alive(self, proc):
        return proc.poll() is None and not fleet.process_gone(proc.pid)

    def settle(self, procs):
        """Each process can read its own environment before the helper reads it (a fresh exec)."""
        def ready(proc):
            try:
                with open(f"/proc/{proc.pid}/environ", "rb") as f:
                    return b"FLEET_TASK=" in f.read()
            except OSError:
                return False
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not all(ready(p) for p in procs):
            time.sleep(0.05)

    def task_event(self, attempt, generation="g1"):
        return {"id": 8, "kind": "task", "task": "T-5", "text": "", "started": False,
                "extra": {"generation": generation, "attempt": attempt}}

    def test_a_new_attempt_ends_the_earlier_attempts_session_whose_window_is_not_listed(self):
        old = self.run_as("T-5", "g1", "1")
        older = self.run_as("T-5", "g1", "2")
        keep = {"same attempt": self.run_as("T-5", "g1", "3"),
                "later attempt": self.run_as("T-5", "g1", "4"),
                "another hub generation": self.run_as("T-5", "g0", "1"),
                "another task": self.run_as("T-6", "g1", "1"),
                "no attempt": self.run_as("T-5", "g1", None),
                "an attempt that is no number": self.run_as("T-5", "g1", "1x"),
                "a task whose name starts the same": self.run_as("T-55", "g1", "1")}
        self.settle([old, older, *keep.values()])
        self.helper = self.new_helper()                 # a restart of the helper between the two attempts
        self.helper.handle(self.task_event(3))
        for proc in (old, older):
            proc.wait(15)
        for why, proc in keep.items():
            self.assertTrue(self.alive(proc), why)
        self.assertIn("T-5: ended 2 process(es) of earlier attempts", self.said)

    def test_a_replaced_window_that_tmux_listed_ends_with_its_session(self):
        self.windows, self.attempt_of = ["T-5"], {"T-5": "g1:1\n"}
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        self.helper.handle(self.task_event(2))
        old.wait(15)
        self.assertEqual(self.windows, [])

    # Reader A (T-10183), finding 1: the process is pinned before its identity is read, and only it gets a signal.
    def test_a_pid_that_another_process_takes_after_the_read_gets_no_signal(self):
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        real_open, real_gone, real_kill = open, fleet.process_gone, os.kill

        def opener(path, *a, **k):      # the old attempt ends right after its identity was read
            if path == f"/proc/{old.pid}/environ":
                with real_open(path, "rb") as f:
                    data = f.read()
                real_kill(old.pid, signal.SIGKILL)
                old.wait()
                return io.BytesIO(data)
            if path == f"/proc/{old.pid}/cmdline":
                return io.BytesIO(b"python3")
            return real_open(path, *a, **k)
        # the double: its number now belongs to another process, which runs
        with patch.object(fleet, "open", side_effect=opener, create=True), \
                patch.object(fleet, "process_gone", side_effect=lambda p: False if p == old.pid else real_gone(p)), \
                patch.object(fleet.os, "kill") as kill, \
                patch.object(fleet.signal, "pidfd_send_signal", create=True) as pidfd_kill:
            try:
                self.helper.handle(self.task_event(2))
            except fleet.Refused:
                pass
        self.assertEqual([c for c in kill.call_args_list if c.args[0] == old.pid], [])
        self.assertEqual(pidfd_kill.call_args_list, [])

    # finding 3: one value for each identity field, and a stop's attempt is a number of 1 or more
    def test_an_identity_with_two_values_of_a_field_is_left_alone(self):
        launch = ("import ctypes, sys; e = [x.encode() for x in sys.argv[1:]]; "
                  "a = [sys.executable.encode(), b'-I', b'-c', b'import time; time.sleep(120)']; "
                  "ctypes.CDLL(None).execve(a[0], (ctypes.c_char_p * 5)(*a, None), "
                  "(ctypes.c_char_p * (len(e) + 1))(*e, None))")
        clean = {k: v for k, v in os.environ.items() if not k.startswith("FLEET_")}
        doubles = []
        for env in (["FLEET_TASK=T-5", "FLEET_TASK=T-6", "FLEET_GENERATION=g1", "FLEET_ATTEMPT=1"],
                    ["FLEET_TASK=T-5", "FLEET_GENERATION=g1", "FLEET_GENERATION=g0", "FLEET_ATTEMPT=1"]):
            proc = subprocess.Popen([sys.executable, "-I", "-c", launch, *env], env=clean, stdin=subprocess.DEVNULL)
            self.addCleanup(lambda p=proc: (p.kill(), p.wait()))
            doubles.append(proc)
        self.settle(doubles)
        self.helper.handle(self.task_event(3))
        time.sleep(0.5)
        for proc in doubles:
            self.assertTrue(self.alive(proc))

    # finding 4: a child forked during the cleanup ends too; unknown is not gone; a survivor defers the event
    def test_a_child_forked_during_the_cleanup_ends_too(self):
        pidfile = os.path.join(self.tmp, "child")
        code = ("import os, signal, sys, time\n"
                "def h(*_):\n"
                "    pid = os.fork()\n"
                "    if pid == 0:\n"
                "        signal.signal(signal.SIGTERM, signal.SIG_DFL); time.sleep(120); os._exit(0)\n"
                "    open(sys.argv[1] + '.tmp', 'w').write(str(pid)); os.rename(sys.argv[1] + '.tmp', sys.argv[1])\n"
                "    os._exit(0)\n"
                "signal.signal(signal.SIGTERM, h)\n"
                "open(sys.argv[1] + '.ready', 'w').close()\n"
                "time.sleep(120)\n")
        libc = ctypes.CDLL(None, use_errno=True)
        self.assertEqual(libc.prctl(36, 1, 0, 0, 0), 0)        # PR_SET_CHILD_SUBREAPER: the orphan stays ours
        self.addCleanup(libc.prctl, 36, 0, 0, 0, 0)
        old = self.run_as("T-5", "g1", "1", code, pidfile)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not os.path.exists(pidfile + ".ready"):
            time.sleep(0.05)
        self.settle([old])

        def read_child():
            with open(pidfile) as f:
                return int(f.read())

        def end_child():        # unreaped until this waitpid, so its number is still the child's
            try:
                child = read_child()
            except (OSError, ValueError):
                return
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
        self.addCleanup(end_child)
        try:
            self.helper.handle(self.task_event(2))
        except fleet.Refused:
            pass
        old.wait(15)
        child = read_child()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not fleet.process_gone(child):
            time.sleep(0.1)
        self.assertTrue(fleet.process_gone(child))

    def test_a_process_whose_identity_cannot_be_read_is_unknown_not_gone(self):
        old, readable = self.run_as("T-5", "g1", "1"), self.run_as("T-5", "g1", "1")
        self.settle([old, readable])
        real_open = open

        def opener(path, *a, **k):
            if path == f"/proc/{old.pid}/environ":
                raise PermissionError(13, "Permission denied")
            return real_open(path, *a, **k)
        with patch.object(fleet, "open", side_effect=opener, create=True):
            self.helper.handle(self.task_event(2))
        readable.wait(15)
        self.assertTrue(self.alive(old))
        self.assertTrue([s for s in self.said if "could not be read were left alone" in s])

    def test_an_earlier_attempt_that_survives_its_end_defers_the_start(self):
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        started = []
        self.helper.start = lambda *a, **k: started.append(a)
        with patch.object(fleet.os, "kill"), patch.object(fleet.signal, "pidfd_send_signal", create=True):
            with self.assertRaises(fleet.Refused):     # the signals do not end it
                self.helper.handle(self.task_event(2))
        self.assertEqual(started, [])
        self.assertTrue(self.alive(old))


    # finding 2: a start that an earlier attempt's survivor blocks fails for good at the longest wait, and goes on
    # when the survivor ends before that
    def test_a_lingering_earlier_attempt_fails_the_start_at_the_longest_wait_and_a_gone_one_lets_it_start(self):
        del self.helper.report_start
        started = []
        self.helper.start = lambda *a, **k: started.append(a)
        posted = lambda: [c.args[2] for c in fleet.http.call_args_list if c.args[1] == "/helper/dialog/worker-4/T-5"]
        with patch.object(fleet, "end_older_attempts", return_value=(0, [4242], 0)):
            for _ in range(5):
                self.helper._run_window_event("T-5", self.task_event(2))
            self.assertEqual([b.get("final") for b in posted()], [None])
            self.assertEqual(self.helper.start_waits[8][0], 240)
            self.helper._run_window_event("T-5", self.task_event(2))
        self.assertEqual(posted()[-1], {"kind": "start_failed", "final": True, "attempt": 2,
                                        "reason": "T-5: processes of its earlier attempts still run: 4242"})
        self.assertEqual(started, [])
        with patch.object(fleet, "end_older_attempts", side_effect=[(0, [4242], 0), (1, [], 0)]):
            self.helper._run_window_event("T-5", dict(self.task_event(3), id=11))
            self.assertEqual(started, [])
            self.helper._run_window_event("T-5", dict(self.task_event(3), id=11))
        self.assertEqual(len(started), 1)
        self.assertNotIn(11, self.helper.start_waits)

    # finding 6: the last valid attempt ends the ones before it
    def test_a_start_of_the_last_valid_attempt_ends_the_one_before_it(self):
        old = self.run_as("T-5", "g1", "999999998")
        self.settle([old])
        self.helper.handle(self.task_event(999999999))
        old.wait(15)

    # Reader A, round 3 (T-10225): the cleanup is at a start only
    def test_a_start_whose_attempt_is_no_number_ends_nothing(self):
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        for attempt in ("2", True, 0, -1, None):
            self.helper.handle(dict(self.task_event(attempt), id=10))
        time.sleep(0.5)
        self.assertTrue(self.alive(old))

    def test_a_stop_ends_no_attempt_by_number(self):
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        with patch.object(fleet, "end_older_attempts", return_value=(0, [], 0)) as cleanup:
            for needs in ("none", "screen"):
                self.helper.handle({"id": 9, "kind": "stop", "task": "T-5",
                                    "extra": {"generation": "g1", "attempt": 2, "needs": needs}})
        self.assertEqual(cleanup.call_args_list, [])

    def test_a_start_whose_processes_cannot_be_listed_fails_for_good_at_the_longest_wait(self):
        del self.helper.report_start
        started, real_listdir = [], os.listdir
        self.helper.start = lambda *a, **k: started.append(a)
        posted = lambda: [c.args[2] for c in fleet.http.call_args_list if c.args[1] == "/helper/dialog/worker-4/T-5"]

        def listdir(path="."):
            if path == fleet.PROC:
                raise PermissionError(13, "Permission denied")
            return real_listdir(path)
        with patch.object(fleet.os, "listdir", side_effect=listdir):
            for _ in range(6):
                self.helper._run_window_event("T-5", self.task_event(2))
        self.assertEqual(posted()[-1], {"kind": "start_failed", "final": True, "attempt": 2, "reason":
                                        "T-5: the processes of its earlier attempts could not be read or ended "
                                        "(PermissionError)"})
        self.assertEqual(started, [])

    def test_a_signal_that_cannot_be_sent_defers_the_start(self):
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        started = []
        self.helper.start = lambda *a, **k: started.append(a)
        with patch.object(fleet.signal, "pidfd_send_signal", side_effect=PermissionError(1, "Operation not permitted")):
            with self.assertRaises(fleet.Lingering):
                self.helper.handle(self.task_event(2))
        self.assertEqual(started, [])

    def test_a_target_whose_attempt_changed_after_the_scan_gets_no_signal(self):
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        real_open, real_pidfd_open, pinned, reads = open, os.pidfd_open, set(), []

        def pidfd_open(pid, *a):
            pinned.add(pid)
            return real_pidfd_open(pid, *a)

        def opener(path, *a, **k):      # under its pin, the second read sees a later attempt's environment
            if path == f"/proc/{old.pid}/environ" and old.pid in pinned:
                reads.append(path)
                if len(reads) > 1:
                    return io.BytesIO(b"FLEET_TASK=T-5\0FLEET_GENERATION=g1\0FLEET_ATTEMPT=5\0")
            return real_open(path, *a, **k)
        with patch.object(fleet, "open", side_effect=opener, create=True), \
                patch.object(fleet.os, "pidfd_open", side_effect=pidfd_open):
            self.helper.handle(self.task_event(2))
        time.sleep(0.5)
        self.assertTrue(self.alive(old))
        self.assertGreater(len(reads), 1)

    def test_a_scan_with_only_unknown_processes_says_so_once_an_hour(self):
        unknown = self.run_as("T-5", "g1", "1")
        self.settle([unknown])
        real_open = open

        def opener(path, *a, **k):
            if path == f"/proc/{unknown.pid}/environ":
                raise PermissionError(13, "Permission denied")
            return real_open(path, *a, **k)
        with patch.object(fleet, "open", side_effect=opener, create=True):
            for _ in range(2):
                self.helper.handle(self.task_event(2))
        self.assertTrue(self.alive(unknown))
        self.assertEqual(len([s for s in self.said if "could not be read were left alone" in s]), 1)

    def test_with_no_pidfd_nothing_is_signalled_the_start_goes_on_and_it_is_said(self):
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        started = []
        self.helper.start = lambda *a, **k: started.append(a)
        with patch.object(fleet.os, "pidfd_open", side_effect=OSError(errno.ENOSYS, "Function not implemented")):
            self.helper.handle(self.task_event(2))
        time.sleep(0.5)
        self.assertTrue(self.alive(old))
        self.assertEqual(len(started), 1)
        self.assertTrue([s for s in self.said if "cannot pin a process" in s])

    # Reader A, round 4 (T-10238): a /proc that cannot be looked at is no absent /proc
    def test_a_proc_folder_that_cannot_be_looked_at_fails_the_start_for_good_at_the_longest_wait(self):
        for error in (PermissionError(13, "Permission denied"), OSError(errno.EIO, "Input/output error")):
            with self.subTest(error=type(error).__name__):
                fleet.http.reset_mock()
                helper = self.new_helper()
                del helper.report_start
                started, real_stat = [], os.stat
                helper.start = lambda *a, **k: started.append(a)
                posted = lambda: [c.args[2] for c in fleet.http.call_args_list
                                  if c.args[1] == "/helper/dialog/worker-4/T-5"]

                def stat_(path, *a, **k):
                    if path == fleet.PROC:
                        raise error
                    return real_stat(path, *a, **k)
                with patch.object(fleet.os, "stat", side_effect=stat_):
                    for _ in range(6):
                        helper._run_window_event("T-5", self.task_event(2))
                self.assertEqual(posted()[-1], {"kind": "start_failed", "final": True, "attempt": 2, "reason":
                                                "T-5: the processes of its earlier attempts could not be read or "
                                                f"ended ({type(error).__name__})"})
                self.assertEqual(started, [])
                self.assertEqual([s for s in self.said if "cannot pin a process" in s], [])

    def test_with_no_proc_folder_nothing_is_read_the_start_goes_on_and_it_is_said(self):
        started, real_stat = [], os.stat
        self.helper.start = lambda *a, **k: started.append(a)

        def stat_(path, *a, **k):
            if path == fleet.PROC:
                raise FileNotFoundError(errno.ENOENT, "No such file or directory")
            return real_stat(path, *a, **k)
        with patch.object(fleet.os, "stat", side_effect=stat_), \
                patch.object(fleet.os, "pidfd_open", side_effect=AssertionError("pinned")):
            self.helper.handle(self.task_event(2))
        self.assertEqual(len(started), 1)
        self.assertTrue([s for s in self.said if "cannot pin a process" in s])

    def test_with_no_pidfd_send_signal_nothing_is_signalled_the_start_goes_on_and_it_is_said(self):
        old = self.run_as("T-5", "g1", "1")
        self.settle([old])
        started = []
        self.helper.start = lambda *a, **k: started.append(a)
        send = getattr(signal, "pidfd_send_signal", None)
        if send is not None:
            del signal.pidfd_send_signal
            self.addCleanup(setattr, signal, "pidfd_send_signal", send)
        with patch.object(fleet.os, "kill", side_effect=AssertionError("signalled")):
            self.helper.handle(self.task_event(2))
        time.sleep(0.5)
        self.assertTrue(self.alive(old))
        self.assertEqual(len(started), 1)
        self.assertTrue([s for s in self.said if "cannot pin a process" in s])


if __name__ == "__main__":
    unittest.main()
