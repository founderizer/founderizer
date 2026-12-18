"""The hub keeps its port open through its own restart, and a stop ends the open requests first (hub.restart_in_place,
hub.stop_serving, hub.after_serving, hub.inherited_listener). The owner's "Yes, build both" of 16 November 2026: a
release restarted the hub with systemctl, the port was closed for about 1.5 seconds, and an agent's owner chat that
asked for its tools in that time ran 6.4 hours with none.

Real hub processes on this machine's loopback, each with a home and records of its own, and the hub's own server in
this process. No systemd, no fleet of the owner's and no AI call."""
import contextlib
import http.client
import io
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, Mock, call, patch

import hub
from leftovers import ROOT, hub_code_files, hub_source, parent_pipe, scratch_home
from test_ui_api import OwnerAPI, own_files

KIT = Path(ROOT)
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []}}}
# A hub that a test starts the way its service does, and that restarts in place one time, when the file GO is there.
# The new code that the restart runs is this same file: it sees TEST_RESTARTS at 0, and restarts no more.
WRAPPER = """
import os, sys, threading, time
sys.path.insert(0, {kit!r})
import hub

if os.environ.get("TEST_RESTARTS") == "1":
    os.environ["TEST_RESTARTS"] = "0"

    def restart():
        while hub.SERVING["server"] is None or not os.path.exists({go!r}):
            time.sleep(0.02)
        print("restart:", hub.restart_in_place(), flush=True)
    threading.Thread(target=restart, daemon=True).start()
print("start:", os.getpid(), flush=True)
sys.exit(hub.main())
"""


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    """This file's own cases: not the ones that Serving inherits from OwnerAPI."""
    suite = unittest.TestSuite(Serving(name) for name in Serving.__dict__ if name.startswith("test_"))
    for cls in (Restart, Pieces):
        suite.addTests(loader.loadTestsFromTestCase(cls))
    return suite


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get(url, timeout=30):
    """(status, JSON answer, the Connection header) of one GET on a new connection."""
    req = urllib.request.Request(url, headers={"X-Fleet-Client": "founderizer-swift/1/test"})
    try:
        with OPENER.open(req, timeout=timeout) as answer:
            return answer.status, json.load(answer), answer.headers.get("Connection")
    except urllib.error.HTTPError as answer:
        with answer:
            return answer.code, json.load(answer), answer.headers.get("Connection")


class Restart(unittest.TestCase):
    """A real hub process restarts in place: the same process, the same open port, and no client is refused or cut."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-keeps-port-"))
        self.addCleanup(shutil.rmtree, str(self.root), ignore_errors=True)
        (self.root / "team.json").write_text(json.dumps(TEAM))
        self.go = self.root / "go"
        wrapper = self.root / "start_hub.py"
        wrapper.write_text(WRAPPER.format(kit=str(KIT), go=str(self.go)))
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        pipe, fds = parent_pipe(self.root)
        self.lines = []
        # systemd's notify socket, as a unit of Type=notify with a watchdog of 0.6 s names it (sd_ready, WatchdogPinger)
        self.notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.notify.bind(str(self.root / "notify"))
        self.addCleanup(self.notify.close)
        self.notes = []
        threading.Thread(target=self.read_notes, daemon=True).start()
        self.proc = subprocess.Popen([sys.executable, str(wrapper), "--host", "127.0.0.1", "--port", str(self.port),
                                      "--db", str(self.root / "hub.db"), "--team", str(self.root / "team.json"),
                                      "--tick", "60", "--parent-pipe", str(pipe)],
                                     pass_fds=fds, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, text=True,
                                     env=dict(os.environ, HOME=str(self.root), TEST_RESTARTS="1",
                                              NOTIFY_SOCKET=str(self.root / "notify"), WATCHDOG_USEC="600000"))
        self.addCleanup(self.stop)
        threading.Thread(target=lambda: self.lines.extend(iter(self.proc.stdout.readline, "")), daemon=True).start()
        self.wait_for(lambda: self.said("Founderizer hub on") == 1, "the hub did not start")

    def read_notes(self):
        while True:
            try:
                self.notes.append(self.notify.recv(4096).decode())
            except OSError:
                return

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        self.proc.stdout.close()

    def said(self, words):
        return sum(1 for line in list(self.lines) if words in line)

    def wait_for(self, check, failure, most=120):
        """Until `check` holds, the hub process ends (at once) or `most` seconds pass: each wait here is for a start
        of hub.py, and a first start took more than 90 seconds in a sandbox of the test server with a slow disk
        (test_error_reports, 27 November 2026: its migration commits each schema step alone)."""
        deadline = time.monotonic() + most
        while time.monotonic() < deadline:
            if check():
                return
            self.assertIsNone(self.proc.poll(), f"the hub ended: {''.join(self.lines)}")
            time.sleep(0.05)
        self.fail(f"{failure}: {''.join(self.lines)}")

    def long_wait(self):
        """A GET /ui/wait that waits 20 seconds for a change, in a thread: [(status, seconds)] when it answered, or
        [(the error's name, seconds)]."""
        db = get(self.base + "/ui/state")[1]["db"]
        token = get(f"{self.base}/ui/wait?db={db}&wait=0")[1]["token"]
        got, began = [], time.monotonic()

        def run():
            try:
                got.append((get(f"{self.base}/ui/wait?db={db}&since={token}&wait=20")[0], time.monotonic() - began))
            except OSError as e:
                got.append((type(e).__name__, time.monotonic() - began))
        threading.Thread(target=run, daemon=True).start()
        time.sleep(0.5)                 # the wait has begun
        self.assertEqual(got, [])
        return got

    def test_a_restart_in_place_keeps_the_port_and_refuses_no_connection(self):
        waiting = self.long_wait()
        answers, errors, done = [], [], threading.Event()

        def clients():                  # a new connection after the other, all through the restart
            while not done.is_set():
                try:
                    answers.append(get(self.base + "/health")[0])
                except OSError as e:
                    errors.append(repr(e))
                time.sleep(0.01)
        client = threading.Thread(target=clients, daemon=True)
        client.start()
        self.go.touch()
        self.wait_for(lambda: self.said("Founderizer hub on") == 2, "the hub did not start its new code")
        self.wait_for(lambda: get(self.base + "/health")[0] == 200, "the new code does not answer")
        time.sleep(0.3)                 # some more connections to the new code
        done.set()
        client.join(60)
        self.assertEqual(self.said("restart: True"), 1)
        self.assertEqual([line.split()[1] for line in self.lines if line.startswith("start:")],
                         [str(self.proc.pid)] * 2)          # the same process ran the code two times
        self.assertEqual(errors, [])                        # no client was refused or cut
        self.assertEqual(set(answers), {200})
        self.assertEqual(len(waiting), 1)
        self.assertEqual(waiting[0][0], 200)                # the long wait answered at the stop, and was not cut
        self.assertLess(waiting[0][1], 10)
        self.assertEqual(get(self.base + "/ui/state")[0], 200)     # the records are the same ones

        # And a stop of the service ends the open requests first, then the process, by the same signal as before.
        waiting = self.long_wait()
        self.proc.send_signal(signal.SIGTERM)
        self.assertEqual(self.proc.wait(30), -signal.SIGTERM)
        deadline = time.monotonic() + 5     # the answer went out before the end; its thread may read it a moment later
        while not waiting and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(len(waiting), 1, "the long wait did not answer before the process ended")
        self.assertEqual(waiting[0][0], 200)

    def test_the_hub_tells_systemd_that_it_serves_and_lives_and_dumps_every_thread_on_abort(self):
        """READY=1 with the unit's watchdog period when it serves, WATCHDOG=1 every sixth of that period while it
        works, the start's long period just before a restart in place and READY=1 again after it, and on the
        watchdog's SIGABRT the stack of each thread (faulthandler)."""
        ready = "READY=1\nWATCHDOG_USEC=600000\nWATCHDOG=1"
        self.wait_for(lambda: self.notes.count(ready) == 1 and self.notes[-1] == "WATCHDOG=1", "no READY and ping")
        self.assertEqual(self.notes[0], ready)          # nothing before the start's work is done
        self.go.touch()
        self.wait_for(lambda: self.notes.count(ready) == 2, "no READY=1 from the new code")
        exec_at = self.notes.index("WATCHDOG_USEC=1800000000\nWATCHDOG=1")
        self.assertLess(exec_at, len(self.notes) - 1 - self.notes[::-1].index(ready))
        pings = self.notes.count("WATCHDOG=1")
        self.wait_for(lambda: self.notes.count("WATCHDOG=1") > pings + 2, "the new code does not ping")
        self.assertEqual(set(self.notes) - {ready, "WATCHDOG=1", "WATCHDOG_USEC=1800000000\nWATCHDOG=1"}, set())
        self.proc.send_signal(signal.SIGABRT)
        self.assertEqual(self.proc.wait(30), -signal.SIGABRT)
        time.sleep(0.3)                 # the reader thread takes the last lines
        dump = "".join(self.lines)
        self.assertIn("Fatal Python error: Aborted", dump)
        self.assertGreater(dump.count("Thread 0x"), 3, dump[-3000:])


class Pieces(unittest.TestCase):
    """The parts, in this process."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="fleet-keeps-port-pieces-")
        self.addCleanup(folder.cleanup)
        own_files(self, folder.name)        # a handler of a test reads no file of the machine (test_ui_api.OwnFiles)

    def tearDown(self):
        hub.STOPPING.clear()
        hub.CLOSING.clear()
        hub.SERVING.update(server=None, exec=False, exit=False)

    def listening(self):
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.listen(4)
        return s

    def closed(self, fd):
        try:
            os.fstat(fd)
        except OSError:
            return True
        return False

    def test_the_socket_that_listens_at_the_address_is_taken_once_and_leaves_the_environment(self):
        s = self.listening()
        fd = os.dup(s.fileno())
        os.set_inheritable(fd, True)
        environ = {hub.LISTEN_FD: str(fd), "OTHER": "x"}
        got = hub.inherited_listener("127.0.0.1", s.getsockname()[1], environ)
        self.addCleanup(got.close)
        self.assertEqual((got.fileno(), got.getsockname()), (fd, s.getsockname()))
        self.assertEqual(environ, {"OTHER": "x"})
        self.assertFalse(got.get_inheritable())            # no program that the hub starts gets it
        self.assertIsNone(hub.inherited_listener("127.0.0.1", s.getsockname()[1], environ))

    def test_a_socket_at_another_address_or_bound_nowhere_is_closed_and_the_hub_binds(self):
        s = self.listening()
        for host, port, sock in (("127.0.0.1", s.getsockname()[1] + 1, s), ("127.0.0.2", s.getsockname()[1], s),
                                 ("127.0.0.1", 0, socket.socket())):
            with self.subTest(host=host, port=port):
                fd = os.dup(sock.fileno())
                self.assertIsNone(hub.inherited_listener(host, port, {hub.LISTEN_FD: str(fd)}))
                self.assertTrue(self.closed(fd))
                if sock is not s:
                    sock.close()

    def test_a_name_with_no_socket_behind_it_takes_nothing_and_closes_nothing(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        for value in (str(read), "", "x", "-3", "99999"):
            with self.subTest(value=value):
                self.assertIsNone(hub.inherited_listener("127.0.0.1", 1, {hub.LISTEN_FD: value}))
        self.assertFalse(self.closed(read))
        self.assertIsNone(hub.inherited_listener("127.0.0.1", 1, {}))

    def test_the_new_code_reads_back_only_what_it_compiled_after_the_exec(self):
        """An exec keeps the process and its start time (process_started), so the new code takes the moment of the
        exec from the code before it, and main()'s read-back (compiled_checked) reads only the files that it wrote."""
        # Restore the exec marker so a later test can detect an unplanned stop.
        with patch.dict(hub.SERVING, execed=False), patch.dict(os.environ, {hub.EXEC_AT: "1794850000.25"}):
            self.assertEqual(hub.code_started(), 1794850000.25)
            self.assertTrue(hub.SERVING["execed"])
            self.assertNotIn(hub.EXEC_AT, os.environ)       # no program that the hub starts gets it
            self.assertStarted(hub.code_started())
        with patch.dict(os.environ, {hub.EXEC_AT: "not a time"}):
            self.assertStarted(hub.code_started())

    def assertStarted(self, value):
        """The process's own start (process_started), which Linux gives as a time that moves by a tick between two
        reads, and other systems not at all."""
        started = hub.process_started()
        if started is None:
            self.assertIsNone(value)
        else:
            self.assertAlmostEqual(value, started, delta=0.5)

    def test_only_code_that_takes_the_socket_is_run_in_place(self):
        """A release that goes back to code from before this one would bind the port that this process holds, fail,
        and leave the hub down until systemd started it again: that code is restarted by its service, as before. The
        code on the disk is each file of the hub package (R16), whichever part holds the line, or the one hub.py of a
        release from before the package, also where the package's compiled files stay behind it. The small hub.py
        beside the package holds the line too: a hub from before the package reads that file alone, and restarts in
        place onto the package. Bugs: a read of one part that does not hold the line, a rollback to the one hub.py that
        never restarts in place, and a first release of the package that each such hub restarts through systemd."""
        self.assertTrue(hub.code_keeps_port())
        self.assertTrue(hub.code_keeps_port(os.path.join(hub.CODE_DIR, "hub.py")))     # what such a hub reads
        folder = Path(tempfile.mkdtemp(prefix="fleet-older-"))
        self.addCleanup(shutil.rmtree, str(folder), ignore_errors=True)
        older = folder / "hub.py"
        older.write_text(hub_source().replace(hub.KEEPS_PORT.decode(), "LISTEN = None"))
        self.assertFalse(hub.code_keeps_port(str(older)))
        self.assertFalse(hub.code_keeps_port(str(folder / "gone.py")))
        code = folder / "code"              # a package whose parts do not take the socket, then one that does
        (code / "hub").mkdir(parents=True)
        for path in hub_code_files():
            text = Path(path).read_text()
            (code / "hub" / os.path.basename(path)).write_text(text.replace(hub.KEEPS_PORT.decode(), "LISTEN = None"))
        with patch.object(hub, "CODE_DIR", str(code)):
            self.assertFalse(hub.code_keeps_port())
            (code / "hub" / "zz_last.py").write_text(hub.KEEPS_PORT.decode() + "\n")
            self.assertTrue(hub.code_keeps_port())
        before = folder / "before"                      # a release from before the package: its one hub.py
        before.mkdir()
        (before / "hub.py").write_text(hub_source())
        (before / "hub" / "__pycache__").mkdir(parents=True)     # what the package's compiled files leave behind
        with patch.object(hub, "CODE_DIR", str(before)):
            self.assertTrue(hub.code_keeps_port())
            (before / "hub.py").write_text("LISTEN = None\n")
            self.assertFalse(hub.code_keeps_port())

    def test_a_restart_in_place_needs_a_server_that_serves_here_and_code_that_takes_the_socket(self):
        self.assertFalse(hub.restart_in_place())            # a test's hub: no server of main() in this process
        server = Mock()
        hub.SERVING["server"] = server
        with patch.object(hub, "code_keeps_port", return_value=False):
            self.assertFalse(hub.restart_in_place())
        self.assertFalse(hub.STOPPING.is_set())
        with patch.object(hub.sys, "orig_argv", [], create=True):
            self.assertFalse(hub.restart_in_place())
        self.assertTrue(hub.restart_in_place())
        self.assertTrue(hub.STOPPING.is_set())
        self.assertEqual((hub.SERVING["exec"], hub.SERVING["exit"]), (True, False))
        for thread in threading.enumerate():
            if thread.name == "hub-stop":
                thread.join(5)
        server.shutdown.assert_called_once_with()

    def test_the_stop_signal_sets_three_values_and_takes_no_lock_and_starts_no_thread(self):
        """A handler runs in the main thread between two steps of whatever it does, and Thread.start in
        process_request holds a lock that the handler would wait for, for ever (the reviewer's point of 16 November
        2026), and so does Event.set, also in a first SIGTERM's handler that a second one comes into (the review of R12,
        1 December 2026). So the handler only sets STOPPING's mark, the stop, and the flag that ends serve_forever."""
        server = hub.HubServer(("127.0.0.1", 0), hub.Handler)
        self.addCleanup(server.server_close)
        hub.SERVING["server"] = server
        held = MagicMock()
        held.__enter__.side_effect = AssertionError("the lock of STOPPING")
        with patch.object(hub.threading.Thread, "start", side_effect=AssertionError("a thread")), \
                patch.object(hub, "CALLS", Mock(side_effect=AssertionError("a lock"))), \
                patch.object(hub.TOPICS, "wake_all", side_effect=AssertionError("the lock of the long waits")), \
                patch.object(hub.STOPPING, "_cond", held), \
                patch.object(type(hub.STOPPING), "set", side_effect=AssertionError("STOPPING.set")):
            hub.on_stop_signal(signal.SIGTERM, None)
            hub.on_stop_signal(signal.SIGTERM, None)        # a second one
            self.assertTrue(hub.STOPPING.is_set())          # what every long wait reads, at once
        self.assertTrue(hub.STOPPING.is_set())
        self.assertEqual((hub.SERVING["exec"], hub.SERVING["exit"]), (False, True))
        server.serve_forever(poll_interval=0.05)            # it ends at once, as for server.shutdown()

    def after(self, exec_asked, exit_asked, drained=True, stop_at_lock=False, locked=True, cut=False):
        """after_serving with stand-ins for what ends the process: [the steps it took], and "back" where it returned
        to serve on. stop_at_lock: a SIGTERM comes while it waits for LOCK; locked: whether LOCK comes in time; cut: a
        restart that drains and cuts as before T-9166 (restart_in_place cut)."""
        steps = []
        server = Mock()
        server.socket.close.side_effect = lambda: steps.append("close")
        hub.SERVING.update(server=server, exec=exec_asked, exit=exit_asked, cut=cut)

        class Ended(Exception):
            pass

        def ended(code):
            raise Ended(code)

        def lock(timeout):
            steps.append("lock")
            if stop_at_lock:
                hub.SERVING["exit"] = True
            return locked

        def quiet(fresh):
            steps.append(f"quiet {fresh}" + (" after CLOSING" if hub.CLOSING.is_set() else ""))
        with patch.object(hub, "wait_for_calls", side_effect=lambda *a, **k: steps.append("drain") or drained), \
                patch.object(hub, "lock_within", side_effect=lambda most, give_up: lock(most), create=True), \
                patch.object(hub, "error_reports_stopping"), \
                patch.object(hub, "quiet_connections_end", side_effect=quiet), \
                patch.object(hub, "LOCK", Mock(acquire=Mock(side_effect=lock))), \
                patch.object(hub, "exec_again", side_effect=lambda s: steps.append("exec")), \
                patch.object(hub.signal, "signal", side_effect=lambda *a: steps.append("default")), \
                patch.object(hub.os, "kill", side_effect=lambda pid, sig: steps.append(f"kill {sig.name}")), \
                patch.object(hub.os, "_exit", side_effect=ended), contextlib.redirect_stdout(io.StringIO()) as said:
            try:
                back = hub.after_serving(server)
            except Ended:
                pass
            else:
                self.assertIs(back, False)
                self.assertTrue(hub.SWITCH_BACK.is_set())               # switch_in_place's word
                self.assertFalse(hub.STOPPING.is_set() or hub.CLOSING.is_set() or hub.SERVING["exec"])
                steps.append("back")
        hub.CLOSING.clear()
        hub.STOPPING.clear()
        hub.SWITCH_BACK.clear()
        hub.SERVING["cut"] = False
        self.said = said.getvalue()
        return steps

    def test_the_exec_of_a_restart_in_place_says_when_each_step_ended_from_the_hold(self):
        """T-9324 (T-9309's evening run sw12, AM-6704): 14.3 seconds passed between the gap and the exec, with no try
        again, where about 1.2 seconds is usual, and no line of the hub named the step. The exec's line now gives the
        end of each step of after_serving, in seconds from the hold (restart_in_place); a stop of the service, which
        runs no exec, prints none."""
        said = "The hub's restart in place runs its new code now"
        hub.SERVING["held_at"] = time.monotonic() - 3
        try:
            self.assertIn("exec", self.after(True, False))
        finally:
            hub.SERVING["held_at"] = None
        lines = [line for line in self.said.splitlines() if line.startswith(said)]
        self.assertEqual(len(lines), 1, self.said)
        names = re.findall(r"(\w+) \+(\d+\.\d\d) s", lines[0])
        self.assertEqual([n for n, _ in names], ["loop", "woken", "quiet", "drained", "lock", "records", "cloud"])
        seconds = [float(s) for _, s in names]
        self.assertGreaterEqual(seconds[0], 3.0)                # counted from the hold, not from the loop's end
        self.assertEqual(seconds, sorted(seconds))
        self.assertIn("exec", self.after(True, False))          # no hold time: counted from the loop's end
        self.assertTrue([line for line in self.said.splitlines() if line.startswith(said + "; its steps ended at "
                                                                                      "loop +0.00 s")], self.said)
        self.after(False, True)
        self.assertNotIn(said, self.said)

    def test_after_the_stop_the_hub_runs_its_new_code_or_ends_by_the_signal(self):
        # a release's restart in place: the drain and LOCK first (switch_quiet), then the exec with CLOSING set; the kept
        # connections end only then, in the last pass (T-9919, reader B of T-9324, 1)
        self.assertEqual(self.after(True, False), ["drain", "lock", "quiet True after CLOSING", "default",
                                                   "exec", "kill SIGTERM"])
        # a stop of the service: the port closes at once, so a client is refused now and not reset after the drain
        ends = ["close", "quiet False", "drain", "close", "quiet True after CLOSING", "lock", "close", "default",
                "kill SIGTERM"]
        self.assertEqual(self.after(False, True), ends)
        self.assertEqual(self.after(True, True), ends)      # and it wins over a restart that the release asked for
        # a stop that comes while it waits for LOCK: no exec, and the port closes then
        self.assertEqual(self.after(True, False, stop_at_lock=True),
                         ["drain", "lock", "close", "close", "quiet True after CLOSING", "close", "default",
                          "kill SIGTERM"])
        # T-9166: a request still open, or LOCK still taken, after SWITCH_MOST: no exec and nothing cut; the hub serves
        # on with its old code, and switch_in_place tries again. A stop of the service still drains and ends. T-9919
        # (reader B of T-9324, 1): such a try ends no kept connection ("quiet False"), whose client may be sending.
        self.assertEqual(self.after(True, False, drained=False), ["drain", "back"])
        self.assertEqual(self.after(True, False, locked=False), ["drain", "lock", "back"])
        with patch.object(hub, "CALLS_OPEN", [1]):          # a request that began after the drain, before LOCK
            self.assertEqual(self.after(True, False), ["drain", "lock", "back"])
        self.assertEqual(self.after(False, True, drained=False)[:3], ["close", "quiet False", "drain"])
        # the connected apps' socket takes no new request from the stop's start on
        capp = Mock()
        with patch.dict(hub.CONNECT, {"server": capp}):
            self.after(True, False)
        self.assertIs(capp._BaseServer__shutdown_request, True)

    def test_the_new_code_gets_the_socket_the_moment_and_the_children_and_is_started_as_this_one_was(self):
        s = self.listening()
        server = Mock(socket=s)
        seen = {}

        def execve(path, argv, environ):
            seen.update(path=path, argv=argv, environ=environ)
        with patch.object(hub.os, "execve", execve), patch.object(hub, "children_now", return_value=[41, 42]), \
                patch.dict(os.environ, {hub.CHILDREN: "7"}), patch.object(hub.sys, "orig_argv",
                                                                       ["python3", "-m", "hub"], create=True):
            began = time.time()
            hub.exec_again(server)
        self.assertEqual((seen["path"], seen["argv"]), (sys.executable, ["python3", "-m", "hub"]))
        self.assertEqual(seen["environ"][hub.LISTEN_FD], str(s.fileno()))
        self.assertTrue(s.get_inheritable())
        self.assertEqual(seen["environ"][hub.CHILDREN], "41,42")
        self.assertGreaterEqual(float(seen["environ"][hub.EXEC_AT]), began)
        with patch.object(hub.os, "execve", execve), patch.object(hub, "children_now", return_value=[]), \
                patch.dict(os.environ, {hub.CHILDREN: "7"}):
            hub.exec_again(server)
        self.assertNotIn(hub.CHILDREN, seen["environ"])     # no list of before goes on to a later exec

    def test_the_release_restarts_the_hub_in_place_and_its_service_only_when_it_cannot(self):
        """A restart onto new code runs nothing before it: the hub package (R16) compiles part by part at the start
        that follows, so the writer of a compiled hub.py in pieces (hubpieces.py), which ran here before, is gone. The
        restore's restart (always) changes no code, and a fleet's own command is never run in place."""
        ran = []

        def run(argv, *args, **how):
            ran.append(argv)
            return subprocess.CompletedProcess(argv, 0, "", "")

        def restart(in_place, always=True):
            ran.clear()
            with patch.object(hub, "restart_in_place", return_value=in_place) as asked:
                hub.restart_hub_soon(None, None, always=always)
                for thread in threading.enumerate():
                    if thread.name == "release-restart":
                        thread.join(5)
            return list(ran), asked.call_count
        with patch.object(hub, "RESTART_DELAY", 0), patch.object(hub.subprocess, "run", run), \
                patch.object(hub, "SWITCH_BOUND", 0), \
                patch.object(hub, "log"), \
                patch.object(hub, "kv_get", return_value="c0de" * 16), patch.dict(hub.CFG, clear=False), \
                contextlib.redirect_stdout(io.StringIO()) as said:
            hub.CFG.pop("hub_restart", None)
            self.assertEqual(restart(True), ([], 1))
            self.assertEqual(restart(False), ([hub.HUB_RESTART], 1))
            self.assertEqual(restart(True, always=False), ([], 1))
            self.assertEqual(restart(False, always=False), ([hub.HUB_RESTART], 1))
            self.assertNotIn("pieces", said.getvalue())
            hub.CFG["hub_restart"] = ["true"]               # a fleet's own command: as before, never in place
            self.assertEqual(restart(True), ([["true"]], 0))
            self.assertEqual(restart(True, always=False), ([["true"]], 0))

    def test_a_switch_that_served_on_tries_again_and_none_that_cannot_run_in_place_is_tried(self):
        """T-9166: switch_in_place tries the restart in place again after each try that served on (SWITCH_BACK), at the
        first gap after its pause, and gives the restart to the service only when no try can run in place."""
        tries, pauses, waits = [], [], []

        class Back(threading.Event):
            def wait(self, timeout=None):       # T-9324 (Milo F10): a try waits for the word up to SWITCH_BOUND
                waits.append(timeout)
                return super().wait(min(timeout, 0.2))

        def in_place(cut=False):
            tries.append(cut)
            if len(tries) < 3:
                hub.SWITCH_BACK.set()               # after_serving: a request stayed open
            return True
        with patch.object(hub, "restart_in_place", side_effect=in_place), \
                patch.object(hub, "SWITCH_BACK", Back()), patch.object(hub, "log"), \
                patch.object(hub, "LOCK", threading.RLock()), \
                patch.object(hub.time, "sleep", side_effect=pauses.append), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(hub.switch_in_place(again=(5, 10)))
            self.assertFalse(hub.SWITCH_BACK.is_set())
        # the third try heard nothing back (Back's wait ends early): it cuts (reader A of T-9324, 2)
        self.assertEqual((tries, pauses), ([False, False, False, True], [5, 10]))
        self.assertEqual(len(waits), 3)
        self.assertTrue(all(w > hub.SWITCH_BOUND - 5 for w in waits), waits)
        with patch.object(hub, "restart_in_place", return_value=False):
            self.assertFalse(hub.switch_in_place())

    def test_a_switch_tries_only_at_a_gap_and_a_long_wait_for_news_takes_no_gap_away(self):
        """T-9166 (A-456): tries at set times meet a client whose 7 s call begins 1 s before each, for ever. A try
        begins only when no request is open (switch_gap), so it holds nothing while one is; a long wait for news
        (a helper's poll) counts as none, because STOPPING answers it at once; with no gap, the output says so."""
        began, said = [], io.StringIO()

        def in_place(cut=False):
            if not cut:                         # the try hears nothing back, and cuts at the bound (reader A, 2)
                began.append(hub.CALLS_OPEN[0] - hub.LONG_WAITS_OPEN[0])
            return True
        hub.calls_begin()                       # a tool call
        hub.calls_begin()                       # and a helper's poll, which waits for news
        hub.calls_waiting(1)
        try:
            self.assertFalse(hub.switch_gap(0.05))
            with patch.object(hub, "restart_in_place", side_effect=in_place), \
                    patch.object(hub, "SWITCH_GAP_SAID", 0.1), patch.object(hub, "SWITCH_BOUND", 2), \
                    patch.object(hub, "log"), patch.object(hub, "LOCK", threading.RLock()), \
                    contextlib.redirect_stdout(said):
                switch = threading.Thread(target=hub.switch_in_place)
                switch.start()
                time.sleep(0.5)
                self.assertEqual(began, [])                 # no try while the tool call is open
                hub.calls_end()                             # it ends: the poll still waits, and a try begins
                switch.join(5)
            self.assertFalse(switch.is_alive())
            self.assertEqual(began, [0])
            self.assertIn("no moment with no open request came", said.getvalue())
            self.assertTrue(hub.switch_gap(0))
        finally:
            hub.calls_waiting(-1)
            hub.calls_end()
        self.assertEqual((hub.CALLS_OPEN[0], hub.LONG_WAITS_OPEN[0]), (0, 0))

    def test_one_switch_waits_at_a_time_and_no_release_run_starts_meanwhile(self):
        """T-9166: a switch that waits for its moment can wait long; a second restart starts no second loop (the first
        exec runs the code on the disk then), and no check or update starts meanwhile: the exec would cut it."""
        self.assertFalse(hub.release_running())
        with hub.SWITCHING, patch.object(hub, "restart_in_place") as second:
            self.assertTrue(hub.release_running())
            self.assertTrue(hub.switch_in_place())
            with patch.object(hub, "LOCK", threading.Lock()), self.assertRaises(hub.Refusal):
                hub.start_release_work(True, automatic=True)
        second.assert_not_called()
        self.assertFalse(hub.release_running())

    def test_a_restore_s_and_a_teams_restart_drain_and_cut_as_before_and_never_wait_for_a_gap(self):
        """T-9324 (Sage's T-9306 F2, Milo's T-9308 F4): a restore's records move in only at the next start, so each
        write that the old code takes before its exec is lost. Its restart and a Teams code's (always) go in place at
        once, as before T-9166: no wait for a gap, and a request still open after DRAIN_MOST is cut. A release's
        restart still waits for its gap."""
        with patch.object(hub, "RESTART_DELAY", 0), patch.object(hub, "switch_in_place", return_value=True) as switch, \
                patch.object(hub, "restart_in_place", return_value=True) as in_place, patch.dict(hub.CFG, clear=False), \
                patch.object(hub, "kv_get", return_value="c0de" * 16), contextlib.redirect_stdout(io.StringIO()):
            hub.CFG.pop("hub_restart", None)
            hub.restart_hub_soon(None, None, always=True)
            for thread in threading.enumerate():
                if thread.name == "release-restart":
                    thread.join(5)
            self.assertEqual((switch.call_count, in_place.call_args_list), (0, [call(cut=True)]))
            with patch.object(hub, "error_report_restarting"), patch.object(hub, "error_report_before_restart"), \
                    patch.object(hub, "same_code", return_value=False):
                hub.restart_hub_soon("a" * 40, "b" * 40)
                for thread in threading.enumerate():
                    if thread.name == "release-restart":
                        thread.join(5)
            self.assertEqual((switch.call_count, in_place.call_count), (1, 1))
        # after_serving of such a restart: a request still open drains for DRAIN_MOST and is cut, with no serve-on
        self.assertEqual(self.after(True, False, drained=False, cut=True),
                         ["quiet False", "drain", "quiet True after CLOSING", "lock", "default", "exec",
                          "kill SIGTERM"])
        # and a try of the release's switch that comes after the restore's cut takes it back no more
        with patch.object(hub, "restart_keeps_port", return_value=True), patch.object(hub, "stop_serving"):
            self.assertTrue(hub.restart_in_place(cut=True))
            hub.restart_in_place()
            self.assertTrue(hub.SERVING["cut"])
        hub.SERVING["cut"] = False

    def test_a_sigterm_whose_mark_the_serve_on_took_still_stops_the_hub(self):
        """T-9324 (Sage F6, Milo F7): Stopping.clear() forgets a SIGTERM's mark, so one that came between the check
        and the clear left the hub serving on, its stop to run later without STOPPING. It now stops."""
        with patch.object(hub.STOPPING, "clear", side_effect=lambda: hub.SERVING.update(exit=True)):
            steps = self.after(True, False, drained=False)
        self.assertNotIn("back", steps)
        self.assertEqual(steps[-2:], ["default", "kill SIGTERM"])
        self.assertNotIn("exec", steps)
        hub.SERVING["exit"] = False

    def test_a_switch_that_finds_no_gap_restarts_as_before_after_its_bound_with_a_log_line(self):
        """T-9324 (Sage F1 and F5, Milo F3): a gap that never comes kept the new code on the disk and the old code
        serving, with no end and no alert. After SWITCH_BOUND the hub's log says so, and the restart drains and cuts
        as before T-9166 (restart_in_place cut); with tries that each serve on, the same."""
        for gaps in (False, True):
            tries, logged = [], []

            def in_place(cut=False):
                tries.append(cut)
                if not cut:
                    hub.SWITCH_BACK.set()           # after_serving: a request stayed open
                return True
            if not gaps:
                hub.calls_begin()                   # a call open for ever: no gap
            try:
                with patch.object(hub, "restart_in_place", side_effect=in_place), \
                        patch.object(hub, "SWITCH_BOUND", 0.4), patch.object(hub, "SWITCH_GAP_SAID", 0.1), \
                        patch.object(hub, "log", side_effect=lambda who, text: logged.append(text)), \
                        patch.object(hub, "LOCK", threading.RLock()), contextlib.redirect_stdout(io.StringIO()):
                    switch = threading.Thread(target=hub.switch_in_place, kwargs={"again": (0.05,)}, daemon=True)
                    switch.start()
                    switch.join(5)
                    self.assertFalse(switch.is_alive(), "no bound")
            finally:
                if not gaps:
                    hub.calls_end()
            self.assertEqual(tries[-1], True)
            self.assertEqual(tries.count(True), 1)
            self.assertEqual(bool(tries[:-1]), gaps)
            self.assertEqual(len(logged), 1)
            self.assertIn("found no moment with no open request in 0.4 seconds", logged[0])
            hub.SWITCH_BACK.clear()

    def test_a_late_word_of_after_serving_still_brings_the_next_try(self):
        """T-9324 (Milo F10): after_serving's word that the hub serves on can come late; switch_in_place
        had returned then, and nobody tried again until the next release. It waits on to SWITCH_BOUND."""
        tries = []

        def in_place(cut=False):
            tries.append(cut)
            if len(tries) == 1:
                threading.Timer(0.3, hub.SWITCH_BACK.set).start()     # a late answer
            return True
        with patch.object(hub, "restart_in_place", side_effect=in_place), \
                patch.object(hub, "SWITCH_BOUND", 1.5), patch.object(hub.time, "sleep"), patch.object(hub, "log"), \
                patch.object(hub, "LOCK", threading.RLock()), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(hub.switch_in_place(again=(0,)))
        self.assertEqual(tries, [False, False, True])      # the second heard nothing by the bound: the cut
        hub.SWITCH_BACK.clear()

    def test_a_restore_s_cut_that_comes_while_a_try_serves_on_is_kept(self):
        """Reader B of T-9324, 3: a restore's cut (restart_in_place cut) between after_serving's read of SERVING cut and
        its STOPPING.clear() was lost: the clear took its stop back, and the old code served on with the restore's
        records waiting. The serve-on and a restart's stop now take their turns (SWITCH_TURN)."""
        real, cuts = hub.STOPPING.clear, []

        def clear():
            cuts.append(threading.Thread(target=hub.restart_in_place, kwargs={"cut": True}, daemon=True))
            cuts[0].start()
            cuts[0].join(0.3)               # the cut runs now, or waits for the serve-on's turn
            real()
        server = Mock()
        hub.SERVING.update(server=server, exec=True, exit=False, cut=False)
        with patch.object(hub, "wait_for_calls", return_value=False), patch.object(hub, "quiet_connections_end"), \
                patch.object(hub, "restart_keeps_port", return_value=True), \
                patch.object(hub.STOPPING, "clear", side_effect=clear), contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(hub.after_serving(server), False)
            cuts[0].join(5)
        self.assertEqual((hub.SERVING["exec"], hub.SERVING["cut"], hub.STOPPING.is_set()), (True, True, True))
        hub.SERVING.update(cut=False, held_at=None)
        hub.SWITCH_BACK.clear()

    def test_no_check_or_update_starts_between_a_restart_s_stop_and_its_exec(self):
        """Reader B of T-9324, 4: a cut's thread ends at once, and its drain and wait for LOCK take up to twice
        DRAIN_MOST; release_running() was False then, so a check or an update could begin and be cut by the exec."""
        with patch.object(hub, "restart_keeps_port", return_value=True):
            hub.SERVING.update(server=Mock(), exec=False)
            self.assertTrue(hub.restart_in_place(cut=True))
        try:
            self.assertTrue(hub.release_running())
            with patch.object(hub, "LOCK", threading.Lock()), self.assertRaises(hub.Refusal):
                hub.start_release_work(True, automatic=True)
        finally:
            hub.SERVING.update(cut=False, held_at=None)

    def test_a_sigterm_ends_a_try_s_wait_within_a_moment(self):
        """Reader A of T-9324, 1: a SIGTERM during a try waited for the try's 2 * SWITCH_MOST and then for the drain,
        against systemd's TimeoutStopSec. Its mark (SERVING exit) ends the try's wait for a request and for LOCK."""
        for held in ("request", "lock"):
            with self.subTest(held=held):
                lock = threading.Lock()
                if held == "request":
                    hub.calls_begin()
                else:
                    lock.acquire()          # another thread's write holds LOCK
                timer = threading.Timer(0.2, hub.SERVING.update, kwargs={"exit": True})
                try:
                    with patch.object(hub, "LOCK", lock), patch.object(hub, "quiet_connections_end"):
                        timer.start()
                        began = time.monotonic()
                        self.assertFalse(hub.switch_quiet(2))
                        self.assertLess(time.monotonic() - began, 1)
                finally:
                    timer.join()
                    hub.SERVING["exit"] = False
                    if held == "request":
                        hub.calls_end()
                    else:
                        lock.release()
                self.assertFalse(hub.CLOSING.is_set())

    def test_a_try_that_hears_nothing_by_the_bound_cuts(self):
        """Reader A of T-9324, 2: a try whose stop said nothing back by the bound returned, and a word of serve-on
        that came later left the old code serving and the release updating. It now cuts as at the bound."""
        tries = []

        def in_place(cut=False):
            tries.append(cut)               # and no word comes back (SWITCH_BACK)
            return True
        with patch.object(hub, "restart_in_place", side_effect=in_place), \
                patch.object(hub, "SWITCH_BOUND", 0.3), patch.object(hub, "SWITCH_GAP_SAID", 0.1), \
                patch.object(hub, "log"), patch.object(hub, "LOCK", threading.RLock()), \
                contextlib.redirect_stdout(io.StringIO()):
            switch = threading.Thread(target=hub.switch_in_place, kwargs={"again": (0.05,)}, daemon=True)
            switch.start()
            switch.join(5)
        self.assertFalse(switch.is_alive())
        self.assertEqual(tries, [False, True])
        hub.SWITCH_BACK.clear()

    def test_a_late_gap_does_not_extend_the_switch_deadline(self):
        # A gap at second 299 leaves one second for the answer, even on the first try.
        with patch.object(hub.time, "monotonic", side_effect=[0, 0, 299, 299]), \
                patch.object(hub, "switch_gap", return_value=True), patch.object(hub, "SWITCH_BOUND", 300), \
                patch.object(hub, "restart_in_place", return_value=True), patch.object(hub, "switch_cut") as cut, \
                patch.object(hub.SWITCH_BACK, "wait", return_value=False) as wait, contextlib.redirect_stdout(io.StringIO()):
            hub.switch_in_place()
        wait.assert_called_once_with(1)
        cut.assert_called_once_with()

    def test_the_cut_does_not_wait_for_a_busy_records_lock_to_log(self):
        lock = threading.Lock()
        with patch.object(hub, "LOCK", lock), patch.object(hub, "log"), \
                patch.object(hub, "restart_in_place", return_value=True) as restart, contextlib.redirect_stdout(io.StringIO()):
            with lock:
                worker = threading.Thread(target=hub.switch_cut, daemon=True)
                worker.start()
                worker.join(1)
                blocked = worker.is_alive()
            worker.join(2)
        self.assertFalse(blocked)
        restart.assert_called_once_with(cut=True)

    def test_a_request_after_the_drain_releases_only_the_switch_s_hold(self):
        lock = hub.TeamLock()
        with patch.object(hub, "LOCK", lock), patch.object(hub, "wait_for_calls", return_value=True), \
                patch.object(hub, "CALLS_OPEN", [1]):
            with lock:
                self.assertFalse(hub.switch_quiet(0))
                self.assertFalse(hub.CLOSING.is_set())
                self.assertTrue(lock._is_owned())
                self.assertEqual(lock.freed, 0)
            self.assertFalse(lock._is_owned())
            self.assertGreater(lock.freed, 0)    # the watchdog sees progress only at the outer exit

    def test_a_log_error_frees_the_records_lock_before_the_cut(self):
        lock = hub.TeamLock()
        with patch.object(hub, "LOCK", lock), patch.object(hub, "log", side_effect=OSError("disk full")), \
                patch.object(hub, "print_fault"), patch.object(hub, "restart_in_place",
                                                             side_effect=lambda cut: cut and not lock._is_owned()):
            self.assertTrue(hub.switch_cut())
        self.assertGreater(lock.freed, 0)

    def test_the_child_processes_of_the_code_before_are_waited_for_and_no_other(self):
        sleeper = os.posix_spawn("/bin/sleep", ["sleep", "0.3"], dict(os.environ))
        mine = subprocess.Popen(["/bin/sleep", "0.3"])
        with patch.object(hub, "REAP_EVERY", 0.05):
            thread = hub.reap_children({hub.CHILDREN: f"{sleeper},x,"})
            thread.join(10)
        self.assertFalse(thread.is_alive())
        with self.assertRaises(ChildProcessError):
            os.waitpid(sleeper, os.WNOHANG)             # waited for already: no zombie is left
        self.assertEqual(mine.wait(10), 0)              # a child of this code's own keeps its own wait
        self.assertIsNone(hub.reap_children({}))
        if os.path.isdir("/proc/self"):
            child = subprocess.Popen(["/bin/sleep", "5"])
            self.addCleanup(child.wait)
            self.addCleanup(child.kill)
            self.assertIn(child.pid, hub.children_now())
        else:
            self.assertEqual(hub.children_now(), [])    # no /proc: nothing is named


class Serving(OwnerAPI):
    """The hub's Handler while the hub stops, on OwnerAPI's records and team: on the test's server, which takes a
    caller's address from X-Test-Source, and on the hub's own server, which counts a connection from its accept."""

    def setUp(self):
        super().setUp()
        self.addCleanup(hub.STOPPING.clear)
        self.addCleanup(hub.CLOSING.clear)

    def serve(self):
        server = hub.HubServer(("127.0.0.1", 0), hub.Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def test_an_answer_while_the_hub_stops_ends_its_connection(self):
        """A client that keeps its connection (http.client, as Claude Code's and the apps' clients do) reads
        `Connection: close` in the answer, and sends its next request on a new connection."""
        kept = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        self.addCleanup(kept.close)
        for stopping, said in ((False, None), (True, "close")):
            with self.subTest(stopping=stopping):
                if stopping:
                    with self.server.idle:
                        self.assertTrue(self.server.idle.wait_for(lambda: not self.server.busy, 5),
                                        "the first request did not end before the stop")
                    hub.STOPPING.set()
                kept.request("GET", "/health")
                answer = kept.getresponse()
                answer.read()
                self.assertEqual((answer.status, answer.getheader("Connection")), (200, said))

    def test_the_long_waits_answer_at_once_when_the_hub_stops(self):
        base = self.base
        token = get(base + "/ui/wait?db=test-generation&wait=0")[1]["token"]
        for path in (f"/ui/wait?db=test-generation&since={token}&wait=20", "/events/manager?after=0&wait=20",
                     "/events/manager?delivery=1&after=0&wait=20"):          # the helpers' own poll
            with self.subTest(path=path):
                hub.STOPPING.clear()
                got = []
                req = urllib.request.Request(base + path, headers={"X-Fleet-Client": "founderizer-swift/1/test"})
                if path.startswith("/events/"):
                    req.add_header("X-Test-Source", "127.0.0.2")
                threading.Thread(target=lambda: got.append(self.timed(req)), daemon=True).start()
                time.sleep(1)
                self.assertEqual(got, [])                   # it waits
                hub.STOPPING.set()
                with hub.CHANGES:
                    hub.CHANGES.notify_all()                # as stop_serving does
                deadline = time.monotonic() + 5
                while not got and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertEqual(got[:1], [200])

    def timed(self, req):
        with OPENER.open(req, timeout=30) as answer:
            return answer.status

    def test_a_stop_waits_for_a_request_that_is_open_and_for_a_connection_that_has_not_sent_its_request(self):
        base = self.serve()
        port = int(base.rsplit(":", 1)[1])
        hold, entered = threading.Event(), threading.Event()
        real = hub.Handler.ui_health if hasattr(hub.Handler, "ui_health") else None

        def slow(handler, *args, **kw):
            entered.set()
            hold.wait(10)
            return handler.json(200, {"ok": True})
        self.assertTrue(real, "the test needs a route to hold")
        with patch.object(hub.Handler, "ui_health", slow):
            got = []
            threading.Thread(target=lambda: got.append(get(base + "/ui/health")[0]), daemon=True).start()
            self.assertTrue(entered.wait(10))
            self.assertFalse(hub.calls_drained(0.2))        # the request is open
            hold.set()
            self.assertTrue(hub.calls_drained(5))
        quiet = socket.create_connection(("127.0.0.1", port), timeout=5)     # accepted, and no request sent yet
        self.addCleanup(quiet.close)
        time.sleep(0.3)
        self.assertFalse(hub.calls_drained(0.2))
        hub.STOPPING.set()
        quiet.sendall(f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        head = quiet.makefile("rb").read()                  # its answer, then the end of the connection
        self.assertIn(b"200 OK", head.split(b"\r\n", 1)[0])
        self.assertIn(b"Connection: close", head)
        self.assertTrue(hub.calls_drained(5))

    def hold_health(self):
        """GET /ui/health waits for the event that this returns, once its request is in the route."""
        hold, entered = threading.Event(), threading.Event()

        def slow(handler, *args, **kw):
            entered.set()
            hold.wait(10)
            return handler.json(200, {"ok": True})
        p = patch.object(hub.Handler, "ui_health", slow)
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(hold.set)
        return hold, entered

    def test_a_second_request_on_a_kept_connection_counts_too(self):
        """Claude Code sends initialize and then tools/list on one kept connection: the second request counts from
        its first line, as the first one counts from the accept."""
        port = int(self.serve().rsplit(":", 1)[1])
        kept = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        self.addCleanup(kept.close)
        kept.request("GET", "/health")
        kept.getresponse().read()
        self.assertTrue(hub.calls_drained(5))               # it waits for its next request, which is no request
        hold, entered = self.hold_health()
        got = []

        def second():
            kept.request("GET", "/ui/health")
            got.append(kept.getresponse().status)
        client = threading.Thread(target=second, daemon=True)
        client.start()
        self.assertTrue(entered.wait(10))
        self.assertFalse(hub.calls_drained(0.2))
        hold.set()
        self.assertTrue(hub.calls_drained(5))
        client.join(5)                      # the answer went out; its client reads it a moment later
        self.assertEqual(got, [200])

    def test_a_silent_connection_holds_a_stop_for_its_first_second_only_and_the_stop_ends_it(self):
        """A connection that a client opens and leaves silent (a browser's) holds no stop for DRAIN_MOST: after its
        first second the drain goes on without it, and the stop ends it, so that no request begins on it later."""
        port = int(self.serve().rsplit(":", 1)[1])
        quiet = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(quiet.close)
        time.sleep(0.2)
        began = time.monotonic()
        self.assertTrue(hub.calls_drained(5, fresh=0.5))
        self.assertLess(time.monotonic() - began, 2)
        hub.quiet_connections_end(fresh=False)              # a fresh connection is not ended with the idle ones
        quiet.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            quiet.recv(1)
        hub.quiet_connections_end(fresh=True)
        quiet.settimeout(5)
        self.assertEqual(quiet.recv(1), b"")                # the hub ended it
        self.assertTrue(hub.calls_drained(5))

    def test_a_connection_whose_thread_comes_after_the_stop_ended_the_silent_ones_ends_too(self):
        """Under load a connection that the server accepted can reach its Handler only after the stop has ended the
        silent ones (the reviewer's point of 16 November 2026): it ends there, so no request begins on it."""
        port = int(self.serve().rsplit(":", 1)[1])
        ran = []
        with patch.object(hub.Handler, "ui_health", lambda handler, query: ran.append(1)):
            hub.CLOSING.set()
            late = socket.create_connection(("127.0.0.1", port), timeout=5)
            self.addCleanup(late.close)
            late.sendall(f"GET /ui/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())    # at once
            with contextlib.suppress(ConnectionError):
                self.assertEqual(late.recv(1), b"")
            self.assertTrue(hub.calls_drained(5))
        self.assertEqual(ran, [])                           # its request never ran

    def test_a_head_that_still_comes_when_the_drain_ends_runs_no_request(self):
        """The drain of a stop can end (CLOSING) while the heads of requests still come, after DRAIN_MOST or between a
        kept connection's line and its count. No route of theirs runs then, to write an answer that the exec or the
        exit cuts: one whose head comes whole after the drain's end ends with no answer (the step to `busy` reads
        CLOSING), and the stop's last pass ends each one whose head still comes, as the silent ones. Before, that pass
        left the heads, and a head that came whole after it ran its request."""
        port = int(self.serve().rsplit(":", 1)[1])
        ran, heads = [], []
        with patch.object(hub.Handler, "ui_health", lambda handler, query: ran.append(1)):
            for _ in range(2):
                head = socket.create_connection(("127.0.0.1", port), timeout=5)
                self.addCleanup(head.close)
                head.sendall(f"GET /ui/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode())    # no end yet
                heads.append(head)
            ports, deadline = {head.getsockname()[1] for head in heads}, time.monotonic() + 5
            while time.monotonic() < deadline:
                with hub.CALLS:
                    if sum(h.client_address[1] in ports and h.conn_state == "head" for h in hub.CONNECTIONS) == 2:
                        break
                time.sleep(0.01)
            with hub.CALLS:
                hub.CLOSING.set()                           # the drain ended (after_serving)
            heads[0].sendall(b"\r\n")                      # its head came whole after that, before the last pass
            self.assertEqual(heads[0].recv(1), b"")         # the hub ended it, with no answer
            hub.quiet_connections_end(fresh=True)           # the stop's last pass
            self.assertEqual(heads[1].recv(1), b"")         # it ended this one, whose head still came
            self.assertTrue(hub.calls_drained(5))
        self.assertEqual(ran, [])

    def test_a_connection_that_the_stop_ended_begins_no_request_also_with_bytes_that_wait(self):
        """Linux gives the bytes that came before a shutdown to the next read (macOS drops them), so the handler of
        a connection that the stop ended refuses the request itself, before it counts or runs it."""
        handler = hub.Handler.__new__(hub.Handler)
        handler.late, handler.in_call, handler.close_connection = True, False, False
        before = hub.CALLS_OPEN[0]
        self.assertFalse(handler.parse_request())
        self.assertEqual((handler.close_connection, handler.in_call, hub.CALLS_OPEN[0]), (True, False, before))

    def test_a_stop_ends_the_kept_connections_that_wait_for_their_next_request(self):
        """No request can then begin on a connection of the code before, also not while the stop waits for LOCK,
        where it could write and then lose its answer at the exec (the reviewer's point of 16 November 2026)."""
        port = int(self.serve().rsplit(":", 1)[1])
        kept = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(kept.close)
        kept.sendall(f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        reader = kept.makefile("rb")
        length = 0
        self.assertIn(b"200", reader.readline())
        for line in iter(reader.readline, b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        reader.read(length)                                 # the whole answer: the connection waits now
        time.sleep(0.2)
        hub.quiet_connections_end(fresh=False)
        self.assertEqual(reader.read(1), b"")
        self.assertTrue(hub.calls_drained(5))

    def test_a_try_that_serves_on_keeps_the_kept_connections(self):
        """Reader B of T-9324, 1 (Milo's T-9308 F5): each try ended the kept connections that waited for their next
        request before it knew that it would switch; a request that a client sent on one then got no answer. A try
        that serves on leaves them open now, and the next request on one is answered."""
        base = self.serve()
        port = int(base.rsplit(":", 1)[1])
        kept = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(kept.close)
        reader = kept.makefile("rb")

        def health():
            kept.sendall(f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
            first, length = reader.readline(), 0
            for line in iter(reader.readline, b"\r\n"):
                if not line:
                    return first            # the connection ended
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            reader.read(length)
            return first
        self.assertIn(b"200", health())
        self.assertTrue(hub.calls_drained(5))               # the kept connection waits for its next request
        hold, entered = self.hold_health()
        threading.Thread(target=lambda: get(base + "/ui/health"), daemon=True).start()
        self.assertTrue(entered.wait(10))
        self.assertFalse(hub.switch_quiet(0.3))             # a request stays open: the hub serves on
        self.assertFalse(hub.CLOSING.is_set())
        hold.set()
        try:
            again = health()
        except OSError as e:
            again = repr(e).encode()
        self.assertIn(b"200", again)

    def test_a_try_waits_for_a_kept_connection_whose_next_request_comes(self):
        """Reader B of T-9919, 2: the first bytes of a kept connection's next request came (asking), and its line had
        not begun a request yet (CALLS_OPEN 0). A try that switched then set CLOSING, and the request ended with no
        answer. It counts as an open request now: the try serves on, and the request is answered."""
        port = int(self.serve().rsplit(":", 1)[1])
        kept = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(kept.close)
        reader = kept.makefile("rb")

        def answer():
            first, length = reader.readline(), 0
            for line in iter(reader.readline, b"\r\n"):
                if not line:
                    return first
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            reader.read(length)
            return first
        kept.sendall(f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        self.assertIn(b"200", answer())
        kept.sendall(b"GET /hea")                           # its next request's line comes in pieces
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with hub.CALLS:
                if any(h.client_address[1] == kept.getsockname()[1] and h.asking for h in hub.CONNECTIONS):
                    break
            time.sleep(0.01)
        quiet = hub.switch_quiet(0.3)
        if quiet:
            hub.LOCK.release()
        self.assertEqual((quiet, hub.CLOSING.is_set()), (False, False))
        kept.sendall(f"lth HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        try:
            again = answer()
        except OSError as e:
            again = repr(e).encode()
        self.assertIn(b"200", again)

    def test_a_connection_whose_handling_fails_ends_its_counts(self):
        before = (hub.CALLS_OPEN[0], len(hub.CALLS_FRESH), len(hub.CONNECTIONS))
        port = int(self.serve().rsplit(":", 1)[1])
        with patch.object(hub.Handler, "handle_one_request", side_effect=ValueError("the hub's own")), \
                contextlib.redirect_stderr(io.StringIO()):
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
            with contextlib.suppress(ConnectionError):
                self.assertEqual(s.recv(1), b"")
            s.close()
            deadline = time.monotonic() + 5
            while (hub.CALLS_OPEN[0], len(hub.CALLS_FRESH), len(hub.CONNECTIONS)) != before and \
                    time.monotonic() < deadline:
                time.sleep(0.05)
            time.sleep(0.3)             # the server prints the error after the count ended, still into this capture
        self.assertEqual((hub.CALLS_OPEN[0], len(hub.CALLS_FRESH), len(hub.CONNECTIONS)), before)

    def test_a_setup_that_does_not_call_the_hubs_own_still_ends_its_counts(self):
        """A test's stand-in setup that calls only the base one (test_answer_write): the request is answered, and the
        count of the accept ends, on the hub's own server and on another."""
        base = socketserver.StreamRequestHandler.setup
        for url in (self.serve(), f"http://127.0.0.1:{self.server.server_port}"):
            with self.subTest(url=url), patch.object(hub.Handler, "setup", lambda handler: base(handler)):
                before = (hub.CALLS_OPEN[0], len(hub.CALLS_FRESH))
                with urllib.request.urlopen(url + "/health", timeout=10) as answer:
                    self.assertEqual(answer.status, 200)
                deadline = time.monotonic() + 5
                while (hub.CALLS_OPEN[0], len(hub.CALLS_FRESH)) != before and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertEqual((hub.CALLS_OPEN[0], len(hub.CALLS_FRESH)), before)


if __name__ == "__main__":
    unittest.main()
