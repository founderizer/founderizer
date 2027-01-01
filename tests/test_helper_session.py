"""The helper's loop around its windows: the tmux session it does not own, and a message that no task owns.

Real tmux on a socket of this test, a stand-in command (`sleep`) in every window, and no hub, no runtime and no AI
call. The helper's conf is this file's own, so no agent of the live team.json is read.
"""
import ast
import contextlib
import glob
import json
import os
import pathlib
import pwd
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
import uuid
from unittest.mock import patch

import fleet
import runner_io
from leftovers import ROOT, TEST_DIR, scratch_home, tmux_socket

SOCKET = tmux_socket("fleet-session-test")
WORKER = {"role": "worker", "runtime": "claude", "machine": "mac-studio", "can": ["shell"],
          "start": "claude --permission-mode bypassPermissions --tools default {settings} {prompt}"}


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def end_server():
    """End the tmux server of this file and wait until it has ended. kill-server returns before that, and a new-session
    that meets the old server on this socket gets "server exited unexpectedly" (192 of 200 tries, tmux 3.4)."""
    ask = lambda *args: subprocess.run(["tmux", "-S", SOCKET, *args], capture_output=True, text=True).stdout.strip()
    pid, deadline = ask("display-message", "-p", "#{pid}"), time.monotonic() + 10
    ask("kill-server")
    while pid.isdigit() and not fleet.process_gone(int(pid)) and time.monotonic() < deadline:
        time.sleep(0.02)


@unittest.skipUnless(shutil.which("tmux"), "tmux is not installed")
class HelperSession(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fleet-helper-session-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.addCleanup(end_server)
        real = fleet.tmux
        for p in (patch.object(fleet, "tmux", lambda *args, **kw: real("-S", SOCKET, *args, **kw)),
                  # the tmux server starts the login shell of the person who runs the test in its first window: with
                  # a HOME of this test, that shell reads none of their start files and writes its history here
                  patch.dict(os.environ, {"HOME": self.tmp}),
                  patch.object(fleet, "HOME", os.path.join(self.tmp, ".fleet")),
                  patch.object(fleet, "SESSIONS", os.path.join(self.tmp, ".fleet", "sessions")),
                  patch.object(fleet, "HUB", "http://127.0.0.1:9"),          # never a real hub
                  patch.object(fleet, "http", return_value=(200, {}))):
            p.start()
            self.addCleanup(p.stop)
        self.helper = fleet.Helper("studio", WORKER)
        self.said = []
        self.helper.say = self.said.append
        self.helper.sync_checkout = lambda *_: None        # no pull of the checkout in a test

    def task(self, name):
        """Start one task window with a stand-in command, as the helper's task event does."""
        self.helper.start(name, "sleep 120", 1, "g1", str(uuid.uuid4()), needs="none")

    def test_a_tmux_server_that_goes_under_the_helper_leaves_it_able_to_start_again(self):
        """The helper made its session at its own start and does not own the tmux server. When that server is
        restarted or killed — `tmux kill-server`, a logout, a crash, the last window killed by hand — every window
        goes with it and `new-window` answers "no server running", so no session of any kind can start. Nothing
        watched for it: the helper went on polling the hub and reporting its machine as healthy while every task
        event failed at its start, so the machine took no work until somebody restarted its service by hand.
        """
        self.assertTrue(self.helper.keep_session())              # its own start: there was no session yet
        self.task("T-1")
        self.assertEqual(self.helper.look(), ["T-1"])

        fleet.tmux("kill-server")                                # the tmux server goes under the helper
        self.assertEqual(self.helper.look(), [])
        with self.assertRaises(subprocess.CalledProcessError):   # a start of its own finds nothing to start in
            self.task("T-2")

        self.assertTrue(self.helper.keep_session())              # the next round of the loop
        self.assertIn(f"the tmux session fleet-studio was gone", self.said[-1])
        self.task("T-2")
        self.assertEqual(self.helper.look(), ["T-2"])
        # The session is new, so the window of T-1 is gone with it: the loop tells the hub which windows are alive,
        # and the hub makes a new attempt of that task instead of waiting for a session that ended.
        self.assertEqual(fleet.windows(self.helper.session), ["home", "T-2"])

    def test_a_window_starts_in_the_checkout_when_the_tmux_server_s_own_folder_is_gone(self):
        """tmux 3.8 starts a new window in the server's own folder whenever that folder was deleted, whatever `-c`
        says. On the owner's Mac Studio (25 October 2026) the server had started in the checkout of the agent's
        earlier name, the rename took that folder away, and Claude Code stopped at once in every window after it, so
        the agent's first owner chat never began. The window's command goes into the checkout itself."""
        old, kit = os.path.join(self.tmp, "old-checkout"), os.path.join(self.tmp, "checkout")
        os.makedirs(old)
        os.makedirs(kit)
        out = os.path.join(self.tmp, "where.txt")
        subprocess.run(["tmux", "-S", SOCKET, "new-session", "-d", "-s", "fleet-studio", "-n", "home"], cwd=old,
                       check=True, capture_output=True)
        os.rmdir(old)                                       # the rename takes the server's own folder away
        with patch.object(fleet, "KIT", kit):
            fleet.start_window("fleet-studio", "owner-chat", f"/bin/pwd > {shlex.quote(out)}")
        for _ in range(50):
            if os.path.exists(out) and pathlib.Path(out).read_text().strip():
                break
            time.sleep(0.1)
        self.assertIn(pathlib.Path(out).read_text().strip(), {kit, os.path.realpath(kit)})

    def test_a_session_that_is_there_is_left_alone_and_says_nothing(self):
        """One round per poll, so the round must cost one tmux reading and no line in the log when nothing is
        wrong: a helper that said something every two seconds would bury the line that matters."""
        self.assertTrue(self.helper.keep_session())
        self.task("T-1")
        self.said.clear()
        for _ in range(3):
            self.assertFalse(self.helper.keep_session())
        self.assertEqual((self.said, self.helper.look()), ([], ["T-1"]))

    def server(self):
        """The pid of the tmux server that answers on the socket of this test."""
        return int(fleet.tmux("display-message", "-p", "-t", "=fleet-studio:", "#{pid}", check=True).stdout)

    def quick(self, answer=1):
        """fleet.tmux with a time-out of `answer` seconds in place of 15."""
        slow = fleet.tmux
        p = patch.object(fleet, "tmux", lambda *args, **kw: slow(*args, **dict(kw, timeout=answer)))
        p.start()
        self.addCleanup(p.stop)

    def test_a_tmux_server_that_does_not_answer_in_time_is_not_taken_for_gone(self):
        """On 21 December 2026 a server of the owner's fleet was short of memory and tmux did not answer in its time.
        The helper read that as "gone" and wrote five times in 25 minutes that it had made its session again. It had
        made nothing: the new session had no answer either, which `tmux` gives as code 124 and never raises. A person
        who read the log looked for five servers."""
        self.assertTrue(self.helper.keep_session())
        self.task("T-1")
        self.said.clear()
        pid = self.server()
        self.quick()
        os.kill(pid, signal.SIGSTOP)
        self.addCleanup(lambda: fleet.process_gone(pid) or os.kill(pid, signal.SIGCONT))    # else no kill-server
        for _ in range(2):
            self.assertFalse(self.helper.keep_session())
        self.assertEqual(self.said, ["tmux does not say whether the session fleet-studio is there; the helper asks "
                                     "again"])          # once, and not at each round
        os.kill(pid, signal.SIGCONT)
        self.assertFalse(self.helper.keep_session())
        self.assertEqual((self.server(), fleet.windows("fleet-studio"), len(self.said)), (pid, ["home", "T-1"], 1))

    def test_a_new_session_that_tmux_did_not_make_in_time_is_not_said_to_be_there(self):
        answers = {"has-session": subprocess.CompletedProcess([], 1, "", "can't find session: fleet-studio"),
                   "new-session": subprocess.CompletedProcess([], 124, "", "timed out")}
        silent = subprocess.CompletedProcess([], 124, "", "timed out")
        with patch.object(fleet, "tmux", lambda verb, *_, **__: answers.get(verb, silent)):
            self.assertFalse(self.helper.keep_session())
        self.assertEqual(len(self.said), 1)
        self.assertNotIn("made it again", self.said[0])

    def test_a_server_that_ends_while_it_is_asked_is_asked_until_it_has_ended(self):
        """A sign-in closes the session of the one before and makes its own at once (its last session takes the server
        with it), so the check can meet a server that ends, also when it takes no connection any more and its process
        is still there: that is a session to make, and no time-out."""
        ends, none = [(1, "server exited unexpectedly")], [(1, "no server running on /tmp/x")]
        for before, told in ((ends * 2, 0), (ends + [(124, getattr(fleet, "HIDDEN", ""))], 1)):
            answers, verbs = before + none, []

            def tmux(*args, **_):
                verbs.append(args[0])
                return subprocess.CompletedProcess(["tmux", *args], answers[0][0], "", answers.pop(0)[1]) \
                    if args[0] == "has-session" else subprocess.CompletedProcess([], 0, "", "")
            with self.subTest(before), patch.object(fleet, "tmux", tmux), patch.object(fleet.os, "kill") as kill, \
                    patch.object(fleet, "server_runs", return_value=4242, create=True), \
                    patch.object(fleet, "score_server"):
                self.assertTrue(fleet.ensure_session("fleet-studio"))
                self.assertEqual((verbs, [c.args for c in kill.call_args_list]),
                                 (["has-session"] * 3 + ["new-session"], [(4242, signal.SIGUSR1)] * told))

    def test_a_server_whose_socket_file_is_gone_is_told_to_make_it_again(self):
        """tmux takes a socket file that is not there for a server that is not there, and starts a second server. The
        first one runs on with every window, and nothing of the helper reaches it: no line, no list, no close. Its
        tasks start once more in the second. A clean-up of /tmp is enough."""
        self.assertTrue(self.helper.keep_session())
        self.task("T-1")
        self.said.clear()
        pid = self.server()
        self.addCleanup(lambda: fleet.process_gone(pid) or os.kill(pid, signal.SIGKILL))
        os.unlink(SOCKET)
        self.assertFalse(self.helper.keep_session())
        self.assertEqual((self.server(), self.helper.look()), (pid, ["T-1"]))
        self.assertEqual(self.said, [])

    def hide(self):
        """The tmux server of this test stops, as one that is busy, and its socket file goes. Returns its pid."""
        pid = self.server()
        self.addCleanup(lambda: fleet.process_gone(pid) or os.kill(pid, signal.SIGKILL))
        os.kill(pid, signal.SIGSTOP)
        os.unlink(SOCKET)
        p = patch.object(fleet, "SOCKET_WAIT", 0.3, create=True)
        p.start()
        self.addCleanup(p.stop)
        return pid

    def test_a_server_with_no_socket_that_does_not_answer_gets_no_second_one_beside_it(self):
        self.assertTrue(self.helper.keep_session())
        self.task("T-1")
        self.said.clear()
        pid, real, asked = self.hide(), fleet.tmux, []
        with patch.object(fleet, "tmux", lambda *args, **kw: asked.append(args[0]) or real(*args, **kw)):
            self.assertFalse(self.helper.keep_session())
            first, asked[:] = len(asked), []
            self.assertFalse(self.helper.keep_session())
        self.assertFalse(os.path.exists(SOCKET))                # no second server
        self.assertGreater(first, 1)
        self.assertEqual((asked, len(self.said)), (["has-session"], 1))     # only the first round waits for it
        os.kill(pid, signal.SIGCONT)                            # it takes the word that it was given meanwhile
        for _ in range(50):
            if os.path.exists(SOCKET):
                break
            time.sleep(0.1)
        self.assertFalse(self.helper.keep_session())
        self.assertEqual((self.server(), self.helper.look()), (pid, ["T-1"]))

    def test_no_round_takes_the_windows_of_a_server_with_no_socket_for_ended(self):
        """The whole round of the loop. "No server" read as an empty list there: the clean-up removed the GitHub tokens
        of a task that still ran, and the hub heard that every window had ended."""
        self.helper.enroll = lambda: None                       # it has its key
        self.helper.sweep_programs = self.helper.sweep_desktop = lambda: None       # this machine's own
        fleet.http.return_value = (200, {"events": []})

        def alive():
            """One round with its slow sweeps, and what its poll said of the windows."""
            self.helper._last_rhythm_at = None
            self.helper.loop_wake.set()
            fleet.http.reset_mock()
            self.helper.loop_round(0)
            polls = [c.args[1] for c in fleet.http.call_args_list if c.args[1].startswith("/events/")]
            self.assertEqual(len(polls), 1)
            return re.search(r"alive(_unknown)?=[^&]*", polls[0])[0]
        self.assertTrue(self.helper.keep_session())
        tokens = fleet.tokens_file("studio", "T-1", {"tokens": {}, "first": "", "repos": {}, "until": {}, "ends": None,
                                                     "asks": None, "waits": []})
        named = os.path.join(fleet.SESSIONS, "studio.0a1b2c.json")          # a file that its start command names
        pathlib.Path(named).write_text("{}")
        os.utime(named, (time.time() - 3600,) * 2)
        self.helper.start("T-1", f"sleep 120 # {named}", 1, "g1", str(uuid.uuid4()), needs="none")
        there = lambda: [os.path.exists(path) for path in (tokens, named)]
        self.assertEqual((alive(), there()), ("alive=T-1", [True, True]))
        pid = self.hide()
        for _ in range(2):
            self.assertEqual((alive(), there()), ("alive_unknown=1", [True, True]))
        os.kill(pid, signal.SIGCONT)
        for _ in range(50):
            if os.path.exists(SOCKET):
                break
            time.sleep(0.1)
        self.assertEqual((alive(), there()), ("alive=T-1", [True, True]))
        fleet.tmux("kill-server")                               # and the files go when the windows really ended
        self.assertEqual((alive(), there()), ("alive=", [False, False]))

    def test_the_server_that_is_told_is_the_one_that_answered_and_no_other_program(self):
        with patch.dict(fleet.SERVER, pid=None):                # as a new helper that finds its session there
            fleet.tmux("new-session", "-d", "-s", "fleet-studio", "-n", "home", "sleep 120", check=True)
            self.assertFalse(self.helper.keep_session())
            learned = fleet.SERVER["pid"]
        fleet.SERVER["pid"] = pid = self.server()
        self.assertEqual(learned, pid)
        other = subprocess.Popen(["sleep", "60"])
        self.addCleanup(other.wait)
        self.addCleanup(other.kill)
        ended = subprocess.Popen(["true"])
        ended.wait()
        for proc in (fleet.PROC, os.path.join(self.tmp, "no-proc")):        # the second: ps, as on a Mac
            with self.subTest(proc), patch.object(fleet, "PROC", proc):
                self.assertEqual(fleet.server_runs(), pid)
                for others in (other.pid, ended.pid, None):
                    with patch.dict(fleet.SERVER, pid=others):
                        self.assertIs(fleet.server_runs(), False)
        os.unlink(SOCKET)
        self.addCleanup(lambda: fleet.process_gone(pid) or os.kill(pid, signal.SIGKILL))
        with patch.object(fleet, "server_runs", return_value=None), patch.object(fleet.os, "kill") as kill, \
                patch.object(fleet, "SOCKET_WAIT", 0.3):                    # the machine does not say: no signal,
            self.assertIsNone(fleet.ensure_session("fleet-studio"))         # and no second server
        self.assertEqual((kill.call_count, os.path.exists(SOCKET)), (0, False))

    def test_a_helper_with_a_socket_folder_of_its_own_gets_a_server_of_its_own(self):
        """Two helpers of one user with different TMUX_TMPDIR, as in the live rig (mixed_fleet.py): the server of the
        first one is not the lost server of the second."""
        def made(folder):
            env = {k: v for k, v in os.environ.items() if k != "TMUX"}
            env["TMUX_TMPDIR"] = os.path.join(self.tmp, folder)
            os.makedirs(env["TMUX_TMPDIR"], exist_ok=True)
            self.addCleanup(subprocess.run, ["tmux", "kill-server"], env=env, capture_output=True)
            r = subprocess.run([sys.executable, "-B", "-c", "import fleet; print(fleet.ensure_session('fleet-studio'), "
                                "fleet.tmux('display-message', '-p', '#{pid}').stdout.strip())"], cwd=TEST_DIR, env=env,
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            return r.stdout.splitlines()[-1].split()
        one, two, again = made("a"), made("b"), made("a")
        self.assertEqual((one[0], two[0], again), ("True", "True", ["False", one[1]]))
        self.assertNotEqual(one[1], two[1])

    def test_a_session_that_is_gone_never_reaches_another_whose_name_starts_with_its_own(self):
        """The agents of a Mac share one tmux server, and tmux takes a session that is not there as the start of
        another: with fleet-studio gone, "fleet-studio" found "fleet-studio-lead" (tmux 3.4 and 3.6a). Studio's helper
        then ended that agent's session when it moved away, read that agent's windows as its own, typed into one of
        them, and took its own session for there, so its next task started in the other agent's session. A line goes to
        a window's runner by the agent's own folder (architecture item R18), so it never reaches the other agent's."""
        fleet.tmux("new-session", "-d", "-s", "fleet-studio-lead", "-n", "home", "sleep 120", check=True)
        fleet.tmux("new-window", "-d", "-t", "=fleet-studio-lead:", "-n", "T-1", "sleep 120", check=True)
        lead = fleet.runner_folder("studio-lead", "T-1")
        runner_io.reset(lead)                   # that agent's runner of its window
        real_run = subprocess.run
        with patch.object(fleet.sys, "platform", "linux"), \
                patch.object(fleet.subprocess, "run", lambda argv, **kw: real_run(argv, **kw) if argv[0] == "tmux"
                             else None):         # this machine's own services are not this test's to stop
            self.helper.moved_away()
        self.assertEqual(fleet.windows("fleet-studio-lead"), ["home", "T-1"])
        self.assertEqual(self.helper.look(), [])
        self.assertEqual(fleet.send_line("studio", "T-1", "not for this agent"), "gone")
        self.assertEqual(runner_io.waiting(lead), [])
        self.assertTrue(self.helper.keep_session())
        self.task("T-2")
        self.assertEqual((fleet.windows("fleet-studio"), fleet.windows("fleet-studio-lead")),
                         (["home", "T-2"], ["home", "T-1"]))

    def test_two_windows_of_one_name_are_closed_for_one_new_window(self):
        """tmux refuses an exact name that two windows have, so nothing could be typed into either. An agent had two
        owner chat windows for eight hours (12 November 2026): its helper wrote "inbox signal gone" at each poll, and
        the owner's message waited until a person closed one by hand. The loop closes them by their tmux ids, both:
        the second start revoked the first window's credential, and its options went to the first by name. The one
        window that starts again takes the next line into its runner's inbox (architecture item R18)."""
        self.assertTrue(self.helper.keep_session())
        self.helper.start("owner-chat", "sleep 120", 1, "g1")
        self.task("T-3")
        # the second window, as a start on a window list that tmux did not give made it
        self.helper.start("owner-chat", "sleep 120", 1, "g2")
        self.assertEqual(self.helper.look(), ["owner-chat", "T-3", "owner-chat"])
        both = self.helper.windows_named()["owner-chat"]
        self.assertEqual([attempt for _, attempt in both], ["g2:1", ""])    # the second start's option: on the first
        self.said.clear()
        self.assertEqual(self.helper.one_window_each(), ["owner-chat"])
        self.assertEqual(self.helper.look(), ["T-3"])                       # the name is free; the task goes on
        self.assertEqual(self.said, [f"owner-chat: 2 windows had this name, and no command reaches either of them by it; "
                                     f"the helper closed {both[0][0]}, {both[1][0]}, and one window of it starts again"])
        self.helper.start("owner-chat", "sleep 120", 1, "g1")               # the next poll's start
        self.assertEqual(fleet.send_line("studio", "owner-chat", "a line"), "typed")
        self.assertEqual(len(runner_io.waiting(fleet.runner_folder("studio", "owner-chat"))), 1)
        self.said.clear()
        self.assertEqual((self.helper.one_window_each(), self.said), ([], []))      # one each: no word, nothing closes

    def test_two_shells_of_one_name_that_a_person_opened_stay(self):
        """A person who attaches to the session can open two shells, and tmux names both after the shell. The rule is
        for the names that the helper starts."""
        self.assertTrue(self.helper.keep_session())
        for _ in range(2):
            fleet.tmux("new-window", "-d", "-t", "=fleet-studio:", "-n", "zsh", "sleep 120", check=True)
        self.assertEqual((self.helper.one_window_each(), self.helper.look(), self.said[1:]), ([], ["zsh", "zsh"], []))

    def ended_task_window(self, name, pid_file):
        """A task window whose command leaves a process in the pane's process group that has no parent link to the
        pane (a subshell started it and ended), that a window's close does not end (it ignores SIGHUP), and whose
        environment does not name the task: as a macOS process whose environment ps does not show."""
        self.helper.start(name, f"sh -c \"trap '' HUP; (sleep 300 & echo \\$! > {shlex.quote(pid_file)}); exec sleep 300\"",
                          1, "g1", str(uuid.uuid4()), needs="none")
        for _ in range(50):
            child = ""
            with contextlib.suppress(OSError), open(pid_file) as f:
                child = f.read().strip()
            if child.isdigit():
                child = int(child)
                self.addCleanup(subprocess.run, ["kill", "-9", str(child)], capture_output=True)
                return child
            time.sleep(0.1)
        self.fail("the window's child did not start")

    def test_the_window_of_a_task_that_is_not_open_closes_with_what_it_left_running(self):
        """The hub's stop of a finished task is sent once, so a window that it did not reach stayed for good, and so
        did what it ran (a task's window on the Mac Studio, 2 December 2026, idle with Chrome for days). At each round
        a task window whose task the hub does not list as open closes, at the second round that reads it so, and its
        pane's process group ends with it. Open tasks, the owner chat, the manager and a conversation stay."""
        self.assertTrue(self.helper.keep_session())
        self.task("T-1")
        for name in ("owner-chat", "manager", "C-5"):
            self.helper.start(name, "sleep 120", 1, "g1")
        child = self.ended_task_window("T-2", os.path.join(self.tmp, "child.pid"))
        self.helper.open_tasks = ["T-1"]
        for platform in ("darwin", "linux"):
            with self.subTest(platform=platform), patch.object(fleet.sys, "platform", platform):
                if platform == "linux":     # the same again, on Linux
                    child = self.ended_task_window("T-2", os.path.join(self.tmp, "child-linux.pid"))
                self.said.clear()
                self.assertEqual((self.helper.close_ended(), self.said), ([], []))     # the first round only reads it
                self.assertEqual(self.helper.close_ended(), ["T-2"])
                self.assertEqual(self.helper.look(), ["T-1", "owner-chat", "manager", "C-5"])
                self.assertEqual(len(self.said), 1)
                self.assertTrue(self.said[0].startswith("T-2: its task is not open, so its window closed"), self.said)
                for _ in range(30):
                    if fleet.process_gone(child):
                        break
                    time.sleep(0.1)
                self.assertTrue(fleet.process_gone(child), "the ended task's child still runs")
                self.assertEqual(self.helper.close_ended(), [])

    def test_no_window_closes_on_a_list_that_is_not_known_or_that_names_its_task(self):
        """The other side: nothing closes before the first poll (False), on a hub that names no open tasks (None),
        on a tmux that gives no list, while the task is open, while work runs on the window's worker, or while a
        delivered task's turn still runs; and a window
        that a later round reads as a new window of the name counts from its own first round."""
        self.assertTrue(self.helper.keep_session())
        self.ended_task_window("T-2", os.path.join(self.tmp, "child.pid"))
        for listed in (False, None, ["T-2"]):
            self.helper.open_tasks = listed
            self.assertEqual([self.helper.close_ended() for _ in range(3)], [[], [], []])
        self.helper.open_tasks = []
        refused = lambda *args, **kw: subprocess.CompletedProcess(args, 1, "", "no server running")
        with patch.object(fleet, "tmux", refused):
            self.assertEqual([self.helper.close_ended() for _ in range(3)], [[], [], []])
        with patch.object(fleet.Helper, "window_busy", lambda self, name: name == "T-2"):
            self.assertEqual([self.helper.close_ended() for _ in range(3)], [[], [], []])
        with patch.object(fleet.Helper, "closing", lambda self, task: task == "T-2"):   # its turn after the delivery
            self.assertEqual([self.helper.close_ended() for _ in range(3)], [[], [], []])
        self.helper.ended_seen = {}
        self.assertEqual(self.helper.close_ended(), [])         # its first round again
        fleet.tmux("kill-window", "-t", "=fleet-studio:=T-2", check=True)      # a new window of the name
        self.helper.start("T-2", "sleep 120", 2, "g1", str(uuid.uuid4()), needs="none")
        self.assertEqual(self.helper.close_ended(), [])
        self.assertEqual(self.helper.close_ended(), ["T-2"])
        self.assertEqual(self.helper.look(), [])

    def test_a_window_whose_program_ended_gives_no_number(self):
        """Another program can have its number by then, so nothing may be ended by it. tmux still tells it for a window
        that a user's own setting keeps (remain-on-exit). And for a window that has just gone, its display-message
        names the program of the session's current window: here another task's."""
        self.assertTrue(self.helper.keep_session())
        window, other = "=fleet-studio:=T-1", "=fleet-studio:=T-9"
        for name in ("T-1", "T-9"):
            self.task(name)
        fleet.tmux("select-window", "-t", other, check=True)
        fleet.tmux("set-option", "-w", "-t", window, "remain-on-exit", "on", check=True)
        pid, start = self.helper.pane(window)
        self.assertIn("sleep 120", start)
        self.assertNotEqual(pid, self.helper.pane(other)[0])
        for side in (("-b",), ()):              # by a person: one before it and one after it
            fleet.tmux("split-window", "-d", *side, "-t", window, "sleep 120", check=True)
        with self.subTest("two more panes"):
            self.assertEqual(self.helper.pane(window), (pid, start))
        fleet.tmux("kill-pane", "-a", "-t", window, check=True)
        os.killpg(os.getpgid(pid), signal.SIGKILL)
        until = time.monotonic() + 10
        while fleet.tmux("list-panes", "-t", window, "-F", "#{pane_dead}").stdout.strip() != "1" and \
                time.monotonic() < until:
            time.sleep(0.02)
        with self.subTest("its window stays"):
            self.assertEqual(self.helper.pane(window)[0], -1)
        fleet.tmux("kill-window", "-t", window, check=True)
        with self.subTest("its window has gone"):
            self.assertEqual(self.helper.pane(window), (None, ""))

    def test_a_tmux_that_cannot_be_reached_is_said_once_and_the_round_goes_on(self):
        """tmux itself refusing is not the same as a session that is gone. The round must not raise: the helper's
        loop would end and its process would be restarted over and over by its own service."""
        def refused(*args, check=False, **kw):
            if check:       # as fleet.tmux does it: subprocess.run(..., check=True) on a refusal
                raise subprocess.CalledProcessError(1, args, "", "no server running")
            return subprocess.CompletedProcess(args, 1, "", "no server running")
        with patch.object(fleet, "tmux", refused):
            self.assertFalse(self.helper.keep_session())
        self.assertIn("could not be made again", self.said[-1])



class TaskLessMessage(unittest.TestCase):
    """A `say` event that the hub could file under no task. Stand-in tmux and hub; nothing starts."""

    def setUp(self):
        self.typed, self.said = [], []
        for p in (patch.object(fleet, "tmux", lambda *a, **kw: subprocess.CompletedProcess(a, 0, "", "")),
                  patch.object(fleet, "http", return_value=(200, {})),
                  patch.object(fleet, "send_line", lambda agent, window, text:
                               self.typed.append((window, text)) or "typed")):
            p.start()
            self.addCleanup(p.stop)

    def helper(self, role, open_windows):
        h = fleet.Helper("x", dict(WORKER, role=role))
        h.say = self.said.append
        h.look = lambda: list(open_windows)
        return h

    def event(self):
        return {"id": 4, "kind": "say", "task": None, "extra": {}}

    def test_a_message_with_no_task_reaches_the_open_task_sessions(self):
        """The hub files a result told to a requester, a duty given to its holder, a decided permission or a
        question that has waited under no task when it cannot name one. `read_messages` gives the agent every
        unread message whichever task the call names, so the nudge belongs in whatever task session is open.
        This signalled a window named None, which raised TypeError at every poll for as long as the message stayed
        unread: a lead was never told that its subtask had ended, and its helper's log filled with the same line.
        """
        for role in ("worker", "lead"):
            self.typed.clear()
            self.helper(role, ["T-7", "T-9"]).handle_events([self.event()])   # a poll's signals come at its end
            self.assertEqual([w for w, _ in self.typed], ["T-7", "T-9"])
            self.assertTrue(all('read_messages(task_id="T-' in text for _, text in self.typed))

    def test_a_person_s_window_and_the_owner_chat_get_nothing_of_the_fleet(self):
        """A `C-<id>` window is one person's, locked (CHAT-APPS.md 7.2), and the owner chat is the owner's."""
        self.helper("worker", ["C-12", "owner-chat"]).handle_events([self.event()])
        self.assertEqual(self.typed, [])

    def test_with_no_session_open_nothing_is_typed_and_nothing_is_lost(self):
        """The hub keeps the message until a session reads it, so the quiet round is the right answer."""
        self.helper("worker", []).handle_events([self.event()])
        self.assertEqual((self.typed, self.said), ([], []))

    def test_the_manager_is_still_signalled_in_its_standing_session(self):
        folder = fleet.runner_folder("x", "manager")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        runner_io.State(folder, "claude").set(state="idle")         # its runner: between two turns
        self.helper("manager", []).handle_events([self.event()])
        self.assertEqual([w for w, _ in self.typed], ["manager"])

    def test_the_managers_helper_routes_only_the_answer_window(self):
        """U12 (B5's way up): the manager's helper has its standing session and the window of one answer task. Only a
        message with the hub's window key goes to that window; a message about a worker's task, whose `task` is a T-<id>
        too, still reaches the standing session. And the turn end of the answer window (here a locked Codex session,
        whose one record is the runner's own file) reaches the hub's /helper/events. The bugs: the standing session
        loses its results, or a question waits for ever at an answer session that ended its turn with no answer."""
        session, home = str(uuid.uuid4()), tempfile.mkdtemp(prefix="fleet-answer-window-")
        self.addCleanup(shutil.rmtree, home, ignore_errors=True)
        for window in ("manager", "T-41"):
            folder = fleet.runner_folder("x", window)
            self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
            runner_io.State(folder, "claude").set(state="idle")
        helper = self.helper("manager", ["manager", "T-41"])
        helper.handle_events([{"id": 4, "kind": "say", "task": "T-41", "window": "T-41", "extra": {}}])
        self.assertEqual(self.typed, [("T-41", 'New fleet messages. Call read_messages(task_id="T-41") now.')])
        self.typed.clear()
        helper.handle_events([{"id": 5, "kind": "say", "task": "T-7", "extra": {}}])
        self.assertEqual([w for w, _ in self.typed], ["manager"])

        def windows(*args, **kw):
            said = {"list-windows": f"manager\t{uuid.uuid4()}\n"}.get(args[0], "")
            if "@fleet_attempt" in args[-1]:
                said = f"manager\t\t{uuid.uuid4()}\t\t\nT-41\tg1:1\t{session}\tnone\tlocked\n"
            return subprocess.CompletedProcess(args, 0, said, "")
        os.mkdir(os.path.join(home, ".fleet"))
        with open(os.path.join(home, ".fleet", f"screen-{session}.jsonl"), "w", encoding="utf-8") as f:
            f.write(json.dumps({"timestamp": 1.0, "method": "turn/completed",
                                "params": {"turn": {"id": "u1", "status": "completed"}}}) + "\n")
        helper.tailer.home = home
        helper.remember_mask(session, {}, window="T-41")        # as the start of that window did
        with patch.object(fleet, "tmux", windows), patch.object(fleet, "http", return_value=(200, {})) as http:
            helper.tailer.scan()
        posts = [c.args[2] for c in http.call_args_list if c.args[:2] == ("POST", "/helper/events/x")]
        self.assertEqual({p["task"] for p in posts}, {"T-41"})
        self.assertIn("result", [e["type"] for p in posts for e in p["events"]])


class OwnFolder(unittest.TestCase):
    """No test reads or writes the home folder of the person who runs it (leftovers.scratch_home)."""

    # The calls that build a window's command, which write the files of its start into fleet.SESSIONS: since 16
    # November 2026 every text of a start that grows with the fleet is such a file (test_window_size), so a builder
    # writes them for a start with no credential and no stable text too. That day the runner tests, which named no
    # helper, left ten files of their own in the owner's ~/.fleet/sessions. A file whose classes build commands only
    # through another file's class (test_shell_box.Helper.build) is not found here: test_hidden and test_web_hosts
    # call scratch_home all the same.
    BUILDS = re.compile(r"\bfleet\.(?:session_command|chat_command|conversation_command|conversation_work_command|"
                        r"closed_task_command|manager_start|file_prompt|system_file|session_file|mcp_config_file|"
                        r"env_prefix|token_prefix)\(")
    # test_helper_control.py sets HOME, and fleet.HOME with it, before it imports fleet, for its real hub and its real
    # helper; test_web_hosts_live.py runs only with FLEET_LIVE_LOCKDOWN=1, and its live run is the installed Claude
    # Code of this machine, with this machine's own ~/.claude and its store of versions.
    OWN_HOME = ("test_helper_control.py", "test_web_hosts_live.py")

    @staticmethod
    def calls_scratch_home(text):
        """True when the file's own setUpModule, at its top level, calls scratch_home first. The words of that call in
        a string are none: on 16 November 2026 they went into the text of a stand-in program by mistake, the scan of
        the text found them there, and the file's tests wrote into the owner's ~/.fleet again."""
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return False
        return any(isinstance(node, ast.FunctionDef) and node.name == "setUpModule" and node.body and
                   isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Call) and
                   isinstance(node.body[0].value.func, ast.Name) and node.body[0].value.func.id == "scratch_home"
                   for node in tree.body)

    @classmethod
    def without_a_folder(cls, text):
        """True for the text of a test file that names fleet.Helper or builds a window's command (BUILDS) and whose
        own setUpModule does not call scratch_home first."""
        return bool(re.search(r"\bfleet\.Helper\b", text) or cls.BUILDS.search(text)) and \
            not cls.calls_scratch_home(text)

    def test_each_test_file_that_names_the_helper_gets_a_home_folder_of_this_run(self):
        """One rule for every file, so that no class depends on which code its tests reach: a test file that names
        fleet.Helper, or that builds a window's command (BUILDS), calls scratch_home in its setUpModule. A patch of the
        folder in one class is not enough: the class of 13 November was in a file whose other classes had one. And a
        call of the constructor is not the only way to a helper: the two tests of the machine sign-in that wrote into
        ~/.claude.json made theirs with fleet.Helper.__new__. The files of OWN_HOME use a home folder of their own
        choice."""
        build = "class A(unittest.TestCase):\n    def test(self):\n        fleet.Helper('dev-lead', {})\n"
        bare = "class C(unittest.TestCase):\n    def test(self):\n        h = fleet.Helper.__new__(fleet.Helper)\n"
        method = "class D(unittest.TestCase):\n    def test(self):\n        fleet.Helper.handle(helper, job)\n"
        patched = "class B(unittest.TestCase):\n    def setUp(self):\n        patch.object(fleet, \"HOME\", 'x').start()\n"
        command = "class E(unittest.TestCase):\n    def test(self):\n        fleet.session_command('dev-lead', {}, 'x')\n"
        for text in (build, bare, method, "x = object.__new__(fleet.Helper)\n", command,
                     "words = fleet.chat_command('dev-lead', conf, 'g')\n"):
            self.assertTrue(self.without_a_folder(text), text)
            self.assertTrue(self.without_a_folder(patched + text), text)   # one class with its own folder, one without
            self.assertFalse(self.without_a_folder("def setUpModule():\n    scratch_home()      # why\n\n\n" + text))
        self.assertFalse(self.without_a_folder(patched))               # it names none
        program = "PROGRAM = '''\ndef setUpModule():\n    scratch_home()\n'''\n"     # the words only in a string
        self.assertTrue(self.without_a_folder(program + command))
        self.assertFalse(self.without_a_folder(program + "def setUpModule():\n    scratch_home()\n\n\n" + command))
        self.assertFalse(self.without_a_folder("class Helper(unittest.TestCase):\n    x = fleet.HelperState\n"))
        without, named = [], 0
        # The pattern in quotes is what ship.py reads (`LISTING`): a change that adds a test file then runs this test.
        for name in sorted(glob.glob("test_*.py", root_dir=TEST_DIR)):
            if name in self.OWN_HOME:
                continue
            with open(os.path.join(TEST_DIR, name), encoding="utf-8") as f:
                text = f.read()
            named += "fleet.Helper" in text
            if self.without_a_folder(text):
                without.append(name)
        self.assertEqual(without, [], "a test file that names fleet.Helper or builds a window's command needs, before "
                         "its first class: def setUpModule(): scratch_home()  (from leftovers import scratch_home)")
        self.assertGreater(named, 30, "the scan found too few: its pattern no longer matches the tests")

    def test_the_folder_is_one_of_this_run_and_a_class_keeps_its_own_inside_it(self):
        """HOME of the environment and each folder that fleet.py made from it at its import."""
        real = pwd.getpwuid(os.getuid()).pw_dir         # not from HOME, which is the folder of this run here
        scratch = os.environ["HOME"]
        self.assertNotEqual(os.path.realpath(scratch), os.path.realpath(real))
        self.assertEqual(os.path.expanduser("~"), scratch)
        self.assertEqual((fleet.HOME, fleet.SESSIONS, fleet.KEPT_RUNTIMES, fleet.WORK, fleet.CHATS),
                         tuple(os.path.join(scratch, *below) for below in (
                             (".fleet",), (".fleet", "sessions"), (".fleet", "runtimes"), ("fleet-work",), ("fleet-chats",))))
        for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):                # they win over HOME in the code under test
            self.assertNotIn(name, os.environ)
        with tempfile.TemporaryDirectory() as claude:   # the answers that the helper writes for Claude Code go there
            self.assertTrue(fleet.ready_runtime_config(kit=claude))
            self.assertTrue(os.path.isfile(os.path.join(scratch, ".claude.json")))
        module = fleet.HOME
        with tempfile.TemporaryDirectory() as own, patch.object(fleet, "HOME", own):
            self.assertEqual(fleet.HOME, own)
        self.assertEqual(fleet.HOME, module)

    def test_it_gives_every_folder_back_at_the_end_of_the_file(self):
        """So that the next test file of the same process starts from the real ones, and makes its own."""
        def state():
            return (os.environ.get("HOME"), os.environ.get("CODEX_HOME"), fleet.HOME, fleet.SESSIONS,
                    fleet.KEPT_RUNTIMES, fleet.WORK, fleet.CHATS)

        # The cleanups of a module are one list of the process, and this file's own are in it: a list for this test.
        with patch.dict(os.environ, {"CODEX_HOME": "/x/codex"}), patch.object(unittest.case, "_module_cleanups", []):
            before = state()
            folder = scratch_home()
            inside = state()
            unittest.doModuleCleanups()
            self.assertEqual(state(), before)                   # CODEX_HOME included
        self.assertEqual(inside, (folder, None, *(os.path.join(folder, *below) for below in (
            (".fleet",), (".fleet", "sessions"), (".fleet", "runtimes"), ("fleet-work",), ("fleet-chats",)))))
        self.assertNotEqual(folder, before[0])
        self.assertFalse(os.path.exists(folder))


class StartText(unittest.TestCase):
    """The hash of a standing session's start text (fleet.standing_text): what a conversation began with, which one
    that continues keeps. A scratch checkout; no session and no hub."""
    def setUp(self):
        self.kit = tempfile.mkdtemp(prefix="fleet-start-text-")
        self.addCleanup(shutil.rmtree, self.kit, ignore_errors=True)
        for name, text in (("RULES.md", "Rules for every agent."), ("rules/lead.md", "Rules for a lead."),
                           ("rules/github.md", "Rules for GitHub."), ("profiles/dev-lead.md", "Looks after the web app."),
                           ("profiles/dev-two.md", "Looks after the logs.")):
            path = os.path.join(self.kit, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        patcher = patch.object(fleet, "KIT", self.kit)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, name, text):
        with open(os.path.join(self.kit, name), "w") as f:
            f.write(text)

    def test_it_changes_with_each_part_of_the_start_text_and_with_nothing_else(self):
        text = lambda: fleet.standing_text("dev-lead", ["lead"], "The chat's instructions.")
        first = text()
        self.assertEqual((first, len(first)), (text(), 12))                     # the same files, the same hash
        for name, other in (("RULES.md", "Rules for every agent, with one more."),
                            ("rules/lead.md", "Rules for a lead, with one more."),
                            ("profiles/dev-lead.md", "Looks after the web app and its tests.")):
            before = pathlib.Path(self.kit, name).read_text()
            self.write(name, other)
            self.assertNotEqual(text(), first, name)
            self.write(name, before)
            self.assertEqual(text(), first, name)
        self.assertNotEqual(fleet.standing_text("dev-lead", ["lead"], "Other instructions."), first)
        self.assertNotEqual(fleet.standing_text("dev-lead", ["lead", "github"], "The chat's instructions."), first)
        self.assertNotEqual(fleet.standing_text("dev-lead", None, "The chat's instructions."), first)
        self.write("rules/github.md", "A part that this session does not start with.")
        self.write("profiles/dev-two.md", "The profile of another agent.")
        os.makedirs(os.path.join(self.kit, "skills", "dev-lead"))
        self.write("skills/dev-lead/release.md", "A skill of its own: it changes with the agent's work.")
        self.assertEqual(text(), first)
        os.remove(os.path.join(self.kit, "profiles", "dev-lead.md"))            # a missing file is a text of its own
        self.assertNotEqual(text(), first)
        for rules in (5, "lead", {"lead": 1}):                                  # a record that something else wrote
            self.assertEqual(fleet.standing_text("dev-two", rules), fleet.standing_text("dev-two", None))
        # a helper that knows one more part leaves the conversation of a helper that did not: that one kept only the
        # parts of its own list (opening_rules), so its record names a start that lacks the new part
        before = fleet.standing_text("dev-two", ["lead"])
        with patch.object(fleet, "RULES_PARTS", fleet.RULES_PARTS + ("a-new-part",)):
            self.assertNotEqual(fleet.standing_text("dev-two", ["lead"]), before)


class ChatDelivery(unittest.TestCase):
    """The owner's chat message and the window it goes into: a tmux that does not answer, a chat whose cache went
    cold, and the helper's pause between two polls. Stand-in tmux answers; no hub, no session, no AI call.

    12 November 2026: a server ran out of memory, tmux did not answer the helper in its 15 seconds, and the empty
    list read as "no owner chat window". The helper started a second one, tmux then typed into neither, and the
    owner's next message waited 7 minutes, until a person closed one of the two by hand."""
    A = "anthropic:" + "a" * 32
    EVENTS = [{"id": 7, "kind": "chat", "extra": {"generation": "g1"}}]

    def setUp(self):
        self.helper = fleet.Helper("studio", WORKER)
        # silent: True when tmux answers no command in time, or the commands that it does not answer
        self.said, self.windows, self.silent, self.calls, self.refused = [], ["owner-chat"], (), [], ()
        self.silent_lists = ()      # the window lists of this test that tmux does not answer, by their number from 1
        self.helper.say = self.said.append
        self.helper.chat_cold_at = time.monotonic()     # no look at the chat's cache, but where a test asks for one

        def tmux(*args, **_):
            self.calls.append(args)
            listing = len(self.did("list-windows")) if args[0] == "list-windows" else 0
            if self.silent is True or args[0] in self.silent or listing in self.silent_lists:
                return subprocess.CompletedProcess(args, 124, "", "timed out")      # as fleet.tmux gives it
            if args[0] in self.refused:
                return subprocess.CompletedProcess(args, 1, "", "can't find window: owner-chat")
            if args[0] == "list-windows" and "#{window_id}" in args[-1]:
                return subprocess.CompletedProcess(args, 0, "".join(
                    f"@{n}\t{w}\tg1:1\n" for n, w in enumerate(["home", *self.windows])), "")
            if args[0] == "list-windows":
                return subprocess.CompletedProcess(args, 0, "".join(f"{w}\n" for w in ["home", *self.windows]), "")
            if args[0] == "show-options":
                return subprocess.CompletedProcess(args, 0, "g1:1\n", "")
            if args[0] == "kill-window":        # by its tmux id, or by its exact name
                target = args[args.index("-t") + 1]
                self.windows.remove(["home", *self.windows][int(target[1:])] if target.startswith("@")
                                    else target.rpartition(":=")[2])
            return subprocess.CompletedProcess(args, 0, "", "")
        self.started = unittest.mock.Mock(side_effect=lambda generation: self.windows.append("owner-chat"))
        home = tempfile.mkdtemp(prefix="fleet-chat-delivery-")
        self.addCleanup(shutil.rmtree, home, ignore_errors=True)
        self.kit = self.own_checkout(os.path.join(home, "checkout"))
        for p in (patch.object(fleet, "tmux", side_effect=tmux),
                  patch.object(fleet, "KIT", self.kit),     # a real start sets its checkout's changes back: never ours
                  patch.object(fleet, "HOME", os.path.join(home, ".fleet")),        # never the real ~/.fleet: the
                  patch.object(fleet, "SESSIONS", os.path.join(home, ".fleet", "sessions")),   # chat reads its record
                  patch.object(fleet, "http", return_value=(200, {})),
                  patch.object(fleet, "session_credential", return_value="credential"),
                  patch.object(self.helper, "other_runtime_windows", return_value=[]),
                  patch.object(self.helper, "start_chat", self.started),
                  patch.object(self.helper, "report_start")):
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def own_checkout(folder):
        """A git repository of this test alone, with one commit and no origin, for the checkout of a real start."""
        def git(*args):
            subprocess.run(["git", "-C", folder, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                            "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)
        os.mkdir(folder)
        with open(os.path.join(folder, "RULES.md"), "w", encoding="utf-8") as f:
            f.write("The committed rules.\n")
        git("init", "-q")
        git("add", "RULES.md")
        git("commit", "-q", "-m", "The test's checkout")
        return folder

    def chat(self):
        self.helper.keep_chat({"warm": True, "ready": True}, "g1")

    def did(self, command):
        return [a for a in self.calls if a[0] == command]

    def test_a_tmux_that_does_not_answer_starts_no_second_chat(self):
        for silent in (True, ("list-windows",)):                        # no command at all, or the list alone
            with self.subTest(silent=silent):
                self.silent = silent
                self.assertIsInstance(fleet.windows("fleet-studio"), fleet.Unlisted)
                self.assertEqual(self.helper.look(), [])                # a reader that only looks: nothing there
                with self.assertRaises(fleet.Silent):                   # a decision: not known
                    self.helper.look_sure()
                self.said.clear()
                self.helper.chat_problem = (None, 0.0)                  # its words are said again in this case
                self.chat()                                             # the poll of 12 November
                self.assertIn("it did not start before a message: tmux gave no list of the windows", self.said[-1])
                with self.assertRaises(fleet.Silent):                   # his message: it stays pending in the hub
                    self.helper.handle(self.EVENTS[0])
                self.helper.handle_events(self.EVENTS)
                self.assertEqual(self.said[-1], "event 7 remains pending: Silent")
        self.started.assert_not_called()
        self.assertEqual(self.did("kill-window"), [])
        self.silent = ()                                                # tmux answers again: one window, as before
        self.chat()
        self.helper.handle(self.EVENTS[0])
        self.started.assert_not_called()
        self.assertEqual((self.windows, self.helper.wanted), (["owner-chat"], {"owner-chat": {7}}))

    def test_an_option_that_tmux_does_not_give_closes_no_window(self):
        """A show-options with no answer gave "", which read as "another attempt", and the window closed: a chat in
        the middle of its work, or a task whose next lines then said that its window ended."""
        self.silent = ("show-options",)
        self.windows.append("T-5")
        task = {"id": 8, "kind": "task", "task": "T-5", "text": "", "started": True,
                "extra": {"generation": "g1", "attempt": 1}}
        for event in (self.EVENTS[0], task):
            with self.assertRaises(fleet.Silent):
                self.helper.handle(event)
        self.chat()                                                     # keep_chat reads the answer's code itself
        self.assertEqual((self.did("kill-window"), self.windows), ([], ["owner-chat", "T-5"]))
        self.helper.report_start.assert_not_called()
        self.started.assert_not_called()

    def test_a_helper_that_starts_again_types_the_line_of_a_pending_message_at_its_first_poll(self):
        """A release starts each helper again, on some days each half hour. The hub gives a chat event at each poll
        until its session read it and replied, and a new helper knows nothing of a line that the one before it gave:
        it gives the runner of the window that ran before it the line at once (first_line_due), and one line, not one
        at each poll."""
        runner_io.State(fleet.runner_folder("studio", "owner-chat"), "claude").set(state="idle")   # the chat's runner
        with patch("fleet.send_line", return_value="typed") as typed:
            again = fleet.Helper("studio", WORKER)                      # the helper after the release
            again.say = self.said.append
            with patch.object(again, "other_runtime_windows", return_value=[]), \
                    patch.object(again, "restart_fresh", return_value=False), \
                    patch.object(again, "start_chat") as start:
                again.handle_events(self.EVENTS)
                typed.assert_called_once_with("studio", "owner-chat", fleet.CHAT_SIGNAL)
                again.handle_events(self.EVENTS)                        # its line is not taken yet: no second one
                # also not for his next message, by signal's own rule; in the helper's loop the count on the proof
                # forgets the line at a new message, so that it is told (chat_proof, test_chat_proof)
                again.handle_events(self.EVENTS + [dict(self.EVENTS[0], id=8)])
            start.assert_not_called()
            self.assertEqual(typed.call_count, 1)
        self.assertEqual(self.said, ["owner-chat: inbox signal typed; only read_messages acknowledges delivery"])

    def test_a_missing_session_is_still_an_empty_list(self):
        """A session that is not there has no windows, and the chat starts in the session that the loop makes again
        (keep_session). tmux says so in three ways: no such session, no server, and no socket of a server."""
        for words in ("can't find session: fleet-studio", "no server running on /tmp/tmux-1000/default",
                      "error connecting to /tmp/tmux-1000/default (No such file or directory)"):
            gone = subprocess.CompletedProcess([], 1, "", words)
            with patch.object(fleet, "tmux", return_value=gone):
                self.assertEqual((fleet.windows("fleet-studio"), self.helper.look_sure()), ([], []), words)
                self.assertNotIsInstance(fleet.windows("fleet-studio"), fleet.Unlisted)
                with self.assertRaises(fleet.Refused):
                    fleet.windows("fleet-studio", checked=True)

    def test_each_other_failure_of_tmux_is_no_list_as_its_silence_is(self):
        """A server with no memory left fails in more ways than by its silence: it refuses the connection, or the
        command ends with an error of its own. None of these says that the session has no windows, so each one is
        no list, as an answer that did not come in time is: no chat starts on it, and no window counts as ended."""
        for code, words in ((1, "error connecting to /tmp/tmux-1000/default (Resource temporarily unavailable)"),
                            (1, "server exited unexpectedly"), (1, ""), (2, "lost server"), (124, "timed out")):
            failed = subprocess.CompletedProcess([], code, "", words)
            with patch.object(fleet, "tmux", return_value=failed):
                self.assertIsInstance(fleet.windows("fleet-studio"), fleet.Unlisted, words)
                self.assertEqual(self.helper.look(), [])            # a reader that only looks gets its empty list
                with self.assertRaises(fleet.Silent) as told:
                    self.helper.look_sure()
                self.assertIn(f" ({words})," if words else "fleet-studio,", str(told.exception))    # tmux's own words
                self.assertFalse(self.helper.gone("owner-chat"))
                self.chat()                                         # the chat's keeper decides nothing on it
        self.started.assert_not_called()

    def test_a_task_event_at_a_silent_tmux_starts_nothing_and_reports_no_window_as_ended(self):
        """The same empty list read "the task's window ended before its session read the task" for a task that was
        started, which makes the hub start a new attempt beside a session that runs, and "no window" for one that
        was not, which starts a second window. A Stop read it as "no session ran"."""
        self.silent = True
        for started in (True, False):
            event = {"id": 8, "kind": "task", "task": "T-5", "text": "", "started": started,
                     "extra": {"generation": "g1", "attempt": 1}}
            with patch.object(self.helper, "start") as start, self.assertRaises(fleet.Silent):
                self.helper.handle(event)
            start.assert_not_called()
        stop = {"id": 9, "kind": "stop", "task": "T-5", "extra": {"generation": "g1"}}
        with self.assertRaises(fleet.Silent):                           # a Stop does not count as confirmed,
            self.helper.handle(stop)
        with patch.object(self.helper, "end_requests") as ended, self.assertRaises(fleet.Silent):
            self.helper.control("T-5", {"action": "stop", "generation": "g1"})      # and the owner's Stop touches
        ended.assert_not_called()                                                   # nothing of the task yet
        self.assertEqual(self.said, [])
        with patch.object(self.helper, "start") as start:               # the poll: both stay pending, and the hub
            self.helper.handle_events([event, stop])                    # hears of no start that failed
        start.assert_not_called()
        self.helper.report_start.assert_not_called()
        self.assertEqual(self.said, ["event 8 remains pending: Silent; next try in 15 s",
                                     "event 9 remains pending: Silent"])
        self.silent, self.windows = (), []                              # a start that fails is still told
        with patch.object(self.helper, "start", side_effect=fleet.Refused("no checkout")), \
                patch.object(fleet.time, "monotonic", return_value=time.monotonic() + 60):
            self.helper.handle_events([event])
        self.helper.report_start.assert_called_once_with("T-5", "no checkout")

    def test_the_hub_hears_each_failed_start_of_an_answer_session_that_counts(self):
        """The helper tries a start that failed again and again, and the hub hears of one cause once, as it tells the
        task's requester. Of an answer session (B5's way up) it hears each try that counts, with its attempt, from both
        handlers of an event, as nobody but the hub can send that question on (hub.answer_start_failed): at once when
        the start's own command is refused, and only at the longest wait for a fault that can pass, as a hub that gave
        no credential, or a Mac that did not renew its sign-in; a start that waits for an install never counts. The bug:
        a person's question waits for ever at a holder whose every start is refused, or leaves a healthy one after 15
        seconds."""
        self.helper.report_start.side_effect = lambda *told: fleet.Helper.report_start(self.helper, *told)
        # A generation of its own: a second attempt ends the processes of the first one, wherever they run on this
        # machine. Those of T-5 in "g1" can be the stand-ins of test_older_attempts, which runs at the same time.
        event = lambda n, **more: {"id": n, "kind": "task", "task": f"T-{n}", "text": "",          # noqa: E731
                                   "extra": dict({"generation": "failed-starts", "attempt": 2}, **more)}
        answer, other = event(5, shell_off={"answer": True, "locked": True}), event(6)
        steps = {"start_refusal": None, "programs_wait": None, "closed_start": None, "session_credential": "credential",
                 "session_env": {}, "mint_tokens": {}, "session_command": "claude", "mac_task_box": "claude"}
        at = [time.monotonic()]

        def told(step, error, tries):           # what the hub hears when each start fails at this step
            self.helper.start_waits.clear()
            fleet.http.reset_mock()
            mocks = {name: unittest.mock.Mock(return_value=value) for name, value in steps.items()}
            mocks[step].side_effect = error
            with patch.multiple(fleet, **mocks), patch.object(self.helper, "sync_checkout"), \
                    patch.object(self.helper, "runs", return_value={}), \
                    patch.object(fleet.time, "monotonic", side_effect=lambda: at[0]):
                for n in range(tries):
                    if n % 2:
                        self.helper._run_window_event("T-5", answer)
                    else:
                        self.helper.handle_events([answer, other])
                    at[0] += 301
            return [(c.args[1].rpartition("/")[2], c.args[2]) for c in fleet.http.call_args_list
                    if c.args[1].startswith("/helper/dialog/")]

        def said(why, *counted):
            return [("T-5" if n == 5 else "T-6", dict({"kind": "start_failed", "reason": why},
                                                      **({"tried": True, "attempt": 2} if counts else {})))
                    for n, counts in counted]
        self.assertEqual(told("programs_wait", fleet.Installing("it installs"), 7),
                         said("it installs", (5, False), (6, False)))
        for step in ("session_credential", "mac_task_box"):
            self.assertEqual(told(step, fleet.Refused(f"503 at {step}"), 7),        # its 6th wait: 300 s
                             said(f"503 at {step}", (5, False), (6, False), (5, True), (5, True)))
        self.assertEqual(told("session_command", fleet.Refused("no such form"), 2),
                         said("no such form", (5, True), (6, False), (5, True)))

    def test_a_tmux_that_stays_broken_is_told_for_a_task_when_its_wait_is_the_longest(self):
        """A list that tmux does not give one time says nothing, and the hub hears of no failed start. A tmux that
        stays so (a client and a server of two versions after an update, a socket that it may not open) starts no
        session of a task at all, and its requester must not wait on a line of the helper's log: at the longest wait
        between two tries the hub hears it, one time, with tmux's own words."""
        self.silent = True
        event = {"id": 8, "kind": "task", "task": "T-5", "text": "", "extra": {"generation": "g1", "attempt": 1}}
        at = [time.monotonic()]
        with patch.object(fleet.time, "monotonic", side_effect=lambda: at[0]):
            for wait in (15, 30, 60, 120, 240):
                self.helper.handle_events([event])
                self.helper.report_start.assert_not_called()
                self.assertIn(f"next try in {wait} s", self.said[-1])
                at[0] += wait + 1
            self.helper.handle_events([event])
        self.helper.report_start.assert_called_once_with(
            "T-5", "tmux gave no list of the windows of fleet-studio (timed out), so they are not known; nothing was "
                   "decided on them")

    def test_a_window_whose_runner_says_nothing_is_no_idle_session(self):
        """The helper closes the manager's session for its new tools, a conversation window that runs another way now
        and the previous runtime's chat, takes its own update and a runtime's, and counts a Pause as done, each only
        when no turn runs. Until architecture item R18 working() read that from a screen, and one that tmux did not
        give read as "no turn runs" once. A runner that says nothing (it has not started, or the window is from before
        runners) counts as a turn that runs, and each of them waits; so does one that starts; only its idle state is
        between two turns, and a runner whose process ended runs no turn."""
        folder = fleet.runner_folder("studio", "owner-chat")
        self.assertTrue(self.helper.turn_running("owner-chat"))       # no state at all
        self.assertFalse(self.helper.between_turns("owner-chat"))
        state = runner_io.State(folder, "claude")                       # it starts
        self.assertTrue(self.helper.turn_running("owner-chat"))
        state.set(state="idle")
        self.assertEqual((self.helper.turn_running("owner-chat"), self.helper.between_turns("owner-chat")),
                         (False, True))
        state.set(state="running")
        self.assertEqual((self.helper.turn_running("owner-chat"), self.helper.between_turns("owner-chat")),
                         (True, False))
        ended = subprocess.Popen(["true"])
        ended.wait()
        runner_io.State(folder, "claude", pid=ended.pid).set(state="running")     # its process is gone
        self.assertEqual((self.helper.turn_running("owner-chat"), self.helper.between_turns("owner-chat")),
                         (False, False))

    def test_a_conversation_window_whose_start_tmux_does_not_tell_is_not_closed(self):
        """How a conversation window started is its tmux option. An answer that did not come read as "", which is
        another way than "tools" or "closed": its message closed the window in the middle of the person's turn, and
        so did the round that retires windows."""
        self.windows = ["C-4"]
        self.helper.conversation_modes, self.helper.conversations = {"4": "tools"}, [4]
        self.silent = ("show-options",)
        self.assertIsNone(self.helper.conversation_kind("C-4"))
        with self.assertRaises(fleet.Silent):
            self.helper.conversation_switched("C-4")
        self.helper.retire_conversations()                          # the round closes nothing of it and goes on
        self.assertEqual((self.did("kill-window"), self.windows), ([], ["C-4"]))
        self.silent = ()
        self.assertEqual(self.helper.conversation_kind("C-4"), "g1:1")     # tmux answers again (the stand-in's value)
        self.assertTrue(self.helper.conversation_switched("C-4"))

    def test_a_pause_does_not_end_the_runtime_of_a_session_that_tmux_does_not_show(self):
        """A Pause ends the task's commands and keeps the session's own runtime, which it knows from the window's
        pane. With no answer of tmux about the window, or about its pane, nothing told that runtime from the
        commands, and the Pause ended the session with them."""
        self.windows = ["T-5"]
        for silent in (("list-windows",), ("list-panes",)):
            self.silent = silent
            with patch.object(fleet, "process_table", return_value=[(41, 1, "claude", True)]), \
                    self.assertRaises(fleet.Silent):
                self.helper.task_work("T-5", "g1", keep_runtime=True)
        with patch.object(fleet, "process_table", return_value=[(41, 1, "claude", True)]):
            self.assertEqual(self.helper.task_work("T-5", "g1", keep_runtime=False), {41: "claude"})    # a Stop ends all

    def test_a_window_that_this_helper_started_keeps_its_attempt_when_tmux_took_no_option(self):
        """Helper.start goes on at a tmux that does not answer, so a window can run without its @fleet_attempt. The
        next message then read it as another attempt's window and closed a session that had just started. The helper
        knows what it started: such a window is that start's, and it gets its option at that look."""
        self.windows = []
        unset = subprocess.CompletedProcess([], 1, "", "invalid option: @fleet_attempt")
        with patch.object(fleet, "start_window", side_effect=lambda *a, **k: self.windows.append("T-5")):
            self.silent = ("set-option",)
            self.helper.start("T-5", "sleep 120", 2, "g1", "", needs="none")
        self.silent = ()
        answer = fleet.tmux.side_effect
        with patch.object(fleet, "tmux", side_effect=lambda *a, **k: unset if a[0] == "show-options" else answer(*a)):
            self.assertEqual(self.helper.window_attempt("T-5"), "g1:2")
            self.assertEqual(self.helper.window_attempt("C-9"), "")        # a window that it did not start
        self.assertIn(("set-option", "-w", "-t", "=fleet-studio:=T-5", "@fleet_attempt", "g1:2"), self.calls)

    def test_a_real_start_sets_back_the_test_s_own_checkout_and_never_the_one_it_runs_from(self):
        """Helper.start brings its checkout up to date first, which sets each changed tracked file back to its commit.
        On 19 December 2026 the test above did that to the checkout it ran from: a developer's uncommitted work was
        gone after one run of this file, with no failed test."""
        self.assertFalse(os.path.samefile(fleet.KIT, ROOT), "a start of this class would reset the real checkout")
        rules = os.path.join(self.kit, "RULES.md")
        with open(rules, "w", encoding="utf-8") as f:
            f.write("A change that is not committed.\n")
        with patch.object(fleet, "start_window"):
            self.helper.start("T-5", "sleep 120", 2, "g1", "", needs="none")
        with open(rules, encoding="utf-8") as f:
            self.assertEqual(f.read(), "The committed rules.\n")        # the real sync ran, and it ran here

    def test_each_look_of_a_decision_stops_at_a_tmux_that_goes_silent_in_the_middle(self):
        """A tmux that answers one list and not the next: no later look of the same decision reads "no window"."""
        started = {"id": 8, "kind": "task", "task": "T-5", "text": "", "started": True,
                   "extra": {"generation": "g1", "attempt": 1}}
        self.silent_lists = (3,)                    # its window is not there at two looks; the third has no answer
        with self.assertRaises(fleet.Silent):
            self.helper.handle(started)
        self.helper.report_start.assert_not_called()                    # not "its window ended before it read"
        self.calls.clear()
        self.windows, self.silent_lists = ["T-5"], (1,)     # a Stop: the look before "its turn still runs" is silent
        stop = {"id": 9, "kind": "stop", "task": "T-5", "extra": {"generation": "g1"}}
        with patch.object(self.helper, "closing", return_value=True), self.assertRaises(fleet.Silent):
            self.helper.handle(stop)
        self.calls.clear()
        self.silent_lists = (2,)                    # and the look before its close: not "no window, so finished"
        with patch.object(self.helper, "closing", return_value=False), self.assertRaises(fleet.Silent):
            self.helper.handle(stop)
        self.assertEqual((self.did("kill-window"), self.said, self.windows), ([], [], ["T-5"]))

    def held(self, action, **silence):
        """One Pause or Stop of the task T-5 whose turn the interrupt confirmed; returns (what the hub got, the
        quiesce calls). silence: what tmux does not answer in it."""
        self.windows, self.calls = ["owner-chat", "T-5"], []
        for name, value in silence.items():
            setattr(self, name, value)
        with patch.object(self.helper, "end_requests", return_value=(True, 0)), \
                patch.object(self.helper, "task_work", return_value={}), \
                patch.object(self.helper, "interrupt", return_value=(True, "no turn was running")), \
                patch.object(self.helper.tailer, "flush", return_value=0), patch.object(fleet.time, "sleep"), \
                patch.object(self.helper, "quiesce", return_value=(True, 0, {})) as quiesce:
            self.helper.control("T-5", {"action": action, "generation": "g1", "hold": 3})
        posted = [c.args[2] for c in fleet.http.call_args_list if c.args[1] == "/helper/control/studio"]
        fleet.http.reset_mock()
        return posted[-1], [c.kwargs.get("keep_runtime", c.args[2] if len(c.args) > 2 else None)
                            for c in quiesce.call_args_list]

    def test_a_pause_or_a_stop_at_a_tmux_that_goes_silent_reports_no_session_as_ended(self):
        """After its first look, a Pause read a tmux with no answer as "no session was running" or as "the session
        is closed", and ended the runtime of the session that it must keep; a Stop whose close got no answer said
        "interrupted and closed" for a window that was still open."""
        self.windows.append("T-5")
        self.silent_lists = (1,)
        with self.assertRaises(fleet.Silent):                           # the interrupt's own first look
            self.helper.interrupt("T-5")
        self.assertEqual(self.did("send-keys"), [])
        # a Pause whose last look has no answer: its commands end, its runtime stays (the window is not "gone")
        got, quiesced = self.held("pause", silent_lists=(3,))
        self.assertEqual((got["confirmed"], quiesced), (True, [True]))
        # a Stop: the close and the look after it get no answer, so the window did not close
        got, quiesced = self.held("stop", silent=("kill-window",), silent_lists=(4,))
        self.assertEqual((got["confirmed"], got["detail"], quiesced), (False, "the session window did not close", [True]))
        # tmux answers: the Stop closes the window, and then ends what the task left
        got, quiesced = self.held("stop", silent=(), silent_lists=())
        self.assertEqual((got["confirmed"], got["detail"], quiesced, self.windows),
                         (True, "interrupted and closed", [True, False], ["owner-chat"]))

    def cold(self, idle, state="idle", context=True, kills=True):
        """Patches for restart_fresh: a chat whose last model call was `idle` seconds ago, whose runner says `state`.
        context False: a session that made no model call yet. kills False: tmux does not answer its kill-window."""
        reading = (40000, 30000, time.time() - idle, None) if context else None
        window = subprocess.CompletedProcess([], 0, f"session-1\t{self.A}\tenv X=1 claude --x\n", "")
        runner_io.State(fleet.runner_folder("studio", "owner-chat"), "claude").set(state=state)

        def tmux(*args, **_):
            self.calls.append(args)
            if args[0] == "kill-window":
                if not kills:
                    return subprocess.CompletedProcess(args, 124, "", "timed out")
                self.windows.remove("owner-chat")
            if args[0] == "show-options":
                return subprocess.CompletedProcess(args, 0, "g1:1\n", "")
            return window
        self.helper.chat_cold_at = float("-inf")
        return (patch.object(self.helper, "look", side_effect=lambda: list(self.windows)),
                patch.object(self.helper, "window_runtime", return_value="claude"),
                patch.object(self.helper, "outdated", return_value=False),
                patch.object(self.helper, "standing_context", return_value=reading),
                patch("fleet.account_now", return_value=self.A), patch("fleet.checkout_team", return_value={}),
                patch("fleet.tmux", side_effect=tmux))

    def test_a_cold_chat_starts_its_new_conversation_before_the_owners_next_message(self):
        """The reuse rule closed a cold chat only when a message came, so the owner's message waited 10 to 11 seconds
        for the start of the new session. The helper asks the rule between two turns and starts it then."""
        for p in self.cold(idle=7200):
            p.start()
            self.addCleanup(p.stop)
        self.chat()
        self.started.assert_called_once_with("g1")
        self.assertTrue(self.helper.__dict__.get("chat_fresh"))         # a new conversation, with the hub's recap
        self.assertIn("its cache is cold after 120 quiet minutes", self.said[-1])
        self.assertEqual(self.windows, ["owner-chat"])
        for _ in range(3):
            self.chat()                                                 # the rule is asked again a minute later,
        self.started.assert_called_once()                               # not at each poll
        self.assertEqual(len(self.did("kill-window")), 1)

    def test_a_new_session_is_not_cold_and_a_warm_or_working_chat_goes_on(self):
        cases = (dict(idle=30), dict(idle=7200, context=False),         # warm; no model call yet: nothing to read
                 dict(idle=7200, state="running"),                      # a turn runs, or its runner starts
                 dict(idle=7200, state="starting"))
        for case in cases:
            with self.subTest(case=case):
                patches = self.cold(**case)
                for p in patches:
                    p.start()
                self.chat()
                for p in patches:
                    p.stop()
                self.started.assert_not_called()
                self.assertEqual((self.did("kill-window"), self.said), ([], []))

    def test_a_close_that_tmux_does_not_answer_starts_no_second_chat_and_takes_no_credential(self):
        """restart_fresh does not read the answer of its kill-window, and a tmux that does not answer raises nothing:
        the chat window is still there. A start then would be the second window of 12 November, and its new
        credential would revoke the one of the chat that runs."""
        patches = self.cold(idle=7200, kills=False)
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.started.side_effect = lambda generation: fleet.Helper.start_chat(self.helper, generation)      # the real one
        with patch.object(self.helper, "start") as start:
            self.chat()
            start.assert_not_called()
        fleet.session_credential.assert_not_called()
        self.assertEqual(self.windows, ["owner-chat"])
        self.assertIn("an owner chat window is open; no second one starts", self.said[-1])
        self.assertTrue(self.helper.__dict__.get("chat_fresh"))         # its next start is still a new conversation

    def test_a_look_at_the_cache_that_fails_closes_nothing(self):
        self.helper.chat_cold_at = float("-inf")
        with patch.object(self.helper, "restart_fresh", side_effect=OSError("no such file")):
            self.chat()
        self.started.assert_not_called()
        self.assertIn("the look at its cache failed (OSError)", self.said[-1])

    def test_the_pause_between_two_polls(self):
        """No pause after a poll that the hub held with no event, so that the poll which waits for the owner's next
        message is open again at once; the whole pause otherwise, also after an empty poll that came back at once."""
        pause = self.helper.pause
        self.assertEqual((pause([], 8.2), pause([], fleet.POLL_HELD)), (0, 0))
        self.assertEqual(pause([], 0.1), fleet.LOOP_PAUSE)              # no hot loop on a hub that does not hold
        self.assertEqual(pause(None, 0.1), fleet.LOOP_PAUSE)
        self.assertEqual(pause(self.EVENTS, 0.1), fleet.LOOP_PAUSE)     # something is pending: the rounds keep their
        self.assertEqual(pause(self.EVENTS, 8.2), fleet.LOOP_PAUSE)     # rhythm, which their counts were set for


if __name__ == "__main__":
    unittest.main()


class WindowStartCommand(unittest.TestCase):
    """The start command of every window goes into the checkout first (in_checkout), and the program it runs still
    replaces the shell; what reads a start command back (launch_words) still finds that program."""

    def test_each_shape_of_start_command_goes_into_the_checkout_and_keeps_its_exec(self):
        cache = "export PYTHONPYCACHEPREFIX=/Users/dana/.fleet/follow/pycache"       # never the checkout's own
        with patch.object(fleet, "KIT", "/Users/dana/fleet-ivy"), \
                patch.object(fleet, "PYCACHE", "/Users/dana/.fleet/follow/pycache"):
            plain = fleet.in_checkout("env FLEET_TASK= claude --resume x")
            credential = fleet.in_checkout(". /h/.fleet/sessions/a.env && rm -f /h/.fleet/sessions/a.env && exec env A=1 codex")
            own = fleet.in_checkout("cd /Users/dana/fleet-ivy/people && exec env claude")
            login = fleet.in_checkout("exec claude /login")
        self.assertEqual(plain, f"cd /Users/dana/fleet-ivy && {cache} && exec env FLEET_TASK= claude --resume x")
        self.assertTrue(credential.startswith(f"cd /Users/dana/fleet-ivy && {cache} && . /h/.fleet/sessions/a.env && "
                                              f"rm -f"))
        self.assertTrue(own.startswith(f"cd /Users/dana/fleet-ivy && {cache} && cd /Users/dana/fleet-ivy/people && "
                                       f"exec env"))
        self.assertEqual(login, f"cd /Users/dana/fleet-ivy && {cache} && exec claude /login")
        self.assertEqual(fleet.launch_words(plain)[:2], ["claude", "--resume"])
        self.assertEqual(fleet.launch_words(credential), ["codex"])
        self.assertEqual(fleet.launch_words(login), ["claude", "/login"])
        with patch.object(fleet, "KIT", "/Users/dana/my checkout"), \
                patch.object(fleet, "PYCACHE", "/Users/dana/.fleet/follow/pycache"):
            spaced = fleet.in_checkout("env claude")
        self.assertEqual(spaced, f"cd '/Users/dana/my checkout' && {cache} && exec env claude")
        self.assertEqual(fleet.launch_words(spaced), ["claude"])
        self.assertEqual(fleet.launch_words(shlex.quote(spaced)), ["claude"])     # as tmux shows a quoted command


class SessionScore(unittest.TestCase):
    """An agent's sessions are the system's first choice when memory runs out, before the hub and the fleet's other
    services (score_server): a tmux server that the helper makes gets the score SESSION_OOM_SCORE, which each window
    that it starts takes. A higher score stays, and where the system has no such file (a Mac) the session is made."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def tmux(self, *args, check=False, timeout=15):
        if args[0] == "has-session":
            return subprocess.CompletedProcess(args, 1, "", "can't find session: fleet-ivy")
        return subprocess.CompletedProcess(args, 0, self.pid + "\n" if args[0] == "display-message" else "", "")

    def made(self, pid, score=None):
        """The score file of the server `pid` after the helper made its session, or None when it has no such file."""
        self.pid, path = pid, os.path.join(self.tmp, pid)
        if score is not None:
            with open(path, "w") as f:
                f.write(f"{score}\n")
        with patch.object(fleet, "tmux", side_effect=self.tmux), \
                patch.object(fleet, "OOM_SCORE_FILE", os.path.join(self.tmp, "{pid}")):
            self.assertTrue(fleet.ensure_session("fleet-ivy"))
        if os.path.exists(path):
            with open(path) as f:
                return f.read().strip()
        return None

    def test_a_server_that_the_helper_makes_gets_the_score_of_a_session_and_keeps_a_higher_one(self):
        self.assertEqual(self.made("4242", 200), "500")     # systemd's score for each user's units, the hub's too
        self.assertEqual(self.made("4243", 1000), "1000")   # the checks of a release, which go first
        self.assertIsNone(self.made("4244"))                # a Mac
