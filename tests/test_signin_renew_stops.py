"""A Claude sign-in is renewed while its sessions work, second half: what counts as done, which programs are paused, a
helper that stops in the middle, starts of sessions while the sign-in is held, and what must not steer a renewal.

The machine, the hub and the stand-ins for Claude Code and Claude's servers are those of test_signin_renew.py, whose
words hold here too: these tests stop and end processes, and only their own.
"""
import ast
import contextlib
import errno
import json
import os
import shlex
import shutil
import signal
import stat
import sys
import threading
import time
import unittest
import urllib.parse
from unittest.mock import Mock, patch

import fleet
import lifecycle
import runner_io
import usage
from leftovers import scratch_home
from test_signin_renew import (CODE, ENDS, GOOD, MARK, ORG, OTHER_ORG, PAT, SAM, WORKER, Machine, NothingElse, Stopped,
                               browser, own_classes, pastes, returns)

FULL = 51                               # F_FULLFSYNC of a Mac


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet or ~/.claude (leftovers.scratch_home)


class NothingElseHere(NothingElse):
    """The same guard, first in this file too."""


class Proof(Machine):
    """The end, the request and the account that make a renewal, or that make none."""

    def test_only_a_later_end_is_a_renewal(self):
        """By any amount: one second later is a renewal; the same end or an earlier one is none."""
        for ends, state in ((ENDS, "failed"), (ENDS - 3600, "failed"), (ENDS + 1, "done"), (ENDS + 7200, "done")):
            with self.subTest(ends=ends - ENDS):
                self.again(codes={GOOD: dict(PAT, ends=ends)})
                body = self.renew()
                self.assertEqual(body["state"], state)
                if state == "failed":
                    self.failed("not_later", body, signed_in=True)
                    self.assertEqual(self.log("request"), [])
                else:
                    self.assertEqual(body["renewed"]["ends_after"], ends)

    def test_a_request_that_did_not_succeed_on_the_stored_sign_in_is_no_proof(self):
        """A request that fails, and one that an API key of the machine answered."""
        for plan in ({"request": "fail"}, {"source": "ANTHROPIC_API_KEY"}):
            with self.subTest(**plan):
                self.again(**plan)
                self.failed("not_known", self.renew(), signed_in=True)
                self.assertEqual(len(self.log("request")), 2)           # one more, for a fault of the moment

    def test_at_a_usage_limit_the_hub_gets_the_time_and_a_check_ends_it(self):
        """The renewal is saved, and its thread ends: no update of the helper waits for the limit. The hub's check then
        gives the proof, with no new approval."""
        now = int(time.time())
        for reset, least, most in ((now + 7200, now + 7200, now + 7200), (None, now + 3600, now + 3700),
                                   (now + 40 * 86400, now + 7 * 86400, now + 8 * 86400)):
            with self.subTest(reset=reset and reset - now):
                self.again(request="limit", reset=reset)
                body = self.renew()
                self.assertEqual((body["state"], body["phase"]), ("signing_in", "limited"))
                self.assertTrue(least <= body["check_at"] <= most, body["check_at"] - now)
                self.nothing_open()
        self.plan()
        self.order.clear()
        body = self.renew(check=True, ends_before=ENDS)
        self.assertEqual((self.order, body["renewed"]),
                         (["signing_in/checking", "status", "done"],
                          {"ends_before": ENDS, "ends_after": ENDS + 86400, "request_ok": True}))
        self.assertEqual(len(self.log("login")), 1)

    def test_an_old_sign_in_that_comes_back_is_seen_by_the_last_reading(self):
        """A session that renewed the old sign-in in the same second wrote it over the new one."""
        self.plan(codes={GOOD: dict(PAT, ends=ENDS + 86400)}, old_back=dict(PAT, ends=ENDS))
        self.failed("not_later", self.renew(), signed_in=True)

    def test_while_the_account_cannot_be_read_its_sessions_wait(self):
        """L-103 of 28 December 2026: a sign-in ended with an empty email. Some answers that name no account and then
        one that does are one renewal, and no session works before that one."""
        real = fleet.Renewal.saved

        def saved(renewal):
            code = real(renewal)
            self.plan(nameless=self.nameless)
            return code
        self.nameless, pid = 6, self.work("T-1")
        self.hub.at_post = lambda body: held.append((body["held"], self.still(pid))) if "held" in body else None
        held = []
        with patch.object(fleet.Renewal, "saved", saved), patch.object(fleet, "RENEW_TELL", 0.1):
            self.assertEqual(self.renew()["state"], "done")
        # while nobody said who is signed in, the session stood still and the hub heard it, again and again
        self.assertGreater(len(held), 2)
        self.assertEqual((set(held[:-1]), held[-1]), ({(True, True)}, (False, False)))
        self.nothing_paused()
        self.results(T_1=pid)

    def test_an_account_that_stays_unknown_is_no_renewal_and_its_sessions_wait(self):
        """The renewal ends after its time and says that the work is held. The hold reads on by itself, and ends with
        the right account."""
        real, pid = fleet.Renewal.saved, self.work("T-1")

        def saved(renewal):
            code = real(renewal)
            self.plan(nameless=999)
            return code
        with patch.object(fleet.Renewal, "saved", saved), patch.object(fleet, "RENEW_UNREAD_MOST", 1):
            self.failed("not_known", self.renew(), held=True, signed_in=True)
        self.assertIsNotNone(fleet.hold_look(self.helper))
        self.assertTrue(self.still(pid))
        self.plan()
        fleet.hold_look(self.helper)
        self.nothing_paused()
        self.results(T_1=pid)


class WhoIsPaused(Machine):
    """What the pause reads of the machine: the list of its processes, the state of each, and the word of a runner."""

    def programs(self, *lists):
        """fleet.claude_programs for these process lists, one for each time that it asks; the last one stays."""
        lists = list(lists)
        with patch.object(fleet, "process_table", lambda *_: lists.pop(0) if len(lists) > 1 else lists[0]):
            return fleet.claude_programs()

    def test_every_start_of_a_runner_counts_and_another_program_with_its_file_does_not(self):
        for python, kit in (("/usr/bin/python3", "/home/a/kit"), ("/opt/homebrew/bin/python3.12", "/Users/a/kit"),
                            ("/Library/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python",
                             "/Users/a/a b/kit"), ("/Users/a/a b/venv/bin/python", "/Users/a/Fleet Worker/kit")):
            with patch.object(sys, "executable", python), patch.object(fleet, "KIT", kit), \
                    patch.object(fleet, "LOCKED_RUNNER", os.path.join(kit, "locked_runner.py")):
                starts = [shlex.split(fleet.claude_runner_words("studio", "T-1")) + ["claude", "--model", "x"],
                          shlex.split(fleet.locked_runner_command("studio", "T-1", "/home/a b", "/home/a b/start")),
                          *([python, os.path.join(kit, name), *fleet.runner_words("studio", "T-1"), "--", "/x/program"]
                            for name in fleet.RUNNER_SCRIPTS)]
            for words in starts:
                # as a process list shows it, and as the shell of a new window that runs it
                for text in (" ".join(words), "/bin/sh -c exec " + shlex.join(words)):
                    with self.subTest(text=text):
                        rows = [(10, 1, text, False), (11, 10, "/home/a/.local/bin/claude -p", False)]
                        self.assertEqual(self.programs(rows)[0], [11])
        for name in fleet.RUNNER_SCRIPTS:
            for text in (f"vi /home/a/kit/{name}", f"/usr/bin/vim -p /home/a/python3/{name} notes",
                         f"less /usr/lib/python3/{name}", f"tail -f {name}", f"/Applications/Edit.app/Edit /x/{name}"):
                with self.subTest(text=text):       # and a personal Claude Code in the terminal of that editor
                    rows = [(10, 1, text, False), (11, 10, "/bin/zsh", False), (12, 11, "claude", False)]
                    self.assertEqual(self.programs(rows), ([], False))
            # a script that gets the file as an argument, with a Claude Code of its own and without one
            for text in (f"/usr/bin/python3 /tools/check.py /kit/{name}", f"python3 check.py kit/{name}",
                         f"python3 -m pytest /kit/test_x.py /kit/{name}", f"python3 -m py_compile /kit/{name} --runner",
                         f"/bin/sh -c python3 /tools/check.py '/a b/kit/{name}'"):
                with self.subTest(text=text):
                    rows = [(10, 1, text, False), (11, 10, "/home/a/.local/bin/claude -p", False)]
                    self.assertEqual((self.programs(rows), self.programs(rows[:1])), (([], False), ([], False)))

    def test_the_helper_starts_a_runner_only_behind_its_own_python(self):
        """The rule above knows a runner by the Python before its file and by its window's folder after it: a start in
        another form would be missed."""
        with open(fleet.__file__, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        is_runner = lambda n: isinstance(n, ast.Call) and ast.unparse(n).startswith("os.path.join(KIT, ") and \
            any(name in ast.unparse(n) for name in fleet.RUNNER_SCRIPTS)
        found = {n.lineno for n in ast.walk(tree) if is_runner(n)}
        rows = [n.elts for n in ast.walk(tree) if isinstance(n, (ast.List, ast.Tuple))]
        behind = {row[at].lineno for row in rows for at in range(1, len(row))
                  if is_runner(row[at]) and ast.unparse(row[at - 1]) == "sys.executable"}
        named = {n.value.lineno for n in ast.walk(tree) if isinstance(n, ast.Assign) and is_runner(n.value)
                 and ast.unparse(n.targets[0]) == "LOCKED_RUNNER"}      # locked_runner_command runs it
        self.assertEqual((found - behind - named, len(named)), (set(), 1))
        self.assertGreater(len(behind), 4)
        names = lambda f: {n.id for n in ast.walk(f) if isinstance(n, ast.Name)}
        starts = [f for f in tree.body if isinstance(f, ast.FunctionDef) and
                  ("LOCKED_RUNNER" in names(f) or any(map(is_runner, ast.walk(f))))]
        # each gives it that folder, but the one that reads such a start and makes none
        self.assertEqual([f.name for f in starts if "runner_words" not in names(f)], ["mac_box_command"])

    def test_a_runner_says_itself_that_it_starts_nothing(self):
        """A pause waits for a runner that shows no Claude Code only while a start of it can be under way. Its word is
        its state file. A program that started just before that word is in the second list."""
        folder = fleet.runner_folder("studio", "T-1")
        words = f"/usr/bin/python3 /kit/claude_runner.py --runner-dir {folder} -- claude"
        runner, other = (self.pid, 1, words, False), (self.pid + 1, 1, words, False)
        child, claude = (2, self.pid, "env A=b claude", False), (2, self.pid, "/usr/bin/claude -p", False)
        self.assertEqual(self.programs([runner]), ([], True))               # it wrote no state yet
        for fields, lists, said in (
                ({}, [[runner]], ([], True)),                               # one of an older version does not say it
                ({"starts": True}, [[runner]], ([], True)),
                ({"starts": False}, [[runner]], ([], False)),
                ({"starts": False}, [[other]], ([], True)),                 # the state of the runner before it
                ({"starts": False}, [[runner], [runner, child]], ([], True)),
                ({"starts": False}, [[runner], [runner, claude]], ([2], False)),
                # the shell of its window says nothing itself
                ({"starts": False}, [[(9, 1, f"sh -c {words}", False), (self.pid, 9, words, False)]], ([], False)),
                ({"starts": True}, [[(9, 1, f"sh -c {words}", False), (self.pid, 9, words, False)]], ([], True))):
            with self.subTest(fields=fields, lists=lists):
                runner_io.reset(folder)
                runner_io.State(folder, "claude", **fields)
                self.assertEqual(self.programs(*lists), said)

    def test_a_list_that_can_miss_a_process_is_no_list(self):
        runner = (10, 1, "/usr/bin/python3 /kit/claude_runner.py --runner-dir /x -- claude", False)
        rows = fleet.Rows([runner])
        rows.hidden = ((11, 10, "/usr/bin/claude -p", False),)      # its environment is closed to this user
        self.assertEqual(self.programs(rows), ([11], False))
        rows.unsure = "ps failed (1)"
        self.assertEqual(self.programs(rows), (None, True))
        fleet.hold_change(begin=True, login=7, expect=PAT, since=int(time.time()))
        with patch.object(fleet, "process_table", lambda *_: rows):
            self.assertEqual(fleet.hold_round(), (1, True))         # so the approval stays out

    def test_a_process_that_cannot_be_read_has_not_ended(self):
        rest = " ".join(str(n) for n in range(1, 40))
        for pid, stat in ((13, f"13 (cla) ude) T {rest}"), (14, "14 (claude"), (15, f"15 (claude) Z {rest}")):
            os.makedirs(self.at("proc", str(pid)))
            self.write(f"proc/{pid}/stat", stat)
        os.makedirs(self.at("proc", "11", "stat"))                  # an error, and no missing file
        with patch.object(fleet, "PROC", self.at("proc")):
            marks = fleet.process_marks([11, 12, 13, 14, 15])
        self.assertEqual(marks, {11: (fleet.UNKNOWN_STATE, None), 13: ("T", "19"), 14: (fleet.UNKNOWN_STATE, None)})
        self.assertEqual(fleet.as_programs(marks), [[13, "19"]])

    def test_a_program_is_the_same_one_in_another_time_zone(self):
        """A Mac gives the start of a process in the zone of the machine, and a hold can last longer than its summer
        time."""
        starts = []
        for zone in ("AAA0", "BBB-9"):
            with patch.object(fleet, "PROC", self.at("no-proc")), patch.dict(os.environ, TZ=zone):
                starts.append(fleet.as_programs(fleet.process_marks([self.pid])))
        self.assertEqual([[pid for pid, _ in found] for found in starts], [[self.pid], [self.pid]])
        self.assertEqual(starts[0], starts[1])


class NobodyStaysPaused(Machine):
    """The end of a hold lets each program go on that it paused, also when the machine does not do it the first time."""

    def hold(self, *windows):
        """These sessions, paused. Their processes."""
        pids = [self.work(window) for window in windows]
        self.pause()
        self.assertTrue(self.still(*pids))
        return pids

    def pause(self):
        fleet.hold_change(begin=True, login=7, agent="studio", expect=PAT, since=int(time.time()) - 60)
        self.until(lambda: fleet.hold_round()[0] == 0)

    @contextlib.contextmanager
    def no_signal(self, pid, times):
        """The first `times` SIGCONT for this process fail."""
        real, failed = os.kill, []

        def kill(to, sign):
            if (to, sign) == (pid, signal.SIGCONT) and len(failed) < times:
                failed.append(to)
                raise PermissionError(errno.EPERM, "not now")
            real(to, sign)
        with patch.object(os, "kill", kill):
            yield failed

    @contextlib.contextmanager
    def no_answer(self):
        """As on a Mac, whose `ps` lists all processes here, and gives no answer about one of them."""
        real = shlex.quote(shutil.which("ps", path="/usr/bin:/bin"))
        self.write("bin/ps", f'#!/bin/sh\ncase " $* " in *" -p "*) exit 1;; esac\nexec {real} "$@"\n', 0o700)
        try:
            with patch.object(fleet, "PROC", self.at("no-proc")):
                yield
        finally:
            os.unlink(self.at("bin", "ps"))

    def test_a_program_whose_first_signal_failed_gets_another_one(self):
        one, two = self.hold("T-1", "T-2")
        with self.no_signal(one, 1) as failed:
            self.assertEqual(fleet.release_hold(), 2)
        self.assertEqual(failed, [one])
        self.assertFalse(os.path.exists(fleet.left_file()))
        self.nothing_paused()
        self.results(T_1=one, T_2=two)

    def test_a_program_that_did_not_go_on_is_tried_again_after_the_hold(self):
        """The hold ends for all others. One that a new hold pauses waits for that one's end."""
        one, two = self.hold("T-1", "T-2")
        with self.no_signal(one, 10 ** 6), patch.object(fleet, "RENEW_STOP_WAIT", 0.2):
            self.assertEqual(fleet.release_hold(), 2)
            fleet.let_rest_go()
        self.assertIsNone(fleet.held_sign_in())
        self.assertEqual((self.still(one), self.goes_on("T-2")), (True, True))
        self.pause()
        fleet.let_rest_go()
        self.assertTrue(self.still(one, two))
        with self.no_signal(one, 10 ** 6), patch.object(fleet, "RENEW_STOP_WAIT", 0.2):
            fleet.release_hold()
        self.assertTrue(self.still(one))
        fleet.let_rest_go()
        self.assertFalse(os.path.exists(fleet.left_file()))
        self.nothing_paused()
        self.results(T_1=one, T_2=two)

    def test_each_helper_tries_them_again(self):
        once = Mock(wraps=time, sleep=Mock(side_effect=Stopped))        # one look
        with patch.object(fleet, "time", once), patch.object(fleet, "let_rest_go") as rest, \
                self.assertRaises(Stopped):
            fleet.hold_watch(self.new_helper("iris"))
        rest.assert_called_once_with()

    def test_a_mac_that_says_nothing_of_a_process_forgets_none(self):
        """No answer about a process is not its end: a pause does not count it as still, and the end of a hold keeps
        it."""
        pid = self.work("T-1")
        fleet.hold_change(begin=True, login=7, agent="studio", expect=PAT, since=int(time.time()) - 60)
        with self.no_answer():
            self.assertEqual(fleet.hold_round(), (1, False))
        self.assertFalse(self.still(pid))
        self.pause()
        self.assertTrue(self.still(pid))
        with self.no_answer(), patch.object(fleet, "RENEW_STOP_WAIT", 0.2):
            fleet.release_hold()
        self.assertTrue(self.still(pid))
        fleet.let_rest_go()
        self.nothing_paused()
        self.results(T_1=pid)

    def test_a_hold_that_names_nobody_ends_only_when_the_machine_does(self):
        """Its record could not be read. While nobody can say whom it paused, it stays, and its watch ends it."""
        pid, = self.hold("T-1")
        unknown = lambda pids: dict.fromkeys(pids, (fleet.UNKNOWN_STATE, None))
        for what in (patch.object(fleet, "process_table", side_effect=fleet.Silent("no answer")),
                     patch.object(fleet, "process_marks", unknown)):
            self.write(".fleet/signin-renew/hold", "{")
            with what:
                self.assertIsNone(fleet.release_hold())
            self.assertIsNotNone(fleet.held_sign_in())
            self.assertTrue(self.still(pid))
        fleet.hold_look(self.helper)
        self.nothing_paused()
        self.results(T_1=pid)

    def test_a_hold_that_names_its_account_still_waits_for_that_one(self):
        fleet.hold_change(begin=True, login=7, agent="studio", expect=PAT, since=int(time.time()) - 60)
        with patch.object(fleet, "process_table", side_effect=fleet.Silent("no answer")):
            self.assertIsNone(fleet.release_hold())
        self.store(SAM, ENDS)
        fleet.hold_look(self.helper)
        self.assertEqual((fleet.held_sign_in() or {}).get("found"), {"email": SAM["email"], "org": SAM["org"]})


class HelperStops(Machine):
    """The helper restarts at each point of a renewal. The window of Claude Code outlives it."""

    def on_the_disk_first(self, full):
        """Renew, and say how the record of the pause and its folder were on the disk before the first pause. `full` is
        a Mac's F_FULLFSYNC: a number, or None on a system that has none."""
        synced, looks, rounds, fsync, control = {}, [], fleet.hold_round, os.fsync, fleet.fcntl.fcntl

        def note(fd, how):
            here = os.fstat(fd)
            synced[here.st_ino if stat.S_ISDIR(here.st_mode) else (here.st_ino, here.st_mtime_ns)] = how

        def plain(fd):
            fsync(fd)
            note(fd, "fsync")

        def whole(fd, op, *args):
            return note(fd, "whole") if full and op == full else control(fd, op, *args)

        def look():
            record, folder = os.stat(fleet.hold_file()), os.stat(fleet.renew_folder())
            looks.append([synced.get((record.st_ino, record.st_mtime_ns)), synced.get(folder.st_ino)])
            return rounds()
        with patch.object(fleet.fcntl, "F_FULLFSYNC", full, create=True), \
                patch.object(fleet.fcntl, "fcntl", whole), patch.object(fleet.os, "fsync", plain), \
                patch.object(fleet, "hold_round", look):
            self.assertEqual(self.renew()["state"], "done")
        return looks[0]

    def test_the_record_of_a_pause_is_on_the_disk_before_a_session_is_paused(self):
        """After a power cut between the save and the reading, the machine must still know that nobody read it."""
        self.assertEqual(self.on_the_disk_first(None), ["fsync", "fsync"])

    def test_on_a_mac_the_record_of_a_pause_does_not_stay_in_the_drives_cache(self):
        self.assertEqual(self.on_the_disk_first(FULL), ["whole", "whole"])

    def test_a_file_system_that_does_not_take_a_macs_whole_sync_gets_fsync(self):
        asked, synced = [], []

        def refused(fd, op):
            asked.append(op)
            raise OSError(errno.ENOTTY, "not taken here")
        with patch.object(fleet.fcntl, "F_FULLFSYNC", FULL, create=True), \
                patch.object(fleet.fcntl, "fcntl", refused), patch.object(fleet.os, "fsync", synced.append):
            fleet.on_the_disk(os.path.abspath(fleet.__file__))
        self.assertEqual([asked, len(synced)], [[FULL, FULL], 2])

    def killed(self, step):
        """Run a renewal in a process of its own, and kill that with -9 right after `step` of it."""
        real, mark = getattr(fleet.Renewal, step), self.at("reached")

        def reached(renewal, *args):
            got = real(renewal, *args)
            with open(mark, "w"):
                pass
            time.sleep(60)
            return got
        with patch.object(fleet.Renewal, step, reached):
            pid = os.fork()
            if not pid:
                try:
                    self.renew()
                finally:
                    os._exit(0)
        try:
            self.until(lambda: os.path.exists(mark))
        finally:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.unlink(mark)

    def test_a_helper_that_is_killed_in_the_pause_leaves_no_session_on_an_unread_account(self):
        """kill -9 before the approval went in, while Claude Code saves, and after it saved the right account, another
        one and none. The sessions stand still until the next helper has read who is signed in: with the right account
        they go on, else they are held."""
        good, other = {"codes": {GOOD: dict(PAT, ends=ENDS + 9)}}, {"codes": {GOOD: dict(SAM, ends=ENDS + 9)}}
        for step, plan, state, reason, held in (
                ("pause", good, "failed", "refused", False), ("give", good, "done", None, False),
                ("give", other, "failed", "other_account", True), ("saved", good, "done", None, False),
                ("saved", other, "failed", "other_account", True),
                ("saved", dict(good, save="lost"), "failed", "save_failed", True)):
            with self.subTest(step=step, reason=reason):
                self.again(**plan)
                pids = {f"T_{n}": self.work(f"T-{n}", kind) for n, kind in enumerate(("stream", "slow"), 1)}
                self.killed(step)
                self.assertTrue(self.still(*pids.values()))
                asked = len(self.claude.asked)
                with self.assertRaises(lifecycle.SignInWaits):
                    self.helper.start("T-9", "sleep 60", 1, "g1", "s", needs="none")
                body = self.goes_on_after()
                self.assertEqual((body["state"], body.get("reason"), body.get("held", False)), (state, reason, held))
                self.nothing_open()
                if held:
                    self.assertTrue(self.still(*pids.values()))
                    self.assertEqual(len(self.claude.asked), asked)
                    self.store(PAT, ENDS)
                    fleet.hold_look(self.helper)
                self.nothing_paused()
                self.assertTrue(self.goes_on("T-1"))
                self.results(**pids)

    def stop(self, at_post=None, at_look=None):
        def stop_at(hook):
            def once(*args):
                if hook(*args):
                    self.hub.at_post = self.hub.at_look = None
                    raise Stopped()
            return once
        self.hub.at_post = stop_at(at_post) if at_post else None
        self.hub.at_look = stop_at(at_look) if at_look else None
        with self.assertRaises(Stopped):
            self.renew()

    def goes_on_after(self):
        """The next helper's start."""
        fleet.resume_renewals(self.new_helper())
        for thread in threading.enumerate():
            if thread.name == "runtime-login":
                thread.join(40)
        return self.hub.posts[-1]

    def test_while_it_waits_for_the_approval_both_links_stay(self):
        self.hub.owner = None
        self.stop(at_look=lambda: self.hub.state == "needs_owner")
        first = self.hub.posts[0]
        folder, record = self.at(".fleet", "signin-renew", "7"), self.at(".fleet", "signin-renew", "7", "record")
        self.assertEqual([stat.S_IMODE(os.stat(p).st_mode) for p in (folder, os.path.join(folder, "link"), record)],
                         [0o700, 0o600, 0o600])
        with open(record) as f:
            self.assertNotIn(MARK, f.read())
        self.hub.says = dict(returns()(first), code=None, send_link=True)
        looks = []

        def look():                             # the hub restarted too, asks for the link, and then has the code
            looks.append(1)
            if len(looks) > 1:
                self.hub.says = returns()(first)
        self.hub.at_look = look
        self.hub.owner = lambda links: self.assertEqual(links, first) or dict(self.hub.says, send_link=True)
        self.assertEqual(self.goes_on_after()["state"], "done")
        self.assertEqual(len(self.log("login")), 1)
        self.nothing_open()

    def test_before_the_link_the_same_window_goes_on(self):
        with patch.object(fleet, "whole_link", side_effect=Stopped), self.assertRaises(Stopped):
            self.renew()
        self.assertEqual(self.goes_on_after()["state"], "done")
        self.assertEqual(len(self.log("login")), 1)

    def test_a_window_that_went_with_the_helper_gives_a_new_link_in_the_same_attempt(self):
        self.hub.owner = None
        self.stop(at_look=lambda: self.hub.state == "needs_owner")
        fleet.tmux("kill-session", "-t", "=fleet-login-studio:")
        self.hub.owner = returns()
        self.assertEqual(self.goes_on_after()["state"], "done")
        self.assertNotEqual(self.hub.posts[0]["url"], self.hub.posts[1]["url"])
        self.assertEqual(len(self.log("login")), 2)

    def test_after_the_save_only_the_proof_is_left(self):
        self.stop(at_post=lambda body: body.get("phase") == "checking")
        self.assertEqual(self.goes_on_after()["state"], "done")
        self.assertEqual([row["what"] for row in self.log("login", "saved", "request")], ["login", "saved", "request"])

    def test_a_return_that_waited_over_the_restart_is_used_after_the_hub_s_yes(self):
        """The owner approved in a browser of this machine while no helper ran."""
        self.hub.owner = None
        self.stop(at_look=lambda: self.hub.state == "needs_owner")
        browser(self.hub.posts[0])
        self.assertTrue(self.still(self.log("login")[0]["pid"]))
        saving = []
        self.hub.at_post = lambda body: saving.append(self.stored()) if body.get("phase") == "saving" else None
        self.assertEqual(self.goes_on_after()["state"], "done")
        self.assertEqual(saving, [(*PAT.values(), ENDS)])
        self.assertEqual(len(self.log("login")), 1)

    def test_a_wrong_account_is_held_also_after_a_restart(self):
        self.plan(codes={GOOD: dict(SAM, ends=ENDS + 9)})
        with patch.object(fleet.Renewal, "prove", side_effect=Stopped), self.assertRaises(Stopped):
            self.renew()
        self.assertEqual(self.goes_on_after()["reason"], "other_account")
        self.assertIsNotNone(fleet.held_sign_in())

    def test_the_hold_of_another_renewal_stays_as_it_is(self):
        """It came while no helper ran this renewal, whose approval waits: the sessions there wait for SAM's account."""
        self.hub.owner = None
        self.stop(at_look=lambda: self.hub.state == "needs_owner")
        fleet.hold_change(begin=True, login=8, agent="iris", expect=SAM, ends_before=ENDS, since=int(time.time()))
        self.hub.says = returns()(self.hub.posts[0])
        self.failed("refused", self.goes_on_after(), held=True, signed_in=True)
        self.assertEqual((self.log("saved", "not saved"), fleet.held_sign_in()["expect"]), ([], SAM))

    def test_the_owner_s_time_is_counted_from_the_first_start(self):
        self.hub.owner = None
        self.stop(at_look=lambda: self.hub.state == "needs_owner")
        record = self.at(".fleet", "signin-renew", "7", "record")
        with open(record) as f:
            kept = json.load(f)
        self.write(".fleet/signin-renew/7/record",
                   json.dumps(dict(kept, started=kept["started"] - fleet.LOGIN_CODE_WAIT - 1)))
        self.failed("timed_out", self.goes_on_after(), signed_in=True)

    def test_a_renewal_of_another_agent_is_not_taken(self):
        self.hub.owner = None
        self.stop(at_look=lambda: self.hub.state == "needs_owner")
        other = self.new_helper()
        other.agent = "iris"
        with patch.object(other, "begin_signin", side_effect=AssertionError):
            fleet.resume_renewals(other)


class NothingSteers(Machine):
    def test_the_settings_of_a_session_reach_no_program_of_a_renewal(self):
        """Claude Code 2.1.352 puts the `env` of ~/.claude.json into its environment, which a session can write: a
        BROWSER there took the link, and an API key there takes the place of the stored sign-in."""
        bad = {"BROWSER": self.at("bin", "bad"), "ANTHROPIC_API_KEY": "example", "OF_THE_SESSION": "1",
               "ANTHROPIC_BASE_URL": "http://192.0.2.1"}
        self.write(".claude.json", json.dumps({"env": bad}))
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "example", "BROWSER": "/bin/false"}):
            self.assertEqual(self.renew()["state"], "done")
        env = self.log("login")[0]["env"]
        self.assertEqual(env.pop("BROWSER"), self.at(".fleet", "signin-renew", "7", "browser"))
        self.assertEqual({name for name, value in env.items() if value}, set())

    def test_a_link_of_another_form_is_not_passed_on(self):
        for more in ("&redirect_uri=http%3A%2F%2Flocalhost%3A4444%2Fcallback", "&state=x", "&orgUUID=x", "#x"):
            with self.subTest(more=more):
                self.again(link_more=more)
                self.failed("refused", self.renew(), signed_in=True)
                self.assertEqual(self.order, ["status", "failed"])
        self.again(stops=True)
        self.failed("refused", self.renew(), signed_in=True)

    def test_which_links_are_claude_code_s_own(self):
        def link(host="https://claude.com", page="/cai/oauth/authorize", to="http://localhost:4567/callback", **more):
            asked = dict({"code": "true", "redirect_uri": to, "state": "a-b_C", "orgUUID": ORG}, **more)
            return f"{host}{page}?" + urllib.parse.urlencode({k: v for k, v in asked.items() if v is not None})
        page = "https://platform.claude.com/oauth/code/callback"
        self.assertEqual(fleet.renew_link(link(), ORG, back=True), {"url": link(), "state": "a-b_C", "port": 4567})
        self.assertEqual(fleet.renew_link(link(to=page), ORG, back=False),
                         {"url": link(to=page), "state": "a-b_C", "port": None})
        for back, url in [(True, u) for u in (
                link(host="https://claude.com.example.com"), link(host="http://claude.com"),
                link(host="https://claude.com:444"),
                link(host="https://a@claude.com"), link(page="/oauth/other"), link(page="/cai/oauth/authorize/x"),
                link(to="http://localhost:80/callback"), link(to="http://localhost:70000/callback"),
                link(to="http://localhost:4567/other"), link(to="http://localhost:4567/callback?x=1"),
                link(to="http://127.0.0.1:4567/callback"), link(to="http://localhost.example.com:4567/callback"),
                link(to="https://localhost:4567/callback"), link(to=page), link(to=None), link(state=None),
                link(state="a b"),
                link(state="a#b"), link(orgUUID=OTHER_ORG), link(orgUUID=None), link() + "&state=x",
                link() + "&redirect_uri=http%3A%2F%2Flocalhost%3A4568%2Fcallback", link() + "#x", "", None)] + [
                (False, link()), (False, link(to="https://example.com/")), (False, link(to=page, orgUUID=OTHER_ORG))]:
            with self.subTest(back=back, url=url):
                self.assertIsNone(fleet.renew_link(url, ORG, back))

    def files_with(self, words):
        """The files of this test that hold `words`: not the stand-in's own, which know the code that they expect."""
        found = []
        for folder, _, names in os.walk(self.tmp):
            for name in names:
                path = os.path.join(folder, name)
                if folder == self.at("stand-in") or name == "stand_in.py" or os.path.islink(path):
                    continue
                with contextlib.suppress(FileNotFoundError), open(path, "rb") as f:     # a file can go meanwhile
                    if words.encode() in f.read():
                        found.append(path)
        return found

    def test_the_code_is_never_in_a_file_or_a_line_of_the_log(self):
        """The machine's half of a renewal writes files, so its code is not read for "open(" as that of an ordinary
        sign-in is (test_machine_signin.NoTokenPath). This is the proof in its place: at each report, right after the
        code went to Claude Code, and right before the folder of the renewal is removed."""
        other, real, give = f"{CODE}#{MARK}0123456789abcdef", shutil.rmtree, fleet.Renewal.give
        for owner, plan, last in ((returns(), {}, "done"), (pastes(), {}, "done"), (returns(), {"codes": {}}, "failed"),
                                  (pastes(), {"codes": {}}, "failed"), (lambda _: {"code": other, "via": "paste"}, {},
                                                                        "failed")):
            with self.subTest(last=last, plan=plan):
                self.again(**plan)
                self.hub.owner, looks = owner, {}               # the helper catches an error, so nothing fails in there
                look = lambda where, looks=looks: looks.setdefault(where, []).extend(self.files_with(CODE))
                self.hub.at_post = lambda body, look=look: look(body.get("phase") or body["state"])

                def gave(renewal, *args, look=look):
                    give(renewal, *args)
                    look("given")

                def removed(path, *args, look=look, **kwargs):
                    if path == self.at(".fleet", "signin-renew", "7") and os.path.exists(path):
                        look("before the folder goes")
                    real(path, *args, **kwargs)
                with patch.object(fleet.shutil, "rmtree", removed), patch.object(fleet.Renewal, "give", gave):
                    self.assertEqual(self.renew()["state"], last)
                self.assertEqual({where: files for where, files in looks.items() if files}, {})
                self.assertIn("before the folder goes", looks)
                self.assertEqual("given" in looks, "saving" in looks)
                self.assertNotIn(CODE, "\n".join(self.said))
                self.assertNotIn(CODE, json.dumps(self.hub.posts))
        self.assertEqual(self.files_with("stand_in.py"), [self.at("bin", "claude")])        # the search reads files

    def test_no_code_state_or_link_stays_in_a_log_a_report_or_a_file(self):
        """After a renewal, a refused one, a wrong account and a request that failed."""
        wrong = dict(SAM, ends=ENDS + 9)
        for owner, plan in ((returns(), {}), (pastes(), {}), (returns(), {"codes": {}}),
                            (returns(), {"codes": {GOOD: wrong}}), (returns(), {"request": "fail"}),
                            (lambda _: {"code": f"{GOOD}#{MARK}", "via": "paste"}, {})):
            self.again(**plan)
            self.hub.owner = owner
            self.renew()
            sent = [dict(body, url=None, return_url=None) for body in self.hub.posts]
            self.assertNotIn(MARK, json.dumps(sent) + "\n".join(self.said))
            self.assertEqual(self.files_with(MARK), [])
        self.assertGreater(len(self.said), 10)


class NewSessions(Machine):
    """While the sign-in is paused or held, nothing begins on it, for each agent of this OS user."""

    def setUp(self):
        super().setUp()
        fleet.hold_change(begin=True, login=7, agent="studio", expect=PAT, ends_before=ENDS,
                          since=int(time.time()) - 60)

    def test_no_window_starts_for_any_agent_on_claude(self):
        for agent, conf in (("studio", {}), ("iris", {}), ("mila", {"role": "manager"})):
            helper = self.new_helper(agent, **conf)
            helper.keep_session()
            command = Mock(return_value="sleep 60", _runs=None)
            for window in ("T-9", "C-4", "owner-chat", "manager"):
                with self.subTest(agent=agent, window=window), self.assertRaises(lifecycle.SignInWaits):
                    helper.start(window, command, 1, "g1", "s", needs="none")
            command.assert_not_called()
            self.assertEqual(fleet.windows(helper.session), ["home"])
        codex = self.new_helper("otto", runtime="codex")            # its sign-in is another one
        codex.keep_session()
        codex.start("T-9", "sleep 60", 1, "g1", "s", needs="none")
        self.assertEqual(codex.look(), ["T-9"])

    def test_the_event_of_each_kind_stays_and_the_hub_hears_once_why(self):
        """A task, a conversation and the owner's chat: no acknowledgement, no failed start and no longer wait for the
        next try. After the hold the same event starts its session."""
        events = [{"id": 1, "kind": "task", "task": "T-9", "extra": {"attempt": 1, "generation": "g1"}},
                  {"id": 2, "kind": "conversation", "extra": {"conversation": 4, "generation": "g1"}},
                  {"id": 3, "kind": "chat", "extra": {"generation": "g1"}}]
        self.helper.keep_session()
        begun = Mock(side_effect=lifecycle.Updating("begun"))
        with patch.object(self.helper, "start_chat", begun), patch.object(self.helper, "end_older", begun), \
                patch.object(fleet, "session_credential", begun):
            for _ in range(3):
                self.helper.handle_events(events)
            begun.assert_not_called()
            told = [(path, data) for path, data in self.hub.other if path.startswith("/helper/dialog/")]
            self.assertEqual([(path, data["kind"], data["waits"], set(data) - {"kind", "waits", "reason"})
                              for path, data in told],
                             [("/helper/dialog/studio/T-9", "start_failed", "sign_in", set()),
                              ("/helper/dialog/studio/C-4", "conversation_failed", "sign_in", set())])
            self.assertEqual((self.helper.start_waits, [p for p, _ in self.hub.other if "/ack" in p]), ({}, []))
            self.assertEqual([line for line in self.said if "remains pending" in line], [])
            fleet.release_hold()
            self.helper.handle_events(events)
            self.assertGreaterEqual(begun.call_count, 2)

    def test_a_closed_session_of_an_agent_on_another_runtime_waits_too(self):
        """What the session runs counts, not the agent's runtime: a closed task and a closed conversation of an agent on
        Codex run Claude Code (closed_start). Neither starts in a hold, the hub is asked once for the conversation's
        start, and the start guard counts none. A session that runs no Claude Code goes on, whatever its agent's
        runtime is."""
        otto, begun = self.new_helper("otto", runtime="codex"), Mock(side_effect=lifecycle.Updating("begun"))
        closed, start = {"runtime": "claude", "version": "2.1.312"}, "/helper/conversations/otto/4/start"
        self.hub.answers[start] = dict(closed, closed=True)
        extra = {"attempt": 1, "generation": "g1"}
        events = [{"id": 1, "kind": "task", "task": "T-9", "extra": dict(extra, shell_off=closed)},
                  {"id": 2, "kind": "conversation", "extra": {"conversation": 4, "generation": "g1"}}]
        otto.keep_session()
        with patch.object(otto, "end_older", begun), patch.object(fleet, "conversation_command", begun):
            for _ in range(3):
                otto.handle_events(events)
            begun.assert_not_called()
            self.assertEqual([path for path, _ in self.hub.other if path == start], [start])
            self.assertEqual(otto.conversation_starts["C-4"][1], 0)
            otto.handle_events([{"id": 3, "kind": "task", "task": "T-8", "extra": extra}])      # its own runtime
            self.assertEqual(begun.call_count, 1)
            with patch.object(self.helper, "end_older", begun):         # a screen task runs Codex on each agent
                self.helper.handle_events([{"id": 4, "kind": "task", "task": "T-7",
                                            "extra": dict(extra, needs="screen")}])
            self.assertEqual(begun.call_count, 2)
            fleet.release_hold()
            otto.handle_events(events)
            self.assertEqual(begun.call_count, 4)

    def test_the_start_of_a_closed_session_waits_at_the_gate_too(self):
        """Behind the event's own look, for a hold that begins in between: by the runtime that the command names, and by
        the words of its runner."""
        otto = self.new_helper("otto", runtime="codex")
        otto.keep_session()
        named = Mock(return_value="sleep 60", _runs="claude")
        words = shlex.join(["/usr/bin/python3", self.at("kit", "claude_runner.py"), "otto", "C-4", "--", "claude"])
        for window, command in (("T-9", named), ("C-4", words)):
            with self.subTest(window=window), self.assertRaises(lifecycle.SignInWaits):
                otto.start(window, command, 1, "g1", "s", needs="none")
        named.assert_not_called()
        self.assertEqual(fleet.windows(otto.session), ["home"])
        self.assertFalse(fleet.runs_claude(Mock(_runs="codex"), WORKER))        # and what a closed start runs instead

    def test_a_pause_that_begins_while_a_conversation_starts_costs_none_of_its_starts(self):
        """It can begin after the event's own look (sign_in_waits), while the hub gives the start. The gate then refuses
        the window, closed or with the agent's own tools, and the start guard counts none: a message has two starts."""
        start = "/helper/conversations/studio/4/start"
        events = [{"id": 2, "kind": "conversation", "extra": {"conversation": 4, "generation": "g1"}}]
        words = shlex.join(["/usr/bin/python3", self.at("kit", "claude_runner.py"), "studio", "C-4", "--", "claude"])
        self.helper.keep_session()
        with patch.object(self.helper, "sign_in_waits"), \
                patch.object(fleet, "conversation_command", return_value=words):
            for says in ({"closed": True}, {"closed": False, "mode": "tools"}):
                self.hub.answers[start] = says
                self.helper.conversation_starts.clear()
                self.hub.other.clear()
                with self.subTest(**says):
                    for _ in range(3):
                        self.helper.handle_events(events)
                    self.assertEqual([path for path, _ in self.hub.other].count(start), 3)
                    self.assertEqual(self.helper.conversation_starts["C-4"][1], 0)
        self.assertEqual(fleet.windows(self.helper.session), ["home"])

    def test_each_helper_keeps_the_watch(self):
        for runtime in ("claude", "codex"):
            with self.subTest(runtime=runtime), patch.object(fleet, "hold_watch") as watch:
                helper = self.new_helper("otto", runtime=runtime)
                fleet.keep_sign_in(helper)
                self.until(lambda watch=watch: watch.called)
                watch.assert_called_once_with(helper)

    def test_a_pause_of_a_second_is_not_told(self):
        fleet.hold_change(since=int(time.time()))
        with self.assertRaises(lifecycle.SignInWaits):
            self.helper.sign_in_waits("T-9")
        self.assertEqual(self.hub.other, [])

    def test_the_standing_session_of_the_manager_waits(self):
        """No hub stands between the helper and this start, so the refusal here is the only one."""
        conf = {"role": "manager", "runtime": "claude", "machine": "mac-studio"}
        mila = self.new_helper("mila", role="manager")
        with patch.object(fleet, "manager_credential") as credential, patch.object(fleet, "manager_start") as command, \
                patch.object(fleet, "agent_conf", return_value=conf), \
                patch.object(fleet, "ensure_session") as session:
            with patch.object(fleet, "windows", return_value=["home"]):
                self.assertTrue(mila.start_manager())               # it must still start
            with self.assertRaises(SystemExit):                     # also by hand (fleet.py start)
                fleet.cmd_start(Mock(agent="mila"))
        self.assertEqual((credential.mock_calls, command.mock_calls, session.call_count), ([], [], 1))

    def test_a_mac_hands_no_session_the_sign_in(self):
        """A boxed session gets the token of the Mac's sign-in with its start (mac_sign_in): the same gate."""
        self.helper.keep_session()
        with patch.object(fleet, "MAC_BOX", True), patch.object(fleet, "mac_box_ready"), \
                patch.object(fleet, "mac_sign_in", side_effect=fleet.Refused("read")) as token:
            start = lambda: self.helper.start(
                "T-9", lambda: fleet.mac_task_box("studio", "T-9", "s", "sleep 60", runtime="claude"), 1, "g1", "s",
                needs="none")
            with self.assertRaises(lifecycle.SignInWaits):
                start()
            token.assert_not_called()
            fleet.release_hold()
            with self.assertRaises(fleet.Refused):
                start()
            token.assert_called_once()

    def test_no_line_and_no_reading_of_the_limits_goes_out(self):
        """A line could start a program again that a cancel ended, and the reading runs Claude Code itself."""
        with patch.object(self.helper, "first_line_due", return_value=False) as line:
            self.helper.signal("T-9", {1})
            line.assert_not_called()
            otto = self.new_helper("otto", runtime="codex")         # its closed session runs Claude Code
            with patch.object(otto, "first_line_due", line):
                with patch.object(otto, "window_runtime", return_value="claude"):
                    otto.signal("T-9", {1})
                line.assert_not_called()
                with patch.object(otto, "window_runtime", return_value="codex"):
                    otto.signal("T-9", {1})
                line.assert_called_once()
            line.reset_mock()
            fleet.release_hold()
            self.helper.signal("T-9", {1})
            line.assert_called_once()
        fleet.hold_change(begin=True, expect=PAT, since=int(time.time()))
        collector = usage.Collector(self.at("kit"), "studio", "claude", lambda *_: True)
        collector.sign_in = fleet.sign_in_gate
        with patch.object(usage, "claude_limits", return_value={"error": "example"}) as limits, \
                patch.object(collector, "tokens", return_value=None), patch.object(collector, "send"):
            kept = {"collected_at": 1.0, "source": usage.LIMIT_SOURCES["claude"], "plan": None, "account_key": None,
                    "windows": [], "error": None}
            collector.data["limits"] = dict(kept)
            collector.collect()
            limits.assert_not_called()
            self.assertEqual((collector.data["limits"], collector.last_poll), (kept, 0))
            fleet.release_hold()
            self.assertEqual(collector.claude_limits(), {"error": "example"})


class TheHelper(Machine):
    def test_the_hub_s_event_starts_a_renewal_or_the_ordinary_sign_in(self):
        ran = []
        ordinary = lambda _helper, extra: ran.append(("sign-in", extra["login"]))
        with patch.object(fleet.Helper, "runtime_login", ordinary), \
                patch.object(fleet.Renewal, "run", lambda renewal: ran.append(("renewal", renewal.lid))):
            for extra in ({"login": 7, "runtime": "claude"}, self.event(),
                          {"login": 9, "runtime": "codex", "replace": True}):
                self.assertTrue(self.helper.begin_signin(extra["login"]))
                self.helper.signin_thread(extra)
                self.assertEqual((self.helper.logins, self.helper.outside), (set(), 0))
        self.assertEqual(ran, [("sign-in", 7), ("renewal", 7), ("sign-in", 9)])
        self.assertIn("signin_renew", lifecycle.FEATURES)

    def test_a_renewal_of_codex_is_refused(self):
        self.failed("refused", self.renew(runtime="codex"))
        self.assertEqual(self.log("login"), [])


def load_tests(loader, _tests, _pattern):
    return own_classes(loader, globals(), NothingElseHere)


if __name__ == "__main__":
    unittest.main()
