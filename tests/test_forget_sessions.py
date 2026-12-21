"""A removed person's session files leave the agent's machine (the lane "What a removal still keeps", step 2; the
owner's "Yes, as recommended" of 19 November 2026): the helper's event `forget` closes the person's windows, then
deletes only the runtime's own files of their sessions, and every other file stays. Claude Code's, Codex's and the
helper's folders are in a temporary folder, and tmux and the hub are stand-ins: no window, runtime or hub runs."""
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import fleet
from leftovers import scratch_home

CLAUDE = {"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell"],
          "start": "claude --permission-mode dontAsk {chrome} {settings} {prompt}"}


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def new_ids(n):
    return [str(uuid.uuid4()) for _ in range(n)]


class Forget(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-forget-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.claude, self.codex, self.home = self.root / "claude", self.root / "codex", self.root / "fleet"
        self.chats = self.root / "fleet-chats"
        for p in (patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.claude), "CODEX_HOME": str(self.codex)}),
                  patch.object(fleet, "HOME", str(self.home)), patch.object(fleet, "CHATS", str(self.chats)),
                  patch.object(fleet, "SESSIONS", str(self.home / "sessions")),
                  patch.object(fleet, "CLAUDE_TMP", str(self.root / "tmp")),
                  # D1: the runtime's temporary folder in /tmp, and its copy in TMPDIR (hubsetup.agents_apart)
                  patch.object(fleet, "CLAUDE_TMPS", (str(self.root / "tmp"), str(self.root / "tmpdir")), create=True),
                  patch.object(fleet, "tmux", self.tmux), patch.object(fleet, "http", self.http)):
            p.start()
            self.addCleanup(p.stop)
        self.helper = fleet.Helper("alpha", CLAUDE)
        self.notes, self.killed, self.asked, self.open, self.running = [], [], [], [], {}
        self.helper.say = self.notes.append
        self.helper.look = lambda: list(self.open)
        self.helper.task_windows = lambda: [(w, "g1", 1, s, None, "none") for w, s in self.running.items()
                                            if w in self.open]

    def tmux(self, *args, **kw):
        if args[0] == "kill-window":
            self.killed.append(args[-1].rsplit(":=", 1)[1])
            self.open = [w for w in self.open if w != self.killed[-1]]
        return subprocess.CompletedProcess(args, 0, "", "")

    def http(self, method, path, data=None, timeout=40):
        self.asked.append((method, path, data))
        return 200, {"ok": True}

    def file(self, path, text="words of the person\n", age=0):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        if age:
            os.utime(path, (time.time() - age, time.time() - age))
        return path

    def rollout(self, thread, first, prompt="", age=0):
        return self.file(self.codex / "sessions" / "2026" / "11" / "16" / f"rollout-2026-11-16T10-00-00-{thread}.jsonl",
                         json.dumps({"type": "session_meta", "payload": dict(first, id=thread)}) + "\n" +
                         json.dumps({"type": "response_item", "payload": {"type": "message", "role": "user",
                                     "content": [{"type": "input_text", "text": prompt}]}}) + "\n", age=age)

    def test_their_windows_end_first_then_only_their_sessions_files_go_until_none_is_left(self):
        """What goes: their task session's files (Claude's, a screen runner's), a session that their task window ran
        before its records reached the hub, a Codex session of three days ago with its subagents and a fork, their
        closed conversation's transcripts, the helper's own files of their windows, and their windows' session logs
        and runner folders (architecture item R18: a log holds the session's prompts, its answers and its tools'
        output, so a later session of the agent with a shell could read the person's words there), and a symbolic link
        at one of those names, the link alone (round 7: no helper makes one, and a session of that window can leave
        one). Their conversation window closes at once, and the files wait for their task windows' stops. The first
        pass that finds nothing more ends the event, so a late line of a closed program goes too. What stays: other
        sessions' files, a transcript of their conversation's number from before it began (an older database's), other
        windows' and agents' files, each file behind a symbolic link, and the project to which a link at another
        conversation's folder points."""
        theirs, unsent, codex, other, owner_chat, closed, early = new_ids(7)
        checkout = self.root / "fleet-alpha"
        checkout.mkdir()
        (self.chats / "7").mkdir(parents=True)
        (self.chats / "8").symlink_to(checkout)
        project = self.claude / "projects" / re.sub(r"[^A-Za-z0-9-]", "-", os.path.realpath(checkout))
        chat = self.claude / "projects" / re.sub(r"[^A-Za-z0-9-]", "-", os.path.realpath(self.chats / "7"))
        since = time.time() - 3600
        gone = [self.file(project / f"{theirs}.jsonl"), self.file(project / theirs / "subagents" / "agent-a1.jsonl"),
                self.file(project / theirs / "tool-results" / "r1.txt"),
                self.file(self.claude / "projects" / "-home-alpha-other" / f"{theirs}.jsonl"),
                self.file(self.claude / "file-history" / theirs / "0507a50b3cad4720@v2"),
                self.file(self.claude / "tasks" / theirs / "1.json"), self.file(self.home / f"screen-{theirs}.jsonl"),
                self.file(self.root / "tmp" / project.name / theirs / "tasks" / "b1.output"),
                self.file(self.root / "tmpdir" / project.name / theirs / "scratchpad" / "notes.md"),
                self.file(project / f"{unsent}.jsonl"), self.file(self.claude / "session-env" / unsent / "hook.sh"),
                self.file(chat / f"{closed}.jsonl"),
                self.file(chat / f"{early}.jsonl", age=3600 + fleet.FORGET_SKEW / 2),
                self.file(self.home / "sessions" / "alpha.C-7.0123456789abcdef.md"),
                self.file(self.home / "sessions" / "alpha.T-40.0123456789abcdef.json"),
                self.file(self.home / "logs" / "alpha" / "C-7.log"), self.file(self.home / "logs" / "alpha" / "C-7.log.1"),
                self.file(self.home / "logs" / "alpha" / "T-40.log.2"),
                self.file(self.home / "runners" / "alpha" / "C-7" / "inbox" / "0001-ab.json"),
                self.file(self.home / "runners" / "alpha" / "T-40" / "state.json")]
        root, kid, grandkid, fork, stranger = new_ids(5)
        gone += [self.rollout(root, {"session_id": root}, f"Answer. [fleet-session {codex}]", age=3 * 86400),
                 self.rollout(kid, {"session_id": root, "parent_thread_id": root, "forked_from_id": root,
                                    "source": {"subagent": {"thread_spawn": {"parent_thread_id": root}}}}),
                 self.rollout(grandkid, {"source": {"subagent": {"thread_spawn": {"parent_thread_id": kid}}}}),
                 self.rollout(fork, {"session_id": fork, "forked_from_id": root})]
        outside = self.root / "outside"
        stays = [self.file(project / f"{other}.jsonl"), self.file(self.claude / "file-history" / other / "x@v2"),
                 self.file(self.root / "tmp" / project.name / other / "scratchpad" / "notes.md"),
                 self.file(self.root / "tmpdir" / project.name / other / "scratchpad" / "notes.md"),
                 self.file(project / f"{owner_chat}.jsonl"),
                 self.file(chat / f"{owner_chat}.jsonl", age=3600 + 2 * fleet.FORGET_SKEW),
                 self.file(self.home / "sessions" / "alpha.T-400.0123456789abcdef.md"),
                 self.file(self.home / "sessions" / "alpha.owner-chat.0123456789abcdef.md"),
                 self.file(self.home / "sessions" / "beta.T-40.0123456789abcdef.md"),
                 self.rollout(stranger, {"session_id": stranger}, f"Other work. [fleet-session {other}]"),
                 self.file(outside / "projects" / f"{theirs}.jsonl"), self.file(outside / "env" / "keep.txt"),
                 self.file(self.home / "logs" / "alpha" / "T-400.log"),
                 self.file(self.home / "logs" / "alpha" / "owner-chat.log"),
                 self.file(self.home / "logs" / "beta" / "C-7.log"),
                 self.file(self.home / "runners" / "alpha" / "T-41" / "state.json"),
                 self.file(outside / "runner" / "state.json")]
        (self.claude / "projects" / "linked").symlink_to(outside / "projects")
        (self.claude / "session-env" / theirs).symlink_to(outside / "env")
        (project / theirs / "pasted.txt").symlink_to(outside / "env" / "keep.txt")
        (self.home / "logs" / "alpha" / "C-8.log").symlink_to(outside / "env" / "keep.txt")
        (self.home / "runners" / "alpha" / "C-8").symlink_to(outside / "runner")
        self.open = ["owner-chat", "C-7", "T-40", "T-41", "T-400", "T-99"]
        self.running = {"T-40": unsent, "T-41": other, "T-99": theirs}
        event = {"id": 9, "kind": "forget", "extra": {"conversations": [[7, since], [8, since]], "tasks": [40],
                                                      "sessions": [theirs, codex]}}
        with self.assertRaises(fleet.Refused):          # their conversation window closes, and their task windows wait
            self.helper.handle(event)
        self.assertEqual(self.killed, ["C-7"])
        self.open.remove("T-40")                        # its stop closed it
        with self.assertRaises(fleet.Refused):          # T-99 runs one of their sessions
            self.helper.handle(event)
        self.assertEqual([p for p in gone if not p.exists()], [])
        self.open.remove("T-99")
        with self.assertRaises(fleet.Refused):          # the files go, and the next poll looks once more
            self.helper.handle(event)
        self.assertEqual([p for p in gone if os.path.lexists(p)], [])
        late = self.file(project / f"{unsent}.jsonl")   # the last line of a program that its window's close ended
        with self.assertRaises(fleet.Refused):
            self.helper.handle(event)
        self.assertFalse(late.exists())
        self.assertEqual(self.asked, [])
        self.helper.handle(event)                       # nothing more is left: the ack
        self.assertEqual(self.asked, [("POST", "/helper/ack/alpha", {"ids": [9]})])
        self.assertEqual([p for p in stays if not p.exists()], [])
        self.assertFalse((project / theirs).exists())
        self.assertFalse((self.chats / "7").exists())               # its empty working folder goes too
        self.assertTrue(chat.is_dir())                              # its project keeps the older transcript
        self.assertTrue((self.claude / "session-env" / theirs).is_symlink())
        self.assertTrue((self.chats / "8").is_symlink())
        for link in (self.home / "logs" / "alpha" / "C-8.log", self.home / "runners" / "alpha" / "C-8"):
            self.assertFalse(os.path.lexists(link), link)       # the link alone: what it points to stays (stays)
        self.assertEqual(self.killed, ["C-7"])
        self.assertFalse(any(theirs in note or "/" in note for note in self.notes), self.notes)

    def test_an_ended_windows_log_and_runner_folder_go_a_day_later_and_beyond_the_newest_ones(self):
        """The session log ring and runner folder of a task or a conversation hold its prompts and its tools' output,
        up to 3 MiB a window, and a busy agent runs thousands of tasks: nothing removed them, and the disk filled for
        the life of the machine. The sweep removes an ended window's RUNNER_KEEP seconds after its last change (it
        stays for `fleet.py logs` after the end), and each beyond the newest RUNNER_KEEP_MOST at once. A live
        window's, the standing sessions', another agent's and what a link points to stay; a symbolic link at an ended
        window's name, which no helper makes and a session of that window can leave (architecture item R18, round 7),
        goes at once, the link alone."""
        logs, runners, day = self.home / "logs" / "alpha", self.home / "runners" / "alpha", 86400

        def aged(path, age):
            os.utime(path, (time.time() - age, time.time() - age), follow_symlinks=False)
            return path
        old = [self.file(logs / "T-1.log", age=2 * day), self.file(logs / "T-1.log.1", age=2 * day),
               self.file(logs / "C-3.log", age=2 * day), self.file(runners / "T-1" / "state.json", age=2 * day)]
        aged(runners / "T-1", 2 * day)
        stays = [self.file(logs / "T-2.log", age=2 * day), self.file(runners / "T-2" / "state.json", age=2 * day),
                 self.file(logs / "T-5.log", age=3600), self.file(logs / "T-7.log", age=60),
                 self.file(logs / "manager.log", age=9 * day), self.file(logs / "owner-chat.log", age=9 * day),
                 self.file(self.home / "logs" / "beta" / "T-1.log", age=2 * day),
                 self.file(self.root / "outside" / "state.json")]
        aged(runners / "T-2", 2 * day)
        (runners / "T-8").symlink_to(self.root / "outside")
        aged(runners / "T-8", 2 * day)
        (logs / "T-9.log").symlink_to(logs / "owner-chat.log")      # an hour old: a link goes at once all the same
        aged(logs / "T-9.log", 3600)
        (logs / "T-2.log.1").symlink_to(logs / "owner-chat.log")    # a live window's: its next start removes it
        self.helper.started = lambda: {"T-2": "a live task's start"}
        self.helper.sweep_sessions()
        self.assertEqual([p for p in old if os.path.lexists(p)], [])
        self.assertFalse(os.path.lexists(runners / "T-1"))
        self.assertEqual([p for p in stays if not p.exists()], [])
        self.assertEqual([os.path.lexists(p) for p in (runners / "T-8", logs / "T-9.log", logs / "T-2.log.1")],
                         [False, False, True])
        with patch.object(fleet, "RUNNER_KEEP_MOST", 1):        # T-7 stays as the newest one
            self.helper.sweep_sessions()
        self.assertFalse(os.path.lexists(logs / "T-5.log"))
        self.assertTrue((logs / "T-7.log").exists() and (logs / "T-2.log").exists())
        self.helper.started = lambda: None                      # tmux gave no answer: everything stays
        with patch.object(fleet, "RUNNER_KEEP", 0):
            self.helper.sweep_sessions()
        self.assertTrue((logs / "T-7.log").exists())

    def test_an_event_with_an_id_that_is_no_uuid_deletes_nothing_and_is_acked(self):
        """A session id is a part of each path that goes, so one that is not a UUID makes the event no event of the
        contract (".." would name the folder of all transcripts): nothing is closed or deleted, and it is acked."""
        session = new_ids(1)[0]
        kept = self.file(self.claude / "projects" / "-home-alpha-fleet-alpha" / f"{session}.jsonl")
        self.open, self.running = ["T-40"], {"T-40": session}
        self.helper.handle({"id": 3, "kind": "forget", "extra": {"tasks": [40], "sessions": [session, ".."]}})
        self.assertTrue(kept.exists())
        self.assertEqual(self.killed, [])
        self.assertEqual(self.asked, [("POST", "/helper/ack/alpha", {"ids": [3]})])


class TempAtImport(unittest.TestCase):
    """Tess T-12928 finding 5 and finding 1: what fleet.py takes of the temporary folder and the umask."""

    def start(self, tmpdir):
        "repr of fleet.CLAUDE_TMPS in a new Python whose tempfile.gettempdir fails, as on a full disk."
        program = ("import sys, tempfile\nsys.path.insert(0, %r)\n"
                   "def full(*a):\n    raise FileNotFoundError('No usable temporary directory found in [...]')\n"
                   "tempfile.gettempdir = full\nimport fleet\nprint(repr(fleet.CLAUDE_TMPS))\n"
                   % os.path.dirname(os.path.abspath(fleet.__file__)))
        env = {k: v for k, v in os.environ.items() if k != "TMPDIR"}
        if tmpdir:
            env["TMPDIR"] = tmpdir
        return subprocess.run([sys.executable, "-c", program], env=env, capture_output=True, text=True, timeout=120)

    def test_finding_5_fleet_starts_when_no_temporary_folder_is_usable(self):
        """Bug: fleet.py asks tempfile.gettempdir() when it is imported, which raises on a full disk, so no command of
        fleet.py starts: not the helper, not the one that would clear the disk."""
        me = f"claude-{os.getuid()}"
        r = self.start("/home/fleet-ada/.tmp")
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertEqual(r.stdout.strip(), repr((os.path.join("/tmp", me), "/home/fleet-ada/.tmp/" + me)))
        r = self.start(None)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertEqual(r.stdout.strip(), repr((os.path.join("/tmp", me),)))

    def test_finding_1_the_helper_sets_its_own_umask_on_linux(self):
        """Bug: the manager's UMask=0077 does not hold (Ubuntu's pam_umask sets 0002 after it), so the helper, its
        runtime and its sessions leave files in the shared /tmp open to every other agent's user."""
        with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet.os, "umask", return_value=0o002) as um:
            fleet.private_umask()
        um.assert_called_once_with(0o077)
        with patch.object(fleet.sys, "platform", "darwin"), patch.object(fleet.os, "umask") as um:
            fleet.private_umask()
        um.assert_not_called()
        start = inspect.getsource(fleet.cmd_run)
        self.assertLess(start.index("private_umask()"), start.index("Helper(agent, conf)"),
                        "before the helper starts anything")


if __name__ == "__main__":
    unittest.main()
