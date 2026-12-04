"""The configuration ref (2026-10-17): the hub writes the owner's changes to its own branch, so a developer's push
to the code branch cannot refuse an owner write. In-process hub and temporary Git repositories; no fleet or AI calls.

The defect this measures: on 16 and 17 October the owner lost three writes (the Channels pages, his phone
registration) because `commit_kit_file` compared the hub checkout with `origin/main`, which every developer push
moved. `test_the_one_branch_shape_refused_the_write` keeps that behaviour under a test, so the two shapes stand
side by side.
"""
import ast
import contextlib
import http.server
import inspect
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
import uuid

import hub
import lifecycle
from test_ui_api import OwnerAPI
from leftovers import ROOT

SCRIPT = Path(ROOT) / "config-ref.sh"


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (ConfigRef, Migration, KeyedGit, HardenedGit, KeyedGitWithRealGit, OriginMove):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}}}
PROFILE = """# Profile: vps

Written by the owner. Agents cannot change it.

**Character.** Careful.

**Responsible for.** Checks.

**May do without asking.** Read files.

**Must ask first.** Spending.
"""


class Stopped(BaseException):
    """The hub process ends here: nothing in the hub catches it, as nothing runs after a kill."""


class ConfigRef(OwnerAPI):
    """A repository in the shape the fleet runs after the split: origin carries `main` (the code) and `config` (what
    the fleet runs), the hub checkout is on `config`."""

    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(TEAM))
        self.root = Path(tempfile.mkdtemp(prefix="fleet-config-ref-"))
        seed = self.root / "seed"
        (seed / "profiles").mkdir(parents=True)
        (seed / "knowledge/owner").mkdir(parents=True)
        (seed / "team.json").write_text(json.dumps(TEAM, indent=2) + "\n")
        (seed / "profiles/vps.md").write_text(PROFILE)
        (seed / "knowledge/owner/brand.md").write_text("# Brand\n\nSource: brand.pdf · added 2026-10-01\n\nBlue.\n")
        (seed / "hub.py").write_text("# the hub\nVERSION = 1\n")
        (seed / "RULES.md").write_text("# Rules\n")
        git("init", "-q", str(seed))
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "seed", cwd=seed)
        git("branch", hub.CONFIG_BRANCH, cwd=seed)
        git("clone", "-q", "--bare", str(seed), str(self.root / "origin.git"))
        git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(self.root / "origin.git"), str(self.root / "kit"))
        self.kit = self.root / "kit"
        hub.CFG["team_path"] = str(self.kit / "team.json")
        hub._revision_cache.update(at=0.0, value=None)
        hub._code_diffs.clear()
        self.seeded = git("rev-parse", "HEAD", cwd=self.kit)

    def tearDown(self):
        super().tearDown()
        hub.CFG.pop("team_path", None)
        hub._revision_cache.update(at=0.0, value=None)
        hub._code_diffs.clear()
        shutil.rmtree(str(self.root), ignore_errors=True)

    # ---- helpers

    def push(self, branch, write, message):
        """One push to origin by somebody who is not the hub: a developer, or an agent with a task output."""
        work = self.root / ("work-" + branch.replace("/", "-") + str(len(list(self.root.iterdir()))))
        git("clone", "-q", "-b", branch, str(self.root / "origin.git"), str(work))
        write(work)
        git("add", "-A", cwd=work)
        git("commit", "-q", "-m", message, cwd=work)
        git("push", "-q", "origin", "HEAD:" + branch, cwd=work)
        return git("rev-parse", "HEAD", cwd=work)

    def code_change(self, work):
        (work / "hub.py").write_text("# the hub\nVERSION = 2\n")

    def team_bytes(self, **change):
        team = json.loads(json.dumps(TEAM))
        team["agents"]["vps"].update(change)
        return (json.dumps(team, indent=2) + "\n").encode()

    def write_team(self, **change):
        return hub.commit_kit_file("team.json", self.team_bytes(**change), "Owner changed the settings of vps")

    def ref(self, name):
        return git("rev-parse", name, cwd=self.root / "origin.git")

    # ---- what the split is for

    def test_a_code_push_to_main_leaves_an_owner_write_working(self):
        pushed = self.push(hub.CODE_BRANCH, self.code_change, "Developer changed the hub")
        commit = self.write_team(can=["shell", "web"])
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), commit)           # the owner's change is on the configuration ref
        self.assertEqual(self.ref(hub.CODE_BRANCH), pushed)             # the developer's commit stays the code tip
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), commit)
        self.assertEqual(hub.kit_revision(fresh=True), commit)          # kit_revision follows the configuration ref
        self.assertEqual(git("rev-parse", "HEAD~1", cwd=self.kit), self.seeded)   # no code came with it
        self.assertEqual(json.loads((self.kit / "team.json").read_text())["agents"]["vps"]["can"], ["shell", "web"])
        self.assertEqual((self.kit / "hub.py").read_text(), "# the hub\nVERSION = 1\n")

    def test_the_one_branch_shape_refused_the_write(self):
        """The defect, as it was: one branch for code and configuration, and a developer push refuses the write.
        The new code on a pilot that has not split yet behaves exactly like the old code, which is what lets the
        deployment restart the hub before it creates the ref."""
        git("checkout", "-q", hub.CODE_BRANCH, cwd=self.kit)
        git("push", "-q", "origin", "--delete", hub.CONFIG_BRANCH, cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        self.push(hub.CODE_BRANCH, self.code_change, "Developer changed the hub")
        with self.assertRaises(hub.Refusal) as caught:
            self.write_team(can=["shell", "web"])
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("does not run", str(caught.exception))

    def test_many_code_pushes_leave_every_owner_write_working(self):
        for n in range(3):
            self.push(hub.CODE_BRANCH, lambda work, n=n: (work / "hub.py").write_text(f"VERSION = {n + 2}\n"),
                      f"Developer push {n}")
            self.write_team(can=["shell"] if n % 2 else ["shell", "web"])
        self.assertEqual(hub.kit_revision(fresh=True), self.ref(hub.CONFIG_BRANCH))
        self.assertEqual(len(git("log", "--oneline", hub.CONFIG_BRANCH, cwd=self.root / "origin.git").splitlines()), 4)

    # ---- what still stops a write

    def test_an_output_push_to_the_configuration_ref_is_taken_in(self):
        """An agent's task output on the configuration ref changes no Fleet file, so the hub takes it in and
        commits on top of it instead of refusing the owner."""
        def output(work):
            (work / "outputs/T-1").mkdir(parents=True)
            (work / "outputs/T-1/result.md").write_text("# Done\n")
        pushed = self.push(hub.CONFIG_BRANCH, output, "Worker vps: output of T-1")
        commit = self.write_team(can=["shell", "web"])
        self.assertEqual(git("rev-parse", "HEAD~1", cwd=self.kit), pushed)
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), commit)
        self.assertTrue((self.kit / "outputs/T-1/result.md").exists())

    def test_code_on_the_configuration_ref_refuses_the_write(self):
        """A deployment, and only a deployment, puts code on the configuration ref: the hub refuses to move its
        checkout past the code that it serves, which is what turned every machine "behind" twice on 2026-10-16."""
        pushed = self.push(hub.CONFIG_BRANCH, self.code_change, "A deployment merged the code")
        with self.assertRaises(hub.Refusal) as caught:
            self.write_team(can=["shell", "web"])
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("does not run", str(caught.exception))
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), self.seeded)      # the checkout stayed
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), pushed)                      # and wrote nothing

    def test_a_hub_ahead_of_its_own_ref_refuses_the_write(self):
        git("commit", "-q", "--allow-empty", "-m", "a commit that origin lacks", cwd=self.kit)
        with self.assertRaises(hub.Refusal) as caught:
            self.write_team(can=["shell", "web"])
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("lacks commits that the hub has", str(caught.exception))

    def test_a_checkout_put_back_on_the_code_branch_writes_nothing(self):
        """After the split the hub must never push the owner's change to the branch that the developers hold."""
        git("checkout", "-q", hub.CODE_BRANCH, cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        with self.assertRaises(hub.Refusal) as caught:
            self.write_team(can=["shell", "web"])
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("which the developers push", str(caught.exception))
        self.assertEqual(self.ref(hub.CODE_BRANCH), self.seeded)
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), self.seeded)

    def test_a_tag_named_like_the_configuration_ref_leaves_the_checkout_on_its_branch(self):
        """A plain fetch of origin brings in a tag `config`, and then `git symbolic-ref --short HEAD` gives
        "heads/config". checkout_branch reads the name in full and cuts it, so the helper, the server service and the
        verify step still see the configuration ref (the config refspec piece's readers, measured with git 2.53,
        3 December 2026)."""
        git("update-ref", "refs/tags/" + hub.CONFIG_BRANCH, "HEAD", cwd=self.kit)
        self.assertEqual(lifecycle.checkout_branch(str(self.kit)), hub.CONFIG_BRANCH)
        self.assertEqual(hub.config_branch(), hub.CONFIG_BRANCH)
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.kit / ".git")}):   # config_branch's git, not its file
            self.assertEqual(hub.config_branch(), hub.CONFIG_BRANCH)

    def test_a_detached_checkout_has_no_configuration_ref(self):
        git("checkout", "-q", "--detach", "HEAD", cwd=self.kit)
        self.assertIsNone(hub.config_branch())
        with self.assertRaises(hub.Refusal) as caught:
            self.write_team(can=["shell", "web"])
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("on no branch", str(caught.exception))

    # ---- a write whose push landed and whose fast-forward did not (7 November 2026)

    def settings(self, **change):
        """The owner's settings write of vps (save_agent_settings) on the team.json that the hub reads now, as its
        owner command runs it: in the turn of the hub's writes with no LOCK held (ui_command unlocked, kit_turn), so
        that its git runs outside LOCK. It commits, then applies the team and asks the machine of vps to follow."""
        with hub.kit_turn():
            _, current, _ = hub.team_view(hub.kit_revision(fresh=True))
            return hub.save_agent_settings("vps", dict(change, base_sha256=current))

    def cut_after_push(self, how, write=None, **change):
        """One write of team.json whose push lands, after which the push answers as failed (`answer`), the hub's
        fetch fails (`fetch`), its fast-forward fails (`move`), or the hub stops (`stop`). The write is the owner's
        settings write of vps unless `write` is given. The machine of vps has reported. Gives the commit that reached
        the ref."""
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES('vps',?,?)",
              (json.dumps({"revision": self.seeded}), hub.now()))
        real_move, real_git, real_run, cut = hub.move_kit, hub.git_kit, subprocess.run, []

        def move_kit(target):
            if how == "move" and not cut:
                cut.append(target)
                return "the fast-forward failed: Unable to create '.git/index.lock': File exists."
            return real_move(target)

        def git_kit(*args, **kwargs):
            if how in ("fetch", "stop") and args[:1] == ("fetch",) and not cut and \
                    self.ref(hub.CONFIG_BRANCH) != self.seeded:
                cut.append(args)
                if how == "stop":
                    raise Stopped()
                return 128, "", "fatal: the remote end hung up unexpectedly"
            return real_git(*args, **kwargs)

        real_push = hub.kit_push

        def run(argv, *args, **kwargs):     # the write's move of the ref: update-ref in the bare origin (R15)
            done = real_run(argv, *args, **kwargs)
            if how == "answer" and not cut and ("push" in argv or "update-ref" in argv):
                cut.append(argv)
                return subprocess.CompletedProcess(argv, 128, "", "fatal: the remote end hung up unexpectedly")
            return done

        def kit_push(argv):             # the push of commit_kit_file (in a process group of its own)
            done = real_push(argv)
            if how == "answer" and not cut:
                cut.append(argv)
                return 128, "", "fatal: the remote end hung up unexpectedly"
            return done
        write = write or (lambda: self.settings(**change))
        with mock.patch.object(hub, "move_kit", move_kit), mock.patch.object(hub, "git_kit", git_kit), \
                mock.patch.object(subprocess, "run", run), mock.patch.object(hub, "kit_push", kit_push):
            if how == "stop":
                with self.assertRaises(Stopped):
                    write()
            else:
                with self.assertRaises(hub.Refusal) as caught:
                    write()
                self.assertEqual(caught.exception.status, 502 if how == "answer" else 500)
        self.assertEqual(len(cut), 1)
        pushed = self.ref(hub.CONFIG_BRANCH)
        self.assertEqual(self.ref(hub.CONFIG_BRANCH + "~1"), self.seeded)         # the push landed
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), self.seeded)      # and the checkout stayed
        self.assertEqual(hub.agents()["vps"]["can"], ["shell"])                    # as did the team in memory
        self.assertIsNone(self.asked())                                             # and nobody was asked
        return pushed

    def asked(self):
        row = hub.q1("SELECT state, desired FROM machine_updates WHERE agent='vps'")
        return (row["state"], row["desired"]) if row else None

    def test_a_write_whose_fast_forward_failed_is_taken_back_and_then_made_again(self):
        """The reviewers of the cut-off release run (7 November 2026): the push landed and the hub's own fast-forward
        failed. The commit stood on the ref and not in the checkout, the steps of its write after it never ran, and
        every later write of team.json was refused ("carries changes that the hub does not run") until a reload or a
        release, which took the commit in without those steps. The write was answered as failed, so the next write
        first takes the commit back, and the owner's same change, sent again, is a new write with every step."""
        pushed = self.cut_after_push("move", can=["shell", "web"])
        with mock.patch.object(hub, "apply_team", wraps=hub.apply_team) as applied:
            answer = self.settings(can=["shell", "web"])
        undo = git("rev-parse", "HEAD~1", cwd=self.kit)
        self.assertEqual(git("rev-parse", "HEAD~2", cwd=self.kit), pushed)
        self.assertEqual(git("show", "-s", "--format=%an: %s", undo, cwd=self.kit),
                         'Fleet hub: Revert "Owner changed the settings of vps"')
        self.assertEqual({answer["revision"], self.ref(hub.CONFIG_BRANCH)}, {git("rev-parse", "HEAD", cwd=self.kit)})
        self.assertEqual(applied.call_count, 1)                                     # by the write's own steps
        self.assertEqual(hub.agents()["vps"]["can"], ["shell", "web"])
        self.assertEqual(self.asked(), ("requested", answer["revision"]))
        self.assertIsNone(hub.kv_get(hub.KIT_PUSHED))

    def test_a_write_read_before_it_was_taken_back_goes_on_from_the_team_the_hub_runs(self):
        """Any write takes the commit back first, so a write read before that is no older than the ref: nothing of
        the failed change comes back, and nothing of the new one is lost."""
        pushed = self.cut_after_push("fetch", can=["shell", "web"])
        answer = self.settings(title="Checks")
        vps = json.loads(git("show", f"{answer['revision']}:team.json", cwd=self.kit))["agents"]["vps"]
        self.assertEqual((vps["can"], vps["title"]), (["shell"], "Checks"))
        self.assertEqual(git("rev-parse", "HEAD~2", cwd=self.kit), pushed)
        self.assertEqual(hub.agents()["vps"]["can"], ["shell"])

    def test_a_write_of_another_kind_applies_nothing_of_the_commit_it_takes_back(self):
        """A team.json write that has more steps than apply_team (a removal forgets the agent's key; a rename moves its
        records; a join keeps the server's key) is never half done: a task's output or a knowledge file, which
        agents write all day, takes the commit back and applies nothing of it. A machine that took the commit at a
        task's start meanwhile is asked to follow the ref again."""
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('vps',?,?,'owner')", ("a" * 64, hub.now()))
        team = json.loads(json.dumps(TEAM))
        del team["agents"]["vps"]
        removal = (json.dumps(team, indent=2) + "\n").encode()
        pushed = self.cut_after_push("move", write=lambda: hub.commit_kit_file("team.json", removal,
                                                                               "Owner removed agent vps"))
        hub.q("UPDATE machine_status SET data=? WHERE agent='vps'", (json.dumps({"revision": pushed}),))
        commit = hub.commit_kit_file("knowledge/owner/brand.md", b"# Brand\n\nGreen.\n", "Owner changed brand.md")
        undo = git("rev-parse", "HEAD~1", cwd=self.kit)
        self.assertEqual((git("rev-parse", "HEAD~2", cwd=self.kit), self.ref(hub.CONFIG_BRANCH)), (pushed, commit))
        self.assertIn("vps", json.loads(git("show", f"{commit}:team.json", cwd=self.kit))["agents"])
        self.assertIn("vps", hub.agents())
        self.assertIsNotNone(hub.q1("SELECT 1 FROM agent_keys WHERE agent='vps'"))
        self.assertEqual(self.asked(), ("requested", undo))

    def test_a_push_that_lands_with_no_answer_is_taken_back_too(self):
        """The mark is written before the push: a push that lands and answers as failed is the hub's own as well."""
        pushed = self.cut_after_push("answer", can=["shell", "web"])
        answer = self.settings(can=["shell", "web"])
        self.assertEqual(git("rev-parse", "HEAD~2", cwd=self.kit), pushed)
        self.assertEqual((git("rev-parse", "HEAD", cwd=self.kit), hub.agents()["vps"]["can"]),
                         (answer["revision"], ["shell", "web"]))

    def test_the_hub_start_takes_back_a_write_that_a_stop_cut_off(self):
        """The hub stopped between the push and its fast-forward, so the write's steps never ran: its next start
        takes the commit back before the timers and the server start, and the hub runs what the ref holds."""
        pushed = self.cut_after_push("stop", can=["shell", "web"])
        hub.settle_kit_push()
        undo = self.ref(hub.CONFIG_BRANCH)
        self.assertEqual(self.ref(hub.CONFIG_BRANCH + "~1"), pushed)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), self.seeded)
        self.assertTrue(hub.same_code(self.seeded, undo))
        self.assertEqual(hub.agents()["vps"]["can"], ["shell"])
        self.assertIsNone(hub.kv_get(hub.KIT_PUSHED))
        self.settings(can=["shell", "web"])                         # sent again: a plain write
        self.assertEqual(git("rev-parse", "HEAD~1", cwd=self.kit), undo)
        self.assertEqual(hub.agents()["vps"]["can"], ["shell", "web"])
        start = inspect.getsource(hub.main)         # the hub's start runs it, before the release asks every machine,
        self.assertLess(start.index("kit_leftovers_ended("), start.index("settle_kit_push()"))    # after a stop's push,
        self.assertLess(start.index("kit_push_row_of(db_path)"), start.index("take_restore(db_path)"))  # also of
        self.assertIn("kit_leftovers_ended(replaced_push if restored else None, bool(restored))", start)    # the
        #                                                               records replaced, and the copy's own row
        self.assertLess(start.index("settle_kit_push()"), start.index("settle_releases(ask=not restored)"))

    def test_the_hub_start_raises_nothing_and_leaves_what_it_cannot_do_to_the_next_write(self):
        """A step of the hub's start never stops it, because a hub that cannot start cannot be reached."""
        pushed = self.cut_after_push("stop", can=["shell", "web"])
        real = hub.git_kit

        def no_fetch(*args, **kwargs):
            return (128, "", "fatal: unable to access") if args[:1] == ("fetch",) else real(*args, **kwargs)
        with mock.patch.object(hub, "git_kit", no_fetch):
            hub.settle_kit_push()
        with mock.patch.object(hub, "undo_kit_push", side_effect=RuntimeError("a row that raises")):
            hub.settle_kit_push()
        with mock.patch.object(hub, "undo_kit_push", return_value="the push of the commit that undoes it failed"):
            hub.settle_kit_push()
        self.assertEqual((hub.kv_get(hub.KIT_PUSHED), self.ref(hub.CONFIG_BRANCH)), (pushed, pushed))
        self.settings(can=["shell", "web"])
        self.assertEqual(git("rev-parse", "HEAD~2", cwd=self.kit), pushed)
        self.assertEqual(hub.agents()["vps"]["can"], ["shell", "web"])

    def test_a_commit_that_the_checkout_took_in_meanwhile_is_never_taken_back(self):
        """A reload onto the ref's revision (reload_team), or the end of a server's rename (finish_machine_rename),
        takes the commit in with the mark still there. A write without LOCK or a release run that read the checkout
        before that must not take back what the hub runs now (both reviewers of the last round)."""
        pushed = self.cut_after_push("move", can=["shell", "web"])
        with hub.LOCK:
            hub.reload_team(pushed)
        self.assertIsNone(hub.undo_kit_push(pushed))
        self.assertEqual((self.ref(hub.CONFIG_BRANCH), git("rev-parse", "HEAD", cwd=self.kit)), (pushed, pushed))
        self.assertIsNone(hub.kv_get(hub.KIT_PUSHED))
        self.assertEqual(hub.agents()["vps"]["can"], ["shell", "web"])
        answer = self.settings(title="Checks")                     # the next write is a plain one
        self.assertEqual(git("rev-parse", answer["revision"] + "~1", cwd=self.kit), pushed)

    def test_the_hub_start_ends_a_push_that_a_stop_left_alive_before_it_reads_the_ref(self):
        """The reader's SHOULD of config-ref round 13, with Door's rule, and the readers' points of round 14: the hub's
        unit has KillMode=process, so a stop ends the hub's process alone, and a push of commit_kit_file (its git push,
        receive-pack, a hook) could land after the next start read the ref. The push runs in a process group of its
        own, whose leader's pid, start and the system's boot the hub keeps while it runs; the next start
        (kit_leftovers_ended) ends that group (SIGTERM, then SIGKILL) before it reads the ref, only while that pid runs
        with the same start and its command is git (from /proc, or from ps where no /proc is), and ends a group whose
        leader ended while its members run. A pid of another program, another start, no way to read them, or a row of
        another boot kills nothing, with one line in the log for a doubt. The bugs: a push that lands after the start
        read the ref, a kill of another program's group, and a receive-pack that outlives its leader."""
        origin = self.root / "origin.git"
        work = self.root / "late-writer"
        git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(origin), str(work))
        (work / "late.md").write_text("a push of the hub's own that a stop cut off\n")
        git("add", "late.md", cwd=work)
        git("commit", "-q", "-m", "late", cwd=work)
        tip, hook = self.ref(hub.CONFIG_BRANCH), origin / "hooks" / "pre-receive"
        gate, started = self.root / "gate", self.root / "hook-started"
        os.mkfifo(gate)
        hook.write_text(f"#!/bin/sh\ntouch {started}\nread line < {gate}\nexit 0\n")   # receive-pack waits
        hook.chmod(0o755)
        late = subprocess.Popen(["git", "push", "-q", str(origin), f"HEAD:{hub.CONFIG_BRANCH}"], cwd=work,
                                start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: late.poll() is None and os.killpg(late.pid, signal.SIGKILL))
        other = subprocess.Popen(["sleep", "30"], start_new_session=True)     # another program's group
        self.addCleanup(other.kill)
        waiting = subprocess.Popen(["git", "hash-object", "--stdin"], stdin=subprocess.PIPE,
                                   start_new_session=True, stdout=subprocess.DEVNULL)     # a git of another start
        self.addCleanup(waiting.kill)
        deadline = time.monotonic() + 30
        while not started.exists() and time.monotonic() < deadline:     # the push is in its hook
            time.sleep(0.05)
        self.assertTrue(started.exists())
        nowhere = str(self.root / "nowhere")
        mine = {"pgid": late.pid, "start": hub.kit_proc_start(late.pid), "boot": hub.kit_boot_id()}
        cases = [({"pgid": other.pid, "start": hub.kit_proc_start(other.pid)}, other, None, True),
                 ({"pgid": waiting.pid, "start": "1"}, waiting, None, True),
                 (mine, late, nowhere, True)]                   # no /proc and no ps: no start, no command
        if mine["boot"]:                                        # a system that says its boot (Linux)
            cases.append((dict(mine, boot="another-boot"), late, None, False))
        for row, proc, unread, doubt in cases:
            with self.subTest(row=row, unread=unread):
                hub.kv_set(hub.KIT_PUSH_GROUP, json.dumps(row))
                with mock.patch.object(hub, "KIT_PROC", unread or hub.KIT_PROC), \
                        mock.patch.object(hub, "KIT_PS", unread or hub.KIT_PS), \
                        contextlib.redirect_stdout(io.StringIO()) as said:
                    hub.kit_leftovers_ended()
                self.assertIsNone(proc.poll())                      # left alone
                self.assertEqual("leaves the push group" in said.getvalue(), doubt)
                self.assertIsNone(hub.kv_get(hub.KIT_PUSH_GROUP))
        sysctl = self.root / "sysctl"
        sysctl.write_text("#!/bin/sh\n[ \"$2\" = kern.bootsessionuuid ] && echo 9F0C2E4A-1B3D-4E5F-8A7B-6C5D4E3F2A1B "
                          "|| echo '{ sec = 1795900000, usec = 1 } Sun Nov 29 00:00:00 2026'\n")
        sysctl.chmod(0o755)
        with mock.patch.object(hub, "KIT_PROC", nowhere), mock.patch.object(hub, "KIT_SYSCTL", str(sysctl)):
            self.assertEqual(hub.kit_boot_id(), "9F0C2E4A-1B3D-4E5F-8A7B-6C5D4E3F2A1B")     # a Mac's boot's own id
            self.assertEqual(hub.kit_proc_command(waiting.pid), "git")    # where no /proc is (macOS): ps says them
            hub.kv_set(hub.KIT_PUSH_GROUP, json.dumps({"pgid": waiting.pid, "start": hub.kit_proc_start(waiting.pid),
                                                       "boot": hub.kit_boot_id()}))
            hub.kit_leftovers_ended()
        self.assertIsNotNone(waiting.wait(timeout=15))
        stray = subprocess.Popen(["git", "hash-object", "--stdin"], stdin=subprocess.PIPE, start_new_session=True,
                                 stdout=subprocess.DEVNULL)    # a push of records that this start's restore replaced
        self.addCleanup(stray.kill)
        replaced = self.root / "replaced.db"
        with contextlib.closing(sqlite3.connect(str(replaced))) as db, db:
            db.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT)")
            db.execute("INSERT INTO kv VALUES(?,?)", (hub.KIT_PUSH_GROUP, json.dumps(
                {"pgid": stray.pid, "start": hub.kit_proc_start(stray.pid), "boot": hub.kit_boot_id()})))
        hub.kit_leftovers_ended(hub.kit_push_row_of(str(replaced)))
        self.assertIsNotNone(stray.wait(timeout=15))
        self.assertIsNone(hub.kit_push_row_of(str(self.root / "no-such.db")))
        copied = subprocess.Popen(["git", "hash-object", "--stdin"], stdin=subprocess.PIPE, start_new_session=True,
                                  stdout=subprocess.DEVNULL)     # the row that a copy brought: its source's push
        self.addCleanup(copied.kill)
        hub.kv_set(hub.KIT_PUSH_GROUP, json.dumps({"pgid": copied.pid, "start": hub.kit_proc_start(copied.pid),
                                                   "boot": hub.kit_boot_id()}))
        hub.kit_leftovers_ended(None, restored=True)            # a start that restored: the copy's row goes, no kill
        self.assertIsNone(copied.poll())
        self.assertIsNone(hub.kv_get(hub.KIT_PUSH_GROUP))
        self.assertEqual(hub.kit_proc_command(late.pid), "git")
        hub.kv_set(hub.KIT_PUSH_GROUP, json.dumps(mine))
        hub.kit_leftovers_ended()                               # /proc where it is
        self.assertIsNotNone(late.wait(timeout=15))
        self.assertIsNone(hub.kv_get(hub.KIT_PUSH_GROUP))
        with self.assertRaises(OSError):                        # no reader of the gate: its hook ended with it
            os.close(os.open(gate, os.O_WRONLY | os.O_NONBLOCK))
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), tip)          # its group ended before it landed
        hook.unlink()
        left = subprocess.Popen(["sh", "-c", "sleep 60 & echo $!"], start_new_session=True, stdout=subprocess.PIPE,
                                text=True)                      # a leader that ended, and a member that runs
        member = int(left.stdout.readline())
        left.wait(10)
        self.addCleanup(lambda: hub.kit_pid_alive(member) and os.kill(member, signal.SIGKILL))
        hub.kv_set(hub.KIT_PUSH_GROUP, json.dumps({"pgid": left.pid, "start": "1"}))       # no boot known: the
        hub.kit_leftovers_ended()                                       # group may be another's after a boot
        self.assertTrue(hub.kit_pid_alive(member))
        hub.kv_set(hub.KIT_PUSH_GROUP, json.dumps({"pgid": left.pid, "start": "1", "boot": hub.kit_boot_id()}))
        hub.kit_leftovers_ended()
        deadline = time.monotonic() + 15
        while hub.kit_pid_alive(member) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(hub.kit_pid_alive(member))
        answer = self.settings(can=["shell", "web"])                # the next write lands, in a group of its own
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), answer["revision"])
        self.assertIsNone(hub.kv_get(hub.KIT_PUSH_GROUP))

    def test_a_push_group_gets_sigterm_first_and_sigkill_after(self):
        """Door's rule for a push group's end (kit_group_end, at a fault and at the start alike): SIGTERM first, which
        lets git leave its ref transaction and remove its lock file, then SIGKILL for a member that still runs after
        KIT_TERM_GRACE seconds. The bugs: a SIGKILL alone, which leaves refs/heads/config.lock behind, and a SIGTERM
        alone, which a member that ignores it outlives."""
        said = self.root / "term"
        for script, words in ((f"trap 'echo term > {said}; exit 0' TERM; echo up; while :; do sleep 0.1; done",
                               "term"),
                              ("trap '' TERM; echo up; while :; do sleep 0.1; done", None)):
            with self.subTest(words=words):
                group = subprocess.Popen(["sh", "-c", script], start_new_session=True, stdout=subprocess.PIPE,
                                         text=True)
                self.addCleanup(lambda g=group: hub.kit_group_alive(g.pid) and os.killpg(g.pid, signal.SIGKILL))
                self.assertEqual(group.stdout.readline().strip(), "up")
                with mock.patch.object(hub, "KIT_TERM_GRACE", 1):
                    self.assertTrue(hub.kit_group_end(group.pid, leader=group))
                self.assertFalse(hub.kit_group_alive(group.pid))
                if words:
                    self.assertEqual(said.read_text().strip(), words)

    def test_a_push_whose_row_cannot_be_written_ends_with_its_group(self):
        """The reader's SHOULD (a) of round 14: kit_push starts the push and writes its row inside one guard, so a
        fault of the row's write (a full disk) ends the push's group before the fault goes on, and no push runs that
        the next start cannot find; a group whose end kit_group_end could not confirm keeps its row (Door's NIT of
        round 15) in a list beside the rows of the pushes after it, and each start ends them, so that no write waits
        for one or is refused (the reader's SHOULD of round 18); a push of this process that runs now is never ended as
        one of before (Door's NIT of round 17); a refused signal (EPERM, as macOS gives for a group of zombies only)
        lets ps decide whether the group lives. The bugs: a push that runs on with no row while the clone it pushes
        from goes, a row that a new push writes over, writes that one group of before blocks, and a group of zombies
        that reads as alive on a Mac, so that its row never goes."""
        real, seen = hub.kv_set, []

        def no_row(key, value):
            if key == hub.KIT_PUSH_GROUP and value is not None:
                raise sqlite3.OperationalError("database or disk is full")
            return real(key, value)
        with mock.patch.object(hub, "kv_set", no_row), \
                mock.patch.object(hub, "kit_group_end", lambda pgid, leader=None: seen.append(pgid) or
                                  os.killpg(pgid, signal.SIGKILL)), self.assertRaises(sqlite3.OperationalError):
            hub.kit_push(["sleep", "30"])
        self.assertEqual(len(seen), 1)
        deadline = time.monotonic() + 10
        while hub.kit_group_alive(seen[0]) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(hub.kit_group_alive(seen[0]))
        self.assertIsNone(hub.kv_get(hub.KIT_PUSH_GROUP))

        def refused(pgid, sig):         # macOS's answer to signal 0 for a group of zombies only (EPERM), on any system
            if sig == 0:
                raise PermissionError("Operation not permitted")
            return os.killpg(pgid, sig)
        live = subprocess.Popen(["sleep", "30"], start_new_session=True)
        self.addCleanup(live.wait)
        self.addCleanup(live.kill)
        with mock.patch.object(hub.os, "killpg", refused):
            self.assertFalse(hub.kit_group_alive(seen[0]))          # a refused signal lets ps decide: nothing runs
            self.assertTrue(hub.kit_group_alive(live.pid))          # a member that runs keeps its group alive
        with mock.patch.object(hub, "CODE_PUSH_LIMIT", 0.5), \
                mock.patch.object(hub, "kit_group_end", lambda pgid, leader=None: False), \
                self.assertRaises(subprocess.TimeoutExpired):       # a group whose member still runs (Door's NIT)
            hub.kit_push(["sleep", "30"])
        kept = json.loads(hub.kv_get(hub.KIT_PUSH_GROUP))           # its row stays for the next start
        self.assertEqual(len(kept), 1)
        os.killpg(kept[0]["pgid"], signal.SIGKILL)
        hub.kv_set(hub.KIT_PUSH_GROUP, None)
        stuck = subprocess.Popen(["git", "hash-object", "--stdin"], stdin=subprocess.PIPE, start_new_session=True,
                                 stdout=subprocess.DEVNULL)        # a push of before whose end is not confirmed
        self.addCleanup(stuck.kill)
        row = {"pgid": stuck.pid, "start": hub.kit_proc_start(stuck.pid), "boot": hub.kit_boot_id()}
        hub.kv_set(hub.KIT_PUSH_GROUP, json.dumps(row))         # the one row of a hub of before round 19 too
        self.assertEqual(hub.kit_push(["git", "--version"])[0], 0)     # no write waits for it, nor is refused
        self.assertIsNone(stuck.poll())
        self.assertEqual(json.loads(hub.kv_get(hub.KIT_PUSH_GROUP)), [row])    # its row beside, until the start
        hub.KIT_PUSHES.add(stuck.pid)                                # a push of this process that runs now
        try:
            hub.kit_leftovers_ended()
        finally:
            hub.KIT_PUSHES.discard(stuck.pid)
        self.assertIsNone(stuck.poll())                              # is never ended as one of before
        self.assertEqual(json.loads(hub.kv_get(hub.KIT_PUSH_GROUP)), [row])
        with mock.patch.object(hub, "kit_group_end", lambda pgid, leader=None: False):
            hub.kit_leftovers_ended()                                # an end that is not confirmed: the row stays
        self.assertEqual(json.loads(hub.kv_get(hub.KIT_PUSH_GROUP)), [row])
        hub.kit_leftovers_ended()                                    # the next start ends it
        self.assertIsNotNone(stuck.wait(timeout=15))
        self.assertIsNone(hub.kv_get(hub.KIT_PUSH_GROUP))

    def test_the_start_alone_removes_this_checkouts_old_clones(self):
        """The reader's SHOULD (c) of round 14: the temporary clones of commit_kit_file go only at the hub's start
        (kit_leftovers_ended), and only those of this checkout (kit_clone_prefix): a release run, which holds KIT
        alone, runs beside a write under LOCK alone, and a test hub of the same user runs beside a live hub. The bugs:
        a clone of a write that runs, removed under it."""
        import tempfile as temp
        mine, theirs = (Path(temp.mkdtemp(prefix=prefix)) for prefix in (hub.kit_clone_prefix(),
                                                                          "fleet-profile-0123456789ab-"))
        self.addCleanup(shutil.rmtree, str(theirs), True)
        for folder in (mine, theirs):
            os.utime(folder, (time.time() - 3600,) * 2)
        hub.settle_kit_push()                       # a release run's settle: no clone goes
        self.assertTrue(mine.exists() and theirs.exists())
        hub.kit_leftovers_ended()
        self.assertEqual((mine.exists(), theirs.exists()), (False, True))

    def test_a_write_of_the_hub_takes_no_git_setting_of_its_user(self):
        """Release's NIT of round 14: the write's git (since R15 its objects, its commit and its move of the ref in the
        bare origin) runs with code_git's environment (no configuration of the machine or of its user, no variable of
        the hub's), and the commit pins its author and its committer. The bugs: a user's author.name on the fleet's
        commits, and a user's hooksPath or push setting that fails or changes the hub's write."""
        home, hooks = self.root / "home", self.root / "home" / "hooks"
        hooks.mkdir(parents=True)
        for name in ("pre-commit", "pre-push"):
            (hooks / name).write_text("#!/bin/sh\nexit 1\n")
            (hooks / name).chmod(0o755)
        (home / ".gitconfig").write_text(f"[author]\n\tname = Not the hub\n[core]\n\thooksPath = {hooks}\n"
                                         f"[push]\n\tfollowTags = true\n")
        with mock.patch.dict(os.environ, {"HOME": str(home), "GIT_AUTHOR_NAME": "Not the hub either",
                                          "GIT_COMMITTER_EMAIL": "someone@example.invalid"}):
            commit = self.write_team(can=["shell", "web"])
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), commit)
        said = git("log", "-1", "--format=%an <%ae> %cn <%ce>", commit, cwd=self.root / "origin.git")
        self.assertEqual(said, "Fleet owner <owner@fleet.invalid> Fleet owner <owner@fleet.invalid>")

    def test_the_hub_start_forgets_a_push_that_never_landed_or_that_it_holds(self):
        commit = self.write_team(can=["shell", "web"])
        self.assertIsNone(hub.kv_get(hub.KIT_PUSHED))           # a write that ended well leaves no mark
        for mark in ("0" * 40, commit, self.seeded):            # not on the ref; the checkout's own; older than it
            hub.kv_set(hub.KIT_PUSHED, mark)
            hub.settle_kit_push()
            self.assertIsNone(hub.kv_get(hub.KIT_PUSHED), mark)
            self.assertEqual((git("rev-parse", "HEAD", cwd=self.kit), self.ref(hub.CONFIG_BRANCH)), (commit, commit))

    # ---- what the hub may write there

    def test_the_hub_writes_configuration_files_and_nothing_else(self):
        # All of knowledge/, and not only knowledge/owner/: an agent writes the knowledge files its profile lists
        # (hub.write_knowledge), and a file the hub can write but a release can replace is drift. test_memory.py
        # holds the other half, lifecycle.data_path.
        for path in ("team.json", "profiles/vps.md", "knowledge/owner/brand.md", "knowledge/services.md"):
            self.assertTrue(hub.CONFIG_FILES.match(path), path)
        for path in ("hub.py", "RULES.md", "CLAUDE.md", "outputs/T-1/result.md",
                     "knowledge/owner/../../hub.py", "profiles/../hub.py"):
            self.assertFalse(hub.CONFIG_FILES.match(path), path)

    def test_an_agent_s_skill_is_a_configuration_file_and_no_code(self):
        """Design v4 D1: skills/<agent>/<name>/SKILL.md and the few small files beside it are the fleet's own, and
        this path admits them a release before the tool that writes them. A script among them is no Fleet code, so
        a machine that has not fetched the skill yet is not behind, and the owner's copy carries every skill."""
        for path in ("skills/vps/deploy-acme/SKILL.md", "skills/vps/deploy-acme/check.py",
                     "skills/vps/deploy-acme/scripts/run.sh", "skills/vps/a/b/c/notes_1.txt", "skills/vps/0/SKILL.md",
                     # near a copy's key names, and still a skill's files
                     "skills/vps/x/my-owner-access.key", "skills/vps/x/owner-access.keys",
                     "skills/vps/x/owner-access.key.txt"):
            self.assertTrue(hub.CONFIG_FILES.match(path), path)
        for path in ("skills/vps/deploy-acme/../../../hub.py", "skills/vps/x/a..b", "skills/vps/Deploy/SKILL.md",
                     "skills/vps/-x/SKILL.md", "skills/vps/x/.env", "skills/vps/x/a/.git/config",
                     "skills/vps/x/a/b/c/deep.txt", "skills/vps/SKILL.md", "skills/V/x/SKILL.md", "skills/vps/x/",
                     "skills/vps/x//SKILL.md", "skills/" + "a" * 32 + "/x/SKILL.md", "skills/vps/" + "x" * 65 + "/a",
                     # the names of the owner's access key in a copy, in any case and folder (Door and security)
                     "skills/vps/x/owner-access.key", "skills/vps/x/OWNER-ACCESS.KEY", "skills/vps/x/a/owner-access.pub",
                     # with dots after it, which Windows drops when it writes the file
                     "skills/vps/x/owner-access.key.", "skills/vps/x/a/owner-access.PUB."):
            self.assertFalse(hub.CONFIG_FILES.match(path), path)
        commit = hub.commit_kit_file("skills/vps/deploy-acme/SKILL.md", b"---\nname: deploy-acme\n---\n\nSteps.\n",
                                     "vps wrote the skill deploy-acme", author="vps",
                                     more={"skills/vps/deploy-acme/check.py": b"print('smoke')\n"})
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), commit)
        self.assertTrue(hub.same_code(self.seeded, commit))
        self.assertFalse(hub.same_code(self.seeded, self.write_team(can=["shell", "web"])))     # code and team do
        self.assertEqual(sorted(hub.owner_files()), ["knowledge/owner/brand.md", "profiles/vps.md",
                                                     "skills/vps/deploy-acme/SKILL.md",
                                                     "skills/vps/deploy-acme/check.py", "team.json"])
        import fleet
        self.assertIn("skills/**", fleet.PROTECTED)         # and no session edits one by hand

    def test_a_code_file_through_the_owner_path_is_refused(self):
        with self.assertRaises(hub.Refusal) as caught:
            hub.commit_kit_file("hub.py", b"VERSION = 9\n", "Owner changed the hub")
        self.assertEqual(caught.exception.status, 500)
        self.assertIn("not a configuration file", str(caught.exception))
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), self.seeded)

    def test_a_profile_and_team_json_go_in_one_commit(self):
        commit = hub.commit_kit_file("team.json", self.team_bytes(can=["shell", "web"]), "Owner added agent vps",
                                     more={"profiles/vps.md": PROFILE.replace("Careful.", "Quick.").encode()})
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), commit)
        self.assertIn("Quick.", (self.kit / "profiles/vps.md").read_text())

    # ---- an owner write runs its git outside LOCK (17 November 2026)

    def held(self, step):
        """subprocess.run and hub.git_kit with `step` of the hub's git held until the test lets it go: "push", or the
        "fetch" after the push. Gives (it is held now, let it go)."""
        holding, go = threading.Event(), threading.Event()
        real_run, real_git = subprocess.run, hub.git_kit

        real_push = hub.kit_push

        def run(argv, *args, **kwargs):     # the write's move of the ref: update-ref in the bare origin (R15)
            if step == "push" and ("push" in argv or "update-ref" in argv) and not holding.is_set():
                holding.set()
                go.wait(30)
            return real_run(argv, *args, **kwargs)

        def kit_push(argv):             # the push of commit_kit_file (in a process group of its own)
            if step == "push" and not holding.is_set():
                holding.set()
                go.wait(30)
            return real_push(argv)

        def git_kit(*args, **kwargs):
            if step == "fetch" and args[:1] == ("fetch",) and not holding.is_set() and \
                    self.ref(hub.CONFIG_BRANCH) != self.seeded:
                holding.set()
                go.wait(30)
            return real_git(*args, **kwargs)
        for patch in (mock.patch.object(subprocess, "run", run), mock.patch.object(hub, "git_kit", git_kit),
                      mock.patch.object(hub, "kit_push", kit_push)):
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(go.set)
        return holding, go

    def in_thread(self, path, body):
        """One owner command over HTTP, in a thread of its own as the app's request is: gives the thread and its
        answers."""
        answers = []
        thread = threading.Thread(target=lambda: answers.append(self.request(path, dict(
            body, request_id=str(uuid.uuid4()), db="test-generation"))))
        thread.start()
        self.addCleanup(thread.join, 30)
        return thread, answers

    def test_an_owner_write_lets_the_state_read_in_while_its_git_runs(self):
        """The owner, 17 November 2026: his Mac read the state while an Add secret ran its git under LOCK (a fetch, a
        clone, a commit and a push, about 4 seconds), the read waited, and his app said that its reading of the fleet
        was old. An owner command whose route lets it (ui_command unlocked) runs that git without LOCK: while its push
        hangs, the state read answers, and the command still answers as before, keeps its receipt and applies its
        change."""
        holding, go = self.held("push")
        _, current, _ = hub.team_view(hub.kit_revision(fresh=True))
        thread, answers = self.in_thread("/ui/team/agents/vps", {"base_sha256": current, "title": "Checks"})
        try:
            self.assertTrue(holding.wait(10))
            status, state = self.request("/ui/state")      # within the class's patience, while the push hangs
            self.assertEqual((status, state["db"]), (200, "test-generation"))
            self.assertIsNone(hub.agents()["vps"].get("title"))         # the team that the hub runs until the commit
        finally:
            go.set()                # before tearDown, which waits for the request
        thread.join(30)
        (status, answer), = answers
        self.assertEqual((status, answer["changed"]), (200, [{"field": "title", "before": None, "after": "Checks"}]))
        self.assertEqual({answer["revision"], self.ref(hub.CONFIG_BRANCH)}, {git("rev-parse", "HEAD", cwd=self.kit)})
        self.assertEqual(hub.agents()["vps"]["title"], "Checks")
        kept = hub.q1("SELECT result FROM ui_controls WHERE route='team/agents/vps'")["result"]
        self.assertEqual(json.loads(kept)["revision"], answer["revision"])
        self.assertIsNone(hub.FLIGHT["thread"])

    def test_two_owner_writes_at_once_run_one_after_the_other(self):
        """Two settings saves of the owner at the same moment, each a read of team.json, a change of one key and a
        commit. While the first runs its git without LOCK, the second waits for its turn (KIT): it reads the first's
        team.json, so both answer 200 and team.json keeps both keys. Without the turn, the second read the same
        team.json, and its commit either lost the push to the first (409) or undid the first's key."""
        holding, go = self.held("push")
        first, firsts = self.in_thread("/ui/settings", {"settings": {"memory.start_chars": 2000}})
        try:
            self.assertTrue(holding.wait(10))
            second, seconds = self.in_thread("/ui/settings", {"settings": {"checks.run_seconds": 30}})
            second.join(2)
            self.assertEqual(seconds, [])           # it waits for its turn while the first one's push hangs
        finally:
            go.set()
        first.join(30)
        second.join(30)
        self.assertEqual([status for status, _ in firsts + seconds], [200, 200])
        settings = json.loads(git("show", f"{hub.CONFIG_BRANCH}:team.json", cwd=self.root / "origin.git"))["settings"]
        self.assertEqual(settings, {"memory.start_chars": 2000, "checks.run_seconds": 30})
        self.assertEqual(hub.TEAM["settings"], settings)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), self.ref(hub.CONFIG_BRANCH))

    def test_no_write_comes_between_an_owner_write_s_push_and_its_fast_forward(self):
        """While an owner write runs its git without LOCK, its commit can stand on the ref and not yet in the hub
        checkout, marked as the hub's own (KIT_PUSHED). A writer that holds LOCK and no turn (a tick's sweep, a
        tool) would take that commit back as a write that a cut left there: it is refused and writes nothing, the
        hub's start step waits for the turn, and the owner's write ends as it would alone."""
        holding, go = self.held("fetch")
        thread, answers = self.in_thread("/ui/settings", {"settings": {"memory.start_chars": 2000}})
        settled = threading.Thread(target=hub.settle_kit_push)
        try:
            self.assertTrue(holding.wait(10))
            pushed = self.ref(hub.CONFIG_BRANCH)
            self.assertTrue(hub.LOCK.acquire(timeout=5))        # the write lets go of LOCK while its git runs
            try:
                self.assertEqual(hub.kv_get(hub.KIT_PUSHED), pushed)
                with self.assertRaises(hub.Refusal) as caught:
                    hub.commit_kit_file("knowledge/owner/brand.md", b"# Brand\n\nGreen.\n", "Owner changed brand.md")
            finally:
                hub.LOCK.release()
            self.assertEqual((caught.exception.status, str(caught.exception)), (409, hub.KIT_BUSY))
            settled.start()
            settled.join(0.5)
            self.assertTrue(settled.is_alive())                 # it waits for the turn
            self.assertEqual(self.ref(hub.CONFIG_BRANCH), pushed)
        finally:
            go.set()
            if settled.ident:
                settled.join(30)
        thread.join(30)
        self.assertEqual(answers[0][0], 200)
        self.assertEqual((self.ref(hub.CONFIG_BRANCH), git("rev-parse", "HEAD", cwd=self.kit)), (pushed, pushed))
        self.assertEqual(hub.TEAM["settings"], {"memory.start_chars": 2000})
        self.assertIsNone(hub.kv_get(hub.KIT_PUSHED))

    def test_every_writer_that_takes_the_lock_from_outside_takes_the_turn(self):
        """A writer that holds LOCK without the turn (KIT) is refused while an owner write runs its git (KIT_BUSY), and
        a caller can read that refusal as final: the first review of 17 November 2026 found an owner's key swap answer
        dropped so, and a restore answered "try again". So an owner route whose act can reach commit_kit_file passes
        kit or unlocked to ui_command; any other `with LOCK:` around such a call is `with kit_lock():`; the tick,
        which holds LOCK for each of its steps (tick_slice), calls kit_flying() first in each sweep that can commit;
        and a tool of the table TOOLS that call_tool runs under LOCK is in KIT_TOOLS (door_fleet came on 18 November
        2026 without it)."""
        tree = ast.parse(Path(hub.__file__).read_text())
        defs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}

        def names(node):         # the module's functions that a node names, and not a local of the same name
            bound = {c.id for c in ast.walk(node) if isinstance(c, ast.Name) and isinstance(c.ctx, ast.Store)} | \
                {a.arg for c in ast.walk(node) if isinstance(c, ast.arguments) for a in c.args + c.kwonlyargs}
            return {c.id for c in ast.walk(node) if isinstance(c, ast.Name) and isinstance(c.ctx, ast.Load)
                    and c.id in defs and c.id not in bound}
        used = {name: names(node) for name, node in defs.items()}
        writes = {"commit_kit_file", "move_kit", "undo_kit_push"}       # a commit, a move, an undo of the checkout
        while True:     # settle_kit_push takes the turn itself, as commit_kit_file does for a caller with no LOCK,
            # and so does release_settles (its kit_lock), the one way to a move of the checkout onto a release whose push
            # had no answer (release_lands)
            more = {name for name, them in used.items() if them & writes} - writes - {"settle_kit_push",
                                                                                        "release_settles"}
            if not more:
                break
            writes |= more
        handler = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Handler")
        missing = []
        for method in (m for m in handler.body if isinstance(m, ast.FunctionDef)):
            for call in ast.walk(method):
                if isinstance(call, ast.Call) and getattr(call.func, "attr", None) == "ui_command" and \
                        names(method) & writes and not {k.arg for k in call.keywords} & {"kit", "unlocked"}:
                    missing.append(f"{method.name}: ui_command {ast.unparse(call.args[0])}")
        for owner in [*defs.values(), *(m for m in handler.body if isinstance(m, ast.FunctionDef))]:
            for block in ast.walk(owner):
                if not (isinstance(block, ast.With) and "LOCK" in [ast.unparse(i.context_expr) for i in block.items]):
                    continue
                reach = names(ast.Module(body=block.body, type_ignores=[])) & writes
                if reach:
                    missing.append(f"{owner.name}: with LOCK at line {block.lineno} reaches {sorted(reach)[0]}")
        # Each step of tick runs under LOCK of its own (tick_slice): the function that a step(...) names, and what
        # fault_steps runs under its one hold
        steps = [call for call in ast.walk(defs["tick"]) if isinstance(call, ast.Call) and
                 getattr(call.func, "id", None) == "step"]
        self.assertGreater(len(steps), 50, "the scan found too few steps: its pattern no longer matches tick")
        sweeps = {ast.unparse(call.args[0]) for call in steps} | used["fault_steps"]
        for sweep in sorted(sweeps & writes):
            if "kit_flying" not in used[sweep]:
                missing.append(f"tick: {sweep} can commit and does not ask kit_flying()")
        # call_tool runs a tool's function from TOOLS under `kit_lock() if name in KIT_TOOLS else LOCK`, except the
        # tools of its tuple that names deliver_result, which it runs with no lock (commit_kit_file takes the turn then)
        free = next(t for t in ({e.value for e in c.comparators[0].elts} for c in ast.walk(defs["call_tool"])
                                if isinstance(c, ast.Compare) and isinstance(c.comparators[0], ast.Tuple)
                                and all(isinstance(e, ast.Constant) for e in c.comparators[0].elts))
                    if "deliver_result" in t)
        table = next(n.value for n in tree.body if isinstance(n, ast.Assign) and
                     [ast.unparse(t) for t in n.targets] == ["TOOLS"])
        for row in table.elts:
            if isinstance(row, ast.Tuple) and isinstance(row.elts[1], ast.Constant):
                if names(row.elts[2]) & writes and row.elts[1].value not in hub.KIT_TOOLS + tuple(free):
                    missing.append(f"call_tool: the tool {row.elts[1].value} can commit and is not in KIT_TOOLS "
                                   f"(or in call_tool's tuple of the tools that it runs with no lock)")
            elif names(row) & writes:       # the triggers' row, made from wakeups.TOOL_SPECS: no name to check here
                missing.append(f"call_tool: a row of TOOLS at line {row.lineno} names {sorted(names(row) & writes)}, "
                               f"which can commit: write each such tool as a tuple row of its own, its name in quotes")
        self.assertEqual(missing, [])

    # ---- the reload follows the same ref

    def test_the_reload_refuses_a_revision_that_is_only_on_the_code_branch(self):
        pushed = self.push(hub.CODE_BRANCH, self.code_change, "Developer changed the hub")
        with self.assertRaises(hub.Refusal) as caught:
            hub.reload_team(pushed)
        self.assertEqual(caught.exception.status, 409)
        self.assertIn("configuration ref", str(caught.exception))
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), self.seeded)

    def test_the_reload_takes_a_revision_of_the_configuration_ref(self):
        def team(work):
            (work / "team.json").write_text(json.dumps(TEAM, indent=2) + "\n")
            (work / "outputs").mkdir()
            (work / "outputs/note.md").write_text("# note\n")
        pushed = self.push(hub.CONFIG_BRANCH, team, "Owner changed the team elsewhere")
        answer = hub.reload_team(pushed)
        self.assertEqual(answer["revision"], pushed)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), pushed)


class Migration(unittest.TestCase):
    """config-ref.sh: the pilot's one branch becomes two refs, with no history lost, no owner write dropped and no
    machine "behind". Tried here, in scratch clones, and never on the live hub."""

    def setUp(self):
        hub.TEAM = json.loads(json.dumps(TEAM))
        kept = hub.DB                       # records of its own: a write of team.json marks its push (KIT_PUSHED)
        hub.DB = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(lambda: (hub.DB.close(), setattr(hub, "DB", kept)))
        hub.DB.row_factory = sqlite3.Row
        hub.DB.executescript(hub.SCHEMA)
        self.root = Path(tempfile.mkdtemp(prefix="fleet-migration-"))
        seed = self.root / "seed"
        (seed / "profiles").mkdir(parents=True)
        (seed / "team.json").write_text(json.dumps(TEAM, indent=2) + "\n")
        (seed / "profiles/vps.md").write_text(PROFILE)
        (seed / "hub.py").write_text("# the hub\nVERSION = 1\n")
        for name in ("lifecycle.py", "onboard.py", "releases.py", "remote_mcp.py"):     # the one check of every move
            shutil.copy(SCRIPT.parent / name, seed / name)
        git("init", "-q", str(seed))
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "the pilot on one branch", cwd=seed)
        git("clone", "-q", "--bare", str(seed), str(self.root / "origin.git"))
        git("clone", "-q", str(self.root / "origin.git"), str(self.root / "hub"))
        git("clone", "-q", str(self.root / "origin.git"), str(self.root / "machine"))
        self.kit, self.machine = self.root / "hub", self.root / "machine"
        hub.CFG["team_path"] = str(self.kit / "team.json")
        hub._revision_cache.update(at=0.0, value=None)
        hub._code_diffs.clear()
        self.before = git("rev-parse", "HEAD", cwd=self.kit)

    def tearDown(self):
        hub.CFG.pop("team_path", None)
        hub._revision_cache.update(at=0.0, value=None)
        hub._code_diffs.clear()
        shutil.rmtree(str(self.root), ignore_errors=True)

    def run_script(self, *args, where=None):
        home = self.root / "home"            # the check keeps a floor in the home of its user: this test's own
        home.mkdir(exist_ok=True)
        done = subprocess.run(["sh", str(SCRIPT), *args, str(where or self.kit)], capture_output=True, text=True,
                              env=dict(os.environ, HOME=str(home)))
        return done.returncode, (done.stdout + done.stderr).strip()

    def write_team(self, **change):
        team = json.loads(json.dumps(TEAM))
        team["agents"]["vps"].update(change)
        hub._revision_cache.update(at=0.0, value=None)
        return hub.commit_kit_file("team.json", (json.dumps(team, indent=2) + "\n").encode(), "Owner changed vps")

    def ref(self, name):
        return git("rev-parse", name, cwd=self.root / "origin.git")

    def branch_of(self, where):
        return git("symbolic-ref", "HEAD", cwd=where).removeprefix("refs/heads/")

    def test_check_says_what_it_would_do_and_changes_nothing(self):
        code, said = self.run_script("--check")
        self.assertEqual(code, 0, said)
        self.assertIn("would run: git push", said)
        self.assertEqual(self.branch_of(self.kit), hub.CODE_BRANCH)
        self.assertEqual(git("branch", "-r", cwd=self.kit).count(hub.CONFIG_BRANCH), 0)

    def test_the_ref_starts_at_the_commit_that_the_fleet_runs(self):
        code, said = self.run_script()
        self.assertEqual(code, 0, said)
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), self.before)      # the same commit: nothing to deploy
        self.assertEqual(self.ref(hub.CODE_BRANCH), self.before)
        self.assertEqual(self.branch_of(self.kit), hub.CONFIG_BRANCH)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.kit), self.before)
        self.assertEqual(git("log", "--format=%H", hub.CONFIG_BRANCH, cwd=self.root / "origin.git"),
                         git("log", "--format=%H", hub.CODE_BRANCH, cwd=self.root / "origin.git"))
        self.assertEqual(git("diff", "--name-only", hub.CODE_BRANCH, hub.CONFIG_BRANCH, cwd=self.kit), "")

    def test_no_machine_turns_behind(self):
        self.run_script()
        self.assertTrue(hub.same_code(git("rev-parse", "HEAD", cwd=self.machine), hub.kit_revision(fresh=True)))
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.machine), self.before)

    def test_a_machine_moves_itself_onto_the_ref(self):
        self.run_script()
        code, said = self.run_script(where=self.machine)
        self.assertEqual(code, 0, said)
        self.assertEqual(self.branch_of(self.machine), hub.CONFIG_BRANCH)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.machine), self.before)
        self.assertEqual(self.run_script(where=self.machine)[0], 0)     # and again changes nothing,
        # also with a tag of the ref's name in origin, which the script's fetch brings in: with --short the script read
        # "heads/config" and stopped at `git branch -f` of the branch that it stands on (the config refspec piece)
        git("update-ref", "refs/tags/" + hub.CONFIG_BRANCH, self.before, cwd=self.root / "origin.git")
        code, said = self.run_script(where=self.machine)
        self.assertEqual(code, 0, said)
        self.assertEqual(self.branch_of(self.machine), hub.CONFIG_BRANCH)

    def test_the_owner_writes_before_during_and_after_the_migration(self):
        first = self.write_team(can=["shell", "web"])                   # the pilot's one-branch shape
        self.assertEqual(self.ref(hub.CODE_BRANCH), first)
        code, said = self.run_script()
        self.assertEqual(code, 0, said)
        work = self.root / "dev"
        git("clone", "-q", str(self.root / "origin.git"), str(work))
        (work / "hub.py").write_text("# the hub\nVERSION = 2\n")
        git("commit", "-q", "-am", "Developer changed the hub", cwd=work)
        git("push", "-q", "origin", "HEAD:" + hub.CODE_BRANCH, cwd=work)
        second = self.write_team(can=["shell"])                         # the push no longer refuses it
        self.assertEqual(self.ref(hub.CONFIG_BRANCH), second)
        history = git("log", "--format=%H", hub.CONFIG_BRANCH, cwd=self.root / "origin.git").splitlines()
        self.assertEqual(history, [second, first, self.before])         # no owner write dropped, no history lost

    def test_a_machine_s_own_config_branch_is_checked_before_the_checkout_moves_onto_it(self):
        """A branch of that name that changes Fleet's code with no signed release: the checkout stays where it is,
        as lifecycle.follow_config_ref keeps it."""
        self.run_script()
        git("checkout", "-q", "-b", hub.CONFIG_BRANCH, cwd=self.machine)
        (self.machine / "hub.py").write_text("# the hub\nVERSION = 2\n")
        git("commit", "-q", "-am", "code of this machine's own", cwd=self.machine)
        git("checkout", "-q", hub.CODE_BRANCH, cwd=self.machine)
        code, said = self.run_script(where=self.machine)
        self.assertEqual(code, 1, said)
        self.assertIn("has commits that origin/config lacks", said)
        self.assertEqual(self.branch_of(self.machine), hub.CODE_BRANCH)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.machine), self.before)

    def test_a_machine_s_own_config_branch_that_is_behind_moves_with_it_onto_the_checked_commit(self):
        """A config branch from an earlier clone, behind a code change that this checkout already runs: the checkout
        lands on origin's config, which the one check passed, and never on that older commit on the way, which the
        same check would refuse as a move back."""
        self.run_script()
        git("fetch", "-q", cwd=self.machine)
        git("branch", "-q", hub.CONFIG_BRANCH, "origin/" + hub.CONFIG_BRANCH, cwd=self.machine)     # the old one
        work = self.root / "dev"
        git("clone", "-q", str(self.root / "origin.git"), str(work))
        (work / "hub.py").write_text("# the hub\nVERSION = 2\n")
        git("commit", "-q", "-am", "code that the machine already runs", cwd=work)
        git("push", "-q", "origin", "HEAD:" + hub.CODE_BRANCH, "HEAD:" + hub.CONFIG_BRANCH, cwd=work)
        git("pull", "-q", "--ff-only", "origin", hub.CODE_BRANCH, cwd=self.machine)
        team = json.loads((work / "team.json").read_text())
        team["agents"]["vps"]["can"] = ["shell", "web"]
        (work / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        git("commit", "-q", "-am", "Owner changed vps", cwd=work)
        git("push", "-q", "origin", "HEAD:" + hub.CONFIG_BRANCH, cwd=work)
        code, said = self.run_script(where=self.machine)
        self.assertEqual(code, 0, said)
        self.assertEqual(self.branch_of(self.machine), hub.CONFIG_BRANCH)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.machine), self.ref(hub.CONFIG_BRANCH))

    def test_a_checkout_with_its_own_changes_is_refused(self):
        (self.kit / "team.json").write_text("{}\n")
        code, said = self.run_script()
        self.assertEqual(code, 1)
        self.assertIn("its own changes", said)
        self.assertEqual(self.branch_of(self.kit), hub.CODE_BRANCH)


# A stand-in git on PATH: it appends its arguments and its environment to $SEEN, one block for each run, and answers as
# $STAND_IN says: its version, a bare repository's own config, a fetch that brings both refs, or one that the hub
# refused with its 403 and its one line (hub.py CODE_WORDS). With one of git's traces asked for, it prints its whole
# environment on its error output, as a trace can print a request's headers.
STAND_IN_GIT = r"""#!/bin/sh
{ printf 'ARGV'; for a; do printf ' %s' "$a"; done; printf '\n'; env; printf 'END\n'; } >> "$SEEN"
if [ -n "${GIT_TRACE:-}${GIT_TRACE_CURL:-}${GIT_CURL_VERBOSE:-}" ]; then env >&2; fi
case "$*" in
    --version) echo "git version ${STAND_IN_VERSION:-2.39.5}" ;;
    *"config --local --list -z"*) printf 'core.repositoryformatversion\n0\000core.bare\ntrue\000' ;;
    *fetch*)
        case "${STAND_IN:-}" in
            refused) echo "remote: This is not the agent key of vps from the address of its own machine, so the hub \
gives this fetch no configuration." >&2
                     echo "fatal: unable to access 'http://100.64.0.2:8765/code/fleet.git/': The requested URL \
returned error: 403" >&2
                     exit 128 ;;
            hangs) sleep 30 & echo $! > "$SEEN.child"; wait ;;
            *) printf ' * [new branch]      %s -> %s\n' config config main main >&2 ;;
        esac ;;
esac
"""
# The proxy variables that keyed_git must keep from git, written out here and not read from lifecycle
PROXIES = ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")
URL = "http://100.64.0.2:8765/code/fleet.git"
SPEC = "+refs/heads/config:refs/heads/config"     # lifecycle.CONFIG_REFSPEC, in full


class StandInGit:
    """A folder with the stand-in git first on PATH, a bare repository's folder for keyed_git, and what each run of
    the stand-in saw."""

    def __init__(self, case):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-keyed-git-"))
        case.addCleanup(shutil.rmtree, str(self.root), True)
        (self.root / "bin").mkdir()
        (self.root / "bin" / "git").write_text(STAND_IN_GIT)
        (self.root / "bin" / "git").chmod(0o755)
        self.bare = self.root / "bare.git"
        self.bare.mkdir(mode=0o700)
        self.seen = self.root / "seen"
        self.key = self.root / "agent-vps.key"
        self.env = {"PATH": f"{self.root / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}", "SEEN": str(self.seen)}

    def runs(self):
        """[(argv, {name: value})] of each run of the stand-in git, in order."""
        found = []
        for block in self.seen.read_text().split("END\n") if self.seen.exists() else []:
            lines = block.splitlines()
            if lines:
                found.append((lines[0].split()[1:], dict(line.split("=", 1) for line in lines[1:] if "=" in line)))
        return found

    def fetches(self):
        return [(argv, env) for argv, env in self.runs() if "fetch" in argv]


class KeyedGit(unittest.TestCase):
    """lifecycle.keyed_git: the one git command that carries a key of the fleet to the hub's code (the design "Only the
    fleet's own machines read the configuration ref", R2, with the hardening of Door's readers). The hub serves that
    ref only with a key, so each machine and the owner's computer read it through this function, and Release's
    autopublish calls it with the owner key. A stand-in git records what each run got."""

    KEY = "k3y-of-the-agent_vps-0123456789abcdefghijklm"
    HUB = "100.64.0.2:8765"

    def setUp(self):
        self.git = StandInGit(self)

    def keyed(self, args=None, key=True, hub=HUB, url=URL, caller="agent vps", **env):
        if key:
            self.git.key.write_text(self.KEY + "\n")
        args = ["--git-dir", str(self.git.bare), "fetch", "-q", URL, SPEC] if args is None \
            else args
        with mock.patch.dict(os.environ, dict(self.git.env, **env)):
            return lifecycle.keyed_git(args, str(self.git.key), caller, hub, url=url)

    def test_a_fetch_with_no_key_file_stops_before_git_runs(self):
        """A key file that is missing or holds no key stops the fetch, with words that name the file: a fetch that
        went on without the key would get no configuration ref, and say nothing of it. An address that is not the
        hub's code at the hub's own host and port gets no key either (another host, which would get the key, and a
        call that names no hub), and a git older than 2.32, which reads the user's own settings, is said."""
        code, _, said = self.keyed(key=False)
        self.assertEqual(code, 2)
        self.assertIn(f"there is no key file {self.git.key}", said)
        self.git.key.write_text("Bearer what-this-file-holds\n")      # its text is never in the words
        code, _, said = self.keyed(key=False)
        self.assertEqual(code, 2)
        self.assertIn("holds no key of the fleet's form", said)
        self.assertNotIn("what-this-file-holds", said)
        for url, words in (("https://github.com/example/fleet.git", "is not the fleet's code on the hub's own port"),
                           ("http://198.51.100.9:8765/code/fleet.git", f"is not this fleet's hub ({self.HUB})"),
                           ("http://100.64.0.2:9999/code/fleet.git", f"is not this fleet's hub ({self.HUB})")):
            code, _, said = self.keyed(args=["--git-dir", str(self.git.bare), "fetch", url], url=url)
            self.assertEqual(code, 2, url)
            self.assertIn(words, said)
        code, _, said = self.keyed(hub=None)
        self.assertEqual((code, said), (2, "'None' is not the hub's host and port, so git does not run with the key"))
        self.assertEqual(self.git.fetches(), [])                    # git fetched nothing
        code, _, said = self.keyed(STAND_IN_VERSION="2.31.9")
        self.assertEqual(code, 2)
        self.assertIn("git 2.31 is older than 2.32", said)
        self.assertEqual(self.git.fetches(), [])

    def test_only_the_one_form_in_a_bare_folder_of_the_callers_runs(self):
        """keyed_git runs `--git-dir <folder>`, then fetch or ls-remote with flags that run no program, the address
        that the call names and refspecs; in a folder of this user's that only it writes, in a temporary folder or
        in ~/.fleet. A bug that took any git command or flag would run a program with the key in its environment
        (`--upload-pack`, a remote name whose own address is ext::), or one in a checkout, whose .git/config and hooks
        a session writes."""
        bare = str(self.git.bare)
        other = self.git.root / "other.git"
        other.mkdir(mode=0o770)
        other.chmod(0o770)
        link = self.git.root / "link.git"
        link.symlink_to(self.git.bare)
        for args in (["fetch", "-q", URL], ["--git-dir", bare, "config", "--list", URL],
                     ["--git-dir", bare, "push", URL],
                     ["--git-dir", bare, "fetch", "--upload-pack=touch /tmp/x", URL],
                     ["--git-dir", bare, "fetch", "origin"], ["--git-dir", bare, "fetch", URL + "x"],
                     ["--git-dir", bare, "fetch", URL, "--", "x"], ["--git-dir", bare, "fetch", URL, "a:b:c"],
                     ["--git-dir", "relative.git", "fetch", URL], ["--git-dir", "/usr", "fetch", URL],
                     ["--git-dir", str(other), "fetch", URL], ["--git-dir", str(link), "fetch", URL]):
            with self.subTest(args=args):
                code, _, said = self.keyed(args=args)
                self.assertEqual(code, 2, said)
        self.assertEqual(self.git.fetches(), [])
        for args in (["--git-dir", bare, "ls-remote", "--refs", URL, "refs/heads/config"],
                     ["--git-dir", bare, "fetch", "-q", "--prune", "--no-tags", URL, "+refs/heads/*:refs/heads/*"]):
            self.assertEqual(self.keyed(args=args)[0], 0, args)

    def test_a_bare_folder_under_a_folder_that_another_user_can_write_gets_no_key(self):
        """Each folder above the bare repository is root's or this user's, with no other writer unless it has its
        sticky bit (Door's read of 28 November 2026): a user who can write one of them can swap in another repository,
        with a remote.<url>.proxy of its own, between the check of its settings and the fetch."""
        shared = self.git.root / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        inner = shared / "bare.git"
        inner.mkdir(mode=0o700)
        code, _, said = self.keyed(args=["--git-dir", str(inner), "fetch", "-q", URL, SPEC])
        self.assertEqual(code, 2, said)
        self.assertIn("is not root's or this user's alone", said)
        shared.chmod(0o1777)                    # sticky, as /tmp: only a file's owner moves it
        self.assertEqual(self.keyed(args=["--git-dir", str(inner), "fetch", "-q", URL, SPEC])[0],
                         0)
        self.assertEqual(len(self.git.fetches()), 1)

    def test_a_caller_that_the_hub_does_not_know_stops_before_git_runs(self):
        """X-Fleet-Caller is one of the hub's readers (HUB_CALLER): a caller with a line break would add a header of
        its own to each request, and another word would be refused by the hub only after the key went there."""
        for caller in ("agent vps\r\nX-Other: 1", "agent vps\nAuthorization: Bearer x", "evil", "agent ../x", "", None):
            with self.subTest(caller=caller):
                code, _, said = self.keyed(caller=caller)
                self.assertEqual(code, 2, said)
                self.assertIn("is not a caller that the hub knows", said)
        self.assertEqual(self.git.runs(), [])                       # git ran for nothing, not even its version

    def test_the_key_reaches_git_in_its_environment_alone_and_for_the_hubs_code_alone(self):
        """Both headers reach the one git process in its environment, scoped to exactly the hub's address, with no
        credential helper, no redirect, no proxy and no other address for the host there, hardened_git's settings,
        and none of the caller's own git variables or proxies. A bug that put the key in an argument (`git -c
        http.extraHeader=...`) shows it to every user of the machine in `ps`; one with no address would send it to
        GitHub; one that kept a proxy of the environment would show the bearer to that proxy over plain http; one
        that kept the caller's GIT_CONFIG_* entries would let them name another protocol or a program."""
        held = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "protocol.ext.allow", "GIT_CONFIG_VALUE_0": "always",
                "GIT_CONFIG_PARAMETERS": "'core.sshcommand'='touch /tmp/x'", "LC_ALL": "de_DE.UTF-8"}
        code, _, said = self.keyed(**held, **{name: "http://198.51.100.7:3128" for name in PROXIES})
        self.assertEqual(code, 0, said)
        runs = self.git.runs()
        self.assertFalse([argv for argv, _ in runs if any(self.KEY in a for a in argv)], runs)
        argv, env = self.git.fetches()[-1]
        self.assertEqual(argv, ["--git-dir", str(self.git.bare), "fetch", "-q", URL, SPEC])
        pairs = [(env[f"GIT_CONFIG_KEY_{n}"], env[f"GIT_CONFIG_VALUE_{n}"])
                 for n in range(int(env["GIT_CONFIG_COUNT"]))]
        # hardened_git's settings (HardenedGit holds their list), then the key's, for exactly the fetched address
        self.assertEqual(pairs, list(lifecycle.HARDENED_CONFIG) + [
            (f"http.{URL}.extraHeader", f"Authorization: Bearer {self.KEY}"),
            (f"http.{URL}.extraHeader", "X-Fleet-Caller: agent vps"), (f"http.{URL}.followRedirects", "false"),
            (f"http.{URL}.proxy", ""), (f"http.{URL}.curloptResolve", ""), (f"credential.{URL}.helper", ""),
            (f"remote.{URL}.proxy", "")])
        # LC_ALL=C: git's words in English, which keyed_git and its callers read, also on a machine in German
        self.assertEqual([env.get(name) for name in ("GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TRACE2",
                                                     "GIT_TRACE2_EVENT", "GIT_TRACE2_PERF", "GIT_TERMINAL_PROMPT",
                                                     "LC_ALL")],
                         ["1", "/dev/null", "0", "0", "0", "0", "C"])
        self.assertEqual([name for name in PROXIES + ("GIT_CONFIG_PARAMETERS",) if name in env], [])
        # the git commands before it (the version, the bare repository's own config) carry no key at all
        self.assertFalse([env for argv, env in runs
                          if "fetch" not in argv and any(self.KEY in v for v in env.values())])

    def test_a_trace_that_the_caller_asked_for_never_shows_the_key(self):
        """A caller's environment that asks git for its traces (GIT_TRACE, GIT_TRACE_CURL, GIT_CURL_VERBOSE, and
        GIT_TRACE_REDACT=0, which turns off git's own mask of a header) gives that one git process none of them: a
        trace prints each request's headers, the bearer too, and keyed_git gives git's error words back to its
        caller, who logs them."""
        traces = {"GIT_TRACE": "1", "GIT_TRACE_CURL": "1", "GIT_CURL_VERBOSE": "1", "GIT_TRACE_REDACT": "0"}
        for case in ("", "refused"):
            code, out, said = self.keyed(STAND_IN=case, **traces)
            self.assertEqual(code, 128 if case else 0, said)
            self.assertNotIn(self.KEY, out + said, case)
        self.assertEqual([env for _, env in self.git.fetches() if any(name in env for name in traces)], [])

    def test_a_fetch_that_hangs_is_stopped_with_each_process_that_it_started(self):
        """A hub that takes the connection and never answers: at the timeout, keyed_git stops git and each process that
        git started, which holds the key in its environment too (git-remote-http; the coordinator's validator, CA-S2).
        A bug that stopped git alone left them running with the key, one more at each round of each machine."""
        self.git.key.write_text(self.KEY + "\n")
        args = ["--git-dir", str(self.git.bare), "fetch", "-q", URL, SPEC]
        with mock.patch.dict(os.environ, dict(self.git.env, STAND_IN="hangs")):
            code, _, said = lifecycle.keyed_git(args, str(self.git.key), "agent vps", self.HUB, URL, timeout=2)
        self.assertEqual(code, 1)
        self.assertIn("took longer than 2 seconds", said)
        self.gone(int(Path(str(self.git.seen) + ".child").read_text()), "the timeout")
        # an interrupt while git runs (Ctrl-C, a helper's stop): the group ends with the call too
        child, real, calls = Path(str(self.git.seen) + ".child"), subprocess.Popen.communicate, []
        child.unlink()

        def interrupted(proc, *args, **kw):
            calls.append(kw)
            if len(calls) > 1:
                return real(proc, *args, **kw)
            for _ in range(100):                # once the stand-in has started its child, as Ctrl-C comes then
                if child.exists():
                    break
                time.sleep(0.05)
            raise KeyboardInterrupt
        with mock.patch.object(subprocess.Popen, "communicate", autospec=True, side_effect=interrupted), \
                self.assertRaises(KeyboardInterrupt):
            lifecycle.run_in_group(["git", "fetch", "-q", URL], timeout=30,
                                   env=dict(os.environ, **self.git.env, STAND_IN="hangs"))
        self.gone(int(child.read_text()), "an interrupt")

    def gone(self, child, after):
        for _ in range(50):
            try:
                os.kill(child, 0)
            except ProcessLookupError:
                return
            time.sleep(0.1)
        os.kill(child, signal.SIGKILL)
        self.fail(f"a process that git started still runs after {after}")

    def test_a_refused_fetch_fails_with_the_hubs_own_words(self):
        """The hub refuses a key that does not match with 403 and one line, which git prints as `remote: <line>`
        before it stops (128): the fetch fails, and says that line. A bug that read the refusal as a fetch with no key
        would keep the machine on an old configuration in silence."""
        code, _, said = self.keyed(STAND_IN="refused")
        self.assertEqual(code, 128)
        self.assertEqual(said, lifecycle.HUB_REFUSED + "This is not the agent key of vps from the address of its own "
                               "machine, so the hub gives this fetch no configuration.")
        self.assertNotIn(self.KEY, said)


class HardenedGit(unittest.TestCase):
    """lifecycle.hardened_git: the settings and the environment of every git that a helper runs (Door's hardening),
    which keyed_git and the helpers' follow of the configuration ref use. A setting that went missing would let a
    repository that a session wrote run its hooks, a file system monitor, a submodule's fetch, a maintenance run or a
    transport that runs a program (ext::), with the helper's environment."""

    # The settings, in their order. A bug that loses one lets a repository or the environment set it again; a lost
    # protocol.<name>.allow lets a repository's protocol.<name>.allow=always open that transport (its own setting wins
    # over protocol.allow), and a lost gc.auto or maintenance.auto starts a detached process with the environment.
    SETTINGS = [("core.hooksPath", "/dev/null"), ("core.fsmonitor", "false"), ("core.askPass", ""),
                ("fetch.recurseSubmodules", "false"), ("submodule.recurse", "false"), ("maintenance.auto", "false"),
                ("gc.auto", "0"), ("gc.autoDetach", "false"), ("http.lowSpeedLimit", "1"), ("http.lowSpeedTime", "600"),
                ("protocol.allow", "never"), ("protocol.ext.allow", "never"), ("protocol.fd.allow", "never"),
                ("protocol.ssh.allow", "never"), ("protocol.git.allow", "never"), ("protocol.file.allow", "never"),
                ("protocol.http.allow", "always"), ("protocol.https.allow", "always")]
    ENV = {"GIT_TRACE2": "0", "GIT_TRACE2_EVENT": "0", "GIT_TRACE2_PERF": "0", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1"}

    def test_its_settings_win_over_the_environment_and_a_repository(self):
        """No variable of git's from the caller reaches git: GIT_ALLOW_PROTOCOL overrides each protocol.*.allow,
        GIT_DIR names another repository, GIT_ASKPASS and SSH_ASKPASS a program for a refused request, and a caller's
        GIT_CONFIG_* entries (multi-valued keys too) and GIT_CONFIG_PARAMETERS would stand beside or after these."""
        given = dict({name: "http://198.51.100.7:3128" for name in PROXIES}, PATH="/usr/bin", GIT_TRACE="1",
                     GIT_TRACE_CURL="1", GIT_CURL_VERBOSE="1", GIT_TRACE2_EVENT="/tmp/trace", GIT_CONFIG_COUNT="1",
                     GIT_CONFIG_KEY_0="color.ui", GIT_CONFIG_VALUE_0="never", GIT_ALLOW_PROTOCOL="ext:file",
                     GIT_DIR="/tmp/other.git", GIT_ASKPASS="/tmp/ask", SSH_ASKPASS="/tmp/ask",
                     GIT_CONFIG_PARAMETERS="'protocol.ext.allow'='always'")
        argv, env = lifecycle.hardened_git(["--git-dir", "/tmp/x.git", "fetch", "-q"], given)
        self.assertEqual(argv, ["git", "--git-dir", "/tmp/x.git", "fetch", "-q"])
        entries = dict(self.ENV, PATH="/usr/bin", GIT_CONFIG_COUNT=str(len(self.SETTINGS)))
        for at, (key, value) in enumerate(self.SETTINGS):
            entries[f"GIT_CONFIG_KEY_{at}"], entries[f"GIT_CONFIG_VALUE_{at}"] = key, value
        self.assertEqual(env, entries)
        self.assertEqual(lifecycle.hardened_git([], {})[1]["GIT_CONFIG_COUNT"], str(len(self.SETTINGS)))
        with mock.patch.dict(os.environ, {"GIT_TRACE_CURL": "1"}):         # with no env: this process's environment
            argv, env = lifecycle.hardened_git(["status"])
        self.assertEqual((argv, env.get("PATH"), "GIT_TRACE_CURL" in env),
                         (["git", "status"], os.environ["PATH"], False))

    def test_through_another_user_the_settings_are_in_the_arguments(self):
        """sudo passes none of the caller's environment to git (the Release area's measure of 28 November 2026), so a
        git that runs as another user gets the settings and HARDENED_ENV in its arguments, through `env`, which also
        takes out each proxy and GIT_CONFIG_PARAMETERS that sudo's env_keep may keep. A bug that put them in the
        environment there would run that git with none of them."""
        sudo = ["sudo", "-n", "-u", "fleet-vps"]
        argv, env = lifecycle.hardened_git(["--git-dir", "/tmp/x.git", "fetch", "-q"], {"PATH": "/usr/bin",
                                                                                         "https_proxy": "http://p:1"},
                                           through=sudo)
        start = sudo + ["env", "-i", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/",
                        "LC_ALL=C"]
        given = [f"{name}={value}" for name, value in self.ENV.items()] + [f"GIT_CONFIG_COUNT={len(self.SETTINGS)}"]
        for at, (key, value) in enumerate(self.SETTINGS):
            given += [f"GIT_CONFIG_KEY_{at}={key}", f"GIT_CONFIG_VALUE_{at}={value}"]
        self.assertEqual(argv[:len(start)], start)      # env -i: sudo's env_keep keeps nothing of the caller's
        self.assertEqual(sorted(argv[len(start):-5]), sorted(given))
        self.assertEqual(argv[-5:], ["git", "--git-dir", "/tmp/x.git", "fetch", "-q"])
        self.assertEqual(env, {"PATH": "/usr/bin"})


class StandInHub:
    """The hub's /code/ on 127.0.0.1, at a port of its own: git's smart HTTP protocol from `git http-backend` for the
    one repository `served`, with no settings of this computer's user, keeping the headers of each request."""

    def __init__(self, case, served, home):
        self.seen = []
        hub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.backend()

            def do_POST(self):
                self.backend()

            def backend(self):
                hub.seen.append({name.lower(): value for name, value in self.headers.items()})
                path, _, query = self.path.partition("?")
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if self.command == "POST" else b""
                env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1",
                       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_PROJECT_ROOT": str(served.parent),
                       "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path[len("/code"):], "QUERY_STRING": query,
                       "REQUEST_METHOD": self.command, "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                       "CONTENT_LENGTH": str(len(body))}
                for header, name in (("Git-Protocol", "GIT_PROTOCOL"), ("Content-Encoding", "HTTP_CONTENT_ENCODING")):
                    if self.headers.get(header):
                        env[name] = self.headers[header]
                done = subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True, timeout=60)
                head, _, rest = done.stdout.partition(b"\r\n\r\n")
                status, headers = 200, []
                for line in head.decode("latin-1").split("\r\n"):
                    name, _, value = line.partition(":")
                    if name.lower() == "status":
                        status = int(value.split()[0])
                    elif name:
                        headers.append((name, value.strip()))
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(rest)))
                self.end_headers()
                self.wfile.write(rest)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        case.addCleanup(self.server.server_close)
        case.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def keys(self):
        return [seen.get("authorization") for seen in self.seen]


class Listener:
    """A TCP port that keeps every byte that it is sent: a proxy, or another address of the hub's host, that a
    session's settings would send the fetch to."""

    def __init__(self, case, host="127.0.0.1", port=0):
        self.got = b""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.open = True
        case.addCleanup(self.close)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while self.open:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(2)
                try:
                    self.got += conn.recv(65536)
                except OSError:
                    pass

    def close(self):
        self.open = False
        self.sock.close()


class KeyedGitWithRealGit(unittest.TestCase):
    """keyed_git with this computer's own git, against a stand-in of the hub's /code/ on 127.0.0.1, and with what a
    session of the same user could plant (Door's readers, 28 November 2026, git 2.53): a proxy, an
    http.curloptResolve, a remote of the fetch's own address whose URL is ext::, a reference-transaction hook, and
    trace2 settings. Each sent the bearer elsewhere or ran a program with it; each must now get no key."""

    KEY = "k3y-of-the-owner_0123456789abcdefghijklmnopq"

    def setUp(self):
        found = re.search(r"(\d+)\.(\d+)", subprocess.run(["git", "--version"], capture_output=True, text=True).stdout)
        if not found or tuple(int(n) for n in found.groups()) < lifecycle.KEYED_GIT_LEAST:
            self.skipTest("this computer's git is older than 2.32")
        self.root = Path(tempfile.mkdtemp(prefix="fleet-keyed-real-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        source = self.root / "source"
        git("init", "-q", str(source))
        git("commit", "-q", "--allow-empty", "-m", "code", cwd=source)
        git("checkout", "-q", "-b", "config", cwd=source)
        git("commit", "-q", "--allow-empty", "-m", "configuration", cwd=source)
        self.config = git("rev-parse", "HEAD", cwd=source)
        (self.root / "srv").mkdir()
        git("clone", "-q", "--bare", str(source), str(self.root / "srv" / "fleet.git"))
        (self.root / "hub-home").mkdir()
        self.hub = StandInHub(self, self.root / "srv" / "fleet.git", self.root / "hub-home")
        self.place = f"127.0.0.1:{self.hub.port}"
        self.url = f"http://{self.place}/code/fleet.git"
        self.key_file = self.root / "owner.key"
        self.key_file.write_text(self.KEY + "\n")
        self.home = self.root / "home"         # the user's own ~/.gitconfig, which a session can write
        self.home.mkdir()
        self.made = self.root / "made"         # a program that a planted setting would run writes here
        patcher = mock.patch.dict(os.environ, HOME=str(self.home))
        patcher.start()
        self.addCleanup(patcher.stop)

    def bare(self):
        folder = tempfile.mkdtemp(prefix="fleet-keyed-bare-")
        self.addCleanup(shutil.rmtree, folder, True)
        subprocess.run(["git", "init", "-q", "--bare", folder], check=True, capture_output=True,
                       env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null"))
        return folder

    def fetch(self, folder, **env):
        with mock.patch.dict(os.environ, env):
            return lifecycle.keyed_git(["--git-dir", folder, "fetch", "-q", self.url, SPEC],
                                       str(self.key_file), "owner", self.place, url=self.url)

    def head(self, folder):
        done = subprocess.run(["git", "--git-dir", folder, "rev-parse", "--verify", "-q", "refs/heads/config"],
                              capture_output=True, text=True,
                              env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null"))
        return done.stdout.strip()

    def test_the_call_form_of_autopublish_fetches_the_configuration_ref_with_the_key(self):
        """Release's call (autopublish, and its follow of the ref): a fresh bare repository of tempfile.mkdtemp and
        `git init --bare`, the address on the command line, the owner key."""
        folder = self.bare()
        code, _, said = lifecycle.keyed_git(["--git-dir", folder, "fetch", "-q", self.url, SPEC],
                                            str(self.key_file), "owner", self.place, url=self.url)
        self.assertEqual(code, 0, said)
        self.assertEqual(self.head(folder), self.config)
        self.assertTrue(self.hub.seen)
        self.assertEqual({(seen.get("authorization"), seen.get("x-fleet-caller")) for seen in self.hub.seen},
                         {(f"Bearer {self.KEY}", "owner")})

    def test_a_remote_proxy_written_after_the_check_gets_no_key(self):
        """A process that writes `[remote "<url>"] proxy = ...` into the bare repository's config between keyed_git's
        check of that config and its fetch: git reads remote.<url>.proxy after every http.* setting, so the key went
        to that proxy (the coordinator's validator, CA-S5, with real git) until key_config gave that remote an empty
        proxy too. Here the write comes right after the check, through the call's own run."""
        proxy, folder = Listener(self), self.bare()

        def run(argv, timeout=20, cwd=None, env=None):
            done = lifecycle.run_in_group(argv, timeout=timeout, cwd=cwd, env=env)
            if "--list" in argv:                # the check of the bare repository's own settings has run
                with open(Path(folder) / "config", "a", encoding="utf-8") as f:
                    f.write(f'[remote "{self.url}"]\n\tproxy = http://127.0.0.1:{proxy.port}\n')
            return done
        code, _, said = lifecycle.keyed_git(["--git-dir", folder, "fetch", "-q", self.url, SPEC],
                                            str(self.key_file), "owner", self.place, url=self.url, run=run)
        self.assertEqual(code, 0, said)
        self.assertNotIn(self.KEY.encode(), proxy.got)
        self.assertIn(f"Bearer {self.KEY}", self.hub.keys())

    def test_what_a_session_can_plant_gets_no_key(self):
        key = self.KEY.encode()
        proxy = Listener(self)
        gitconfig = self.home / ".gitconfig"
        cases = {
            # the user's own settings, and the environment: git leaves them out, and the fetch reaches the hub alone
            "a proxy": (f"[http]\n\tproxy = http://127.0.0.1:{proxy.port}\n"
                        f"[http \"{self.url}\"]\n\tproxy = http://127.0.0.1:{proxy.port}\n", None,
                        {name: f"http://127.0.0.1:{proxy.port}" for name in PROXIES}),
            "http.curloptResolve": (f"[http]\n\tcurloptResolve = {self.place}:127.0.0.2\n"
                                    f"[http \"{self.url}\"]\n\tcurloptResolve = {self.place}:127.0.0.2\n", None, {}),
            "a remote whose URL is ext::": (f"[protocol \"ext\"]\n\tallow = always\n[remote \"{self.url}\"]\n"
                                            f"\turl = ext::sh -c touch% {self.made}\n", None, {}),
            "a reference-transaction hook": (f"[core]\n\thooksPath = {self.root / 'hooks'}\n", "hook", {}),
            "trace2 settings": (f"[trace2]\n\teventTarget = {self.made}\n\tconfigParams = http.*\n"
                                f"\tenvVars = GIT_CONFIG_VALUE_8\n", None,
                                {"GIT_TRACE2_EVENT": str(self.made), "GIT_TRACE2": str(self.made)}),
        }
        for name, (settings, hook, env) in cases.items():
            with self.subTest(planted=name):
                self.hub.seen.clear()
                proxy.got = b""
                other = None
                if name == "http.curloptResolve":
                    try:
                        other = Listener(self, "127.0.0.2", self.hub.port)
                    except OSError:
                        self.skipTest("this computer has no 127.0.0.2")
                gitconfig.write_text(settings)
                folder = self.bare()
                if hook:            # in the repository's own hooks folder, and in the one that ~/.gitconfig names
                    for hooks in (Path(folder) / "hooks", self.root / "hooks"):
                        hooks.mkdir(exist_ok=True)
                        (hooks / "reference-transaction").write_text(f'#!/bin/sh\nenv >> "{self.made}"\n')
                        (hooks / "reference-transaction").chmod(0o755)
                code, _, said = self.fetch(folder, **env)
                self.assertEqual(code, 0, said)
                self.assertEqual(self.head(folder), self.config)
                self.assertIn(f"Bearer {self.KEY}", self.hub.keys())          # the hub got it, and no one else
                self.assertNotIn(key, proxy.got)
                self.assertNotIn(key, other.got if other else b"")
                self.assertNotIn(key, self.made.read_bytes() if self.made.exists() else b"")
                self.assertFalse(self.made.exists(), name)          # no program ran, no hook, no trace
        gitconfig.unlink()
        # The same settings in the bare repository's own config: it is no repository of git's own few settings, and
        # git does not run with the key at all.
        for name, (settings, _hook, _env) in cases.items():
            with self.subTest(in_the_repository=name):
                self.hub.seen.clear()
                folder = self.bare()
                with open(Path(folder) / "config", "a", encoding="utf-8") as f:
                    f.write(settings)
                code, _, said = self.fetch(folder)
                self.assertEqual(code, 2, said)
                self.assertIn("is no bare repository of git's own few settings", said)
                self.assertEqual((self.hub.seen, self.head(folder), self.made.exists()), ([], "", False))
        # and an address of ext:: in place of the hub's is refused before git runs
        folder = self.bare()
        ext = f"ext::sh -c touch% {self.made}"
        code, _, said = lifecycle.keyed_git(["--git-dir", folder, "fetch", ext], str(self.key_file), "owner",
                                            self.place, url=ext)
        self.assertEqual((code, self.made.exists()), (2, False), said)


class OriginMove(unittest.TestCase):
    """lifecycle.move_origin, which the helper's release step (Lifecycle.apply) runs: once every machine reads the
    configuration ref with a key, the hub's git:// serves no code (its step (c)), so a checkout whose origin is still
    the hub's git:// address, of a helper that slept through that step, would reach the hub no more."""

    HUB = "http://100.64.0.2:8765"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-origin-move-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.kit = self.root / "kit"
        git("init", "-q", str(self.kit))

    def origin(self, url=None):
        if url:
            if "origin" in git("remote", cwd=self.kit).split():
                git("remote", "remove", "origin", cwd=self.kit)
            git("remote", "add", "origin", url, cwd=self.kit)
        return git("config", "--get-all", "remote.origin.url", cwd=self.kit).splitlines()

    def test_the_hubs_git_origin_moves_to_its_own_port_and_no_other_does(self):
        """The hub's git:// address moves to the same repository on the hub's port, and a second run changes nothing.
        An origin of another host, of GitHub, of a folder, or of the hub's port already stays as it is, and so does
        one with two addresses: a bug there would point an agent's checkout at a place that nobody chose."""
        self.origin("git://100.64.0.2/fleet.git")
        for _ in range(2):
            self.assertIsNone(lifecycle.move_origin(str(self.kit), self.HUB))
            self.assertEqual(self.origin(), ["http://100.64.0.2:8765/code/fleet.git"])
        for other in ("git://198.51.100.9/fleet.git", "https://github.com/example/fleet.git", str(self.root),
                      "http://100.64.0.2:8800/code/fleet.git"):
            self.origin(other)
            self.assertIsNone(lifecycle.move_origin(str(self.kit), self.HUB))
            self.assertEqual(self.origin(), [other])
        self.origin("git://100.64.0.2/fleet.git")
        git("config", "--add", "remote.origin.url", "git://100.64.0.2/other.git", cwd=self.kit)
        self.assertEqual(lifecycle.move_origin(str(self.kit), self.HUB),
                         "the checkout's origin has 2 addresses, so it stays as it is")
        self.assertEqual(self.origin(), ["git://100.64.0.2/fleet.git", "git://100.64.0.2/other.git"])

    def test_the_helpers_release_step_moves_the_origin_first(self):
        """Lifecycle.apply, the helper's update to a release, moves the origin once before its fetch, also when the
        fetch then fails: the step that every helper runs after each release is where a helper that slept through
        the hub's step (c) gets its new origin."""
        self.origin("git://100.64.0.2/fleet.git")
        life = lifecycle.Lifecycle(str(self.kit), "vps", {"role": "worker", "runtime": "codex"}, None, lambda: False,
                                   restart=lambda: True, hub=self.HUB,
                                   run=lambda argv, timeout=20, cwd=None, env=None:
                                   (1, "", "no network here") if "fetch" in argv else
                                   lifecycle._run(argv, timeout=timeout, cwd=cwd, env=env))
        life.report = lambda *args, **kwargs: None
        self.assertFalse(life.apply("a" * 40))
        self.assertEqual(self.origin(), ["http://100.64.0.2:8765/code/fleet.git"])


if __name__ == "__main__":
    unittest.main()
