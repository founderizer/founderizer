"""Each task works in its own clone of each repository (the owner, 4 November 2026: "Build all four"; on 3 November
T-71 changed the lockfile and the node_modules of T-84 in the one clone that they shared). fleet.task_place,
prepare_repos with a place, drop_place, the stop of a task and Helper.sweep_places, with real git against a bare
repository that stands in for GitHub. No hub, no tmux and no network."""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import fleet
from leftovers import scratch_home

GEN, OLD = "0123456789ab", "ba9876543210"


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real home folder (leftovers.scratch_home)


class TaskClones(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-task-clones-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.work = self.tmp / "work"
        patcher = patch.object(fleet, "WORK", str(self.work))
        patcher.start()
        self.addCleanup(patcher.stop)
        # git of this Mac's user reads none of its own settings here, and GitHub's address leads to a bare repository
        # of this test: git's own insteadOf, in the session's variables as the hub's credentials are
        self.github = self.tmp / "github"
        quiet = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "Test",
                 "GIT_AUTHOR_EMAIL": "test@example.com", "GIT_COMMITTER_NAME": "Test",
                 "GIT_COMMITTER_EMAIL": "test@example.com"}
        self.values = dict(quiet, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0=f"url.{self.github.as_uri()}/.insteadOf",
                           GIT_CONFIG_VALUE_0="https://github.com/")
        patcher = patch.dict(os.environ, quiet)     # drop_place's own git, which reads no session variables
        patcher.start()
        self.addCleanup(patcher.stop)
        self.env = {**os.environ, **self.values}
        self.said = []
        self.remote("acme/web")

    # ---- the stand-in GitHub and the sessions

    def git(self, *args, cwd=None):
        r = subprocess.run(["git", *args], cwd=cwd, env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, f"git {' '.join(args)}: {r.stderr}")
        return r.stdout.strip()

    def remote(self, repo, branch="trunk"):
        """A repository on the stand-in GitHub whose default branch is not main, with a second branch."""
        seed = self.tmp / "seed" / repo
        seed.mkdir(parents=True)
        self.git("init", "--quiet", "-b", branch, cwd=seed)
        (seed / "README.md").write_text("one\n")
        self.git("add", "README.md", cwd=seed)
        self.git("commit", "--quiet", "-m", "one", cwd=seed)
        self.git("branch", "feature", cwd=seed)
        bare = self.github / f"{repo}.git"
        bare.parent.mkdir(parents=True, exist_ok=True)
        self.git("clone", "--quiet", "--bare", str(seed), str(bare))

    def push_elsewhere(self, repo="acme/web", text="two"):
        """Another machine pushes a commit to the default branch."""
        other = self.tmp / "elsewhere" / text
        self.git("clone", "--quiet", f"https://github.com/{repo}.git", str(other))
        (other / "README.md").write_text(text + "\n")
        self.git("commit", "--quiet", "-am", text, cwd=other)
        self.git("push", "--quiet", cwd=other)
        return self.git("rev-parse", "HEAD", cwd=other)

    def place(self, window, agent="ivy", generation=GEN):
        return fleet.task_place(agent, generation, window)

    def prepare(self, window, agent="ivy", generation=GEN, repos=("acme/web",)):
        place = self.place(window, agent, generation)
        self.assertEqual(fleet.prepare_repos({r: "write" for r in repos}, self.values, place), {})
        return place

    def own(self, place, repo="acme/web"):
        return os.path.join(place, *repo.split("/"))

    def shared(self, repo="acme/web", agent="ivy"):
        return fleet.shared_repo_folder(repo, self.place("T-1", agent=agent))

    def plain_shared(self, repo="acme/web"):
        return os.path.join(self.work, *repo.split("/"))

    def git_path(self, own, name):
        return self.git("rev-parse", "--path-format=absolute", "--git-path", name, cwd=own)

    # ---- the tests

    def test_a_place_needs_a_generation_a_window_and_an_agent(self):
        self.assertEqual(fleet.task_place("ivy", GEN, "T-3"), os.path.join(self.work, ".tasks", "ivy", GEN, "T-3"))
        self.assertEqual(fleet.task_place("ivy", GEN, "C-12"), os.path.join(self.work, ".tasks", "ivy", GEN, "C-12"))
        for bad in (("ivy", "test-generation", "T-3"), ("ivy", GEN, "T-0"), ("ivy", GEN, "owner-chat"),
                    ("ivy", GEN, "T-3/../x"), ("../ivy", GEN, "T-3"), ("ivy", None, "T-3"), ("ivy", GEN, None)):
            self.assertIsNone(fleet.task_place(*bad), bad)

    def test_a_tasks_clone_is_on_origins_default_branch_with_githubs_address_and_linked_packs(self):
        place = self.prepare("T-3")
        own = self.own(place)
        wt_branch = f"fleet/ivy/{GEN}/T-3"
        self.assertEqual(self.git("symbolic-ref", "--short", "HEAD", cwd=own), wt_branch)
        self.assertEqual(self.git("rev-parse", "HEAD", cwd=own), self.git("rev-parse", "origin/trunk", cwd=own))
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "@{upstream}", cwd=own), "origin/trunk")
        r_sym = subprocess.run(["git", "-C", self.shared(), "symbolic-ref", "--quiet", "HEAD"],
                               env=self.env, capture_output=True, text=True)
        self.assertNotEqual(r_sym.returncode, 0, "shared cache HEAD must be detached so default branch is unlocked")
        self.assertEqual(self.git("for-each-ref", "refs/heads", cwd=self.shared()), f"{self.git('rev-parse', 'HEAD', cwd=own)} commit\trefs/heads/{wt_branch}")
        self.assertEqual(self.git("config", "remote.origin.url", cwd=own), "https://github.com/acme/web.git")
        self.assertEqual(self.git("symbolic-ref", "refs/remotes/origin/HEAD", cwd=own), "refs/remotes/origin/trunk")
        self.assertEqual(self.git("for-each-ref", "--format=%(refname)", "refs/remotes", cwd=own).split(),
                         ["refs/remotes/origin/HEAD", "refs/remotes/origin/feature", "refs/remotes/origin/trunk"])
        self.assertEqual(self.git("config", "gc.auto", cwd=own), "0")
        self.assertEqual(self.git("config", "extensions.worktreeConfig", cwd=own), "true")
        self.assertEqual((Path(own) / "README.md").read_text(), "one\n")
        self.assertTrue(os.path.isfile(os.path.join(own, ".git")), "task checkout is a git worktree .git file")
        self.assertEqual(os.path.realpath(self.git("rev-parse", "--git-common-dir", cwd=own)),
                         os.path.realpath(os.path.join(self.shared(), ".git")))
        self.assertFalse(os.path.exists(os.path.join(place, ".new")))

    def test_what_one_task_leaves_reaches_neither_another_task_nor_the_shared_clone(self):
        own3 = self.own(self.prepare("T-3"))
        Path(own3, "notes.txt").write_text("mine\n")
        Path(own3, "node_modules", "left-pad").mkdir(parents=True)
        Path(own3, "README.md").write_text("changed by T-3\n")
        own4 = self.own(self.prepare("T-4"))
        self.assertEqual(sorted(os.listdir(own4)), [".git", "README.md"])
        self.assertEqual(Path(own4, "README.md").read_text(), "one\n")
        self.assertEqual(sorted(os.listdir(self.shared())), [".git", "README.md"])
        self.assertEqual(self.git("status", "--porcelain", cwd=self.shared()), "")

    def test_a_later_session_of_the_task_only_fetches_its_clone(self):
        own = self.own(self.prepare("T-3"))
        Path(own, "README.md").write_text("work of T-3\n")
        self.git("commit", "--quiet", "-am", "T-3 part one", cwd=own)
        mine = self.git("rev-parse", "HEAD", cwd=own)
        Path(own, "draft.txt").write_text("not yet\n")
        theirs = self.push_elsewhere()
        self.prepare("T-3")             # the session of the next attempt
        self.assertEqual((self.git("rev-parse", "HEAD", cwd=own), Path(own, "draft.txt").read_text()),
                         (mine, "not yet\n"))
        self.assertEqual(self.git("rev-parse", "origin/trunk", cwd=own), theirs)
        own4 = self.own(self.prepare("T-4"))        # another task's first clone: from the shared clone, fetched first
        self.assertEqual(self.git("rev-parse", "HEAD", cwd=own4), theirs)

    def test_a_clone_that_a_start_left_half_made_is_made_again(self):
        place = self.place("T-3")
        half = Path(fleet.worktree_staging(place, "acme/web"))
        half.mkdir(parents=True)
        (half / "junk").write_text("x")
        own = self.own(self.prepare("T-3"))
        self.assertEqual(self.git("symbolic-ref", "--short", "HEAD", cwd=own), f"fleet/ivy/{GEN}/T-3")
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "@{upstream}", cwd=own), "origin/trunk")
        self.assertFalse(half.exists())

    def test_a_folder_in_the_place_of_a_clone_is_said_and_kept(self):
        place = self.place("T-3")
        Path(self.own(place)).mkdir(parents=True)
        Path(self.own(place), "keep.txt").write_text("someone's\n")
        problems = fleet.prepare_repos({"acme/web": "write"}, self.values, place)
        self.assertIn("is there, but it is not a git clone", problems["acme/web"])
        self.assertTrue(Path(self.own(place), "keep.txt").exists())

    def test_pull_rebase_and_push_reach_the_default_branch_after_another_task_pushed(self):
        own3, own4 = self.own(self.prepare("T-3")), self.own(self.prepare("T-4"))
        Path(own4, "b.txt").write_text("T-4\n")
        self.git("add", "b.txt", cwd=own4)
        self.git("commit", "--quiet", "-m", "T-4", cwd=own4)
        self.git("push", "--quiet", cwd=own4)
        Path(own3, "a.txt").write_text("T-3\n")
        self.git("add", "a.txt", cwd=own3)
        self.git("commit", "--quiet", "-m", "T-3", cwd=own3)
        self.git("pull", "--quiet", "--rebase", cwd=own3)
        self.git("push", "--quiet", cwd=own3)
        log = self.git("log", "--format=%s", "trunk", cwd=str(self.github / "acme/web.git")).split("\n")
        self.assertEqual(log, ["T-3", "T-4", "one"])

    def test_the_end_of_a_task_keeps_its_unpushed_commits_and_deletes_its_clones(self):
        place = self.prepare("T-1")
        own = self.own(place)
        Path(own, "a.txt").write_text("T-1\n")
        self.git("add", "a.txt", cwd=own)
        self.git("commit", "--quiet", "-m", "never pushed", cwd=own)
        mine = self.git("rev-parse", "HEAD", cwd=own)
        Path(own, "scratch.txt").write_text("not committed\n")
        self.assertTrue(fleet.drop_place(place, self.said.append))
        self.assertFalse(os.path.exists(place))
        self.assertEqual(self.git("rev-parse", f"refs/fleet-kept/{GEN}/T-1/trunk", cwd=self.shared()), mine)
        wt_paths = [line[len("worktree "):] for line in
                    self.git("worktree", "list", "--porcelain", cwd=self.shared()).splitlines()
                    if line.startswith("worktree ")]
        self.assertEqual([os.path.realpath(p) for p in wt_paths], [os.path.realpath(self.shared())])
        self.assertTrue(any("1 file(s) of acme/web that it did not commit go with the task" in s for s in self.said))
        self.assertTrue(any(f"refs/fleet-kept/{GEN}/T-1/" in s and mine[:12] in s for s in self.said), self.said)
        # a clone whose commits cannot be kept stays, and says so once
        place = self.prepare("T-2")
        own = self.own(place)
        self.git("commit", "--quiet", "--allow-empty", "-m", "T-2", cwd=own)
        shutil.rmtree(self.shared())
        self.assertFalse(fleet.drop_place(place, self.said.append))
        self.assertFalse(fleet.drop_place(place, self.said.append))
        self.assertTrue(os.path.isdir(own))
        self.assertEqual(len([s for s in self.said if "could not be kept" in s]), 1)

    def test_a_stop_deletes_the_clones_only_once_the_window_is_gone(self):
        place = self.prepare("T-1")
        listed = {"windows": ["T-1"]}
        helper = types.SimpleNamespace(agent="ivy", say=self.said.append, look=lambda: [], look_sure=lambda: [],
                                       closing=lambda task: False, look_known=lambda: listed["windows"])
        stop = {"id": 4, "kind": "stop", "task": "T-1", "extra": {"generation": GEN, "needs": "none"}}
        acks = []
        patcher = patch.object(fleet, "http", lambda method, path, data=None, timeout=40: acks.append(path) or (200, {}))
        patcher.start()
        self.addCleanup(patcher.stop)
        for windows in (["T-1"], None):     # still open, or tmux did not answer: the event comes again
            listed["windows"] = windows
            with self.assertRaises(fleet.Refused):
                fleet.Helper.handle(helper, stop)
            self.assertTrue(os.path.isdir(place))
        listed["windows"] = []
        fleet.Helper.handle(helper, stop)
        self.assertFalse(os.path.exists(place))
        self.assertEqual(acks, ["/helper/ack/ivy"])         # acknowledged only once its clones went
        fleet.Helper.handle(helper, dict(stop, extra={"generation": "test-generation", "needs": "none"}))    # no place

    def test_a_new_generation_starts_clean_and_the_sweep_takes_what_no_open_task_holds(self):
        for agent, generation, window in (("ivy", GEN, "T-1"), ("ivy", GEN, "T-2"), ("ivy", GEN, "C-5"),
                                          ("ivy", GEN, "C-6"), ("ivy", GEN, "T-3"), ("ivy", OLD, "T-1"),
                                          ("kai", GEN, "T-2")):
            Path(fleet.task_place(agent, generation, window), "acme").mkdir(parents=True)
        Path(fleet.task_place("ivy", OLD, "T-1"), "acme", "old.txt").write_text("before the wipe\n")
        # its last sweep was PLACES_EVERY seconds ago: also on a machine that started less than that ago (a fresh
        # Linux sandbox), where the monotonic clock is still below it
        helper = types.SimpleNamespace(agent="ivy", say=self.said.append, poll_db=GEN, open_tasks=["T-1"],
                                       places_at=time.monotonic() - fleet.PLACES_EVERY, conversations=[5],
                                       look_known=lambda: ["T-3"])

        def left():
            root = Path(self.work, ".tasks")
            return sorted(str(p.relative_to(root)) for p in root.glob("*/*/*") if fleet.TASK_WINDOW.fullmatch(p.name))
        everything = left()
        for unknown in (dict(poll_db=None), dict(open_tasks=False, conversations=None)):
            fleet.Helper.sweep_places(types.SimpleNamespace(**dict(vars(helper), **unknown)))
            self.assertEqual(left(), everything if "poll_db" in unknown else
                             [p for p in everything if not p.startswith(f"ivy/{OLD}")])
        fleet.Helper.sweep_places(helper)
        self.assertEqual(left(), [f"ivy/{GEN}/C-5", f"ivy/{GEN}/T-1", f"ivy/{GEN}/T-3", f"kai/{GEN}/T-2"])
        self.assertFalse(os.path.exists(os.path.join(self.work, ".tasks", "ivy", OLD)))
        Path(fleet.task_place("ivy", GEN, "T-9"), "acme").mkdir(parents=True)
        fleet.Helper.sweep_places(helper)           # at most every PLACES_EVERY seconds
        self.assertIn(f"ivy/{GEN}/T-9", left())
        own = self.own(self.prepare("T-1", generation=OLD))     # the T-1 of a new database: a clone of its own
        self.assertEqual(sorted(os.listdir(own)), [".git", "README.md"])

    def test_a_task_with_no_repository_gets_its_place_and_the_sweep_takes_it(self):
        """T-3493/T-3504: a task with no granted repository had no FLEET_WORK and no folder, so its session cloned and
        built in the home for good (and a confined Mac box, which opens the place alone, had nowhere to write). Every
        open task session gets its place, made at its start, and the same words for every task; a closed session, a
        chat and a start with no place get none. The sweep takes the place, with what the session left there, once the
        task is not open and its window is gone. Bug: FLEET_WORK only beside a repository; a place that outlives its
        task; a path in the start text, which breaks its cached part."""
        conf = {"role": "worker", "can": ["shell"]}
        with patch.object(fleet, "read_env", lambda *a: {}), patch.object(fleet, "checkout_conf", lambda a: {}):
            env = fleet.session_env("ivy", conf, "task", self.place("T-4"), attempt=2, window="T-4")
            again = fleet.session_env("ivy", conf, "task", self.place("T-4"), attempt=3, window="T-4")
            self.assertNotIn("FLEET_WORK", fleet.session_env("ivy", conf, "chat", self.place("T-4")))
            self.assertNotIn("FLEET_WORK", fleet.session_env("ivy", conf, "task", None))
            self.assertNotIn("FLEET_WORK", fleet.session_env("ivy", dict(conf, can=[]), "task", self.place("T-5"),
                                                             window="T-5"))
        self.assertEqual(env.get("FLEET_WORK"), self.place("T-4"))
        self.assertEqual(again, env)                    # a later attempt of the task: the same place
        self.assertTrue(os.path.isdir(env["FLEET_WORK"]))
        self.assertFalse(os.path.exists(self.place("T-5")))     # Shell box off: no place
        with patch.object(fleet, "MAC_BOX", False):
            text = fleet.github_text(env, [])
            self.assertIn("This task's own folder is $FLEET_WORK", text)
            self.assertIn("$FLEET_WORK/src/<owner>/<name>", text)
            self.assertNotIn(env["FLEET_WORK"], text)   # the same words for every task
            self.assertEqual(text, fleet.github_text(dict(env, FLEET_WORK=self.place("T-6")), []))
            self.assertEqual(fleet.github_text({}, []), "")
            held = fleet.github_text(dict(env, FLEET_REPOS="acme/web:write"), [])   # the words of before
            self.assertNotIn("This task's own folder", held)
            self.assertIn("Work, install and build only in $FLEET_WORK", held)

        def sweep(tasks, windows):
            # Each sweep is due, even when the machine started less than PLACES_EVERY seconds ago.
            helper = types.SimpleNamespace(agent="ivy", say=self.said.append, poll_db=GEN, open_tasks=tasks,
                                           places_at=time.monotonic() - fleet.PLACES_EVERY, conversations=[],
                                           look_known=lambda: windows)
            fleet.Helper.sweep_places(helper)

        # A session's own clone has no shared cache. On a Mac the helper must keep a legacy clone in
        # <owner>/<name> in that situation. Check the actual temporary path given to the session on both systems.
        place = Path(env["FLEET_WORK"])
        for mac in (False, True):
            with self.subTest(mac=mac), patch.object(fleet, "MAC_BOX", mac):
                self.git("clone", "--quiet", "https://github.com/acme/web.git", self.own(place / "src"))
                (place / "out.txt").write_text("built\n")
                self.assertFalse(os.path.exists(self.shared()))
                for tasks, windows in ((["T-4"], []), ([], ["T-4"]), ([], None)):
                    sweep(tasks, windows)      # task open, window still there, or tmux did not answer
                    self.assertTrue(place.is_dir())
                sweep([], [])
                self.assertFalse(place.exists(), self.said)

    def test_two_helpers_make_their_first_clones_of_one_repository_at_the_same_time(self):
        results, start = {}, threading.Barrier(2)

        def first(window, agent):
            start.wait()
            results[window] = fleet.prepare_repos({"acme/web": "write"}, self.values,
                                                  fleet.task_place(agent, GEN, window))
        threads = [threading.Thread(target=first, args=(w, a)) for w, a in (("T-1", "ivy"), ("T-2", "kai"))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results, {"T-1": {}, "T-2": {}})
        for agent, window in (("ivy", "T-1"), ("kai", "T-2")):
            own = self.own(fleet.task_place(agent, GEN, window))
            self.assertEqual(self.git("symbolic-ref", "--short", "HEAD", cwd=own), f"fleet/{agent}/{GEN}/{window}")
            self.assertEqual(self.git("rev-parse", "--abbrev-ref", "@{upstream}", cwd=own), "origin/trunk")

    # ---- each repository comes when the session asks for it (the owner, 9 November 2026: "fetch on demand")

    def ask(self, *names, place=None, repos="acme/web:write acme/lib:read", helper=None):
        """fleet.py repo <names>, as a task session runs it: its own variables, and no helper but the variables of its
        socket that `helper` gives. (status, out, err)."""
        out, err = io.StringIO(), io.StringIO()
        variables = dict(self.values, FLEET_REPOS=repos, **({"FLEET_WORK": place} if place else {}), **(helper or {}))
        status = 0
        with patch.dict(os.environ, variables), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if not place:
                os.environ.pop("FLEET_WORK", None)
            if not helper:
                for name in ("FLEET_HELPER_SOCK", "FLEET_HELPER_TOKEN"):
                    os.environ.pop(name, None)
            try:
                fleet.cmd_repo(types.SimpleNamespace(repos=list(names)))
            except SystemExit as e:
                status = e.code
        return status, out.getvalue(), err.getvalue()

    def test_a_start_fetches_only_the_clones_that_the_task_has_and_the_session_asks_for_the_rest(self):
        self.remote("acme/lib")
        place = self.place("T-3")
        held = {"acme/web": "write", "acme/lib": "read"}
        self.assertEqual(fleet.held_repos(held, place), {})                      # a new task: nothing at its start
        self.assertFalse(os.path.exists(self.shared()) or os.path.exists(self.shared("acme/lib")))
        self.assertEqual(self.ask("Other-Org/nope", "acme/web", place=place)[0], 1)    # one refused: status 1
        status, out, err = self.ask("https://github.com/Acme/Web.git", place=place)
        self.assertEqual((status, out, err), (0, self.own(place) + "\n", ""))
        self.assertEqual(self.git("symbolic-ref", "--short", "HEAD", cwd=self.own(place)), f"fleet/ivy/{GEN}/T-3")
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "@{upstream}", cwd=self.own(place)), "origin/trunk")
        self.assertFalse(os.path.exists(self.shared("acme/lib")), "only the repository that was asked for")
        self.assertEqual(fleet.held_repos(held, place), {"acme/web": "write"})  # its next start fetches this one
        self.assertEqual(fleet.held_repos(held, None), {})
        pushed = self.push_elsewhere()
        status, out, _ = self.ask("acme/web", place=place)                      # asked again: fetched
        self.assertEqual((status, self.git("rev-parse", "origin/trunk", cwd=self.own(place))), (0, pushed))
        status, out, _ = self.ask("acme/lib")                                   # no place: the shared clone
        self.assertEqual((status, out), (0, self.plain_shared("acme/lib") + "\n"))

    def test_a_repository_that_the_session_does_not_hold_and_a_folder_outside_the_tasks_are_refused(self):
        place = self.place("T-3")
        status, out, err = self.ask("acme/other", "acme/web/../../x", place=place)
        self.assertEqual((status, out), (1, ""))
        self.assertIn('acme/other: not one of your repositories. They are in FLEET_REPOS; for another one, ask your '
                      'requester with needs_access="repo:acme/other".', err)
        self.assertFalse(os.path.exists(os.path.join(place, "acme")) or os.path.exists(self.shared()))
        status, out, err = self.ask("acme/web", place=str(self.tmp / "elsewhere"))
        self.assertEqual((status, out), (1, ""))
        self.assertIn("FLEET_WORK is not a task's folder", err)
        self.assertFalse(os.path.exists(self.tmp / "elsewhere"))

    def test_a_session_with_the_helpers_socket_gets_its_worktree_from_the_helper_and_only_its_own(self):
        """In a Mac's box a session writes neither the shared clones nor their locks (mac_task_sandbox_profile): so
        `fleet.py repo` asks the helper over its socket (Helper.prepare_repo), which makes the task's worktree, and the
        window's git credentials, outside every box. It gives only a repository that it gave that window at its start
        (the window's tokens file), never one that the session's own variables add, and nothing to another task's
        token, another attempt or another window; asked again, it fetches. Bug: a box where `fleet.py repo` fails for
        every task, or a helper that takes a session's word for its repositories."""
        self.remote("acme/lib")
        place = self.place("T-3")
        real = fleet.git_credentials
        credentials = patch.object(fleet, "git_credentials", lambda: {**real(), **fleet.lifecycle.git_config_env(
            real(), [(f"url.{self.github.as_uri()}/.insteadOf", "https://github.com/")])})     # the stand-in GitHub
        credentials.start()
        self.addCleanup(credentials.stop)
        fleet.tokens_file("ivy", "T-3", {"tokens": {}, "first": None, "repos": {"acme/web": "write"}, "until": {},
                                         "ends": None, "waits": [], "asks": int(time.time()) + 3600}, place=place)
        helper = fleet.Helper.__new__(fleet.Helper)
        helper.agent = "ivy"
        helper.window_attempt = lambda window: f"{GEN}:1" if window == "T-3" else ""
        helper._start_ipc()
        self.addCleanup(helper._stop_ipc)
        session = {"FLEET_HELPER_SOCK": helper.ipc_sock_path, "FLEET_TASK": "T-3", "FLEET_GENERATION": GEN,
                   "FLEET_ATTEMPT": "1", "FLEET_HELPER_TOKEN": fleet.ipc_token("ivy", GEN, "T-3", 1)}
        status, out, err = self.ask("acme/web", "acme/lib", place=place, helper=session)
        self.assertEqual((status, out), (1, self.own(place) + "\n"), err)
        self.assertIn("acme/lib: not one of this task's repositories", err)
        self.assertEqual(self.git("symbolic-ref", "--short", "HEAD", cwd=self.own(place)), f"fleet/ivy/{GEN}/T-3")
        self.assertEqual(self.git("rev-parse", "--abbrev-ref", "@{upstream}", cwd=self.own(place)), "origin/trunk")
        self.assertFalse(os.path.exists(self.own(place, "acme/lib")) or os.path.exists(self.shared("acme/lib")))
        for wrong in ({"FLEET_HELPER_TOKEN": fleet.ipc_token("ivy", GEN, "T-4", 1)}, {"FLEET_TASK": "T-4"},
                      {"FLEET_ATTEMPT": "2", "FLEET_HELPER_TOKEN": fleet.ipc_token("ivy", GEN, "T-3", 2)},
                      {"FLEET_HELPER_TOKEN": "0" * 64}):
            status, out, err = self.ask("acme/web", place=place, helper=dict(session, **wrong))
            self.assertEqual((status, out), (1, ""), wrong)
            self.assertIn("acme/web: not this task's session", err)
        pushed = self.push_elsewhere()
        status, out, _ = self.ask("acme/web", place=place, helper=session)
        self.assertEqual((status, out, self.git("rev-parse", "origin/trunk", cwd=self.own(place))),
                         (0, self.own(place) + "\n", pushed))

    def test_the_helper_runs_no_git_with_what_a_tasks_folder_names(self):
        """Outside every box the helper fetches a task's worktree at each start and at `fleet.py repo`, reads it at a
        later attempt, and reads it and each of its siblings when a task ends. A session writes its task's folder, and
        with it the worktree's .git, which names the folder of git's settings: one that names a folder of the
        session's, whose settings run a program at a fetch, a log and a reflog, runs none of it. The helper reads each
        worktree by its own folder in the shared clone, which no box writes, and says the one that names another.
        Bug: a session that names its own git settings and gets its program run by the helper, outside its box (until
        2 December 2026, a sibling's at the end of another task)."""
        place3, place4 = self.prepare("T-3"), self.prepare("T-4")
        own4 = self.own(place4)
        ran = self.tmp / "ran"
        program = self.tmp / "program.sh"
        program.write_text(f"#!/bin/sh\necho ran >> '{ran}'\nexit 1\n")
        program.chmod(0o755)
        mine = self.tmp / "mine"
        self.git("init", "--quiet", str(mine))
        signed = subprocess.run(
            ["git", "hash-object", "-t", "commit", "-w", "--stdin"], cwd=mine, env=self.env, capture_output=True,
            text=True, input=f"tree {self.git('write-tree', cwd=mine)}\nauthor A <a@example.com> 1700000000 +0000\n"
            "committer A <a@example.com> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n"
            " -----END PGP SIGNATURE-----\n\nsigned\n").stdout.strip()
        for ref in ("HEAD", "refs/remotes/origin/trunk", fleet.attempt_ref_for(own4, 1)):
            self.git("update-ref", "--create-reflog", "-m", "checkout: moving from trunk to x", ref, signed, cwd=mine)
        for key, value in (("log.showSignature", "true"), ("gpg.program", str(program)),
                           ("remote.origin.url", str(self.github / "acme" / "web.git")),
                           ("remote.origin.uploadpack", str(program))):
            self.git("config", key, value, cwd=mine)
        Path(own4, ".git").write_text(f"gitdir: {mine / '.git'}\n")
        self.assertEqual(fleet.prepare_repos({"acme/web": "write"}, self.values, place4),
                         {"acme/web": f"{own4} is not a worktree of its shared clone"})
        self.assertIsNone(fleet.attempt_note(own4, "acme/web", 2, capture=True))
        self.assertTrue(fleet.drop_place(place3, self.said.append))         # T-4 is its sibling
        self.assertFalse(fleet.drop_place(place4, self.said.append))
        self.assertFalse(ran.exists(), ran.exists() and ran.read_text())
        self.assertIn("T-4: its clone of acme/web stays: its commits could not be kept (its worktree names no folder "
                      "of its shared clone)", self.said)

    def test_a_link_in_a_tasks_folder_takes_no_write_or_delete_of_the_helper_elsewhere(self):
        """The helper writes a task's folder outside every box: it makes the task's worktree, moves it there, and
        deletes the folder when the task ends. A link that a session left there, for the folder of a repository's
        owner, the helper's half-made worktree of before or a clone, leads none of it to another folder: the worktree
        is made in the helper's own folder and moved in through no link, and the end of the task passes by what a link
        leads to and deletes no file through one, also a link at the folder of its generation, which an open Mac box
        writes. Bug: a session that links its folder to ~/.claude and gets a worktree of its repository into
        ~/.claude/skills, or to ~/.fleet and gets the helper to delete its keys, or links its generation's folder to
        ~/.fleet/runners/<agent> and gets the end of another task to delete that window's runner folder (the first read
        of R17, round 10)."""
        place = self.place("T-3")
        os.makedirs(place)
        skills = self.tmp / "skills"             # stands for ~/.claude/skills
        skills.mkdir()
        os.symlink(skills, os.path.join(place, "acme"))
        problems = fleet.prepare_repos({"acme/web": "write"}, self.values, place)
        self.assertIn("acme/web", problems)
        self.assertEqual(os.listdir(skills), [])
        os.remove(os.path.join(place, "acme"))
        keys = self.tmp / "keys"                 # stands for ~/.fleet/keys, where a half-made worktree once was
        (keys / "acme" / "web").mkdir(parents=True)
        (keys / "acme" / "web" / "server.key").write_text("kept\n")
        os.symlink(keys, os.path.join(place, ".new"))
        self.assertEqual(fleet.prepare_repos({"acme/web": "write"}, self.values, place), {})
        self.assertEqual((keys / "acme" / "web" / "server.key").read_text(), "kept\n")
        self.assertEqual(self.git("symbolic-ref", "--short", "HEAD", cwd=self.own(place)), f"fleet/ivy/{GEN}/T-3")
        elsewhere = self.tmp / "elsewhere-worktree"         # a worktree of the same shared clone, outside the place
        self.git("worktree", "add", "--quiet", "--detach", str(elsewhere / "web"), "origin/trunk", cwd=self.shared())
        os.symlink(elsewhere, os.path.join(place, "other"))
        self.assertTrue(fleet.drop_place(place, self.said.append))
        self.assertFalse(os.path.lexists(place))
        self.assertEqual((keys / "acme" / "web" / "server.key").read_text(), "kept\n")
        self.assertEqual(self.git("status", "--porcelain", cwd=elsewhere / "web"), "")
        self.assertTrue((elsewhere / "web" / "README.md").exists())
        runners = self.tmp / "runners"          # stands for ~/.fleet/runners/<agent>, with another window's folder
        (runners / "T-4").mkdir(parents=True)
        (runners / "T-4" / "inbox").write_text("kept\n")
        generation = os.path.dirname(place)
        os.rename(generation, generation + ".moved")
        os.symlink(runners, generation)
        self.assertFalse(fleet.drop_place(os.path.join(generation, "T-4"), self.said.append))
        self.assertEqual((runners / "T-4" / "inbox").read_text(), "kept\n")

    def test_each_start_fetches_the_shared_clones_that_are_there_in_the_background_and_clones_none(self):
        """A duty's check reads the shared clones outside any session (a scan of their lockfiles): they stay as fresh as
        when every start fetched them all, without a start that waits, and a repository that never came stays away."""
        self.assertIsNone(fleet.refresh_shared({"acme/web": "write"}, self.values))     # no shared clone yet
        self.assertEqual(self.ask("acme/web")[0], 0)
        pushed = self.push_elsewhere()
        thread = fleet.refresh_shared({"acme/web": "write", "acme/lib": "read"}, self.values)
        thread.join(60)
        self.assertEqual(self.git("rev-parse", "origin/trunk", cwd=self.plain_shared()), pushed)
        self.assertFalse(os.path.exists(self.plain_shared("acme/lib")))

    def test_a_first_clone_that_stopped_half_way_leaves_nothing_in_the_way(self):
        """A session's command can run out of time in the middle of a big first clone: the next one starts again."""
        half = Path(fleet.helper_work(".cloning", "acme", "web"))
        half.mkdir(parents=True)
        (half / "junk").write_text("x")
        self.assertEqual(self.ask("acme/web")[:2], (0, self.plain_shared() + "\n"))
        self.assertFalse(half.exists())
        status, _, err = self.ask("acme/lib")                                   # not on the stand-in GitHub
        self.assertEqual(status, 1)
        self.assertIn("acme/lib: ", err)
        self.assertFalse(os.path.lexists(self.plain_shared("acme/lib")) or
                         Path(fleet.helper_work(".cloning", "acme", "lib")).exists())

    # ---- T3 Code idea 4: a snapshot ref and one line of facts at each later attempt
    def clone_state(self, own):
        """Everything of a clone that a snapshot must not change: each file of the work tree with its bytes and its
        time, the index and HEAD with theirs, the branches, and what git status says."""
        files = {}
        for root, dirs, names in os.walk(own):
            dirs[:] = [d for d in dirs if d != ".git"]
            for name in names:
                path = os.path.join(root, name)
                files[os.path.relpath(path, own)] = (Path(path).read_bytes(), os.stat(path).st_mtime_ns)
        meta = {}
        for name in ("index", "HEAD"):
            p = self.git_path(own, name)
            meta[name] = (Path(p).read_bytes(), os.stat(p).st_mtime_ns)
        return (files, meta, self.git("for-each-ref", "--format=%(refname) %(objectname)", "refs/heads", "refs/remotes",
                                      cwd=own),
                self.git("--no-optional-locks", "status", "--porcelain", "--untracked-files=all", cwd=own))

    def worked(self, place):
        """Attempt 1 of T-3 leaves: one push, one commit that origin does not have, a changed file, a staged new file,
        a new file and an ignored one."""
        own = self.own(place)
        Path(own, ".gitignore").write_text("*.log\n")
        self.git("add", ".gitignore", cwd=own)
        self.git("commit", "--quiet", "-m", "ignore logs", cwd=own)
        self.git("push", "--quiet", cwd=own)
        pushed = self.git("rev-parse", "--short", "HEAD", cwd=own)
        Path(own, "a.txt").write_text("committed, not pushed\n")
        self.git("add", "a.txt", cwd=own)
        self.git("commit", "--quiet", "-m", "not pushed", cwd=own)
        Path(own, "README.md").write_text("changed, not staged\n")
        Path(own, "staged.txt").write_text("staged\n")
        self.git("add", "staged.txt", cwd=own)
        Path(own, "draft.txt").write_text("new, not added\n")
        Path(own, "debug.log").write_text("ignored\n")
        return own, pushed

    def test_integration_env_puts_the_line_of_a_real_clone_in_the_github_note(self):
        place = self.prepare("T-3")
        self.worked(place)
        answer = (200, {"repos": {"acme/web": "write"}, "tokens": []})
        with patch.object(fleet, "checkout_conf", return_value={"repos": {"acme/web": "write"}}), \
                patch.object(fleet, "http", return_value=answer), \
                patch.object(fleet, "prepare_repos", return_value={}), \
                patch.object(fleet, "refresh_shared", return_value=None) as refreshed, \
                contextlib.redirect_stdout(io.StringIO()):
            values = fleet.integration_env("ivy", {"role": "worker", "runtime": "claude"}, None, place, attempt=2)
        self.assertIn("Your clone of acme/web as attempt 2 starts: 1 commit(s) that origin does not have",
                      values["FLEET_GITHUB_NOTE"])
        # the start's refresh reaches the shared clone that its place's worktrees come from (PER_AGENT_CACHE)
        self.assertEqual(refreshed.call_args.args[2], place)

    def test_a_later_attempt_snapshots_its_clone_says_its_facts_and_changes_nothing(self):
        own, pushed = self.worked(self.prepare("T-3"))
        before = self.clone_state(own)
        line = fleet.attempt_note(own, "acme/web", 2, capture=True)
        self.assertEqual(self.clone_state(own), before)             # no file, no index, no HEAD, no branch
        ref = "refs/worktree/fleet-attempt/2"
        ref3 = "refs/worktree/fleet-attempt/3"
        self.assertEqual(line, f"Your clone of acme/web as attempt 2 starts: 1 commit(s) that origin does not have, "
                               f"3 file(s) not committed, 1 push(es) to origin since the task made this clone (the "
                               f"last: {pushed}). {ref} holds all its files as this attempt started (`git "
                               f"diff {ref} -- <path>` compares one with it). Check these before you "
                               f"repeat a commit or a push (rule 9).")
        for path in ("draft", "staged", "README", "debug", "a.txt"):
            self.assertNotIn(path, line)                            # counts and short ids only
        self.assertEqual(self.git("rev-parse", f"{ref}^", cwd=own), self.git("rev-parse", "HEAD", cwd=own))
        self.assertEqual(self.git("show", f"{ref}:README.md", cwd=own), "changed, not staged")
        self.assertEqual(self.git("show", f"{ref}:draft.txt", cwd=own), "new, not added")
        self.assertEqual(self.git("show", f"{ref}:staged.txt", cwd=own), "staged")
        self.assertNotIn("debug.log", self.git("ls-tree", "--name-only", ref, cwd=own).split())
        self.assertEqual(self.git("diff", "--name-only", ref, "--", "README.md", "staged.txt", cwd=own), "")
        # Sibling worktree T-4 on attempt 2 gets its own isolated per-worktree snapshot and does not see T-3's pushes.
        own4 = self.own(self.prepare("T-4"))
        Path(own4, "README.md").write_text("sibling T-4 dirty\n")
        line4 = fleet.attempt_note(own4, "acme/web", 2, capture=True)
        self.assertIn("0 push(es) to origin since the task made this clone", line4)
        self.assertEqual(self.git("show", f"{ref}:README.md", cwd=own), "changed, not staged")
        self.assertEqual(self.git("show", f"{ref}:README.md", cwd=own4), "sibling T-4 dirty")
        # attempt 3: the pushes since attempt 2 started, and the ref of each attempt
        time.sleep(1.1)                                             # the reflog counts in whole seconds
        self.git("commit", "--quiet", "-am", "attempt 2's work", cwd=own)
        self.git("push", "--quiet", "origin", "HEAD", cwd=own)
        second = self.git("rev-parse", "--short", "HEAD", cwd=own)
        line = fleet.attempt_note(own, "acme/web", 3, capture=True)
        self.assertIn(f"1 push(es) to origin since attempt 2 started (the last: {second})", line)
        self.assertIn(f"`git diff {ref} {ref3}` shows what attempt 2 changed", line)
        self.assertEqual(self.git("diff", "--name-only", ref, ref3, cwd=own),
                         "")        # attempt 2 committed and pushed what was there: the files are the same
        self.assertIn("0 commit(s) that origin does not have, 1 file(s) not committed", line)   # draft.txt
        # fleet.py repo gives the same facts later in the session, on stderr, with no new snapshot
        place = self.place("T-3")
        with patch.dict(os.environ, {"FLEET_ATTEMPT": "3"}):
            status, out, err = self.ask("acme/web", place=place)
        self.assertEqual((status, out), (0, own + "\n"))
        self.assertIn("Your clone of acme/web now: 0 commit(s) that origin does not have", err)
        self.assertIn(f"{ref3} holds all its files as this attempt started", err)
        self.assertEqual(self.ask("acme/web", place=place)[2], "")            # attempt 1: no line
        # the end of the task: the refs go with the folder, and none reaches the shared clone
        self.assertTrue(fleet.drop_place(place, self.said.append))
        self.assertTrue(fleet.drop_place(self.place("T-4"), self.said.append))
        self.assertFalse(os.path.exists(own))
        self.assertEqual(self.git("for-each-ref", "refs/fleet-attempt", cwd=self.shared()), "")

    def test_the_snapshot_runs_no_program_that_the_clones_own_config_names(self):
        own, _ = self.worked(self.prepare("T-3"))
        ran = os.path.join(str(self.tmp), "ran")
        program = os.path.join(str(self.tmp), "program.sh")
        Path(program).write_text(f"#!/bin/sh\ntouch {ran}\ncat\n")
        os.chmod(program, 0o755)
        for key in ("filter.any.clean", "filter.any.process", "core.fsmonitor"):
            self.git("config", "--worktree", key, program, cwd=own)
        attrs = Path(self.git_path(own, "info/attributes"))
        attrs.parent.mkdir(parents=True, exist_ok=True)
        attrs.write_text("* filter=any\n")
        line = fleet.attempt_note(own, "acme/web", 2, capture=True)
        self.assertIn("refs/worktree/fleet-attempt/2 holds all its files", line)
        self.assertFalse(os.path.exists(ran))
        self.assertIn("draft.txt", self.git("ls-tree", "-r", "--name-only", "refs/worktree/fleet-attempt/2", cwd=own))

    def test_a_stopped_rebase_is_said_and_files_above_the_limit_make_no_snapshot(self):
        own = self.own(self.prepare("T-3"))
        Path(own, "big.bin").write_bytes(b"x" * 64)
        Path(self.git_path(own, "MERGE_HEAD")).write_text(self.git("rev-parse", "HEAD", cwd=own) + "\n")
        with patch.object(fleet, "ATTEMPT_MOST", 10):
            line = fleet.attempt_note(own, "acme/web", 2, capture=True)
        self.assertIn("1 file(s) not committed, a merge that stopped half way, 0 push(es)", line)
        self.assertIn("too big for a snapshot, so this attempt has no refs/worktree/fleet-attempt ref", line)
        self.assertEqual(self.git("for-each-ref", "refs/worktree/fleet-attempt", cwd=own), "")
        with patch.object(fleet, "attempt_capture", side_effect=OSError("disk full")):     # a failure: no line
            self.assertIsNone(fleet.attempt_note(own, "acme/web", 2, capture=True))
        self.assertIsNone(fleet.attempt_note(self.own(self.place("T-9")), "acme/web", 2, capture=True))

    def test_each_worktree_isolates_its_renewed_git_credentials_branches_and_prunes_cleanly(self):
        """Each task worktree stores its mode-600 `.git-credentials` inside `fleet.SESSIONS` (`~/.fleet/sessions/`,
        never inside `$FLEET_WORK`), renews in place via `Helper.renew_tokens`, unlocks the default branch, creates
        warm worktrees in `<30 ms`, isolates per-agent caches on Darwin, and cleans up sibling-safely."""
        tok1 = "ghs_" + "A" * 36
        tok2 = "ghs_" + "B" * 36
        tok1_renewed = "ghs_" + "C" * 36
        place1, place2 = self.place("T-1"), self.place("T-2")
        now = int(time.time())
        f1 = fleet.tokens_file("ivy", "T-1", {"tokens": {"acme/web": tok1}, "first": tok1, "repos": {"acme/web": "write"},
                                              "until": {"acme/web": now + 300}, "ends": now + 300, "waits": [],
                                              "asks": now - 1}, place=place1)
        f2 = fleet.tokens_file("ivy", "T-2", {"tokens": {"acme/web": tok2, "acme/lib": tok2}, "first": tok2,
                                              "repos": {"acme/lib": "read"},
                                              "until": {"acme/web": now + 300, "acme/lib": now + 300},
                                              "ends": now + 300, "waits": [], "asks": now - 1}, place=place2)
        self.assertEqual(fleet.prepare_repos({"acme/web": "write"}, dict(self.values, FLEET_GIT_TOKENS_FILE=f1), place1), {})
        # a warm worktree (its shared clone is there) in under 30 ms: the best of three, so one slow moment of a busy
        # machine is not the measure
        warm = []
        for place in (place2, self.place("T-7"), self.place("T-8")):
            t_warm0 = time.monotonic()
            self.assertEqual(fleet.own_worktree("acme/web", self.shared(), place,
                                                dict(self.env, FLEET_GIT_TOKENS_FILE=f2)), None)
            warm.append((time.monotonic() - t_warm0) * 1000.0)
        self.assertLess(min(warm), 30.0, f"warm own_worktree took {', '.join(f'{ms:.1f}' for ms in warm)} ms")
        for place in (self.place("T-7"), self.place("T-8")):
            self.assertTrue(fleet.drop_place(place, self.said.append))
        own1, own2 = self.own(place1), self.own(place2)
        c1, c2 = fleet.task_credentials_file(place1), fleet.task_credentials_file(place2)
        self.assertTrue(os.path.realpath(c1).startswith(os.path.realpath(fleet.SESSIONS) + os.sep))
        self.assertTrue(os.path.realpath(c2).startswith(os.path.realpath(fleet.SESSIONS) + os.sep))
        self.assertEqual(list(Path(self.work).rglob("*.git-credentials")) +
                         list(Path(self.work).rglob(".git-credentials")), [])
        self.assertEqual(os.stat(c1).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(c2).st_mode & 0o777, 0o600)
        clean_env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp), "GIT_CONFIG_GLOBAL": os.devnull,
                     "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}

        def cred_for(cwd):
            r = subprocess.run(["git", "-C", cwd, "credential", "fill"],
                               input="protocol=https\nhost=github.com\npath=acme/web.git\n\n",
                               env=clean_env, capture_output=True, text=True)
            if r.returncode != 0:
                return ""
            return dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line).get("password", "")
        self.assertEqual(cred_for(own1), tok1)
        self.assertEqual(cred_for(own2), tok2)
        r_shared = subprocess.run(["git", "-C", self.shared(), "config", "--get-all",
                                   "credential.https://github.com.helper"], env=clean_env, capture_output=True, text=True)
        self.assertEqual(r_shared.stdout.strip(), "")
        # `cmd_repo` passes values={} with FLEET_GIT_TOKENS_FILE in os.environ: sync_task_credentials uses env!
        with patch.dict(os.environ, {"FLEET_GIT_TOKENS_FILE": f1}):
            self.assertEqual(fleet.prepare_repos({"acme/web": "write"}, self.values, place1), {})
        self.assertEqual(cred_for(own1), tok1)
        # Renew tokens via Helper.renew_tokens: T-1 gets tok1_renewed for acme/web, while T-2 holds no acme/web grant.
        helper = fleet.Helper("ivy", {"role": "worker", "runtime": "claude"})
        helper.say = self.said.append
        helper.started = lambda: {"T-1": "claude", "T-2": "claude"}
        renewal = (200, {"repos": {"acme/web": "write"},
                         "tokens": [{"token": tok1_renewed, "repos": ["acme/web"], "expires_at": "2099-01-01T00:00:00Z"}]})
        with patch.object(fleet, "http", return_value=renewal):
            self.assertEqual(helper.renew_tokens(), 2)
        self.assertEqual(cred_for(own1), tok1_renewed)
        self.assertEqual(cred_for(own2), "")
        # Default branch `trunk` is unlocked in shared: T-2 can `git checkout trunk` and push cleanly!
        self.git("checkout", "--quiet", "trunk", cwd=own2)
        Path(own2, "on-trunk.txt").write_text("direct trunk checkout\n")
        self.git("add", "on-trunk.txt", cwd=own2)
        self.git("commit", "--quiet", "-m", "on trunk", cwd=own2)
        self.git("push", "--quiet", "origin", "trunk", cwd=own2)
        self.assertEqual(self.git("log", "-1", "--format=%s", "trunk", cwd=str(self.github / "acme/web.git")), "on trunk")
        # T-1 creates a branch via `git branch` (never checked out) AND a detached-HEAD commit; drop_place keeps the
        # detached commit, deletes no branch that T-1 did not check out, and never T-2's checked-out `trunk`
        Path(own1, "feat.txt").write_text("branch work\n")
        self.git("add", "feat.txt", cwd=own1)
        self.git("commit", "--quiet", "-m", "wt branch commit", cwd=own1)
        wt_sha = self.git("rev-parse", "HEAD", cwd=own1)
        self.git("branch", "feat-saved", cwd=own1)
        self.git("checkout", "--quiet", "--detach", cwd=own1)
        Path(own1, "detached.txt").write_text("detached work\n")
        self.git("add", "detached.txt", cwd=own1)
        self.git("commit", "--quiet", "-m", "detached commit", cwd=own1)
        det_sha = self.git("rev-parse", "HEAD", cwd=own1)
        self.assertTrue(fleet.drop_place(place1, self.said.append))
        self.assertEqual(self.git("rev-parse", f"refs/fleet-kept/{GEN}/T-1/trunk", cwd=self.shared()), wt_sha)
        self.assertEqual(self.git("rev-parse", "refs/heads/feat-saved", cwd=self.shared()), wt_sha)     # it stays
        self.assertEqual(self.git("rev-parse", f"refs/fleet-kept/{GEN}/T-1/HEAD", cwd=self.shared()), det_sha)
        self.assertEqual(self.git("symbolic-ref", "--short", "HEAD", cwd=own2), "trunk")
        # sweep_sessions keeps busy window credentials/tokens and immediately sweeps ended windows' credentials/tokens.
        helper.started = lambda: {"T-2": "claude"}
        with helper.window_lock:
            helper.window_queues["T-1"] = fleet.collections.deque([(lambda: None, None)])
        helper.sweep_sessions()
        self.assertTrue(os.path.exists(c1), "busy starting/stopping window must keep its .git-credentials")
        self.assertTrue(os.path.exists(f1), "busy starting/stopping window must keep its .tokens")
        with helper.window_lock:
            helper.window_queues.clear()
        helper.sweep_sessions()
        self.assertFalse(os.path.exists(c1), "ended window .git-credentials must be swept immediately")
        self.assertFalse(os.path.exists(f1), "ended window .tokens must be swept immediately")
        self.assertTrue(os.path.exists(c2))
        self.assertTrue(fleet.drop_place(place2, self.said.append))
        wt_final = [os.path.realpath(line[len("worktree "):]) for line in
                    self.git("worktree", "list", "--porcelain", cwd=self.shared()).splitlines()
                    if line.startswith("worktree ")]
        self.assertEqual(wt_final, [os.path.realpath(self.shared())])

    def test_two_sibling_worktrees_push_to_the_default_branch_without_checking_it_out(self):
        """Each task's worktree is on a branch of its own that tracks origin's default branch, so pull --rebase and
        push reach that branch from each sibling. Only one worktree can check out the default branch itself: the
        second gets "already used by worktree", so the start text says not to (the first read of R17, round 2)."""
        own3, own4 = self.own(self.prepare("T-3")), self.own(self.prepare("T-4"))
        values = dict(self.values, FLEET_REPOS="acme/web:write", FLEET_WORK=self.place("T-3"))
        text = fleet.github_text(values, [])
        self.assertIn("your clone is already on a branch of its own that tracks it", text)
        self.assertIn("Do not check out the default branch itself (git checkout <branch>)", text)
        self.git("checkout", "--quiet", "trunk", cwd=own3)         # one sibling does it anyway
        r = subprocess.run(["git", "checkout", "trunk"], cwd=own4, env=self.env, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("already used by worktree", r.stderr)
        for own, name in ((own3, "T-3"), (own4, "T-4")):          # both work as the text says, one after the other
            Path(own, f"{name}.txt").write_text(name + "\n")
            self.git("add", f"{name}.txt", cwd=own)
            self.git("commit", "--quiet", "-m", name, cwd=own)
        self.git("push", "--quiet", "origin", "trunk", cwd=own3)
        self.git("pull", "--quiet", "--rebase", cwd=own4)
        self.git("push", "--quiet", cwd=own4)
        log = self.git("log", "--format=%s", "trunk", cwd=str(self.github / "acme/web.git")).split("\n")
        self.assertEqual(log, ["T-4", "T-3", "one"])

    def test_the_end_of_a_task_deletes_no_branch_that_only_shares_a_commit_with_it(self):
        """A branch that a sibling made at the common base (git branch, never checked out) is no branch of the task
        that ends, though its commit is in that task's history: it stays (the second read of R17, round 2). The
        task's own branch goes, and only at the commit it had."""
        place1, place2 = self.prepare("T-1"), self.prepare("T-2")
        base = self.git("rev-parse", "HEAD", cwd=self.own(place2))
        self.git("branch", "sibling-only", cwd=self.own(place2))
        own_branch = f"refs/heads/{fleet.worktree_branch_name(place1)}"
        self.assertEqual(self.git("rev-parse", own_branch, cwd=self.shared()), base)
        self.assertTrue(fleet.drop_place(place1, self.said.append))
        self.assertEqual(self.git("rev-parse", "refs/heads/sibling-only", cwd=self.shared()), base)
        r = subprocess.run(["git", "rev-parse", "--verify", "--quiet", own_branch], cwd=self.shared(), env=self.env,
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(fleet.drop_place(place2, self.said.append))

    def test_a_worktree_from_before_the_sessions_folder_loses_its_plain_credentials_when_used_again(self):
        """A worktree that a helper of the round before made kept a plain $FLEET_WORK/.git-credentials and a git
        credential helper that reads it, and both survived its next start (the second read of R17, round 2). Its
        next start removes that file and binds the helper to the window's file in SESSIONS; the worktree's other
        settings stay."""
        old_token, new_token = "ghs_" + "O" * 36, "ghs_" + "N" * 36
        place = self.prepare("T-1")
        own = self.own(place)
        plain = os.path.join(place, ".git-credentials")
        fleet.write_git_credentials(plain, {"acme/web": old_token})
        helper_key = "credential.https://github.com.helper"
        old_helper = "!" + " ".join([sys.executable, os.path.join(fleet.KIT, "fleet.py"), "git-credential",
                                     "--credentials", plain])
        self.git("config", "--worktree", "--unset-all", helper_key, cwd=own)
        self.git("config", "--worktree", "--add", helper_key, "", cwd=own)
        self.git("config", "--worktree", "--add", helper_key, old_helper, cwd=own)
        self.git("config", "--worktree", "user.name", "Kept", cwd=own)
        now = int(time.time())
        tokens = fleet.tokens_file("ivy", "T-1", {"tokens": {"acme/web": new_token}, "first": new_token,
                                                  "repos": {"acme/web": "write"}, "until": {"acme/web": now + 600},
                                                  "ends": now + 600, "waits": [], "asks": now + 300}, place=place)
        self.assertEqual(fleet.prepare_repos({"acme/web": "write"}, dict(self.values, FLEET_GIT_TOKENS_FILE=tokens),
                                             place), {})
        self.assertFalse(os.path.lexists(plain))
        helpers = subprocess.run(["git", "config", "--worktree", "--get-all", helper_key], cwd=own, env=self.env,
                                 capture_output=True, text=True).stdout.split("\n")
        self.assertEqual(helpers[0], "")                # no other helper of git's runs before it
        self.assertIn(fleet.task_credentials_file(place), helpers[1])
        self.assertNotIn(plain, "\n".join(helpers))
        self.assertEqual(self.git("config", "--worktree", "user.name", cwd=own), "Kept")
        clean = {"PATH": os.environ["PATH"], "HOME": str(self.tmp), "GIT_CONFIG_GLOBAL": os.devnull,
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}
        r = subprocess.run(["git", "-C", own, "credential", "fill"],
                           input="protocol=https\nhost=github.com\npath=acme/web.git\n\n", env=clean,
                           capture_output=True, text=True)
        self.assertIn(f"password={new_token}", r.stdout)

    def test_with_per_agent_caches_each_agent_has_its_own_shared_clone(self):
        """On macOS (PER_AGENT_CACHE) each agent's worktrees come from a shared clone of its own, which each start's
        refresh fetches too, and a task folder from before the worktrees (a standalone clone) keeps its commits in the
        shared clone of WORK when its agent has no cache yet, instead of staying for good (the first read of R17,
        round 2). Patched here, so it runs on every test machine."""
        with patch.object(fleet, "PER_AGENT_CACHE", True):
            ivy, kai = self.prepare("T-1"), self.prepare("T-9", agent="kai")
            common = {name: os.path.realpath(self.git("rev-parse", "--path-format=absolute", "--git-common-dir",
                                                       cwd=self.own(place)))
                      for name, place in (("ivy", ivy), ("kai", kai))}
            for name in ("ivy", "kai"):
                self.assertEqual(common[name], os.path.realpath(os.path.join(self.work, ".cache", name, "acme", "web",
                                                                             ".git")))
            pushed = self.push_elsewhere()
            thread = fleet.refresh_shared({"acme/web": "write"}, self.values, ivy)
            self.assertIsNotNone(thread)
            thread.join(30)
            self.assertEqual(self.git("rev-parse", "refs/remotes/origin/trunk", cwd=self.shared(agent="ivy")), pushed)
            self.assertTrue(fleet.drop_place(ivy, self.said.append))
            self.assertTrue(fleet.drop_place(kai, self.said.append))
            # a standalone clone of before, of an agent with no cache, with a commit that origin does not have
            self.assertIsNone(fleet.shared_clone("acme/web", self.plain_shared(), [], self.env))
            old = self.place("T-5", agent="zed")
            own = self.own(old)
            self.git("clone", "--quiet", "https://github.com/acme/web.git", own)
            self.git("commit", "--quiet", "--allow-empty", "-m", "never pushed", cwd=own)
            mine = self.git("rev-parse", "HEAD", cwd=own)
            self.assertTrue(fleet.drop_place(old, self.said.append))
            self.assertFalse(os.path.exists(old))
            self.assertEqual(self.git("rev-parse", f"refs/fleet-kept/{GEN}/T-5/trunk", cwd=self.plain_shared()), mine)

    def program(self, name):
        """A program that writes its name into the file `ran` of this test, and fails."""
        path = self.tmp / f"{name}.sh"
        path.write_text(f"#!/bin/sh\necho {name} >> '{self.tmp / 'ran'}'\nexit 1\n")
        path.chmod(0o755)
        return str(path)

    def test_the_helpers_git_runs_nothing_that_the_users_own_git_settings_name(self):
        """A session in an open Mac box writes the user's ~/.gitconfig and ~/.config/git/config, and the helper runs
        git as that user outside every box at each start (prepare_repos, refresh_shared). Settings there that send
        GitHub's address to an ext:: command ran that command at each fetch (git 2.53, 2 December 2026). The helper's
        git reads no settings of the user or of the machine (helper_git_env), and fetches as before. Bug: a session
        that writes ~/.gitconfig and gets its program run by the helper at the next start of a task of its agent."""
        place = self.prepare("T-3")
        pushed = self.push_elsewhere()
        settings = (f'[protocol "ext"]\n\tallow = always\n'
                    f'[url "ext::{self.program("ext")} "]\n\tinsteadOf = https://github.com/acme/\n')
        values = {k: v for k, v in self.values.items() if k not in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")}
        for where in (".gitconfig", ".config/git/config"):
            with self.subTest(where=where), patch.dict(os.environ, {"HOME": str(self.tmp / where.replace("/", "-"))}):
                home = Path(os.environ["HOME"])
                (home / where).parent.mkdir(parents=True, exist_ok=True)
                (home / where).write_text(settings)
                for name in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "XDG_CONFIG_HOME"):
                    os.environ.pop(name, None)      # the helper's own environment names none of them
                self.assertEqual(fleet.prepare_repos({"acme/web": "write"}, values, place), {})
                thread = fleet.refresh_shared({"acme/web": "write"}, values, place)
                if thread:
                    thread.join(30)
                self.assertFalse((self.tmp / "ran").exists(), (self.tmp / "ran").exists() and
                                 (self.tmp / "ran").read_text())
                self.assertEqual(self.git("rev-parse", "origin/trunk", cwd=self.own(place)), pushed)

    def test_the_helper_runs_nothing_that_a_standalone_clones_own_settings_name(self):
        """A task folder of before the worktrees holds a standalone clone, whose .git/config, hooks and nested
        repositories are its session's: in a Mac's box the session writes them. The helper reads that clone outside
        every box at a later attempt (attempt_note), and keeps its commits when the task ends (drop_place). With git
        2.53 each of these ran a program of the session's there (2 December 2026): a gpg.program at `git log -1`
        (log.showSignature), a clean filter at drop_place's `git status`, a nested repository's own filter at each `git
        status`, a pushInsteadOf to an ext:: command at the push that kept its commits, and a filter whose name holds
        "=" at attempt_note's `git status` and `git add` and at drop_place's `git status`, which a `-c` split at its
        first "=" left on (both readers of R17 round 10). On a Mac no git of the helper's runs in that clone, so a
        filter that a process of the session adds between the helper's read of the settings and its next git runs
        neither. None runs now, and its commits are kept as before. Bug: a session that edits its old clone's settings
        and gets its program run by the helper, outside its box."""
        self.assertIsNone(fleet.shared_clone("acme/web", self.plain_shared(), [], self.env))
        run = subprocess.run
        for window, mac in (("T-5", False), ("T-6", True)):
            place = self.place(window)
            own = Path(self.own(place))
            self.git("clone", "--quiet", "https://github.com/acme/web.git", str(own))
            nested = own / "nested"             # a nested repository, committed as a gitlink, with a filter of its own
            self.git("init", "--quiet", str(nested))
            (nested / "b.txt").write_text("b\n")
            (nested / ".gitattributes").write_text("b.txt filter=y\n")
            self.git("add", ".", cwd=nested)
            self.git("commit", "--quiet", "-m", "nested", cwd=nested)
            for name in ("a.txt", "e.txt", "l.txt"):
                (own / name).write_text(name[0] + "\n")
            (own / ".gitattributes").write_text("a.txt filter=x\ne.txt filter=a=b\nl.txt filter=late\n")
            self.git("add", "a.txt", "e.txt", "l.txt", ".gitattributes", "nested", cwd=own)
            self.git("commit", "--quiet", "-m", "never pushed", cwd=own)
            mine = self.git("rev-parse", "HEAD", cwd=own)
            signed = subprocess.run(
                ["git", "hash-object", "-t", "commit", "-w", "--stdin"], cwd=own, env=self.env, capture_output=True,
                text=True, input=f"tree {self.git('write-tree', cwd=own)}\nauthor A <a@example.com> 1700000000 +0000\n"
                "committer A <a@example.com> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n"
                " -----END PGP SIGNATURE-----\n\nsigned\n").stdout.strip()
            self.git("update-ref", fleet.attempt_ref_for(str(own), 1), signed, cwd=own)    # attempt 1's snapshot
            hooks = self.tmp / f"hooks-{window}"
            hooks.mkdir()
            for hook in ("reference-transaction", "post-index-change", "pre-push", "pre-auto-gc"):
                os.symlink(self.program("hook"), hooks / hook)
            shared = fleet.place_shared_clone("acme/web", place)
            for key, value in (("log.showSignature", "true"), ("gpg.program", self.program("gpg")),
                               ("filter.x.clean", self.program("clean")), ("filter.a=b.clean", self.program("equals")),
                               ("core.fsmonitor", self.program("fsmonitor")), ("core.hooksPath", str(hooks)),
                               ("protocol.ext.allow", "always"),
                               (f"url.ext::{self.program('push')} .pushInsteadOf", shared)):
                self.git("config", key, value, cwd=own)
            self.git("config", "filter.y.clean", self.program("nested"), cwd=nested)
            later = time.time() + 5
            for changed, text in ((own / "a.txt", "c\n"), (own / "e.txt", "f\n"), (own / "l.txt", "m\n"),
                                  (nested / "b.txt", "q\n")):       # the same size, a new time
                changed.write_text(text)
                os.utime(changed, (later, later))

            def race(args, *rest, **options):   # a process of the session's adds a filter once the helper read them
                done = run(args, *rest, **options)
                if "--get-regexp" in args and str(own) in args:
                    run(["git", "config", "filter.late.clean", self.program("late")], cwd=own, env=self.env)
                return done
            with self.subTest(mac=mac), patch.object(fleet, "MAC_BOX", mac), \
                    patch.object(fleet.subprocess, "run", race if mac else run):
                note = fleet.attempt_note(str(own), "acme/web", 2, capture=True)
                self.assertEqual(note is None, mac, note)       # on a Mac no git of the helper's reads it
                self.assertFalse((self.tmp / "ran").exists(), (self.tmp / "ran").exists() and
                                 (self.tmp / "ran").read_text())
                self.assertTrue(fleet.drop_place(place, self.said.append))
                self.assertFalse((self.tmp / "ran").exists(), (self.tmp / "ran").exists() and
                                 (self.tmp / "ran").read_text())
                self.assertEqual(self.git("rev-parse", f"refs/fleet-kept/{GEN}/{window}/trunk", cwd=shared), mine)

    def test_a_dotgit_swapped_between_the_helpers_reads_runs_no_git_in_a_standalone_clone(self):
        """On a Mac the helper runs no git in a task's standalone clone of before the worktrees (attempt_note), whose
        settings its session writes in its box. A process that the session left can swap the clone's .git between a
        file and the clone's own folder while the helper reads it: a guard that read a file and git words that read
        the folder ran git in the clone, and a lazy fetch there ran its promisor's command outside the box (git 2.53,
        the first read of R17, round 11). The helper decides from one read, and no git of the helper's names the clone.
        Bug: a guard of the helper's that reads .git apart from the words of its git."""
        own = Path(self.own(self.place("T-6")))
        self.git("clone", "--quiet", "https://github.com/acme/web.git", str(own))
        snapshot = self.git("commit-tree", "HEAD^{tree}", "-m", "attempt 1", cwd=own)
        self.git("update-ref", fleet.attempt_ref_for(str(own), 1), snapshot, cwd=own)   # read by attempt_note's git log
        os.remove(own / ".git" / "objects" / snapshot[:2] / snapshot[2:])               # a lazy fetch at that read
        for key, value in (("extensions.partialClone", "lazy"), ("remote.lazy.promisor", "true"),
                           ("remote.lazy.url", str(self.github / "acme" / "web.git")),
                           ("remote.lazy.uploadpack", self.program("lazy"))):
            self.git("config", key, value, cwd=own)
        aside = self.tmp / "dotgit"
        (own / ".git").rename(aside)
        (own / ".git").write_text(f"gitdir: {aside}\n")
        check, run, named = fleet.has_git_checkout, subprocess.run, []

        def swap(path):                         # the process puts the folder back once the helper looked at .git
            if Path(path) == own and (own / ".git").is_file():
                (own / ".git").unlink()
                aside.rename(own / ".git")
            return check(path)

        def record(args, *rest, **options):
            if str(own) in args:
                named.append(args)
            return run(args, *rest, **options)
        with patch.object(fleet, "MAC_BOX", True), patch.object(fleet, "has_git_checkout", swap), \
                patch.object(fleet.subprocess, "run", record):
            self.assertIsNone(fleet.attempt_note(str(own), "acme/web", 2, capture=True))
        self.assertTrue((own / ".git").is_dir())        # the swap came
        self.assertEqual(named, [])
        self.assertFalse((self.tmp / "ran").exists(), (self.tmp / "ran").exists() and (self.tmp / "ran").read_text())

    # ---- a session's own copies in its task's folder: <place>/<a>/<b> with no shared clone <a>/<b> (T-12179)

    def scratch_worktree(self, place, rel, base, branch=None):
        """A worktree that the session adds itself, at <place>/<rel>, from `base` (detached unless `branch`)."""
        path = Path(place, *rel.split("/"))
        self.git("worktree", "add", "--quiet", *(["-b", branch] if branch else ["--detach"]), str(path), cwd=base)
        return path

    def scratch_clone(self, place, rel):
        """A standalone repository that the session makes itself at <place>/<rel>, with no remote, and one commit."""
        path = Path(place, *rel.split("/"))
        self.git("init", "--quiet", str(path))
        self.commit(path, "reader")
        return path

    def commit(self, where, text):
        Path(where, "c.txt").write_text(text + "\n")
        self.git("add", "c.txt", cwd=where)
        self.git("commit", "--quiet", "-m", text, cwd=where)
        return self.git("rev-parse", "HEAD", cwd=where)

    def worktrees(self):
        return [os.path.realpath(line[len("worktree "):]) for line in
                self.git("worktree", "list", "--porcelain", cwd=self.shared()).splitlines()
                if line.startswith("worktree ")]

    def test_a_nested_worktree_of_the_shared_clone_keeps_its_unpushed_commits_and_goes(self):
        """A session adds worktrees of its own beside its task clone: <place>/wt/1099 (a detached commit), one under
        the owner's folder beside the real clone (<place>/acme/rebased, a branch of its own) and one with nothing of
        its own (<place>/trees/base). No shared clone wt/1099 or acme/rebased is there, and the helper took each for a
        task clone whose shared clone is missing: the whole place stayed for good (8 ended tasks, 8.18 GB on worker-9,
        T-12178). Each nested worktree's unpushed commits are kept as refs/fleet-kept/<generation>/<window>/copy/<its
        path> in the shared clone that its git folder is in, and the place goes. Bug: a place that stays for good."""
        place = self.prepare("T-1")
        own = self.own(place)
        detached = self.commit(self.scratch_worktree(place, "wt/1099", own), "detached")
        branch = self.commit(self.scratch_worktree(place, "acme/rebased", own, branch="rebased"), "rebased")
        self.scratch_worktree(place, "trees/base", own)
        self.assertTrue(fleet.drop_place(place, self.said.append), self.said)
        self.assertFalse(os.path.exists(place))
        kept = f"refs/fleet-kept/{GEN}/T-1/copy"
        self.assertEqual(self.git("rev-parse", f"{kept}/wt/1099", cwd=self.shared()), detached)
        self.assertEqual(self.git("rev-parse", f"{kept}/acme/rebased", cwd=self.shared()), branch)
        self.assertNotIn(f"{kept}/trees/base", self.git("for-each-ref", "--format=%(refname)", cwd=self.shared()))
        self.assertEqual(self.worktrees(), [os.path.realpath(self.shared())])      # each folder of theirs is pruned
        self.assertTrue(any("wt/1099" in s and detached[:12] in s for s in self.said), self.said)
        self.assertTrue(any("acme/rebased" in s and branch[:12] in s for s in self.said), self.said)
        self.assertFalse([s for s in self.said if "stays" in s])

    def test_files_that_a_nested_copy_did_not_commit_go_with_the_task_and_are_said(self):
        """A nested worktree and a nested standalone clone (of the task clone, with a commit of its own) each hold a
        file that they did not commit. They go with the task, as a task clone's own such files do, and the journal
        says how many, and the clone's count of commits that no branch of its origin has. Bug: the place stayed."""
        place = self.prepare("T-1")
        own = self.own(place)
        Path(self.scratch_worktree(place, "verify/a", own), "loose.txt").write_text("x\n")
        clone = Path(place, "verify", "b")
        self.git("clone", "--quiet", own, str(clone))
        self.commit(clone, "reader")
        Path(clone, "loose.txt").write_text("y\n")
        self.assertTrue(fleet.drop_place(place, self.said.append), self.said)
        self.assertFalse(os.path.exists(place))
        self.assertTrue(any("verify/a" in s and "1 file(s) that it did not commit" in s for s in self.said), self.said)
        self.assertTrue(any("verify/b" in s and "1 commit(s)" in s and "1 file(s) that it did not commit" in s
                            for s in self.said), self.said)

    def test_a_place_of_only_a_sessions_own_copies_goes_and_on_a_mac_no_git_runs_in_its_clones(self):
        """Many nested copies in one place, none of them a task clone (T-12168: run0..run5/{seed,kit} and src), and
        one beside where a task clone would be (acme/t7745-base): standalone repositories, worktrees of the shared
        clone, and a worktree of one of the standalone ones, whose git folder is in the place. The place goes; each
        copy is said once; on a Mac no git of the helper's names a standalone copy, whose settings its session wrote
        (keep_standalone). Bug: the place stayed, and the journal named only its first copy."""
        self.prepare("T-7")         # the shared clone, and a task clone of another task
        run = subprocess.run
        for window, mac in (("T-2", False), ("T-3", True)):
            place = self.place(window)
            standalone, kits = [], {}
            for n in range(6):
                standalone.append(self.scratch_clone(place, f"run{n}/seed"))
                kit = self.scratch_worktree(place, f"run{n}/kit", self.shared())
                kits[f"run{n}/kit"] = self.commit(kit, f"kit {n}")
            standalone.append(self.scratch_clone(place, "src"))
            standalone.append(self.scratch_clone(place, "acme/t7745-base"))
            standalone.append(self.scratch_worktree(place, "run0/wt", standalone[0]))
            named = []

            def record(args, *rest, **options):
                if any(str(p) in str(a) for p in standalone for a in args):
                    named.append(args)
                return run(args, *rest, **options)
            with self.subTest(mac=mac), patch.object(fleet, "MAC_BOX", mac), \
                    patch.object(fleet.subprocess, "run", record):
                self.said.clear()
                self.assertTrue(fleet.drop_place(place, self.said.append), self.said)
                self.assertFalse(os.path.exists(place))
                for rel, sha in kits.items():
                    self.assertEqual(self.git("rev-parse", f"refs/fleet-kept/{GEN}/{window}/copy/{rel}",
                                              cwd=self.shared()), sha)
                for rel in ("run0/seed", "run5/seed", "acme/t7745-base", "run0/wt", "run3/kit"):
                    self.assertEqual(len([s for s in self.said if f"own copy {rel}" in s]), 1, (rel, self.said))
                self.assertFalse([s for s in self.said if "stays" in s])
                self.assertTrue(named)
                # on a Mac a standalone copy is named only as what a git of the helper's own repository fetches
                # from, by the file transport alone: no git runs in it, and none reads its settings (T-12206)
                inside = [a for a in named if not ("protocol.allow=never" in a and {"fetch", "ls-remote"} & set(a)
                                                   and not any(str(a[i + 1]).startswith(str(place))
                                                               for i, x in enumerate(a[:-1]) if x == "-C"))]
                self.assertEqual(inside != [], not mac, inside)
        self.assertEqual(self.worktrees(), [os.path.realpath(self.shared()), os.path.realpath(self.own(
            self.place("T-7")))])

    def test_a_nested_worktree_whose_git_folder_is_missing_or_elsewhere_stays_and_is_said(self):
        """A nested worktree whose git folder is not there, or is in a repository outside the agent's work (not a
        shared clone, not in the place): the helper cannot tell what it holds, so the place stays, said once, as
        before. Bug: a copy whose commits live elsewhere deleted with no word."""
        other = self.tmp / "other"
        self.git("init", "--quiet", str(other))
        self.commit(other, "other")
        for window, shape in (("T-4", "missing"), ("T-5", "outside")):
            place = self.place(window)
            if shape == "missing":
                copy = Path(place, "wt", "x")
                copy.mkdir(parents=True)
                (copy / ".git").write_text(f"gitdir: {self.tmp / 'nowhere' / '.git' / 'worktrees' / 'x'}\n")
            else:
                copy = self.scratch_worktree(place, "wt/x", other)
            with self.subTest(shape=shape):
                self.said.clear()
                self.assertFalse(fleet.drop_place(place, self.said.append))
                self.assertFalse(fleet.drop_place(place, self.said.append))
                self.assertTrue(copy.is_dir())
                self.assertEqual(len([s for s in self.said if f"{window}:" in s and "stays" in s]), 1, self.said)

    def test_a_task_clone_that_cannot_keep_its_commits_still_holds_the_place_with_its_copies(self):
        """The task clone acme/web, whose shared clone is there, but whose folder there names another worktree: its
        commits cannot be kept, so the place stays with the session's own copies in it, as before. Bug: a fix for the
        copies that let a task clone with commits go."""
        place = self.prepare("T-6")
        own = self.own(place)
        mine = self.commit(own, "never pushed")
        copy = self.scratch_clone(place, "verify/a")
        Path(self.git("rev-parse", "--absolute-git-dir", cwd=own), "gitdir").write_text("/elsewhere/.git\n")
        self.assertFalse(fleet.drop_place(place, self.said.append))
        self.assertFalse(fleet.drop_place(place, self.said.append))
        self.assertTrue(os.path.isdir(own) and copy.is_dir())
        self.assertEqual(self.git("rev-parse", "HEAD", cwd=own), mine)
        self.assertEqual(len([s for s in self.said if "acme/web stays" in s]), 1, self.said)
        self.assertFalse([s for s in self.said if "goes with the task" in s])

    # ---- the commits of a session's own copies are kept, at any depth, standalone and bare too (T-12206)

    def kept_refs(self, window, rel):
        prefix = f"refs/fleet-kept/{GEN}/{window}/copy/{rel}/"
        return dict(line.split(" ", 1)[::-1] for line in self.git(
            "for-each-ref", "--format=%(objectname) %(refname)", prefix, cwd=self.shared()).splitlines())

    def bundles(self, agent="ivy"):
        folder = Path(fleet.helper_work(".kept", agent))
        return sorted(folder.glob("*.bundle")) if folder.is_dir() else []

    def bundle_heads(self, bundle):
        return dict(line.split(" ", 1)[::-1] for line in self.git("bundle", "list-heads", str(bundle)).splitlines())

    def test_a_standalone_copy_keeps_each_branch_that_origin_has_not_in_the_shared_clone(self):
        """A clone of the task clone (verify/a), as sessions make to test a patch: a commit on its branch, a branch of
        its own with another, and a branch at a commit that origin has. Each branch with a commit that origin has not
        is kept as refs/fleet-kept/<generation>/<window>/copy/<path>/<branch> in the shared clone of its origin, and the
        journal names the refs; on a Mac too, where no git of the helper's may read the copy's settings. Bug: the copy
        went with only a count of its commits (T-12206): they could be the only copy of a reviewed patch."""
        for window, mac in (("T-1", False), ("T-2", True)):
            place = self.prepare(window)
            own = self.own(place)
            copy = Path(place, "verify", "a")
            self.git("clone", "--quiet", own, str(copy))
            here = self.git("symbolic-ref", "--short", "HEAD", cwd=copy)
            self.git("branch", "same", cwd=copy)
            mine = self.commit(copy, "patch")
            self.git("checkout", "--quiet", "-b", "x", cwd=copy)
            other = self.commit(copy, "other")
            with self.subTest(mac=mac), patch.object(fleet, "MAC_BOX", mac):
                self.said.clear()
                self.assertTrue(fleet.drop_place(place, self.said.append), self.said)
                self.assertFalse(os.path.exists(place))
                prefix = f"refs/fleet-kept/{GEN}/{window}/copy/verify/a/"
                self.assertEqual(self.kept_refs(window, "verify/a"), {prefix + here: mine, prefix + "x": other})
                self.assertTrue(any("verify/a" in s and prefix + "x" in s and other[:12] in s for s in self.said),
                                self.said)
                self.assertFalse([s for s in self.said if "stays" in s])

    def test_a_copy_one_level_down_and_a_bare_repository_keep_their_commits(self):
        """Two shapes that the helper did not look for, as it looked only at <place>/*/*/.git (Sage's read of release
        1042 on worker-9, T-12202): a clone one level down (<place>/src) and a bare repository (run0/origin.git, here
        with no shared clone of its origin), and one three levels down (a/b/c, a repository with no remote). The first
        keeps its commits in the shared clone; the others, with no shared clone to keep them, in a git bundle beside
        the helper's .trash, which the journal names; on a Mac too. Bug: each went with the folder, with no word."""
        lone = self.tmp / "lone"
        self.git("init", "--quiet", str(lone))
        alone = self.commit(lone, "alone")
        for window, mac in (("T-3", False), ("T-4", True)):
            place = self.prepare(window)
            src = Path(place, "src")
            self.git("clone", "--quiet", self.own(place), str(src))
            here = self.git("symbolic-ref", "--short", "HEAD", cwd=src)
            mine = self.commit(src, f"src {window}")
            bare = Path(place, "run0", "origin.git")
            self.git("clone", "--quiet", "--bare", str(lone), str(bare))
            deep = self.scratch_clone(place, "a/b/c")
            deep_sha = self.git("rev-parse", "HEAD", cwd=deep)
            with self.subTest(mac=mac), patch.object(fleet, "MAC_BOX", mac):
                self.said.clear()
                before = set(self.bundles())
                self.assertTrue(fleet.drop_place(place, self.said.append), self.said)
                self.assertFalse(os.path.exists(place))
                self.assertEqual(self.kept_refs(window, "src"),
                                 {f"refs/fleet-kept/{GEN}/{window}/copy/src/{here}": mine})
                made = sorted(set(self.bundles()) - before)
                self.assertEqual(len(made), 2, (made, self.said))
                heads = [self.bundle_heads(b) for b in made]
                self.assertIn(alone, [sha for h in heads for sha in h.values()])
                self.assertIn(deep_sha, [sha for h in heads for sha in h.values()])
                for b in made:
                    self.assertTrue(any(str(b) in s for s in self.said), (b, self.said))
                for rel in ("src", "run0/origin.git", "a/b/c"):
                    self.assertEqual(len([s for s in self.said if f"own copy {rel} " in s]), 1, (rel, self.said))
                self.assertFalse([s for s in self.said if "stays" in s])

    def test_a_copied_worktree_keeps_its_commits_and_goes(self):
        """A copy of the task's worktree folder (T-11510's fix/src, cp -r): its .git file names the task worktree's
        git folder in the shared clone, which names another folder. Its HEAD's commits that origin has not are kept as
        refs/fleet-kept/<generation>/<window>/copy/fix/src, the place goes, and the shared clone keeps no folder of
        either (Juno's read on mac-mini-1, T-12205). Bug: "its worktree names no folder of its shared clone", and the
        place stayed for good."""
        place = self.prepare("T-5")
        copy = Path(place, "fix", "src")
        shutil.copytree(self.own(place), copy, symlinks=True)
        mine = self.commit(copy, "in the copy")
        self.assertTrue(fleet.drop_place(place, self.said.append), self.said)
        self.assertFalse(os.path.exists(place))
        self.assertEqual(self.git("rev-parse", f"refs/fleet-kept/{GEN}/T-5/copy/fix/src", cwd=self.shared()), mine)
        self.assertTrue(any("fix/src" in s and mine[:12] in s for s in self.said), self.said)
        self.assertEqual(self.worktrees(), [os.path.realpath(self.shared())])

    def test_over_its_caps_a_place_stays_and_is_said_once(self):
        """The keeping has caps, so that a sweep stays quick: the folders that it looks through in one place
        (KEEP_WALK_DIRS) and the branches of one copy (KEEP_COPY_REFS). Over either, the place stays, said once, and
        nothing goes unkept. Bug: a cap that let a copy go with no word."""
        for window, cap, value in (("T-6", "KEEP_WALK_DIRS", 3), ("T-7", "KEEP_COPY_REFS", 1)):
            place = self.prepare(window)
            copy = Path(place, "verify", "a")
            self.git("clone", "--quiet", self.own(place), str(copy))
            self.commit(copy, "one")
            self.git("checkout", "--quiet", "-b", "x", cwd=copy)
            self.commit(copy, "two")
            with self.subTest(cap=cap), patch.object(fleet, cap, value):
                self.said.clear()
                self.assertFalse(fleet.drop_place(place, self.said.append))
                self.assertFalse(fleet.drop_place(place, self.said.append))
                self.assertTrue(copy.is_dir())
                self.assertEqual(len([s for s in self.said if f"{window}:" in s and "stay" in s]), 1, self.said)
                self.assertTrue(any(str(value) in s for s in self.said), self.said)


if __name__ == "__main__":
    unittest.main()
