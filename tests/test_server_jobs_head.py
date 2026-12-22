"""The server service's jobs against the hub's newest commit (server.py Service.loop, take_head, install, rename): a
job that the hub queued right after it committed team.json follows that commit, and not the one of the service's last
reading, so a new agent's checkout lists it and a rename's checkout lists its new name. After a job the service's own
checkout moves first (update) and its reading comes after. An install whose sign-in was skipped ends at its service,
never at a sign-in that did not happen; the owner's sign-in that did not come in time says timed_out.

Stand-ins only: a hub of the test's own (no port), commands answered by the test except the few file moves of a
rename, and the follow of the configuration ref replaced by one that writes the team.json of the commit it was
given. No network, no git, no sudo."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import server

OLD, NEW = "a" * 40, "b" * 40       # the hub's commit before and after it wrote the new agent into team.json


class FakeHub:
    """The hub's routes that a job uses: GET jobs, POST a job's state, POST signin. Each call is kept."""

    url = None

    def __init__(self, jobs, head=NEW, signin=(200, {"login": {"id": 5}})):
        self.jobs, self.head, self.signin, self.calls = jobs, head, signin, []

    def call(self, method, path, body=None, timeout=30):
        self.calls.append((method, path, body))
        if method == "GET" and path.endswith("/jobs"):
            answer = {"jobs": [dict(job) for job in self.jobs]}
            if self.head is not None:
                answer[server.lifecycle.CONFIG_HEAD] = self.head
            return 200, answer
        if method == "POST" and path.endswith("/signin"):
            return self.signin
        if method == "POST" and "/jobs/" in path:
            return 200, {"ok": True}
        return 404, {}

    def posts(self):
        return [body for method, path, body in self.calls if method == "POST" and "/jobs/" in path]


class SignedOut:
    """A runtime reading that never says signed in."""

    def runtime(self, name):
        return {"name": name, "version": "1.0.0", "signed_in": False}


class JobsHead(unittest.TestCase):
    TEAMS = {OLD: {"agents": {"scout": {}}}, NEW: {"agents": {"scout": {}, "ranger": {}}}}

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="jobs-head-"))
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        self.followed, self.order, self.commands = [], [], []

        def follow(folder, run=None, floor=None, starts=None, head=None, code=None, place=None, tell=None, **_):
            self.followed.append(head)      # the commit that this checkout now stands on, with its team.json
            Path(folder, "team.json").write_text(json.dumps(self.TEAMS[head or OLD]))
            return None
        for name, value in (("follow_config_ref", follow), ("checkout_branch", lambda *a, **k: "fleet-config")):
            patcher = patch.object(server.lifecycle, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def fake_run(self, argv, cwd=None, timeout=120, env=None):
        argv = [str(a) for a in argv]
        # the rename's own moves of files, and the checkout's mark and reading, run for real in the test's folder
        if argv[0] in ("mv", "cat") or argv[:2] == ["/bin/sh", "-c"]:
            done = subprocess.run(argv, capture_output=True, text=True, check=False)
            return done.returncode, done.stdout, done.stderr
        self.commands.append(argv)
        return (1, "", "") if argv[:2] == ["git", "-C"] else (0, "", "")

    def service(self, hub, head=OLD):
        clock = [1000.0]
        svc = server.Service({"name": "mini", "repo": "git://hub.example/founderizer.git"}, hub,
                             kit=str(self.home / "kit"), home=str(self.home), run=self.fake_run, clock=lambda: clock[0],
                             platform="linux", sleep=lambda s: clock.__setitem__(0, clock[0] + s), life=SignedOut(),
                             users=lambda user: None)
        svc.config_head, svc.desired, svc.last_report = head, head, clock[0]     # a reading of a moment ago
        for step in ("user_step", "runtime_step", "key_step", "service_step"):
            setattr(svc, step, lambda *a, **k: None)
        svc.signed = []
        svc.sign_in_step = lambda job, agent, runtime, exe, user=None: svc.signed.append(agent)
        svc.update = lambda: self.order.append("update")

        def report(homes=True):
            self.order.append("report")
            return 200
        svc.report = report
        return svc

    def checkout(self, agent):
        folder = self.home / f"fleet-{agent}"
        (folder / ".git").mkdir(parents=True)
        (folder / ".git" / "fleet-server").write_text(agent + "\n")
        return folder

    # ---- the create race
    def test_a_new_agents_install_follows_the_commit_that_the_jobs_answer_names(self):
        """The hub wrote ranger into team.json (NEW) and queued its install; the service's last reading named OLD.
        Before: the checkout followed OLD and the job failed "The repository does not list Ranger yet"."""
        self.checkout("ranger")
        hub = FakeHub([{"id": 1, "kind": "install", "agent": "ranger", "runtime": "claude"}])
        svc = self.service(hub)
        svc.loop(rounds=1)
        self.assertEqual(self.followed, [NEW])
        last = hub.posts()[-1]
        self.assertEqual((last["state"], last["step"]), ("done", "sign_in"), last)
        self.assertEqual(svc.config_head, NEW)

    def test_a_hub_that_names_no_commit_in_its_jobs_answer_gets_a_reading_first(self):
        """A hub from before config_head on the jobs route: the service sends its reading before the job, and the
        status answer's commit is the one that the checkout follows."""
        self.checkout("ranger")
        hub = FakeHub([{"id": 1, "kind": "install", "agent": "ranger", "runtime": "claude"}], head=None)
        svc = self.service(hub)

        def report(homes=True):
            self.order.append("report")
            svc.config_head = NEW           # what the status answer names
            return 200
        svc.report = report
        svc.loop(rounds=1)
        self.assertEqual(self.followed, [NEW])
        self.assertEqual(hub.posts()[-1]["state"], "done", hub.posts()[-1])
        self.assertEqual(self.order[0], "report")

    def test_a_jobs_answer_whose_commit_is_not_a_commit_is_not_taken(self):
        """A value of another shape is no commit: the service reads its status instead, as with none."""
        self.checkout("ranger")
        hub = FakeHub([{"id": 1, "kind": "install", "agent": "ranger", "runtime": "claude"}], head="main")
        svc = self.service(hub, head=NEW)
        svc.loop(rounds=1)
        self.assertEqual(self.followed, [NEW])
        self.assertEqual(self.order[0], "report")

    def test_an_empty_jobs_answer_changes_no_commit_and_sends_no_reading(self):
        hub = FakeHub([])
        svc = self.service(hub)
        svc.vault_program = lambda: None
        svc.loop(rounds=1)
        self.assertEqual((svc.config_head, self.order), (OLD, ["update"]))

    # ---- the rename in the middle of a move
    def test_a_rename_follows_the_commit_with_the_new_name_and_retires_the_old_service(self):
        """The hub renamed scout to ranger (NEW) and queued the job. Before: the files moved to fleet-ranger, the
        checkout followed OLD, whose team.json has no ranger, and the job stopped there: the old service still ran,
        without its folder."""
        self.checkout("scout")
        hub = FakeHub([{"id": 2, "kind": "rename", "agent": "ranger", "was": "scout", "runtime": "claude"}])
        svc = self.service(hub)
        svc.loop(rounds=1)
        self.assertEqual(self.followed, [NEW])
        self.assertTrue((self.home / "fleet-ranger" / ".git").is_dir())
        self.assertFalse((self.home / "fleet-scout").exists())
        last = hub.posts()[-1]
        self.assertEqual((last["state"], last["step"]), ("done", "service"), last)
        self.assertIn(["systemctl", "--user", "disable", "--now", "fleet-scout.service"], self.commands)

    # ---- the order after a job
    def test_after_a_job_the_service_updates_its_own_checkout_before_its_reading(self):
        """Its reading names the agents of its own checkout's team.json (agents_here): a reading before the update
        said the old list."""
        self.checkout("ranger")
        hub = FakeHub([{"id": 1, "kind": "install", "agent": "ranger", "runtime": "claude"}])
        svc = self.service(hub)
        svc.loop(rounds=1)
        self.assertEqual(self.order, ["update", "report"])

    # ---- the skipped sign-in
    def test_an_install_with_no_sign_in_ends_done_at_its_service(self):
        """sign_in "none" (a key or a model server) and "at_the_mac" (the Mac's installer leads it): no sign-in ran,
        so the job does not end at the sign-in step, which the hub reads as a sign-in that finished."""
        for skipped in ("none", "at_the_mac"):
            with self.subTest(skipped):
                shutil.rmtree(self.home / "fleet-ranger", ignore_errors=True)
                self.checkout("ranger")
                hub = FakeHub([{"id": 3, "kind": "install", "agent": "ranger", "runtime": "claude",
                                "sign_in": skipped}])
                svc = self.service(hub, head=NEW)       # its last reading named the commit that lists ranger
                svc.work(hub.jobs[0])
                last = hub.posts()[-1]
                self.assertEqual(svc.signed, [])
                self.assertEqual((last["state"], last["step"]), ("done", "service"), last)

    def test_an_install_whose_sign_in_ran_ends_done_at_its_sign_in(self):
        self.checkout("ranger")
        hub = FakeHub([{"id": 4, "kind": "install", "agent": "ranger", "runtime": "claude"}])
        svc = self.service(hub, head=NEW)
        svc.work(hub.jobs[0])
        self.assertEqual(svc.signed, ["ranger"])
        last = hub.posts()[-1]
        self.assertEqual((last["state"], last["step"]), ("done", "sign_in"), last)

    # ---- timed_out
    def test_a_sign_in_that_the_owner_did_not_finish_in_time_says_timed_out(self):
        """The owner's step is the one wait that ends for no fault: the job's failure says timed_out, so no orange
        card follows. A wait of the machine's own (its helper did not reach the hub) is a failure and says nothing
        of the kind."""
        job = {"id": 5, "kind": "prepare", "agent": "ranger", "runtime": "claude"}
        self.checkout("ranger")
        hub, clock = FakeHub([job]), [1000.0]
        svc = server.Service({"name": "mini"}, hub, kit=str(self.home / "kit"), home=str(self.home), run=self.fake_run,
                             clock=lambda: clock[0], platform="linux",
                             sleep=lambda s: clock.__setitem__(0, clock[0] + s), life=SignedOut(),
                             users=lambda user: None)
        svc.runtime_step = lambda *a, **k: "/usr/bin/claude"
        svc.work(job)
        last = hub.posts()[-1]
        self.assertEqual((last["state"], last["step"], last.get("timed_out")), ("failed", "sign_in", True), last)
        hub = FakeHub([job], signin=(503, {}))
        svc.hub = hub
        svc.work(job)
        last = hub.posts()[-1]
        self.assertEqual((last["state"], last["step"], last.get("timed_out")), ("failed", "sign_in", None), last)


if __name__ == "__main__":
    unittest.main()
