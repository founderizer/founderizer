"""Local Work Bridge, Wave 1, the hub side of the helper wire (DESIGN.md v3.1, sections 3.2, 3.4 and 3.5.2): the
handed-off branches ("refs") in POST /helper/integrations/<agent>, the delivered branches ("repos") of POST
/helper/outputs/<agent> that a delivery keeps as task_repo_refs direction 'out', and POST /helper/repo-upstream/<agent>
with its one quiet unread line for each task and repository, which unfile_notices marks read when the task ends. Also
a helper of before with this hub, and a helper of now with the hub of before (that test passes on both trees). In
process, against the hub of test_ui_api and the outputs fixture of test_outputs."""
import json
import threading
import time
import unittest
from unittest.mock import patch

import fleet
import hub
import test_outputs
from test_ui_api import OwnerAPI

SHA = "0123456789abcdef0123456789abcdef01234567"
SHA2 = "89abcdef0123456789abcdef0123456789abcdef"
W, SOLO = "127.0.0.5", "127.0.0.6"
TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "m-w": W, "m-solo": SOLO},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "w": {"role": "worker", "runtime": "claude", "machine": "m-w", "can": ["shell"],
                         "repos": {"Acme/Web": "write", "acme/api": "read"}},
                   "solo": {"role": "worker", "runtime": "claude", "machine": "m-solo", "can": ["shell"],
                            "repos": {"acme/web": "write"}}}}
NEW_HUB = hasattr(hub, "task_out_rows")         # False on the tree before this piece (the new-helper test reads it)


def setUpModule():
    test_outputs.setUpModule()


def load_tests(_loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (Integrations, Upstream, RepoOutputs, NewHelperOldHub):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


class Wire(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(TEAM))

    def task(self, owner="w", state="working"):
        return hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt) "
                       "VALUES(?,?,?,?,?,?,?,?,1)", ("Fix the page", "x", "done", "none", owner, "manager", state,
                                                     hub.now()))

    def handed(self, tid, repo, branch, sha=None, direction="in"):
        hub.q("INSERT INTO task_repo_refs(task,repo,direction,branch,sha,pushed,updated_at) VALUES(?,?,?,?,?,0,?)",
              (tid, repo, direction, branch, sha, hub.now()))

    def events(self):
        return hub.q1("SELECT COUNT(*) AS n FROM events")["n"]


class Integrations(Wire):
    """Section 3.2: a task session's start gets the branches handed to its task."""

    def setUp(self):
        super().setUp()
        tokens = lambda repos, agent=None: ([{"access": "write", "repos": sorted(repos), "token": "t"}], [])  # noqa
        for p in (patch.object(hub, "github_tokens", tokens), patch.object(hub, "door_round_wait", lambda *a, **k: 0),
                  patch.object(hub, "door_round_errors", lambda agent, errors: errors)):
            p.start()
            self.addCleanup(p.stop)

    def start(self, tid, **more):
        code, answer = self.request("/helper/integrations/w", dict({"task": hub.tref(tid)}, **more), source=W)
        self.assertEqual(code, 200, answer)
        return answer

    def test_a_start_gets_the_branches_of_its_repositories_handed_to_its_task(self):
        """Bug: no "refs", or one of a repository that this start does not give the agent (acme/ops), or of another
        task, or an `out` row."""
        tid, other = self.task(), self.task()
        self.handed(tid, "acme/web", "feature/x", SHA)
        self.handed(tid, "acme/api", "fix-1")
        self.handed(tid, "acme/ops", "main", SHA)
        self.handed(tid, "acme/web", "done", SHA2, direction="out")
        self.handed(other, "acme/api", "other")
        self.assertEqual(self.start(tid)["refs"], {"acme/web": {"branch": "feature/x", "sha": SHA},
                                                   "acme/api": {"branch": "fix-1", "sha": None}})

    def test_an_old_helper_s_start_with_no_handoff_reads_the_answer_of_before(self):
        """Old helper, new hub: a task with no `in` row gets no "refs" key, and the answer's keys are those of before
        this piece; a helper that names no task gets none either. No error."""
        tid = self.task()
        self.handed(tid, "acme/web", "done", SHA, direction="out")
        keys = {"repos", "tools", "tokens", "errors", "mcp", "mcp_problems"}
        self.assertEqual(set(self.start(tid)), keys)
        code, answer = self.request("/helper/integrations/w", {}, source=W)
        self.assertEqual((code, set(answer)), (200, keys))

    def test_a_renewal_a_shell_off_session_and_a_narrowed_task_get_no_refs(self):
        """Bug: refs that renew_tokens never asked for, or a branch for a session that gets no repository, or one of
        a repository that the task's person list leaves out."""
        tid = self.task()
        self.handed(tid, "acme/web", "feature/x", SHA)
        self.assertNotIn("refs", self.start(tid, renew=True))
        with patch.object(hub, "shell_off", lambda agent: True):
            self.assertNotIn("refs", self.start(tid))
        with patch.object(hub, "task_scope", lambda t: {"person": 1, "grants": {}}):
            self.assertNotIn("refs", self.start(tid))
        with patch.object(hub, "task_scope", lambda t: {"person": 1, "grants": {"repo:Acme/Web": "read"}}):
            self.assertEqual(self.start(tid)["refs"], {"acme/web": {"branch": "feature/x", "sha": SHA}})

    def test_a_reviewer_keeps_its_refs(self):
        """N4: refs carry no reviewer check."""
        tid = self.task()
        self.handed(tid, "acme/web", "feature/x", SHA)
        with patch.object(hub, "is_reviewer", lambda name: True):
            self.assertIn("acme/web", self.start(tid)["refs"])


class Upstream(Wire):
    """Section 3.4: POST /helper/repo-upstream keeps one quiet unread line for each task and repository."""

    def post(self, tid, agent="w", source=W, **more):
        body = dict({"task": hub.tref(tid), "repo": "acme/web", "branch": "feature/x", "upstream_sha": SHA}, **more)
        return self.request(f"/helper/repo-upstream/{agent}", body, source=source)

    def lines(self, tid):
        return [dict(r) for r in hub.q("SELECT id, agent, text, extra, read_at FROM events WHERE task=? AND "
                                       "kind='say' ORDER BY id", (tid,))]

    def test_one_quiet_unread_line_for_each_task_and_repository(self):
        """Bug: no route; a line that names more than the repository, the branch and 7 characters of the commit; a
        second unread line where the first changes in place; or a write for the same commit again."""
        tid = self.task()
        self.assertEqual(self.post(tid), (200, {"ok": True}))
        first = self.lines(tid)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["text"], "[hub] Upstream moved on acme/web (feature/x -> 0123456). Run git fetch / "
                                           "git pull --rebase before continuing or pushing.")
        self.assertEqual(json.loads(first[0]["extra"]), {"quiet": True, "repo_upstream": "acme/web",
                                                         "upstream_sha": SHA})
        self.assertEqual((first[0]["agent"], first[0]["read_at"]), ("w", None))
        self.assertEqual(self.post(tid), (200, {"ok": True, "deduped": True}))
        self.assertEqual(self.lines(tid), first)
        self.assertEqual(self.post(tid, upstream_sha=SHA2), (200, {"ok": True}))
        second = self.lines(tid)
        self.assertEqual([r["id"] for r in second], [first[0]["id"]])
        self.assertIn("(feature/x -> 89abcde)", second[0]["text"])
        self.assertEqual(json.loads(second[0]["extra"])["upstream_sha"], SHA2)
        self.assertEqual(self.post(tid, repo="acme/api", branch="main"), (200, {"ok": True}))
        self.assertEqual(len(self.lines(tid)), 2)
        hub.q("UPDATE events SET read_at=? WHERE task=?", (hub.now(), tid))     # its session read them
        self.assertEqual(self.post(tid, upstream_sha="f" * 40), (200, {"ok": True}))
        self.assertEqual(len(self.lines(tid)), 3)

    def test_a_task_that_ends_marks_its_unread_line_read_and_gives_back_the_rest(self):
        """Bug: an unread upstream line of an ended task stays for its next session; or the cleanup touches a duty
        notice, which unfile_notices gives back, or another task's line."""
        tid, other = self.task(), self.task()
        self.post(tid)
        self.post(other)
        notice = hub.emit("w", "say", "A duty notice.", task=tid, extra={"duty": 1})
        hub.unfile_notices(tid)
        lines = {r["id"]: r for r in self.lines(tid)}
        self.assertEqual(len(lines), 1)
        self.assertIsNotNone(next(iter(lines.values()))["read_at"])
        self.assertEqual(dict(hub.q1("SELECT task, read_at FROM events WHERE id=?", (notice,))),
                         {"task": None, "read_at": None})
        self.assertIsNone(self.lines(other)[0]["read_at"])

    def test_another_agent_s_call_for_a_task_that_it_does_not_run_is_refused_and_writes_nothing(self):
        """Bug: an agent's helper writes a line into a task of another agent's, through its own name or the other's."""
        tid = self.task(owner="solo")
        before = self.events()
        code, answer = self.post(tid, agent="w", source=W)
        self.assertEqual(code, 403, answer)
        code, answer = self.post(tid, agent="solo", source=W)          # not solo's machine
        self.assertEqual(code, 403, answer)
        self.assertEqual(self.events(), before)
        self.assertEqual(self.lines(tid), [])

    def test_a_closed_task_a_repository_not_held_and_a_bad_body_are_refused(self):
        """Bug: a line for an ended task, an answer task, a Shell-off session or a reviewer, for a repository that
        the agent does not hold or that the person list leaves out, or for a branch or a sha that section 3.1
        refuses."""
        done, tid = self.task(state="completed"), self.task()
        before = self.events()
        self.assertEqual(self.post(done)[0], 409)
        for name, value in (("shell_off", lambda agent: True), ("is_reviewer", lambda name: True),
                            ("answer_question_of", lambda task: 1), ("os_user_held", lambda agent: True)):
            with patch.object(hub, name, value):
                self.assertEqual(self.post(tid)[0], 409, name)
        self.assertEqual(self.post(tid, repo="other/repo")[0], 403)
        with patch.object(hub, "task_scope", lambda t: {"person": 1, "grants": {}}):
            self.assertEqual(self.post(tid)[0], 403)
        for bad in ({"branch": "a b"}, {"branch": "HEAD"}, {"branch": "x@{1}"}, {"upstream_sha": SHA[:7]},
                    {"upstream_sha": SHA.upper()}, {"repo": "nope"}, {"task": "7"}):
            self.assertEqual(self.post(tid, **bad)[0], 400, bad)
        self.assertEqual(self.events(), before)


class RepoOutputs(test_outputs.Outputs):
    """Section 3.5.2: the branches that the helper sends with a task's files, which the delivery keeps."""

    def setUp(self):
        super().setUp()
        hub.TEAM["agents"]["vps"]["repos"] = {"Acme/Web": "write", "acme/api": "read"}
        for held in (hub.OUTPUTS, hub.OUTPUTS_NEWEST):
            keep = patch.dict(held, clear=True)
            keep.start()
            self.addCleanup(keep.stop)
        self.out = f"outputs/{self.ref}/"
        fleet_write = test_outputs.write
        fleet_write(self.checkout, {self.out + "report.md": "# Report\n"})

    def sender(self, repos=None, before=None):
        """The agent's helper: it sends the folder, and `repos` when it is not None."""
        seen = (hub.q1("SELECT MAX(id) AS n FROM events") or {"n": 0})["n"] or 0

        def run():
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                row = hub.q1("SELECT extra FROM events WHERE agent='vps' AND kind='outputs' AND id>? ORDER BY id DESC "
                             "LIMIT 1", (seen,))
                if row:
                    extra = json.loads(row["extra"])
                    if before:
                        before()
                    files, skipped = fleet.collect_outputs(str(self.checkout), extra["task"])
                    body = {"outputs": extra["outputs"], "task": extra["task"], "files": files, "skipped": skipped}
                    if repos is not None:
                        body["repos"] = repos
                    self.answers.append(self.request("/helper/outputs/vps", body, source=test_outputs.VPS))
                    return
                time.sleep(0.05)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 15)
        return thread

    def out_rows(self):
        return {r["repo"]: (r["branch"], r["sha"], r["pushed"]) for r in hub.q(
            "SELECT repo, branch, sha, pushed FROM task_repo_refs WHERE task=? AND direction='out'", (self.task,))}

    def test_a_delivery_keeps_the_good_entries_and_drops_the_rest_without_a_400(self):
        """Bug: no `out` rows; or one bad entry (a branch with a space, a repository that the agent does not hold, a
        short sha, a pushed that is no bool, a second entry of one repository) refuses the whole send, and its
        files with it."""
        thread = self.sender([{"repo": "Acme/Web", "branch": "feature/x", "sha": SHA, "pushed": True},
                     {"repo": "acme/api", "branch": "a b", "sha": SHA, "pushed": False},
                     {"repo": "other/repo", "branch": "main", "sha": SHA, "pushed": True},
                     {"repo": "acme/api", "branch": "main", "sha": SHA[:7], "pushed": True},
                     {"repo": "acme/api", "branch": "main", "sha": SHA, "pushed": "yes"},
                     {"repo": "acme/web", "branch": "again", "sha": SHA2, "pushed": False},
                     "acme/api"]).join   # noqa
        text, error = self.deliver()
        self.assertFalse(error, text)
        thread()
        self.assertEqual(self.answers, [(200, {"taken": True})])
        self.assertEqual(self.stored(), {self.out + "report.md": b"# Report\n"})
        self.assertEqual(self.out_rows(), {"acme/web": ("feature/x", SHA, 1)})
        self.assertIn("6 entries of the repositories of", hub.q1(
            "SELECT what FROM log WHERE agent='vps' AND what LIKE '%entr% of the repositories%' ORDER BY id DESC "
            "LIMIT 1")["what"])

    def test_an_old_helper_s_delivery_is_kept_as_before_and_writes_no_row(self):
        """Old helper, new hub: a send with no "repos" delivers as before, with no `out` row and no error."""
        thread = self.sender()
        text, error = self.deliver()
        self.assertFalse(error, text)
        thread.join(15)
        self.assertEqual(self.answers, [(200, {"taken": True})])
        self.assertEqual(self.stored(), {self.out + "report.md": b"# Report\n"})
        self.assertEqual(hub.q1("SELECT state FROM tasks WHERE id=?", (self.task,))["state"], "completed")
        self.assertEqual(self.out_rows(), {})

    def test_an_empty_list_deletes_nothing_and_a_later_delivery_replaces_its_repository_s_row(self):
        """Bug: an empty "repos" deletes the rows that a delivery kept; or a later one adds a second row."""
        with hub.LOCK, hub.transaction():
            hub.task_out_rows(self.task, [{"repo": "acme/api", "branch": "old", "sha": SHA2, "pushed": False}])
        self.sender([])
        self.assertFalse(self.deliver()[1])
        self.assertEqual(self.out_rows(), {"acme/api": ("old", SHA2, 0)})
        with hub.LOCK, hub.transaction():
            hub.task_out_rows(self.task, [{"repo": "acme/api", "branch": "new", "sha": SHA, "pushed": True}])
        self.assertEqual(self.out_rows(), {"acme/api": ("new", SHA, 1)})

    def test_an_early_send_writes_no_row(self):
        """Bug: a send before delivery (report_progress outputs) keeps branches of commits that may still change."""
        self.features(["mcp_program", "task_outputs", "outputs_early"])
        self.sender([{"repo": "acme/web", "branch": "feature/x", "sha": SHA, "pushed": True}])
        t = hub.q1("SELECT * FROM tasks WHERE id=?", (self.task,))
        said, repos = hub.deliver_outputs("vps", dict(t), early=True)
        self.assertIn(self.out, said)
        self.assertEqual((repos, self.out_rows()), ([], {}))

    def test_files_that_come_after_the_delivery_stopped_waiting_keep_their_branches(self):
        """Bug: late_outputs keeps the files of a delivered task but drops its branches."""
        gate = threading.Event()
        thread = self.sender([{"repo": "acme/web", "branch": "feature/x", "sha": SHA, "pushed": False}],
                             before=lambda: gate.wait(10))
        with patch.object(hub, "OUTPUTS_WAIT", 0.2):
            text, error = self.deliver()
        self.assertFalse(error, text)
        self.assertIn("on their way", text)
        self.assertEqual(self.out_rows(), {})
        gate.set()
        thread.join(15)
        self.assertEqual(self.answers, [(200, {"taken": True})])
        self.assertEqual(self.out_rows(), {"acme/web": ("feature/x", SHA, 0)})


class NewHelperOldHub(test_outputs.Outputs):
    """A helper of this piece with the hub of before it (and of now): it passes on both trees. NEW_HUB says which."""

    def test_a_new_helper_s_repos_and_upstream_note_change_nothing_on_the_hub_of_before(self):
        """The hub of before ignores "repos" in POST /helper/outputs and keeps the files; it answers
        /helper/repo-upstream with the 404 of every unknown helper route. This hub answers both, and the files are
        kept the same."""
        hub.TEAM["agents"]["vps"]["repos"] = {"acme/web": "write"}
        out = f"outputs/{self.ref}/"
        test_outputs.write(self.checkout, {out + "report.md": "# Report\n"})

        def run():
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                row = hub.q1("SELECT extra FROM events WHERE agent='vps' AND kind='outputs' ORDER BY id DESC LIMIT 1")
                if row:
                    extra = json.loads(row["extra"])
                    files, skipped = fleet.collect_outputs(str(self.checkout), extra["task"])
                    self.answers.append(self.request("/helper/outputs/vps", {
                        "outputs": extra["outputs"], "task": extra["task"], "files": files, "skipped": skipped,
                        "repos": [{"repo": "acme/web", "branch": "main", "sha": SHA, "pushed": True}]},
                        source=test_outputs.VPS))
                    return
                time.sleep(0.05)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 15)
        text, error = self.deliver()
        self.assertFalse(error, text)
        thread.join(15)
        self.assertEqual(self.answers, [(200, {"taken": True})])
        self.assertEqual(self.stored(), {out + "report.md": b"# Report\n"})
        self.assertEqual(hub.q1("SELECT state FROM tasks WHERE id=?", (self.task,))["state"], "completed")
        live = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt) "
                       "VALUES('Next','x','done','none','vps','manager','working',?,1)", (hub.now(),))
        note = {"task": hub.tref(live), "repo": "acme/web", "branch": "main", "upstream_sha": SHA}
        unknown = self.request("/helper/no-such-route/vps", note, source=test_outputs.VPS)
        self.assertEqual(unknown, (404, {"error": "not found"}))
        got = self.request("/helper/repo-upstream/vps", note, source=test_outputs.VPS)
        self.assertEqual(got, (200, {"ok": True}) if NEW_HUB else unknown)


if __name__ == "__main__":
    unittest.main()
