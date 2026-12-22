"""Local Work Bridge, Wave 1, its first hub piece (DESIGN.md v3.1, sections 2.1 and 3.1): the task_repo_refs table and
the repo_ref columns, the strict check of a handed-off branch (repo_ref_validate), and the `in` refs that admit_task
writes for start_task and create_task: the exact message's ref wins over the parent's for its own repository only
(N5), and nothing comes from a walk of the ask, the task that it follows or the goal. In-process, against the hub of
test_ui_api."""
import json
import unittest
import unittest.mock

import hub
from test_ui_api import OwnerAPI

OWNER = "127.0.0.1"
CHAT = ("test-generation", "owner-chat", "1")
SHA = "0123456789abcdef0123456789abcdef01234567"
TEAM = {"addresses": {"owner": OWNER, "hub": "127.0.0.2"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "lead": {"role": "lead", "runtime": "claude", "machine": "m-lead", "can": ["shell"],
                            "repos": {"acme/web": "write", "acme/api": "write", "acme/ops": "read"}},
                   "w": {"role": "worker", "runtime": "claude", "machine": "m-w", "can": ["shell"],
                         "reports_to": "lead", "repos": {"Acme/Web": "write", "acme/api": "read"}},
                   "solo": {"role": "worker", "runtime": "claude", "machine": "m-solo", "can": ["shell"],
                            "repos": {"acme/web": "write"}}}}


class RepoRefs(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(TEAM))

    # ---- helpers
    def context(self, tid):
        attempt = hub.q1("SELECT attempt FROM tasks WHERE id=?", (tid,))["attempt"]
        return ("test-generation", hub.tref(tid), str(attempt))

    def ok(self, agent, name, args, task=None, context=None):
        text, error = hub.call_tool(agent, name, args, context or (self.context(task) if task else None))
        self.assertFalse(error, text)
        return text

    def says(self, recipient="manager", text="Fix the checkout page.", ref=None, **more):
        """One message of the owner's to this agent, which it has read, with the handed-off branch `ref` as the owner
        API will keep it in ui_requests.repo_ref (that route is a later piece, so the test writes the column)."""
        body = self.command(recipient=recipient, text=text, **more)
        code, receipt = self.request("/ui/messages", body)
        self.assertEqual(code, 200, receipt)
        if ref is not None:
            hub.q("UPDATE ui_requests SET repo_ref=? WHERE request_id=?", (json.dumps(ref), body["request_id"]))
        self.ok(recipient, "read_messages", {}, context=None if recipient == "manager" else CHAT)
        return hub.q1("SELECT * FROM ui_requests WHERE request_id=?", (body["request_id"],))

    def create(self, agent="manager", owner="solo", task=None, **more):
        said = self.ok(agent, "create_task", dict({"owner": owner, "title": f"Work for {owner}", "done_when": "Done.",
                                                   "why": "It suits it."}, **more), task)
        return hub.q1("SELECT * FROM tasks ORDER BY id DESC LIMIT 1"), said

    def refs(self, tid, direction="in"):
        return {r["repo"]: (r["branch"], r["sha"]) for r in hub.q(
            "SELECT repo, branch, sha FROM task_repo_refs WHERE task=? AND direction=?", (tid, direction))}

    def handed(self, tid, repo, branch, sha=None):
        hub.q("INSERT INTO task_repo_refs(task,repo,direction,branch,sha,pushed,updated_at) VALUES(?,?,'in',?,?,0,?)",
              (tid, repo, branch, sha, hub.now()))

    # ---- the schema
    def test_the_table_and_the_two_columns_are_there(self):
        """Bug: no table task_repo_refs, or its key lets one task hold two `in` refs of one repository."""
        cols = {r["name"]: r for r in hub.q("PRAGMA table_info(task_repo_refs)")}
        self.assertEqual(list(cols), ["task", "repo", "direction", "branch", "sha", "pushed", "updated_at"])
        self.assertEqual([n for n, r in cols.items() if r["pk"]], ["task", "repo", "direction"])
        self.assertEqual(cols["pushed"]["dflt_value"], "0")
        self.assertEqual({n for n, r in cols.items() if r["notnull"]},
                         {"task", "repo", "direction", "branch", "pushed", "updated_at"})
        self.assertIn("idx_task_repo_refs_repo", {r["name"] for r in hub.q("PRAGMA index_list(task_repo_refs)")})
        for table in ("ui_requests", "conversation_messages"):
            self.assertIn("repo_ref", {r["name"] for r in hub.q(f"PRAGMA table_info({table})")}, table)
        self.assertNotIn("repo_ref", {r["name"] for r in hub.q("PRAGMA table_info(steers)")})
        self.assertNotIn("repo_ref", {r["name"] for r in hub.q("PRAGMA table_info(tasks)")})     # /ui/state as it was

    # ---- the check (section 3.1)
    def test_a_good_ref_passes_and_comes_back_normalized(self):
        check = hub.repo_ref_validate
        self.assertEqual(check({"repo": "Acme/Web", "branch": "feature/new-cart_2.1"}, "solo"),
                         {"repo": "acme/web", "branch": "feature/new-cart_2.1", "sha": None})
        self.assertEqual(check({"repo": "acme/web", "branch": "x" * 128, "sha": SHA}, "solo")["sha"], SHA)
        # an agent's grant names the repository in any case, as team.json has it
        self.assertEqual(check({"repo": "acme/web", "branch": "main"}, "w")["repo"], "acme/web")

    def test_each_branch_that_git_or_section_3_1_refuses_is_refused(self):
        """Bug: a branch that breaks .git/config or that git reads as another ref gets through."""
        for branch in ("HEAD", "a@b", "a@{1}", "@", "-x", ".x", "/x", "x.", "x/", "x.lock", "a..b", "a//b",
                       "a/.b", "a.lock/b", "a b", "a#b", 'a"b', "a;b", "a\tb", "a\nb", "a~1", "a^", "a:b", "a?b",
                       "a*b", "a[b", "a\\b", "x" * 129, "", None, 7, ["main"], "ünï"):
            with self.assertRaises(hub.ToolError, msg=repr(branch)):
                hub.repo_ref_validate({"repo": "acme/web", "branch": branch}, "solo")

    def test_a_bad_repo_or_sha_is_refused(self):
        for repo in ("acme", "acme/web/x", "acme web/x", "acme/", "/web", "acme/we b", None, 3, "acme:web/x"):
            with self.assertRaises(hub.ToolError, msg=repr(repo)):
                hub.repo_ref_validate({"repo": repo, "branch": "main"}, "solo")
        for sha in ("0123456", SHA.upper(), SHA + "0", SHA[:-1], "g" * 40, "", 5):
            with self.assertRaises(hub.ToolError, msg=repr(sha)):
                hub.repo_ref_validate({"repo": "acme/web", "branch": "main", "sha": sha}, "solo")
        for value in (None, "acme/web@main", ["acme/web", "main"]):
            with self.assertRaises(hub.ToolError, msg=repr(value)):
                hub.repo_ref_validate(value, "solo")

    def test_a_worker_takes_only_its_own_repositories_and_the_manager_any_active_agent_s(self):
        """Bug: an agent gets a handoff of a repository that it does not hold, or the manager is refused one that an
        agent of its team holds."""
        with self.assertRaises(hub.ToolError):
            hub.repo_ref_validate({"repo": "acme/api", "branch": "main"}, "solo")
        self.assertEqual(hub.repo_ref_validate({"repo": "acme/ops", "branch": "main"}, "manager")["repo"], "acme/ops")
        with self.assertRaises(hub.ToolError):
            hub.repo_ref_validate({"repo": "acme/nobody", "branch": "main"}, "manager")

    # ---- what admit_task writes (section 3.1, item 4)
    def test_create_task_carries_the_ref_of_the_message_that_ask_names(self):
        message = self.says(ref={"repo": "acme/web", "branch": "fix/cart", "sha": SHA})
        task, said = self.create(ask=f"M-{message['event_id']}", asked="Fix the checkout page")
        self.assertEqual(self.refs(task["id"]), {"acme/web": ("fix/cart", SHA)})
        self.assertEqual(self.refs(task["id"], "out"), {})
        self.assertNotIn("handoff", said)
        # its request UUID names the same message; a task with no ask has none
        self.assertEqual(self.refs(self.create(ask=message["request_id"])[0]["id"]), {"acme/web": ("fix/cart", SHA)})
        self.assertEqual(self.refs(self.create()[0]["id"]), {})

    def test_a_ref_for_a_repository_that_the_task_s_agent_lacks_is_left_out_and_said(self):
        message = self.says(ref={"repo": "acme/api", "branch": "fix/cart"})
        task, said = self.create(owner="solo", ask=f"M-{message['event_id']}", asked="Fix the checkout page")
        self.assertEqual(self.refs(task["id"]), {})
        self.assertIn("solo does not hold", said)
        # a kept value that no longer passes the check is no handoff either, and refuses nothing
        bad = self.says(text="And the logos.", ref={"repo": "acme/web", "branch": "a..b"})
        self.assertEqual(self.refs(self.create(ask=f"M-{bad['event_id']}", asked="The logos")[0]["id"]), {})

    def test_the_named_message_wins_over_the_parent_for_its_own_repository_only(self):
        """N5. Bug: the message's ref for one repository drops the parent's ref for another, or the parent's wins."""
        lead_task, _ = self.create(owner="lead")
        self.handed(lead_task["id"], "acme/web", "feature-1")
        self.handed(lead_task["id"], "acme/api", "main", SHA)
        self.handed(lead_task["id"], "acme/ops", "ops-1")           # w does not hold acme/ops
        message = self.says("lead", ref={"repo": "acme/web", "branch": "feature-2"})
        sub, _ = self.create("lead", "w", task=lead_task["id"], ask=f"M-{message['event_id']}", asked="Fix the cart")
        self.assertEqual(sub["parent"], lead_task["id"])
        self.assertEqual(self.refs(sub["id"]), {"acme/web": ("feature-2", None), "acme/api": ("main", SHA)})
        # with no ask, the subtask takes the parent's refs of the repositories that its agent holds
        plain, _ = self.create("lead", "w", task=lead_task["id"])
        self.assertEqual(self.refs(plain["id"]), {"acme/web": ("feature-1", None), "acme/api": ("main", SHA)})

    def test_no_ref_comes_from_a_walk_of_the_ask_the_task_followed_or_a_correction(self):
        """R3-S9. Bug: a later task of the same work is pinned to an old branch through task_ask or ask_message."""
        message = self.says(ref={"repo": "acme/web", "branch": "fix/cart"})
        first, _ = self.create(ask=f"M-{message['event_id']}", asked="Fix the checkout page")
        follow, _ = self.create(follows=hub.tref(first["id"]))
        self.assertEqual(follow["ask"], message["request_id"])          # the ask comes by itself, the ref does not
        self.assertEqual(self.refs(follow["id"]), {})
        joined, _ = self.create(job=hub.tref(first["id"]))
        self.assertEqual(self.refs(joined["id"]), {})
        # a correction is filed under the first message, but only its own ref counts
        correction = self.says(text="The cart of the shop in Madrid.", replaces_request_id=message["request_id"])
        fixed, _ = self.create(ask=f"M-{correction['event_id']}")
        self.assertEqual((fixed["ask"], self.refs(fixed["id"])), (message["request_id"], {}))

    def test_start_task_carries_the_ref_of_its_own_message(self):
        message = self.says("solo", text="Please fix the checkout page.", ref={"repo": "acme/web", "branch": "fix/a"})
        self.ok("solo", "start_task", {"title": "Fix the checkout page", "done_when": "Done.",
                                       "in_reply_to": message["request_id"]}, context=CHAT)
        task = hub.q1("SELECT * FROM tasks ORDER BY id DESC LIMIT 1")
        self.assertEqual(self.refs(task["id"]), {"acme/web": ("fix/a", None)})
        other = self.says("solo", text="Please check the api.", ref={"repo": "acme/api", "branch": "main"})
        self.ok("solo", "start_task", {"title": "Check the api", "done_when": "Done.",
                                       "in_reply_to": other["request_id"]}, context=CHAT)
        self.assertEqual(self.refs(hub.q1("SELECT id FROM tasks ORDER BY id DESC LIMIT 1")["id"]), {})

    def test_the_note_names_the_repository_or_says_that_the_ref_cannot_be_read(self):
        """Item 7. Bug: a kept value that is no ref at all is told as a repository that the agent does not hold."""
        unheld = self.says(ref={"repo": "acme/api", "branch": "fix/cart"})
        _, said = self.create(owner="solo", ask=f"M-{unheld['event_id']}", asked="Fix the checkout page")
        self.assertIn(" Note: the owner's message hands over a branch of acme/api, which solo does not hold, so this "
                      "task carries no handoff.", said)
        bad = self.says(text="And the logos.", ref={"repo": "a/b", "branch": "x..y"})
        _, said = self.create(owner="solo", ask=f"M-{bad['event_id']}", asked="The logos")
        self.assertIn(" Note: the owner's message carries a branch handoff that the hub cannot read (repo_ref's "
                      "branch is a branch name", said)
        self.assertIn("), so this task carries no handoff.", said)
        self.assertNotIn("does not hold", said)
        self.assertEqual(hub.repo_ref_problem(json.dumps({"repo": "acme/web", "branch": "main"}), "solo"), None)
        self.assertEqual(hub.repo_ref_problem("{not json", "solo"), "repo_ref is not JSON")

    # ---- repo_ref on the owner's message and steer (item 3)
    def test_a_message_keeps_a_checked_ref_and_refuses_a_bad_one_with_nothing_written(self):
        body = self.command(recipient="solo", text="Fix the cart.",
                            repo_ref={"repo": "Acme/Web", "branch": "fix/cart", "sha": SHA})
        code, receipt = self.request("/ui/messages", body)
        self.assertEqual(code, 200, receipt)
        kept = hub.q1("SELECT repo_ref FROM ui_requests WHERE request_id=?", (body["request_id"],))["repo_ref"]
        # and what the check of its commit found: this hub has no GitHub App (test_repo_handoff has each state)
        self.assertEqual({k: v for k, v in json.loads(kept).items() if k != "check"},
                         {"repo": "acme/web", "branch": "fix/cart", "sha": SHA})
        # a replay with another ref gets the stored answer and writes no second ref, as a replay with another
        # `about` does
        again = dict(body, repo_ref={"repo": "acme/web", "branch": "other"})
        code, replay = self.request("/ui/messages", again)
        self.assertEqual((code, replay.get("replayed")), (200, True), replay)
        self.assertEqual(hub.q1("SELECT repo_ref FROM ui_requests WHERE request_id=?",
                                (body["request_id"],))["repo_ref"], kept)
        for recipient, value, reason in (
                ("solo", {"repo": "acme", "branch": "main"}, "repo_ref's repo is a GitHub repository as owner/name."),
                ("solo", {"repo": "acme/web", "branch": "a..b"}, "repo_ref's branch is a branch name"),
                ("solo", {"repo": "acme/web", "branch": "main", "sha": "abc"}, "repo_ref's sha is a whole commit id"),
                ("solo", {"repo": "acme/api", "branch": "main"}, "solo does not hold acme/api."),
                ("manager", {"repo": "acme/none", "branch": "main"}, "No active agent of the team holds acme/none."),
                ("solo", "acme/web@main", "repo_ref is {repo, branch, sha}")):
            before = hub.q1("SELECT COUNT(*) AS n FROM ui_requests")["n"]
            code, answer = self.request("/ui/messages", self.command(recipient=recipient, repo_ref=value))
            self.assertEqual(code, 400, answer)
            self.assertTrue(answer["error"].startswith("repo_ref: " + reason), answer)
            self.assertEqual(hub.q1("SELECT COUNT(*) AS n FROM ui_requests")["n"], before)
        # the manager takes a repository of any active agent of the team; null is no ref
        code, receipt = self.request("/ui/messages", self.command(repo_ref={"repo": "acme/ops", "branch": "main"}))
        self.assertEqual(code, 200, receipt)
        body = self.command(recipient="solo", repo_ref=None)
        self.assertEqual(self.request("/ui/messages", body)[0], 200)
        self.assertIsNone(hub.q1("SELECT repo_ref FROM ui_requests WHERE request_id=?",
                                 (body["request_id"],))["repo_ref"])

    def test_a_steer_keeps_its_checked_ref_in_its_event_alone(self):
        task, _ = self.create(owner="solo")
        hub.q("UPDATE tasks SET state='working', attempt=1 WHERE id=?", (task["id"],))
        body = self.command(text="Use the branch fix/a.", repo_ref={"repo": "acme/web", "branch": "fix/a"})
        code, answer = self.request(f"/ui/tasks/{task['id']}/steer", body)
        self.assertEqual(code, 200, answer)
        event = hub.q1("SELECT e.extra FROM steers s JOIN events e ON e.id=s.event_id WHERE s.request_id=?",
                       (body["request_id"],))
        self.assertEqual(json.loads(event["extra"])["repo_ref"], {"repo": "acme/web", "branch": "fix/a", "sha": None})
        self.assertEqual(self.refs(task["id"]), {})             # never a task_repo_refs row
        steers = hub.q1("SELECT COUNT(*) AS n FROM steers")["n"]
        code, answer = self.request(f"/ui/tasks/{task['id']}/steer",
                                    self.command(text="And api.", repo_ref={"repo": "acme/api", "branch": "main"}))
        self.assertEqual((code, answer.get("error")), (400, "repo_ref: solo does not hold acme/api."), answer)
        self.assertEqual(hub.q1("SELECT COUNT(*) AS n FROM steers")["n"], steers)

    def test_a_steer_of_a_task_that_a_narrowed_person_drives_takes_only_that_person_s_repositories(self):
        """Proposal 8.5. Bug: the owner's steer hands a task that a person's words drive a branch of a repository
        that the person's list leaves out."""
        task, _ = self.create(owner="solo")
        hub.q("UPDATE tasks SET state='working', attempt=1 WHERE id=?", (task["id"],))
        with unittest.mock.patch.object(hub, "task_scope", lambda t: {"person": 1, "grants": {}}):
            code, answer = self.request(f"/ui/tasks/{task['id']}/steer",
                                        self.command(text="Use fix/a.", repo_ref={"repo": "acme/web",
                                                                                   "branch": "fix/a"}))
        self.assertEqual(code, 400, answer)
        self.assertEqual(answer["error"], "repo_ref: the person whose words drive this task does not reach acme/web.")

    def test_create_task_gets_no_new_field(self):
        """Section 3.1, item 4.2: create_task's schema has no repo_ref field; the ref comes from the message."""
        for _role, name, _fn, _desc, schema in hub.TOOLS:
            if name in ("create_task", "start_task"):
                self.assertNotIn("repo_ref", schema.get("properties", {}), name)


# unittest runs only this file's cases, not the ones it inherits from the owner API's.
def load_tests(_loader, _tests, _pattern):
    return unittest.TestSuite(RepoRefs(name) for name in RepoRefs.__dict__ if name.startswith("test_"))


if __name__ == "__main__":
    unittest.main()
