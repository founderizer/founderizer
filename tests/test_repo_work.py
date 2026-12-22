"""Local Work Bridge, Wave 1, the owner API's read of a repository's work (DESIGN.md v3.1, sections 2.2 and 3.5.3):
GET /ui/repo-work (its shape, its three lists with their caps, the 30-day window of delivered commits, its refusals,
the empty answer of a repository that nobody holds, and no commit subject, author or file name), and the repo_refs of
each task in GET /ui/state, its cursor deltas and GET /ui/tasks/older (none on the phone's GET /ui/mobile). In-process,
against the hub of test_ui_api."""
import json
import unittest

import hub
import test_older_tasks
from test_ui_api import OwnerAPI

SHA = "0123456789abcdef0123456789abcdef01234567"
SHA2 = "89abcdef0123456789abcdef0123456789abcdef"
DB = "test-generation"
REPO = "acme/web"
DAY = 86400
TEAM = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "w": {"role": "worker", "runtime": "claude", "machine": "m-w", "can": ["shell"],
                         "repos": {"Acme/Web": "write", "acme/api": "read"}},
                   "solo": {"role": "worker", "runtime": "claude", "machine": "m-solo", "can": ["shell"],
                            "repos": {"acme/web": "read"}},
                   "other": {"role": "worker", "runtime": "claude", "machine": "m-o", "can": ["shell"],
                             "repos": {"acme/api": "write"}},
                   "new": {"role": "worker", "runtime": "claude", "machine": "m-n", "can": ["shell"],
                           "active": False, "repos": {"acme/web": "write"}}}}
OPEN_KEYS = {"task", "owner", "title", "state", "in", "out"}
DELIVERED_KEYS = {"task", "owner", "title", "state", "branch", "sha", "pushed", "updated_at"}
OTHER_LABEL = "Other open tasks of agents holding this repo (may be unrelated)"


def task(owner="w", state="working", title="Fix the cart", details="The commit subject: secret words", at=None):
    t0 = hub.now() if at is None else at
    return hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,last_activity,"
                   "attempt) VALUES(?,?,?,?,?,?,?,?,?,1)",
                   (title, details, "done", "none", owner, "manager", state, t0, t0))


def ref(tid, direction="in", repo=REPO, branch="feature/x", sha=SHA, pushed=False, at=None):
    hub.q("INSERT INTO task_repo_refs(task,repo,direction,branch,sha,pushed,updated_at) VALUES(?,?,?,?,?,?,?)",
          (tid, repo, direction, branch, sha, 1 if pushed else 0, hub.now() if at is None else at))


class RepoWork(OwnerAPI):
    def setUp(self):
        super().setUp()
        hub.TEAM = json.loads(json.dumps(TEAM))

    def work(self, repo=REPO, db=DB, status=200):
        code, answer = self.request(f"/ui/repo-work?repo={repo}&db={db}")
        self.assertEqual(code, status, answer)
        return answer

    def test_the_answer_has_its_lists_and_their_fields(self):
        """Bug: a list is missing, a task is in the wrong list, or an entry has a field that the route does not
        promise."""
        handed, delivered, ended, quiet = task(title="Handed"), task(title="Delivered"), task(state="completed"), task()
        elsewhere = task(owner="other")
        ref(handed, "in", branch="miguel/fix", sha=None)
        ref(delivered, "out", branch="main", sha=SHA2, pushed=True)
        ref(ended, "out", branch="main", sha=SHA)
        ref(elsewhere, "in", repo="acme/api")
        answer = self.work()
        self.assertEqual(set(answer), {"db", "repo", "agents", "open", "delivered", "other_open", "other_open_label",
                                       "note"})
        self.assertEqual((answer["db"], answer["repo"]), (DB, REPO))
        self.assertEqual(answer["agents"], ["solo", "w"])           # active agents that hold it, sorted
        self.assertEqual(answer["other_open_label"], OTHER_LABEL)
        self.assertIn("running default-branch tasks with no handoff appear after delivery", answer["note"])
        by_task = {e["task"]: e for e in answer["open"]}
        self.assertEqual(set(by_task), {handed, delivered})
        for e in answer["open"]:
            self.assertEqual(set(e), OPEN_KEYS)
        self.assertEqual(by_task[handed]["in"], {"branch": "miguel/fix", "sha": None,
                                                 "updated_at": by_task[handed]["in"]["updated_at"]})
        self.assertIsNone(by_task[handed]["out"])
        self.assertEqual({k: v for k, v in by_task[delivered]["out"].items() if k != "updated_at"},
                         {"branch": "main", "sha": SHA2, "pushed": True})
        self.assertEqual((by_task[handed]["owner"], by_task[handed]["title"], by_task[handed]["state"]),
                         ("w", "Handed", "working"))
        self.assertEqual([e["task"] for e in answer["delivered"]], [ended])
        self.assertEqual(set(answer["delivered"][0]), DELIVERED_KEYS)
        self.assertEqual((answer["delivered"][0]["sha"], answer["delivered"][0]["pushed"]), (SHA, False))
        # the open task of an agent that holds the repo, with no row for it, is in other_open, and no other is
        self.assertEqual([e["task"] for e in answer["other_open"]], [quiet])
        self.assertEqual(set(answer["other_open"][0]), OPEN_KEYS - {"in", "out"})

    def test_no_commit_subject_author_or_file_name_and_no_task_words(self):
        """Section 3.3: the hub keeps none of them, and the answer gives no words of a task but its title."""
        tid = task(details="The commit subject: secret words")
        ref(tid, "out", pushed=True)
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (tid,))
        text = json.dumps(self.work())
        for word in ("secret words", "subject", "author", "files", "details"):
            self.assertNotIn(word, text)

    def test_each_list_is_newest_first_and_at_most_50(self):
        t0 = hub.now()
        handed = [task(at=t0 - 1000 + i) for i in range(53)]
        for i, tid in enumerate(handed):
            ref(tid, "in", at=t0 - 1000 + i)
        done = [task(state="completed") for _ in range(52)]
        for i, tid in enumerate(done):
            ref(tid, "out", at=t0 - 500 + i)
        quiet = [task(owner="solo", at=t0 - 2000 + i) for i in range(51)]
        answer = self.work()
        self.assertEqual([e["task"] for e in answer["open"]], handed[::-1][:50])
        self.assertEqual([e["task"] for e in answer["delivered"]], done[::-1][:50])
        self.assertEqual([e["task"] for e in answer["other_open"]], quiet[::-1][:50])

    def test_delivered_holds_only_the_last_30_days(self):
        t0 = hub.now()
        old, new = task(state="completed"), task(state="failed")
        ref(old, "out", at=t0 - 31 * DAY)
        ref(new, "out", at=t0 - 29 * DAY)
        self.assertEqual([e["task"] for e in self.work()["delivered"]], [new])

    def test_an_open_task_s_out_row_and_an_ended_task_s_in_row_go_where_they_belong(self):
        """An open task with only a delivered commit is open; an ended task's handed branch is no delivery."""
        running, ended = task(), task(state="canceled")
        ref(running, "out")
        ref(ended, "in")
        answer = self.work()
        self.assertEqual([e["task"] for e in answer["open"]], [running])
        self.assertEqual((answer["delivered"], answer["other_open"]), ([], []))

    def test_the_repository_is_read_in_any_case_and_a_bad_one_is_refused(self):
        tid = task()
        ref(tid, "in")
        self.assertEqual([e["task"] for e in self.work("Acme/WEB")["open"]], [tid])
        self.assertEqual(self.work("Acme/WEB")["repo"], REPO)
        for bad in ("acme", "acme/web/x", "", "acme%20web/x", "/web"):
            self.assertEqual(self.work(bad, status=400)["error"], "Enter the GitHub project in the format owner/project.", bad)
        code, answer = self.request(f"/ui/repo-work?db={DB}")
        self.assertEqual((code, answer["error"]), (400, "Enter the GitHub project in the format owner/project."))

    def test_another_generation_is_refused(self):
        code, _ = self.request(f"/ui/repo-work?repo={REPO}&db=other-generation")
        self.assertEqual(code, 409)
        code, _ = self.request(f"/ui/repo-work?repo={REPO}")
        self.assertEqual(code, 409)

    def test_a_repository_that_nobody_holds_is_empty_lists_and_no_error(self):
        """The route does not tell which repositories exist: a repository of no active agent is empty lists, also
        when an old row names it (an agent in setup holds acme/new, a removed one held acme/gone)."""
        hub.TEAM["agents"]["new"]["repos"] = {"acme/new": "write"}
        tid = task(owner="gone")
        ref(tid, "in", repo="acme/gone")
        for repo in ("acme/gone", "acme/new", "nobody/nothing"):
            answer = self.work(repo)
            self.assertEqual((answer["agents"], answer["open"], answer["delivered"], answer["other_open"]),
                             ([], [], [], []), repo)

    # ---- repo_refs on tasks (item 2)
    def test_the_state_gives_a_task_its_refs_and_a_task_with_none_no_key(self):
        tid, plain = task(), task()
        ref(tid, "out", repo="acme/web", branch="main", sha=SHA2, pushed=True)
        ref(tid, "in", repo="acme/web", branch="feature/x", sha=None)
        ref(tid, "in", repo="acme/api", branch="fix-1", sha=SHA)
        code, state = self.request("/ui/state")
        self.assertEqual(code, 200, state)
        tasks = {t["id"]: t for t in state["tasks"]}
        self.assertEqual(tasks[tid]["repo_refs"], [
            {"repo": "acme/api", "direction": "in", "branch": "fix-1", "sha": SHA, "pushed": False},
            {"repo": "acme/web", "direction": "in", "branch": "feature/x", "sha": None, "pushed": False},
            {"repo": "acme/web", "direction": "out", "branch": "main", "sha": SHA2, "pushed": True}])
        self.assertNotIn("repo_refs", tasks[plain])

    def test_a_cursor_delta_gives_the_same_refs_as_the_snapshot(self):
        tid = task()
        code, before = self.request("/ui/state")
        self.assertEqual(code, 200, before)
        ref(tid, "out", pushed=True)
        code, delta = self.request(f"/ui/state?since={before['seq']}&db={DB}")
        self.assertEqual(code, 200, delta)
        self.assertFalse(delta["reset"])
        changed = {item["key"]: item["value"] for item in delta["changes"] if item["kind"] == "tasks"}
        full = {t["id"]: t for t in self.request("/ui/state")[1]["tasks"]}
        self.assertEqual(changed[str(tid)], full[tid])
        self.assertEqual(changed[str(tid)]["repo_refs"][0]["direction"], "out")

    def test_the_phone_reads_no_refs(self):
        ref(task(), "in")
        code, mobile = self.request("/ui/mobile")
        self.assertEqual(code, 200, mobile)
        self.assertNotIn("repo_refs", json.dumps(mobile))


class OlderRefs(test_older_tasks.OlderCase):
    def test_a_block_of_older_tasks_gives_their_refs_and_its_mark_moves_with_one(self):
        ended = [self.task() for _ in range(9)]
        marks, _ = self.marks()
        ref(ended[0], "out", branch="main", pushed=True)
        moved, _ = self.marks()
        block = ended[0] // self.BLOCK * self.BLOCK
        self.assertNotEqual(moved[block], marks[block], "a delivered commit of an ended task changes its block")
        tasks = {t["id"]: t for t in self.blocks()[block]["tasks"]}
        self.assertEqual(tasks[ended[0]]["repo_refs"],
                         [{"repo": REPO, "direction": "out", "branch": "main", "sha": SHA, "pushed": True}])
        self.assertNotIn("repo_refs", tasks[ended[1]])


def load_tests(_loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (RepoWork, OlderRefs):
        suite.addTests(cls(name) for name in cls.__dict__ if name.startswith("test_"))
    return suite


if __name__ == "__main__":
    unittest.main()
