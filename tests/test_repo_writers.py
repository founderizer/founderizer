"""No token that can write comes before the row of its agent is committed (B-374, hub/github.py repo_writers_token): from
the hub's own App or the door, at a session's start, its renewal and a conversation. A refused row is a refused token,
and a read token adds nobody. In-process hub, a temporary database, a stub of GitHub and of the door; no real GitHub.
The record that the rows are part of has its tests in a file of its own.
"""
import contextlib
import sqlite3
import unittest
from unittest.mock import patch

import hub
import test_integrations

REPO, OTHER = "acme/web", "acme/api"


def load_tests(loader, _tests, _pattern):
    """Only this file's cases, not the inherited ones."""
    return unittest.TestSuite(Tokens(name) for name in Tokens.__dict__ if name.startswith("test_"))


def lines():
    return [r["what"] for r in hub.q("SELECT what FROM log ORDER BY id")]


class Tokens(test_integrations.HubSide):
    """github_tokens through its callers, with the stub of GitHub, or a door in its place."""

    def committed(self):
        """The rows as another connection sees them: only what is committed."""
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            return sorted(db.execute("SELECT repo, agent, source FROM repo_writers").fetchall())

    def door(self):
        """A hub with a door: the rows that were committed at each of its calls."""
        seen = []

        def answer(agent, repos):
            seen.append((agent, self.committed()))
            return [{"token": "ghs_x", "expires_at": "2099-01-01T00:00:00Z", "access": "write",
                     "repos": sorted(repos)}], []
        for name, stub in (("door_conf", lambda *a, **k: {"address": "127.0.0.9", "port": 1}),
                           ("door_github_tokens", answer), ("door_round_wait", lambda *a, **k: None),
                           ("door_round_errors", lambda agent, errors: errors)):
            patcher = patch.object(hub, name, stub)
            patcher.start()
            self.addCleanup(patcher.stop)
        return seen

    def own_app(self):
        """The hub's own App: the rows that were committed at each call to GitHub."""
        seen, real = [], hub.github_call

        def call(*args, **kw):
            seen.append(self.committed())
            return real(*args, **kw)
        patcher = patch.object(hub, "github_call", call)
        patcher.start()
        self.addCleanup(patcher.stop)
        return seen

    def test_no_write_token_without_its_row(self):
        mine = [(OTHER, "dev", "token"), (REPO, "dev", "token")]
        self.agents(dev={"repos": {REPO: "write", OTHER: "deploy", "acme/lib": "read"}})
        seen = self.own_app()
        code, data = self.tokens()
        self.assertEqual((code, len(data["tokens"]), data["errors"]), (200, 3, []))
        self.assertTrue(seen)
        self.assertEqual([rows for rows in seen if rows != mine], [])
        hub.q("DELETE FROM repo_writers")
        with patch.object(hub, "repo_writers_add", side_effect=sqlite3.OperationalError("disk full")):
            self.calls.clear()
            code, data = self.tokens()
        self.assertEqual((data["tokens"], self.calls), ([], []))        # no row, no token, and GitHub was not asked
        self.assertIn("could not be recorded", data["errors"][0]["error"])
        said = [w for w in lines() if w.startswith("no GitHub token with write")]
        self.assertEqual(said, ["no GitHub token with write or deploy for dev on acme/api, acme/web: its writer could "
                                "not be recorded (OperationalError)"])

    def test_no_write_token_of_the_door_a_renewal_or_a_conversation_without_its_row(self):
        seen = self.door()
        self.agents(dev={"repos": {REPO: "write"}})
        for ask in (lambda: self.tokens()[1]["tokens"],
                    lambda: self.request("/helper/integrations/dev", {"renew": True})[1]["tokens"],
                    lambda: hub.thread_token("dev", 7, REPO, "write")):
            hub.q("DELETE FROM repo_writers")
            seen.clear()
            self.assertTrue(ask())
            self.assertEqual(seen, [("dev", [(REPO, "dev", "token")])])
        seen.clear()
        hub.thread_tokens_drop([7])
        with patch.object(hub, "repo_writers_add", side_effect=sqlite3.OperationalError("disk full")):
            self.assertEqual(self.tokens()[1]["tokens"], [])
            self.assertEqual(self.request("/helper/integrations/dev", {"renew": True})[1]["tokens"], [])
            with self.assertRaises(hub.ToolError):
                hub.thread_token("dev", 7, REPO, "write")
        self.assertEqual(seen, [])

    def test_a_write_token_for_no_named_agent_or_inside_an_open_transaction_is_refused(self):
        seen = self.door()
        for nobody in (None, ""):
            with self.assertRaises(hub.GitHubError):
                hub.github_tokens({REPO: "deploy"}, nobody)
        with self.assertRaises(hub.GitHubError), hub.transaction():     # a rollback would take the row with it
            hub.github_tokens({REPO: "write"}, "dev")
        self.assertEqual((seen, self.committed()), ([], []))
        self.assertIn("no GitHub token with write or deploy for no agent on acme/web: no agent is named for it", lines())

    def test_a_read_token_adds_no_writer(self):
        seen = self.door()
        hub.github_tokens({REPO: "read"})           # ci_token names no agent
        hub.github_tokens({REPO: "read"}, "dev")
        self.assertEqual(seen, [(None, []), ("dev", [])])

    def test_one_row_for_each_writer_and_repository_whatever_the_case_of_its_name(self):
        self.door()
        for repo in (REPO, REPO, "Acme/Web"):
            hub.github_tokens({repo: "write"}, "dev")
        self.assertEqual(self.committed(), [(REPO, "dev", "token")])


if __name__ == "__main__":
    unittest.main()
