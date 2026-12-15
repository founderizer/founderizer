"""GET /ui/team/lines (SPEC-V34 3.A4.1, the page team_lines): the reporting lines alone, scrubbed for every caller.
In-process hub and temporary Git repositories; no fleet or AI calls."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import urllib.request

import hub
from test_ui_api import OwnerAPI
from leftovers import scratch_home

LOGIN = "nightdesk-west"         # an agent's name that a login registered later holds (scrub masks it)
TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]},
                   LOGIN: {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell"],
                           "model": "opus", "title": "Night desk"}}}


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: the fixture that it borrows carries its own tests."""
    return unittest.TestSuite(TeamLines(name) for name in TeamLines.__dict__ if name.startswith("test_"))


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class TeamLines(OwnerAPI):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fleet-team-lines-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.commit(TEAM)

    def tearDown(self):
        super().tearDown()
        hub.CFG.pop("team_path", None)
        hub._revision_cache.update(at=0.0, value=None)

    def commit(self, team):
        hub.TEAM = json.loads(json.dumps(team))
        seed = self.root / f"seed{len(list(self.root.iterdir()))}"
        seed.mkdir()
        (seed / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        git("init", "-q", str(seed))
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "seed", cwd=seed)
        git("clone", "-q", "--bare", str(seed), str(seed) + ".git")
        git("clone", "-q", str(seed) + ".git", str(seed) + "-kit")
        self.kit = Path(str(seed) + "-kit")
        hub.CFG["team_path"] = str(self.kit / "team.json")
        hub._revision_cache.update(at=0.0, value=None)

    def register(self, text, salt="tl1"):
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
                ("team-lines", salt, hashlib.sha256((salt + text).encode()).hexdigest(), len(text), ""))

    def lines(self, query=""):
        return self.request("/ui/team/lines?db=test-generation" + query)

    def raw(self, path):
        req = urllib.request.Request(self.base + path, headers={"Accept-Encoding": "identity",
                                                                 "X-Fleet-Client": "founderizer-swift/1/test"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as response:
            return response.status, response.read()

    def test_each_line_is_exactly_agent_role_and_reports_to(self):
        code, data = self.lines()
        self.assertEqual(code, 200, data)
        self.assertEqual(sorted(data), ["db", "lines", "masked", "revision", "sha256"])
        self.assertEqual(data["db"], "test-generation")
        self.assertEqual(data["revision"], git("rev-parse", "HEAD", cwd=self.kit))
        self.assertEqual(data["sha256"], hashlib.sha256((self.kit / "team.json").read_bytes()).hexdigest())
        self.assertIs(data["masked"], False)
        for line in data["lines"]:
            self.assertEqual(sorted(line), ["agent", "reports_to", "role"], line)
        self.assertEqual(data["lines"], [{"agent": "manager", "role": "manager", "reports_to": None},
                                         {"agent": "vps", "role": "worker", "reports_to": "manager"},
                                         {"agent": LOGIN, "role": "worker", "reports_to": "manager"}])
        # the same base as GET /ui/team, which POST /ui/team/lines takes
        self.assertEqual(data["sha256"], self.request("/ui/team?db=test-generation")[1]["sha256"])

    def test_a_masked_roster_gives_no_sha256_and_says_masked(self):
        self.register(LOGIN)
        for query in ("", "&clean_hidden=1"):
            code, data = self.lines(query)
            self.assertEqual(code, 200, data)
            self.assertIsNone(data["sha256"], query)
            self.assertIs(data["masked"], True, query)
            self.assertEqual([l["agent"] for l in data["lines"]], ["manager", "vps", hub.MASK], query)
            self.assertNotIn(LOGIN, json.dumps(data), query)

    def test_clean_hidden_adds_only_its_counts(self):
        plain = self.lines()[1]
        code, data = self.lines("&clean_hidden=1")
        self.assertEqual(code, 200, data)
        self.assertEqual(data.pop("applied"), ["clean_hidden"])
        self.assertEqual(data.pop("_mcp_meta"), {"boot": hub.CHANGE["boot"]})
        self.assertEqual(data, plain)
        self.assertEqual(self.lines("&clean_hidden=0")[1], plain)
        self.assertEqual(self.lines("&clean_hidden=2")[0], 400)
        team = json.loads(json.dumps(TEAM))
        team["agents"]["vps"]["role"] = "worker​"         # a hidden character, counted and kept
        self.commit(team)
        code, data = self.lines("&clean_hidden=1")
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"], "hidden_detected": 1})
        self.assertEqual(data["lines"][1]["role"], "worker​")
        self.assertIsNotNone(data["sha256"])
        self.register(LOGIN)
        self.assertEqual(self.lines("&clean_hidden=1")[1]["_mcp_meta"],
                         {"boot": hub.CHANGE["boot"], "hidden_detected": 1, "masked": True})

    def test_a_missing_or_wrong_generation_is_refused(self):
        self.assertEqual(self.request("/ui/team/lines")[0], 409)
        self.assertEqual(self.request("/ui/team/lines?db=other")[0], 409)

    def test_get_ui_team_stays_byte_identical(self):
        before = self.raw("/ui/team?db=test-generation")
        self.assertEqual(self.lines()[0], 200)
        self.assertEqual(self.lines("&clean_hidden=1")[0], 200)
        self.assertEqual(self.raw("/ui/team?db=test-generation"), before)
        team = json.loads(before[1])
        self.assertEqual({k: team["lines"][0][k] for k in ("agent", "role", "reports_to")},
                         {"agent": "manager", "role": "manager", "reports_to": None})
        self.assertEqual(team["lines"][2]["placement"]["machine"], "vps")


if __name__ == "__main__":
    unittest.main()
