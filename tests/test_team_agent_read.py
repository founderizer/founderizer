"""GET /ui/team/agents/<agent> (SPEC-V34 3.A4.1, the page team_agent): one agent alone, scrubbed for every caller; and
POST /ui/team/agents/<agent> from the owner tools (SPEC-V34 3.A1.3): no write of a masked value, and no masked text in
a refusal or a receipt. In-process hub and temporary Git repositories; no fleet or AI calls."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import urllib.request
import uuid
from unittest.mock import patch

import hub
from test_ui_api import OwnerAPI
from leftovers import scratch_home

SECRET = "Zq7opsdeskkey9931"            # a login that the owner registers after it was saved in a title
MODEL = "Mx4savedmodel2207"             # one saved as a model name
HOST = "docs-zq7hostkey4410.example.com"     # one saved as a host of a host list
APP = "founderizer-swift/1/test"        # the owner's own app (request_hand "app")
TOOL = "founderizer-mcp/1/test"         # the owner tools (request_hand "tool")
OPTIONS = [{"model": "gpt-6.1-sol", "display_name": "GPT-6.1 Sol", "default": True, "efforts": ["low", "high"],
            "default_effort": "low"}]
TEAM = {"hub": {"machine": "hub", "port": 8765},
        "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "vps": "127.0.0.3"},
        "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                   "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"],
                           "model": "gpt-6.1-sol", "title": "Vps " + SECRET, "expertise": ["ops"]},
                   "nova": {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["web"],
                            "title": "Support", "web_hosts": [HOST]}}}


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    """Only the tests of this file: the fixture that it borrows carries its own tests."""
    return unittest.TestSuite(TeamAgent(name) for name in TeamAgent.__dict__ if name.startswith("test_"))


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class TeamAgent(OwnerAPI):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fleet-team-agent-"))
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

    def changed(self, **agents):
        """TEAM with these agents' entries changed, committed as the hub's team."""
        team = json.loads(json.dumps(TEAM))
        for name, values in agents.items():
            team["agents"][name].update(values)
        self.commit(team)

    def register(self, text, salt="ta1"):
        hub.ins("INSERT INTO secrets(label,salt,hash,len,username) VALUES(?,?,?,?,?)",
                ("team-agent", salt, hashlib.sha256((salt + text).encode()).hexdigest(), len(text), ""))

    def agent(self, name, query="", client=APP):
        return self.request(f"/ui/team/agents/{name}?db=test-generation" + query,
                            headers={"X-Fleet-Client": client})

    def team_base(self):
        """The sha256 of GET /ui/team, which holds no scrub(): the base that a tool can take from another read."""
        return self.request("/ui/team?db=test-generation")[1]["sha256"]

    def save(self, name, client, base=None, **fields):
        rid = str(uuid.uuid4())
        body = dict(request_id=rid, db="test-generation", base_sha256=base or self.team_base(), **fields)
        code, data = self.request(f"/ui/team/agents/{name}", body,
                                  headers={"Content-Type": "application/json", "X-Fleet-Client": client})
        return code, data, rid

    def raw(self, path):
        req = urllib.request.Request(self.base + path, headers={"Accept-Encoding": "identity", "X-Fleet-Client": APP})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=10) as response:
            return response.status, response.read()

    # ---- the read

    def unread_message(self):
        hub.ins("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?)",
                ("vps", json.dumps({"features": ["chat_stop", "chat_turns"]}), hub.now()))
        code, sent = self.request("/ui/messages", self.command(recipient="vps"))
        self.assertEqual(code, 200, sent)
        return sent["request_id"]

    def test_chat_stop_is_scrubbed_separately_from_the_settings_base(self):
        message = self.unread_message()
        before = self.agent("vps")[1]
        self.assertNotIn("chat_stop", before)    # unread
        self.assertEqual(before["sha256"], self.team_base())
        hub.call_tool("vps", "read_messages", {}, ("test-generation", "owner-chat", "1"))
        self.assertEqual(hub.chat_stoppable("vps"), message)
        self.assertEqual(self.agent("vps"), (200, dict(before, chat_stop=message)))
        self.assertNotIn("chat_stop", self.agent("nova")[1])

        self.register(message)
        for query in ("", "&clean_hidden=1"):
            code, data = self.agent("vps", query, TOOL)
            self.assertEqual(code, 200, data)
            self.assertNotIn(message, json.dumps(data))
            self.assertEqual((data["chat_stop"], data["masked"], data["sha256"]),
                             (hub.MASK, False, before["sha256"]))
            if query:
                self.assertIs(data["_mcp_meta"]["masked"], True)

    def test_one_agent_alone_its_line_its_settings_and_its_open_tasks(self):
        code, data = self.agent("vps")
        self.assertEqual(code, 200, data)
        self.assertEqual(list(data), ["db", "revision", "sha256", "agent", "line", "settings", "open_tasks", "partial",
                                      "masked"])
        self.assertEqual(data["db"], "test-generation")
        self.assertEqual(data["revision"], git("rev-parse", "HEAD", cwd=self.kit))
        self.assertEqual(data["sha256"], hashlib.sha256((self.kit / "team.json").read_bytes()).hexdigest())
        self.assertEqual((data["agent"], data["partial"], data["masked"], data["open_tasks"]), ("vps", True, False, 0))
        self.assertEqual(data["line"], {"agent": "vps", "role": "worker", "reports_to": "manager"})
        # the same base and the same settings as GET /ui/team, which agent_settings took until now
        team = self.request("/ui/team?db=test-generation")[1]
        self.assertEqual(data["sha256"], team["sha256"])
        line = next(l for l in team["lines"] if l["agent"] == "vps")
        # its integrations (repos, tools, google: integrations_view) stay out, as the team's own lists do
        self.assertEqual(data["settings"], {k: v for k, v in line.items() if k not in (
            "agent", "role", "reports_to", "machine", "runtime", "repos", "tools", "google")})
        self.assertEqual((data["settings"]["title"], data["settings"]["model"], data["settings"]["expertise"]),
                         ("Vps " + SECRET, "gpt-6.1-sol", ["ops"]))
        self.assertEqual(data["settings"]["placement"]["machine"], "vps")
        for key in ("accounts", "logins", "machines", "lines", "created_logins", "default_models", "github", "tools",
                    "google"):
            self.assertNotIn(key, data)
        hub.ins("INSERT INTO tasks(title,owner,state) VALUES('Work','vps','working')")
        hub.ins("INSERT INTO tasks(title,owner,state) VALUES('Old','vps','completed')")
        hub.ins("INSERT INTO tasks(title,owner,state) VALUES('Other','nova','working')")
        self.assertEqual(self.agent("vps")[1]["open_tasks"], 1)
        self.assertEqual(self.agent("manager")[1]["line"], {"agent": "manager", "role": "manager", "reports_to": None})

    def test_a_masked_value_gives_no_sha256_for_every_caller(self):
        message = self.unread_message()
        hub.call_tool("vps", "read_messages", {}, ("test-generation", "owner-chat", "1"))
        self.register(SECRET)
        for client in (APP, TOOL):
            for query in ("", "&clean_hidden=1"):
                code, data = self.agent("vps", query, client)
                self.assertEqual(code, 200, data)
                self.assertEqual(data["chat_stop"], message)
                self.assertIsNone(data["sha256"], (client, query))
                self.assertIs(data["masked"], True, (client, query))
                self.assertEqual(data["settings"]["title"], hub.MASK, (client, query))
                self.assertNotIn(SECRET, json.dumps(data), (client, query))
                self.assertEqual(data["revision"], git("rev-parse", "HEAD", cwd=self.kit))
        # the read of another agent, whose values hold no login, keeps its base
        code, data = self.agent("nova")
        self.assertEqual((code, data["masked"]), (200, False), data)
        self.assertEqual(data["sha256"], self.team_base())

    def test_clean_hidden_adds_only_its_counts(self):
        plain = self.agent("vps")[1]
        code, data = self.agent("vps", "&clean_hidden=1")
        self.assertEqual(code, 200, data)
        self.assertEqual(data.pop("applied"), ["clean_hidden"])
        self.assertEqual(data.pop("_mcp_meta"), {"boot": hub.CHANGE["boot"]})
        self.assertEqual(data, plain)
        self.assertEqual(self.agent("vps", "&clean_hidden=0")[1], plain)
        self.assertEqual(self.agent("vps", "&clean_hidden=2")[0], 400)
        self.changed(vps={"expertise": ["ops​"]})          # a hidden character in a list, counted and kept
        code, data = self.agent("vps", "&clean_hidden=1")
        self.assertEqual(data["_mcp_meta"], {"boot": hub.CHANGE["boot"], "hidden_detected": 1})
        self.assertEqual(data["settings"]["expertise"], ["ops​"])
        self.assertIsNotNone(data["sha256"])
        self.register(SECRET)
        self.assertEqual(self.agent("vps", "&clean_hidden=1")[1]["_mcp_meta"],
                         {"boot": hub.CHANGE["boot"], "hidden_detected": 1, "masked": True})

    def test_an_unknown_agent_or_another_generation_is_refused(self):
        code, data = self.agent("nobody")
        self.assertEqual((code, data.get("code")), (404, "no_such_agent"), data)
        self.assertEqual(self.request("/ui/team/agents/vps")[0], 409)
        self.assertEqual(self.request("/ui/team/agents/vps?db=other")[0], 409)

    def test_get_ui_team_stays_byte_identical(self):
        before = self.raw("/ui/team?db=test-generation")
        self.assertEqual(self.agent("vps")[0], 200)
        self.assertEqual(self.agent("vps", "&clean_hidden=1")[0], 200)
        self.assertEqual(self.raw("/ui/team?db=test-generation"), before)

    # ---- a write of the owner tools

    def test_a_tool_cannot_change_a_masked_value_and_gets_no_sha256(self):
        self.register(SECRET)
        base = self.team_base()          # a clean base of another read: GET /ui/team holds no scrub()
        for fields, stale in (({"title": "Ops"}, False), ({"title": "Ops"}, True),
                              ({"expertise": ["ops", "deploys"], "title": None}, False)):
            code, data, rid = self.save("vps", TOOL, "0" * 64 if stale else base, **fields)
            self.assertEqual(code, 409, (fields, stale, data))
            # before the check of the base, whose team_changed answer would carry a sha256
            self.assertEqual(data, {"code": "masked_settings_protected", "names": {"fields": "title"},
                                    "error": "Registered login text is in this agent's saved title: the owner tools "
                                             "do not show it and do not change it. The owner changes it in Founderizer "
                                             "on the owner's computer."}, (fields, stale))
            self.assertIsNone(hub.q1("SELECT 1 FROM ui_controls WHERE request_id=?", (rid,)))
        self.assertEqual(self.team_base(), base)
        self.assertEqual(json.loads((self.kit / "team.json").read_text())["agents"]["vps"]["title"], "Vps " + SECRET)

    def test_a_tool_cannot_replace_a_masked_host_list(self):
        """A whole value, in a command that keeps the hub's lock until its commit lands (ui_command, unlocked)."""
        self.register(HOST)
        code, data, rid = self.save("nova", TOOL, web_hosts=["docs.example.com"])
        self.assertEqual((code, data.get("code"), data.get("names")),
                         (409, "masked_settings_protected", {"fields": "web_hosts"}), data)
        self.assertNotIn("sha256", data)
        self.assertNotIn(HOST, json.dumps(data))
        self.assertIsNone(hub.q1("SELECT 1 FROM ui_controls WHERE request_id=?", (rid,)))
        self.assertEqual(json.loads((self.kit / "team.json").read_text())["agents"]["nova"]["web_hosts"], [HOST])

    def test_a_tool_changes_a_value_that_is_not_masked(self):
        self.register(SECRET)
        code, data, _ = self.save("vps", TOOL, expertise=["ops", "deploys"])
        self.assertEqual(code, 200, data)
        self.assertEqual(data["changed"], [{"field": "expertise", "before": ["ops"], "after": ["ops", "deploys"]}])
        self.assertNotIn(SECRET, json.dumps(data))
        self.assertIsNone(self.agent("vps")[1]["sha256"])        # its title is still masked

    def test_the_owner_s_own_app_changes_a_masked_value_as_before(self):
        self.register(SECRET)
        code, data, _ = self.save("vps", APP, title="Ops")
        self.assertEqual(code, 200, data)
        self.assertEqual(data["changed"], [{"field": "title", "before": "Vps " + SECRET, "after": "Ops"}])
        code, data = self.agent("vps")
        self.assertEqual((data["masked"], data["settings"]["title"]), (False, "Ops"), data)
        self.assertEqual(data["sha256"], self.team_base())

    def test_a_tool_reads_no_saved_title_in_a_refusal(self):
        """shown_role names vps by its title, which holds its name: the refusal of a model that no list offers says it.
        The tool sets the model, whose saved value is clean, so masked_settings_guard lets it pass."""
        self.register(SECRET)
        code, data, _ = self.save("vps", APP, model="gpt-6-luna")
        self.assertEqual(code, 409, data)
        self.assertIn(SECRET, data["error"])            # the owner's own app reads it as before
        code, data, _ = self.save("vps", TOOL, model="gpt-6-luna")
        self.assertEqual((code, data), (409, {"error": hub.MASK}))

    def test_a_tool_reads_no_saved_model_in_a_refusal(self):
        """An effort alone is checked against the saved model, which the refusal names (offered)."""
        self.changed(vps={"model": MODEL, "title": "Deploys"})
        self.register(MODEL)
        hub.ins("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?)",
                ("vps", json.dumps({"models": {"runtime": "codex", "ok": True, "read_at": hub.now(),
                                               "other_names": False, "options": OPTIONS}}), hub.now()))
        code, data, _ = self.save("vps", APP, effort="high")
        self.assertEqual(code, 409, data)
        self.assertTrue(data["error"].startswith(f"{MODEL} is not offered on vps"), data)
        code, data, _ = self.save("vps", TOOL, effort="high")
        self.assertEqual((code, data), (409, {"error": hub.MASK}))
        self.assertEqual(json.loads((self.kit / "team.json").read_text())["agents"]["vps"].get("effort"), None)

    def test_a_tool_reads_no_saved_text_in_its_receipt(self):
        """A receipt can hold stored text (a stand-in save_vault's result here): a tool reads it after scrub()."""
        self.register(HOST)
        with patch.object(hub, "save_vault", lambda *_: {"changed": [{"before": HOST}]}):
            for client, word in ((APP, HOST), (TOOL, hub.MASK)):
                code, data, _ = self.save("nova", client, vault="none")
                self.assertEqual((code, data["changed"]), (200, [{"before": word}]), client)

    def test_a_tool_clears_no_masked_host_list_beside_its_change(self):
        """Review round 1 of T-11216: a save whose boxes leave nothing for the host list to limit removes the list in
        the same commit (also_changed). A tool read the list masked, so it is refused and nothing is written; a save
        that keeps the list, and the owner's own app, go on as before."""
        self.register(HOST)
        for stored, refused in ((["web"], [{"can": ["shell", "web"]}, {"can": ["shell"]}, {"can": []},
                                           {"can": ["web", "browser"]}, {"can": ["shell", "web"], "title": "Ops"}]),
                                (["shell", "web"], [{"title": "Ops"}, {"model": None}, {"can": ["shell"]}])):
            self.changed(nova={"can": stored})        # with the Shell box on, the stored boxes end the list already
            before = (self.kit / "team.json").read_bytes()
            for fields in refused:
                code, data, rid = self.save("nova", TOOL, **fields)
                self.assertEqual((code, data.get("code"), data.get("names")),
                                 (409, "masked_settings_protected", {"fields": "web_hosts"}), (stored, fields, data))
                self.assertNotIn("sha256", data)
                self.assertNotIn(HOST, json.dumps(data))
                self.assertIsNone(hub.q1("SELECT 1 FROM ui_controls WHERE request_id=?", (rid,)))
            self.assertEqual((self.kit / "team.json").read_bytes(), before)
        self.changed(nova={"can": ["web"]})
        code, data, _ = self.save("nova", TOOL, title="Ops")       # the list stays: no refusal
        self.assertEqual((code, data["changed"]), (200, [{"field": "title", "before": "Support", "after": "Ops"}]), data)
        self.assertNotIn("also_changed", data)
        code, data, _ = self.save("nova", APP, can=[])
        self.assertEqual(code, 200, data)
        self.assertEqual(data["also_changed"], [{"field": "web_hosts", "before": [HOST], "after": []}])

    def test_a_tool_s_switch_clears_no_masked_model_effort_or_account(self):
        """A switch of runtime sets the model, the effort and the account (null where the command names none); a
        change of account on the same runtime clears the model and the effort. The switch's readiness is stood in."""
        self.register(SECRET)
        self.register("zqsecreteffort", salt="ta2")      # an effort is letters only
        ready = {"missing": [], "busy": None, "rules": []}

        def entry_of(values):
            team = json.loads(json.dumps(TEAM))
            team["accounts"] = {"acme-main": {"provider": "openai"}, "acme-other": {"provider": "openai"}}
            team["agents"]["nova"].update(dict(account="acme-main", can=["shell", "web"]), **values)
            team["agents"]["nova"].pop("web_hosts")
            self.commit(team)
        with patch.object(hub, "runtime_switch", lambda *_a, **_k: ready), \
                patch.object(hub, "settings_pending", lambda *_: False), patch.object(hub, "switch_busy", lambda *_: None), \
                patch.object(hub, "request_update", lambda *_: "none"), patch.object(hub, "move_account_check", lambda *_: None):
            for entry, fields, names in (
                    ({"model": SECRET}, {"runtime": "claude", "account": None}, "model"),
                    ({"effort": "zqsecreteffort"}, {"runtime": "claude", "account": "acme-other"}, "effort"),
                    ({"model": SECRET}, {"runtime": "codex"}, "model"),
                    ({"effort": "zqsecreteffort"}, {"runtime": "codex", "model": "gpt-5"}, "effort"),
                    ({"account": SECRET}, {"runtime": "codex"}, "account")):
                entry_of(entry)
                before = (self.kit / "team.json").read_bytes()
                code, data, _ = self.save("nova", TOOL, **fields)
                self.assertEqual((code, data.get("code"), data.get("names")),
                                 (409, "masked_settings_protected", {"fields": names}), (entry, fields, data))
                self.assertEqual((self.kit / "team.json").read_bytes(), before)
            entry_of({"model": SECRET})
            code, data, _ = self.save("nova", TOOL, runtime="claude")          # the same runtime: nothing cleared
            self.assertEqual((code, data["changed"]), (200, []), data)


if __name__ == "__main__":
    unittest.main()
