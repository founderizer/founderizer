"""A new name for an agent (owner feature agent_rename, UI-API.md 1.45): the owner route and what it moves in
team.json, the profile and the database; its refusals; the server job and its second try; the OS user an agent keeps
after a rename, as team.json, verify and the installers read it; and the server service's rename job against a real
local hub, on Linux and on a Mac. Nobody signs in again: that was the owner's question, and it is the design."""
import ast
import contextlib
import io
import json
import re
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import fleet
import hub
import hubsetup
import verify
from leftovers import hub_source
from test_servers import NEW, OTHER, OWNER, ServerService, Servers, git, sha


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(cls(name) for cls in (Rename, Columns, KeptUser, RenameService) for name in cls.__dict__
                              if name.startswith("test_"))


JSON_COLUMNS = {"data", "extra", "body", "result", "detail", "args", "limits", "receipt", "schedule", "spec"}
# the columns that a CHECK of their table holds to its own words: the row of an agent's lane (page_lanes)
CHECKED_COLUMNS = {("page_lanes", "writer_class"): "agent", ("page_lanes", "audience_scope"): "space"}
KV_PREFIX = re.compile(r"[a-z][a-z0-9_]*:")


def kv_prefixes(source):
    """Every prefix that `source` builds a kv key from with a value, as the key of kv_get or kv_set, or as a value of a
    statement that names the kv table: f"<prefix>{value}...", f"{NAME}{value}...", "<prefix>" + value + ... or
    NAME + value (NAME a string of the module), also through a name that the same function gave such a key first
    (`key = f"<prefix>{value}"`, `key, other = f"<prefix>{value}", ...`). A key that a function returns is not read.
    The review of 17 November 2026 found memory_close:, lead_batch:, moved_from: and talk_guard: on neither side,
    because the scan saw only a literal in the call itself."""
    tree = ast.parse(source)
    named = {t.id: n.value.value for n in tree.body if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant)
             and isinstance(n.value.value, str) for t in n.targets if isinstance(t, ast.Name)}

    def head(k):
        """The string that a key starts with: a literal, or a string of the module."""
        while isinstance(k, ast.BinOp) and isinstance(k.op, ast.Add):
            k = k.left
        k = k.value if isinstance(k, ast.FormattedValue) else k
        return k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else \
            named.get(k.id) if isinstance(k, ast.Name) else None

    def prefix(k, given):
        if isinstance(k, ast.Name):
            return prefix(given[k.id], {}) if k.id in given else None
        if isinstance(k, ast.JoinedStr) and len(k.values) > 1 and isinstance(k.values[1], ast.FormattedValue) or \
                isinstance(k, ast.BinOp) and isinstance(k.op, ast.Add):
            return head(k.values[0] if isinstance(k, ast.JoinedStr) else k)
        return None

    def assigned(f):
        """The names that function f gives a value, each with its last value (a tuple gives one to each name)."""
        out = {}
        for n in (n for n in ast.walk(f) if isinstance(n, ast.Assign)):
            for t in n.targets:
                pairs = zip(t.elts, n.value.elts) if isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple) \
                    else [(t, n.value)]
                out.update({name.id: value for name, value in pairs if isinstance(name, ast.Name)})
        return out

    found, todo = set(), [(tree, {})]
    while todo:
        c, given = todo.pop()
        given = assigned(c) if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)) else given
        todo.extend((child, given) for child in ast.iter_child_nodes(c))
        if not isinstance(c, ast.Call):
            continue
        name = c.func.id if isinstance(c.func, ast.Name) else c.func.attr if isinstance(c.func, ast.Attribute) else ""
        sql = c.args[0].value if c.args and isinstance(c.args[0], ast.Constant) else ""
        keys = [c.args[0]] if name in ("kv_get", "kv_set") and c.args else \
            list(c.args[1].elts) if isinstance(sql, str) and " kv" in sql and len(c.args) > 1 and \
            isinstance(c.args[1], ast.Tuple) else []
        found |= {p for p in (prefix(k, given) for k in keys) if isinstance(p, str) and KV_PREFIX.fullmatch(p)}
    return found


def plant(table, column, value):
    """One row of that table with that column set to value, and every other column that must have a value given one
    of its own, so that one test can hold a record of the agent in each column a rename moves."""
    values, columns = {}, hub.DB.execute(f"PRAGMA table_info({table})").fetchall()
    rowid = [c["name"] for c in columns if c["pk"]]
    for c in columns:
        if c["name"] == column:
            values[c["name"]] = value
        elif rowid == [c["name"]] and c["type"].upper() == "INTEGER":
            continue                                # the row id
        elif c["notnull"] and c["dflt_value"] is None:       # a JSON column gets an object, any other one a word
            values[c["name"]] = 0 if c["type"].upper() in ("INTEGER", "REAL") else "{}" if c["name"] in JSON_COLUMNS \
                else CHECKED_COLUMNS.get((table, c["name"])) or f"x-{uuid.uuid4().hex[:8]}"
    hub.DB.execute(f"INSERT OR IGNORE INTO {table}({','.join(values)}) VALUES({','.join('?' * len(values))})",
                   tuple(values.values()))
    hub.DB.commit()
    assert hub.DB.execute(f"SELECT COUNT(*) FROM {table} WHERE {column}=?", (value,)).fetchone()[0], (table, column)


class Rename(Servers):
    """The owner route, against a local hub with a temporary Fleet repository: scout is a Codex worker on the Linux
    server box, installed by box's own service."""

    def setUp(self):
        super().setUp()
        self.joined("box", "linux", source=OTHER, user="fleet")
        status, receipt = self.add_agent("box", "scout", "codex")
        self.assertEqual(status, 200, receipt)
        self.job("box", receipt["job"], "done", "sign_in")

    def job(self, server, job, state, step, detail=None, source=OTHER):
        status, answer = self.service(f"/server/{server}/jobs/{job}", {"state": state, "step": step, "detail": detail},
                                      source=source)
        self.assertEqual(status, 200, answer)

    def rename(self, agent="scout", name="nova", base=None, **extra):
        return self.owner(f"/ui/team/agents/{agent}/rename", **dict(dict(base_sha256=base or self.team_sha(), name=name),
                                                                     **extra))

    def show(self, path):
        return git("--git-dir", str(self.root / "origin.git"), "show", f"main:{path}")

    def head(self):
        return git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main")

    def write_team(self, team):
        """team.json as the owner's earlier writes left it, committed and pushed as the hub's own would be."""
        (self.kit / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        git("add", "team.json", cwd=self.kit)
        git("commit", "-q", "-m", "earlier owner writes", cwd=self.kit)
        git("push", "-q", "origin", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = team

    def test_a_rename_moves_the_entry_every_reference_and_the_profile_in_one_commit(self):
        team = self.origin_team()
        team["agents"]["scout"]["role"] = "lead"                     # it leads vps, and it has a WhatsApp number
        team["agents"]["vps"]["reports_to"] = "scout"
        team["chat_apps"] = {"wa-scout": {"app": "whatsapp", "label": "Scout", "agents": ["scout"],
                                          "unknown": "ignore", "enabled": True}}
        team["agents"]["scout"]["spelling"] = "Scout"           # the owner's spelling of the old name
        self.write_team(json.loads(json.dumps(team)))           # the hub's own copy, which the rename changes
        before, profile = self.head(), self.show("profiles/scout.md")
        # While git gives no answer for its profile, or for one at the new name, the rename waits and commits nothing:
        # git_blob gives None for a read that failed as for no file, so team.json took the new name and the profile
        # stayed at the old one, or went over the profile at the new one (a finding of the area "Hub core", 20 Nov 2026)
        for unread, shown in (("scout", hub.shown_role("scout")), ("nova", hub.shown_name("nova"))):
            with self.not_given(f"profiles/{unread}.md"):
                status, answer = self.rename()
            self.assertEqual((status, answer.get("code"), answer.get("names")), (503, "profile_unread",
                                                                                 {"agent": shown}), answer)
        self.assertEqual(self.head(), before)
        status, receipt = self.rename(spelling="NoVa")
        self.assertEqual(status, 200, receipt)
        self.assertEqual({k: receipt[k] for k in ("agent", "was", "server", "replayed", "spelling")},
                         {"agent": "nova", "was": "scout", "server": "box", "replayed": False, "spelling": "NoVa"})
        after = self.origin_team()
        self.assertEqual(list(after["agents"]), [("nova" if n == "scout" else n) for n in team["agents"]])
        # The new spelling takes the old one's place (owner feature agent_spelling). Bug: "Scout" stays, which is no
        # spelling of nova, or the new one is lost and the apps show "nova".
        self.assertEqual(after["agents"]["nova"], dict({k: v for k, v in team["agents"]["scout"].items()
                                                        if k != "spelling"}, user="fleet-scout", spelling="NoVa"))
        self.assertEqual(after["agents"]["vps"]["reports_to"], "nova")
        self.assertEqual(after["chat_apps"]["wa-scout"]["agents"], ["nova"])
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-list", "--count", f"{before}..main"), "1")
        self.assertEqual(receipt["revision"], self.head())
        files = git("--git-dir", str(self.root / "origin.git"), "diff", "--no-renames", "--name-status", before, "main").split("\n")
        self.assertEqual(sorted(f.split()[-1] for f in files), ["profiles/nova.md", "profiles/scout.md", "team.json"])
        self.assertTrue(profile.startswith("# Profile: scout\n"))
        # its title takes the new spelling; a title with capitals takes them as the apps write them, not "Web-dev"
        self.assertEqual(self.show("profiles/nova.md"), profile.replace("# Profile: scout", "# Profile: NoVa", 1))
        self.assertEqual((hub.renamed_profile(b"# Profile: Scout\nx", "scout", "web-dev"),
                          hub.renamed_profile(b"# Profile: scout\nx", "scout", "web-dev")),
                         (b"# Profile: Web-Dev\nx", b"# Profile: web-dev\nx"))
        self.assertEqual(sorted(hub.agents()), sorted(after["agents"]))
        self.assertEqual(receipt["sha256"], self.team_sha())

    def test_a_rename_moves_the_agents_skills_in_the_same_commit(self):
        """Design v4 D1: skills/<agent>/ is the agent's own, as its profile is, so it moves with the name, byte for
        byte, and nothing of it stays under the old name."""
        skill = '---\nname: deploy\ndescription: "Deploy the shop."\n---\n\nSteps.'
        hub.commit_kit_file("skills/scout/deploy/SKILL.md", (skill + "\n").encode(), "scout wrote the skill deploy",
                            more={"skills/scout/deploy/scripts/check.sh": b"npm run smoke\n"}, author="scout")
        before = self.head()
        # A skill, or a list of them, that git does not give now waits too: the skill came to the new name empty, or
        # stayed at the old one, for a later agent of that name
        kit = hub.git_kit
        no_list = patch.object(hub, "git_kit", lambda *a, **k: (128, "", "") if a[0] == "ls-tree" else kit(*a, **k))
        for unread in (self.not_given("skills/scout/deploy/scripts/check.sh"), no_list):
            with unread:
                status, answer = self.rename()
            self.assertEqual((status, answer.get("code")), (503, "revision_unreadable"), answer)
        self.assertEqual(self.head(), before)
        status, receipt = self.rename()
        self.assertEqual(status, 200, receipt)
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-list", "--count", f"{before}..main"), "1")
        self.assertEqual(self.show("skills/nova/deploy/SKILL.md"), skill)
        self.assertEqual(self.show("skills/nova/deploy/scripts/check.sh"), "npm run smoke")
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "ls-tree", "-r", "--name-only", "main", "--",
                             "skills/scout/"), "")

    def test_a_rename_moves_every_record_of_the_agent_and_takes_its_key_back(self):
        base = self.team_sha()
        for table, column in hub.AGENT_COLUMNS:
            plant(table, column, "scout")
        # a role's set of access (Founderizer for Teams, design 3), kept in Core while no Teams file is there: it moves
        # with its list, or a new agent of the old name would get that role's access
        listed = json.dumps({"repo:example/app": "read"})
        hub.q("INSERT INTO role_sets(role,agent,grants,updated) VALUES('developer','scout',?,1)", (listed,))
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('scout',?,0,'enrolled')", ("a" * 64,))
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('nova',?,0,'owner')", ("b" * 64,))
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES('nova','{}',0)")   # left by an agent removed by hand
        # what a person's list and a role's set kept of an earlier nova with no row in `agents`: a pair that scout has
        # too (person 0 of plant, role developer), and a person and a role that only nova had. Bugs: the rename stops
        # at PRIMARY KEY(person, agent) or (role, agent); or person 7 and role customer get the renamed agent, which
        # the owner never gave them
        for sql in ("INSERT INTO person_agents(person,agent,added) VALUES(?,'nova',1)",
                    "INSERT INTO person_scopes(person,agent,grants,updated) VALUES(?,'nova','{}',1)"):
            for person in (0, 7):
                hub.q(sql, (person,))
        for role in ("developer", "customer"):
            hub.q("INSERT INTO role_sets(role,agent,grants,updated) VALUES(?,'nova',NULL,1)", (role,))
        hub.kv_set("tools:scout", "contract")
        hub.kv_set("tools:nova", "an old one")
        hub.kv_set("default_vault:scout", 1)                # the owner's word on its defaults: a rename keeps it
        hub.kv_set("default_desktop:scout", 1)
        status, receipt = self.rename(base=base)
        self.assertEqual(status, 200, receipt)
        self.assertEqual([hub.kv_get(k) for k in ("default_vault:nova", "default_desktop:nova", "default_vault:scout",
                                                  "default_desktop:scout")], ["1", "1", None, None])
        for table, column in hub.AGENT_COLUMNS:
            self.assertEqual(hub.q1(f"SELECT COUNT(*) n FROM {table} WHERE {column}='scout'")["n"], 0, (table, column))
            self.assertGreater(hub.q1(f"SELECT COUNT(*) n FROM {table} WHERE {column}='nova'")["n"], 0, (table, column))
        self.assertEqual([tuple(r) for r in hub.q("SELECT role, agent, grants FROM role_sets WHERE role IN "
                                                  "('developer','customer') ORDER BY role")],
                         [("developer", "nova", listed)])
        for table in ("person_agents", "person_scopes"):        # scout's own pair only, under its new name
            self.assertEqual([tuple(r) for r in hub.q(f"SELECT person, agent FROM {table} WHERE agent IN "
                                                      f"('scout','nova') ORDER BY person")], [(0, "nova")], table)
        self.assertEqual(hub.q1("SELECT grants FROM person_scopes WHERE person=0 AND agent='nova'")["grants"][:2], "x-")
        self.assertEqual(hub.q("SELECT agent FROM agent_keys WHERE agent IN ('scout','nova')"), [])
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM session_credentials WHERE agent='nova' AND revoked IS NULL")["n"], 0)
        self.assertEqual((hub.kv_get("tools:nova"), hub.kv_get("tools:scout")), ("contract", None))
        said = hub.q1("SELECT * FROM events WHERE agent='manager' AND kind='say' ORDER BY id DESC LIMIT 1")
        self.assertIn("The owner renamed scout to nova.", said["text"])
        self.assertIn("use nova from now on", said["text"])
        logged = [r["what"] for r in hub.q("SELECT what FROM log WHERE agent='owner'")]
        self.assertTrue(any(w.startswith("renamed agent scout to nova on server box") for w in logged), logged)

    def test_a_rename_moves_the_kv_notes_with_more_after_the_name_and_the_lists_of_names(self):
        """The audit of 7 November 2026: chased:<agent>:<item>, untaken:<agent>:<window> and listed:<agent>:<window>
        stayed under the old name, so the renamed agent was chased again for what it had been told; and the agents that
        passed a question up kept the old name, so its next pass named an agent that no longer exists. The review of 17
        November 2026: the talk guard's mark of a pair of agents (talk_guard:<one>:<two>, in their sorted order) stayed
        under the old name, so the manager heard of the same stop again."""
        base = self.team_sha()
        for key in ("chased:scout:Q-4", "untaken:scout:T-9", "listed:scout:owner-chat", "duty_review:scout",
                    "chased:scouts:Q-5", "chased:nova:Q-6", "talk_guard:otto:scout", "talk_guard:bob:scout",
                    "talk_guard:ann:nova", "talk_guard:ann:otto"):
            hub.kv_set(key, "1")
        plant("questions", "asker", "manager")
        hub.q("UPDATE questions SET passed=?", (json.dumps(["scout", "lead"]),))
        # owner feature agent_tags: the tags of the owner's messages, or an old message loses its badge
        tags = [{"agent": "scout", "start": 0, "length": 6}, {"agent": "scouts", "start": 7, "length": 7}]
        plant("ui_requests", "recipient", "manager")
        hub.q("UPDATE ui_requests SET mentions=?", (json.dumps(tags),))
        status, receipt = self.rename(base=base)
        self.assertEqual(status, 200, receipt)
        self.assertEqual(hub.mentions_read(hub.q1("SELECT mentions FROM ui_requests")["mentions"]),
                         [dict(tags[0], agent="nova"), tags[1]])
        held = {r["k"] for r in hub.q("SELECT k FROM kv WHERE k LIKE 'chased:%' OR k LIKE 'untaken:%' OR "
                                      "k LIKE 'listed:%' OR k LIKE 'duty_review:%' OR k LIKE 'talk_guard:%'")}
        # Another agent's own key stays its own, and what an earlier agent of the new name left goes, as in AGENT_KV.
        self.assertEqual(held, {"chased:nova:Q-4", "untaken:nova:T-9", "listed:nova:owner-chat", "duty_review:nova",
                                "chased:scouts:Q-5", "talk_guard:nova:otto", "talk_guard:bob:nova",
                                "talk_guard:ann:otto"})
        self.assertEqual(hub.question_passers(hub.q1("SELECT * FROM questions")), ["nova", "lead"])

    def test_a_rename_moves_the_agent_of_each_replaced_readiness_read(self):
        """G-19: a replaced read keeps its agent inside the value of readiness_read_history:<project>, a key of a
        project that the kv scan places as no agent's. The agent follows readiness_agent_reads: under the old name, the
        renamed agent's earlier reads were nobody's, and a new agent of the old name had them. Another agent's read, a
        name that only starts the same, the words of the evidence and a value the hub did not write stay as they
        were."""
        base = self.team_sha()
        read = {"at": 1.0, "updated": 1.0, "evidence": "scout read run 7001", "workflow": "build.yml",
                "workflow_id": 7, "sha": "a" * 40, "run": 7001, "reading": 1, "environment": "demo/shop",
                "job": "build/CI health", "replaced": 2.0}
        kept = [dict(read, agent="scout"), dict(read, agent="scouts"), dict(read, agent="vps"), "not a read",
                dict(read, agent="scout", job="deploy")]
        hub.kv_set("readiness_read_history:Demo shop", json.dumps(kept, sort_keys=True))
        hub.kv_set("readiness_read_history:Other", json.dumps({"agent": "scout"}))      # not a list the hub wrote
        status, receipt = self.rename(base=base)
        self.assertEqual(status, 200, receipt)
        self.assertEqual(hub.readiness_read_history("Demo shop"),
                         [dict(read, agent="nova"), dict(read, agent="scouts"), dict(read, agent="vps"),
                          dict(read, agent="nova", job="deploy")])
        self.assertEqual(json.loads(hub.kv_get("readiness_read_history:Demo shop"))[3], "not a read")
        self.assertEqual(hub.kv_get("readiness_read_history:Other"), json.dumps({"agent": "scout"}))
        # what the kv scan cannot see: no read in any project's history is left under the old name
        stale = [(r["k"], k) for r in hub.q("SELECT k, v FROM kv WHERE k LIKE 'readiness_read_history:%'")
                 for k in json.loads(r["v"]) if isinstance(json.loads(r["v"]), list) and isinstance(k, dict)
                 and k.get("agent") == "scout"]
        self.assertEqual(stale, [])

    def test_a_rename_moves_the_agent_of_each_kept_readiness_denial(self):
        """T-14404 finding 2: GitHub's numbered denials of a project's reads (readiness_denials:<project>) keep the
        agent whose read was denied, and a pending read matches it by that agent. The agent follows
        readiness_agent_reads in each project: no denial stays under the old name, the numbers and the other agents'
        denials stay, so the renamed agent's pending read is still held and another agent's is not."""
        base = self.team_sha()
        deny = lambda seq, agent, repo="demo/shop": {"seq": seq, "agent": agent, "repo": repo, "what": "workflow",
                                                     "workflow": "build.yml", "ids": [41], "at": 1.0}
        hub.kv_set("readiness_denials:Demo shop", json.dumps(
            {"seq": 7, "kept": [deny(5, "scout"), deny(6, "scouts"), "not a denial", deny(7, "vps")]}, sort_keys=True))
        hub.kv_set("readiness_denials:Other", json.dumps(
            {"seq": 2, "kept": [deny(1, "vps", "other/site"), deny(2, "scout", "other/site")]}, sort_keys=True))
        hub.kv_set("readiness_denials:Odd", json.dumps(["scout"]))                   # not a value the hub wrote
        status, receipt = self.rename(base=base)
        self.assertEqual(status, 200, receipt)
        self.assertEqual(hub.readiness_denials("Demo shop"),
                         {"seq": 7, "kept": [deny(5, "nova"), deny(6, "scouts"), deny(7, "vps")]})
        self.assertEqual(json.loads(hub.kv_get("readiness_denials:Demo shop"))["kept"][2], "not a denial")
        self.assertEqual(hub.readiness_denials("Other"),
                         {"seq": 2, "kept": [deny(1, "vps", "other/site"), deny(2, "nova", "other/site")]})
        self.assertEqual(hub.kv_get("readiness_denials:Odd"), json.dumps(["scout"]))
        stale = [r["k"] for r in hub.q("SELECT k, v FROM kv WHERE k LIKE 'readiness_denials:%'")
                 if isinstance(json.loads(r["v"]), dict) and any(isinstance(k, dict) and k.get("agent") == "scout"
                                                                 for k in json.loads(r["v"])["kept"])]
        self.assertEqual(stale, [])
        build, flow = hub.READINESS_BUILD_JOB, {"workflow": "build.yml", "workflow_id": 41}
        held = lambda project, agent, repo, target: hub.readiness_denied_since(project, 4 if project == "Demo shop"
                                                                               else 0, agent, repo, build, target)
        self.assertTrue(held("Demo shop", "nova", "demo/shop", flow))      # the renamed agent's denial is still its own
        self.assertTrue(held("Other", "nova", "other/site", flow))
        self.assertFalse(held("Demo shop", "scout", "demo/shop", flow))    # a new agent of the old name has none
        self.assertFalse(held("Other", "vps", "other/site", {"workflow": "deploy.yml", "workflow_id": 42}))
        self.assertFalse(held("Demo shop", "vps", "demo/shop", {"workflow": "deploy.yml", "workflow_id": 42}))

    def test_a_rename_keeps_the_agents_saved_checks_its_own(self):
        """Live, 3 November 2026: a DevOps agent became otto, and the hub paused otto's watch, because its saved
        check still named the old name as the agent that answers for its code (wakeups.code_grant). A check from
        before plan P4 also names the agent that runs it (run_on). Another agent's check keeps its own name."""
        own = {"code": "saved", "sha256": "c" * 64, "bytes": 10, "code_by": "scout", "form": "lines", "args": {},
               "timeout_seconds": 20}
        checks = (("scout", own), ("scout", dict(own, run_on="scout")), ("vps", dict(own, code_by="vps")))
        ids = [hub.ins("INSERT INTO triggers(agent,state,revision,schedule,check_spec,task,late_minutes,"
                       "max_tasks_per_day,anchor,created,updated,request_id) "
                       "VALUES(?,'active',1,'{}',?,'{}',0,0,0,0,0,?)", (agent, json.dumps(spec), str(uuid.uuid4())))
               for agent, spec in checks]
        status, receipt = self.rename()
        self.assertEqual(status, 200, receipt)
        kept = [json.loads(hub.q1("SELECT check_spec FROM triggers WHERE id=?", (i,))["check_spec"]) for i in ids]
        self.assertEqual(kept, [dict(own, code_by="nova"), dict(own, code_by="nova", run_on="nova"),
                                dict(own, code_by="vps")])

    def test_a_server_that_moves_the_key_file_keeps_the_key_under_the_new_name(self):
        data = json.loads(hub.q1("SELECT data FROM server_status WHERE server='box'")["data"])
        hub.q("UPDATE server_status SET data=? WHERE server='box'", (json.dumps(dict(data, features=[hub.KEY_FEATURE])),))
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('scout',?,7,'enrolled')", ("a" * 64,))
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('nova',?,0,'owner')", ("b" * 64,))
        hub.q("INSERT INTO session_credentials(sha256,agent,kind,generation,created) VALUES('s','scout','chat','g',0)")
        status, receipt = self.rename()
        self.assertEqual(status, 200, receipt)
        self.assertEqual([dict(r) for r in hub.q("SELECT agent,sha256,created,source FROM agent_keys WHERE agent IN "
                                                 "('scout','nova')")],
                         [{"agent": "nova", "sha256": "a" * 64, "created": 7, "source": "enrolled"}])
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM session_credentials WHERE agent='nova' AND revoked IS NULL")["n"], 0)

    def test_a_call_that_waited_for_the_rename_is_not_told_that_the_key_is_gone(self):
        """A rename holds the hub's lock for its whole commit. A helper's poll that read the old name before it and
        waited for the lock read no key after it, and on `no_key` a helper deletes its key file (fleet.py), which is
        the file the rename's job then moves."""
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('scout',?,0,'enrolled')", (sha("key"),))
        agent_key, seen = hub.agent_key, []

        def the_rename_lands(name):
            if name == "scout" and not seen:
                seen.append(name)
                self.assertEqual(self.rename()[0], 200)
            return agent_key(name)
        with patch.object(hub, "agent_key", the_rename_lands):
            status, answer = self.request("/events/scout?after=-1&wait=0", source=OTHER,
                                          headers={"Authorization": "Bearer key", "X-Fleet-Client": "test"})
        self.assertEqual(seen, ["scout"])
        self.assertEqual((status, answer), (404, {"error": "unknown agent"}))

    def test_the_server_gets_a_rename_job_with_the_old_name_and_the_kept_user(self):
        status, receipt = self.rename()
        self.assertEqual(status, 200, receipt)
        self.assertEqual(self.service("/server/box/jobs", source=OTHER)[1]["jobs"], [
            {"id": receipt["job"], "kind": "rename", "agent": "nova", "runtime": "codex", "state": "queued",
             "was": "scout", "user": "fleet-scout"}])
        box = self.servers()[1]["box"]
        self.assertEqual((box["agents"], box["job"]["kind"], box["job"]["agent"], box["why"]),
                         (["nova"], "rename", "nova", ["has_agent", "busy"]))
        # a later job of that agent names its kept user too, so the server never builds fleet-nova
        self.job("box", receipt["job"], "done", "service")
        code, prepared = self.request("/ui/servers/box/prepare", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                                  "agent": "nova", "runtime": "claude"}, source=OWNER)
        self.assertEqual(code, 200, prepared)
        self.assertEqual(self.service("/server/box/jobs", source=OTHER)[1]["jobs"][0]["user"], "fleet-scout")

    def test_a_repeat_of_the_command_is_the_same_rename(self):
        request_id, base = str(uuid.uuid4()), self.team_sha()
        first = self.rename(base=base, request_id=request_id)
        again = self.rename(base=base, request_id=request_id)
        self.assertEqual((again[0], again[1]["job"], again[1]["replayed"]), (200, first[1]["job"], True))
        self.assertEqual(self.count("server_jobs"), 2)          # the install and one rename

    def test_the_same_name_with_a_new_spelling_changes_only_the_spelling(self):
        """The owner, 25 November 2026: "it doesn't let me use upper case the first letter of the bot! then everywhere
        it ends up showing lowercase". The name stays the id; a rename to the same name with a spelling commits that
        spelling alone: for the manager too, while the agent has an open task, and while its server is silent, since
        no record, file, key, job or session moves. Bugs: the route refuses it as "has this name already", or it runs
        a rename (a job, revoked sessions, moved records) for a change of capitals."""
        task = hub.ins("INSERT INTO tasks(title,owner,requester,state) VALUES('t','manager','scout','working')")
        hub.q("UPDATE server_status SET reported=reported-601 WHERE server='box'")
        plant("session_credentials", "agent", "scout")
        hub.q("INSERT OR IGNORE INTO agent_keys(agent,sha256,created,source) VALUES('scout',?,0,'enrolled')", ("a" * 64,))
        key = "SELECT agent, sha256 FROM agent_keys WHERE agent='scout'"
        jobs, keys = self.count("server_jobs"), [tuple(r) for r in hub.q(key)]
        before, team = self.head(), self.origin_team()
        status, receipt = self.rename(name="scout", spelling="ScOut")
        self.assertEqual(status, 200, receipt)
        self.assertEqual({k: receipt[k] for k in ("agent", "was", "server", "job", "spelling")},
                         {"agent": "scout", "was": "scout", "server": None, "job": None, "spelling": "ScOut"})
        self.assertEqual(self.origin_team(), dict(team, agents=dict(team["agents"], scout=dict(team["agents"]["scout"],
                                                                                              spelling="ScOut"))))
        files = git("--git-dir", str(self.root / "origin.git"), "diff", "--name-only", before, "main").split()
        self.assertEqual((files, receipt["revision"]), (["team.json"], self.head()))
        # no job, and its key stays: a rename takes the key back
        self.assertEqual((self.count("server_jobs"), [tuple(r) for r in hub.q(key)], len(keys)), (jobs, keys, 1))
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM session_credentials WHERE agent='scout' AND revoked IS NULL")["n"],
                         1)
        self.assertEqual(hub.q1("SELECT state FROM tasks WHERE id=?", (task,))["state"], "working")
        # the same spelling again is the name that it has; a spelling of another name is refused
        for spelling, status, words in (("ScOut", 409, "ScOut has this name already."),
                                        ("Nova", 400, "spelling must be the name scout")):
            code, answer = self.rename(name="scout", spelling=spelling)
            self.assertEqual(code, status, answer)
            self.assertIn(words, answer["error"])
        # The name in small letters is no spelling: it takes the kept one away, and the name with a capital is back.
        # Bug: the hub keeps "scout" and shows it in small letters everywhere, the owner's own complaint.
        status, receipt = self.rename(name="scout", spelling="scout")
        self.assertEqual((status, receipt.get("spelling"), "spelling" in self.origin_team()["agents"]["scout"]),
                         (200, None, False), receipt)
        code, answer = self.rename(name="scout", spelling="scout")
        self.assertEqual((code, answer.get("error")), (409, "Scout has this name already."))
        status, receipt = self.rename("manager", "manager", spelling="MANAGER")
        self.assertEqual((status, receipt.get("job"), self.origin_team()["agents"]["manager"]["spelling"]),
                         (200, None, "MANAGER"), receipt)

    def test_a_rename_that_stopped_is_given_again_by_the_command_that_gives_an_install_again(self):
        job = self.rename()[1]["job"]
        self.job("box", job, "failed", "service", "The service of scout did not stop.")
        status, again = self.add_agent("box", "nova", "codex", spelling="NoVa")
        self.assertEqual(status, 200, again)
        self.assertNotEqual(again["job"], job)
        # the job again, and nothing else: no spelling that the rename did not give (add_server_agent)
        self.assertEqual((again["spelling"], "spelling" in self.origin_team()["agents"]["nova"]), (None, False))
        shown = self.service("/server/box/jobs", source=OTHER)[1]["jobs"]
        self.assertEqual([(j["kind"], j["agent"], j["was"]) for j in shown], [("rename", "nova", "scout")])
        self.assertEqual(self.add_agent("box", "nova", "claude")[0], 409)    # another agent, not the same job again

    def test_on_a_mac_the_agent_keeps_the_one_user_of_its_server(self):
        self.joined()                                                       # mini, a Mac
        self.assertEqual(self.add_agent(agent="piper", spelling="Piper")[0], 200)
        self.job("mini", self.servers()[1]["mini"]["job"]["id"], "done", "sign_in", source=NEW)
        status, receipt = self.rename("piper", "ace")
        self.assertEqual(status, 200, receipt)
        self.assertNotIn("user", self.origin_team()["agents"]["ace"])
        # a rename with no spelling keeps none: "Piper" is no spelling of ace (owner feature agent_spelling)
        self.assertNotIn("spelling", self.origin_team()["agents"]["ace"])
        self.assertNotIn("user", self.service("/server/mini/jobs", source=NEW)[1]["jobs"][0])

    def test_refusals(self):
        def refused(status, words, *args, **kwargs):
            code, answer = self.rename(*args, **kwargs)
            self.assertEqual(code, status, answer)
            self.assertIn(words, answer["error"])
        refused(404, "Couldn't find this agent.", "nobody")
        refused(409, "The manager keeps its name.", "manager", "boss")
        refused(409, "Scout has this name already.", name="scout")
        refused(409, "An agent named Studio exists.", name="studio")
        hub.q("INSERT INTO agents(name) VALUES('gone')")                   # an agent removed by hand
        refused(409, "An agent named Gone was in this fleet before", name="gone")
        for name in ("Nova", "n", "owner", "hub", "nova\n", 5):
            self.assertEqual(self.rename(name=name)[0], 400, name)
        self.assertEqual(self.rename(extra="x")[0], 400)
        for spelling in ("Scout", "NOVA ", "Nov4", 5):       # a spelling is the new name with other capitals only
            self.assertEqual(self.rename(spelling=spelling)[0], 400, spelling)
        code, conflict = self.rename(base="0" * 64)
        self.assertEqual((code, conflict["sha256"]), (409, self.team_sha()))
        refused(409, "vps runs no Founderizer service", "vps", "vega")     # a machine from before servers
        task = hub.ins("INSERT INTO tasks(title,owner,requester,state) VALUES('t','manager','scout','working')")
        refused(409, "Scout has open tasks.")
        hub.q("UPDATE tasks SET state='completed' WHERE id=?", (task,))
        hub.q("UPDATE server_status SET reported=reported-601 WHERE server='box'")
        refused(409, "box hasn't checked in for 10 minutes")
        self.reading("box", source=OTHER, os_name="Ubuntu 24.04.1 LTS")
        login = hub.ins("INSERT INTO signin_jobs(agent,runtime,state,created,updated) VALUES('scout','codex','starting',?,?)",
                        (hub.now(), hub.now()))
        refused(409, "Sign-in is already in progress for Scout.")
        hub.q("UPDATE signin_jobs SET state='canceled' WHERE id=?", (login,))
        work = self.kit / "work"
        git("clone", "-q", str(self.root / "origin.git"), str(work))
        (work / "profiles" / "nova.md").write_text("# Profile: nova\n")
        git("add", "profiles/nova.md", cwd=work)
        git("commit", "-q", "-m", "a profile of an agent removed by hand", cwd=work)
        git("push", "-q", "origin", "HEAD:main", cwd=work)
        git("pull", "-q", "--ff-only", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        refused(409, "A profile for Nova is in the fleet already.")
        status, receipt = self.rename(name="vega")
        self.assertEqual(status, 200, receipt)
        refused(409, "box renames scout to vega now", "vega", "rigel")     # one job at a time on a server
        self.job("box", receipt["job"], "failed", "checkout")
        self.assertEqual(self.add_agent("box", "vega", "codex")[0], 200)   # its second try is a rename again
        self.assertEqual(self.servers()[1]["box"]["job"]["kind"], "rename")

    def test_an_install_that_stopped_comes_first(self):
        self.joined()
        self.assertEqual(self.add_agent(agent="piper")[0], 200)
        self.job("mini", self.servers()[1]["mini"]["job"]["id"], "failed", "sign_in", source=NEW)
        code, answer = self.rename("piper", "ace")
        self.assertEqual(code, 409, answer)
        self.assertIn("The install of Piper stopped. Try it again before you rename it.", answer["error"])

    def test_an_install_that_stopped_at_its_sign_in_is_done_once_a_later_sign_in_ended_done(self):
        """Two DevOps agents, 3 November 2026: each install stopped at its sign-in, the owner signed the
        agent in from the app afterwards, and it ran; only the stopped install refused its rename."""
        self.joined()
        self.assertEqual(self.add_agent(agent="piper")[0], 200)
        job = self.servers()[1]["mini"]["job"]
        self.job("mini", job["id"], "failed", "sign_in", "Claude Code did not sign in within 15 minutes.", source=NEW)
        stopped = hub.q1("SELECT updated FROM server_jobs WHERE id=?", (job["id"],))["updated"]
        signed = "INSERT INTO signin_jobs(agent,runtime,state,created,updated) VALUES('piper',?,'done',?,?)"
        hub.ins(signed, (job["runtime"], stopped - 9, stopped - 1))         # before it stopped: it says nothing
        self.assertEqual(self.rename("piper", "ace")[0], 409)
        hub.ins(signed, ("codex", stopped + 5, stopped + 9))                # another runtime says nothing either
        self.assertEqual(self.rename("piper", "ace")[0], 409)
        hub.ins(signed, (job["runtime"], stopped + 60, stopped + 90))
        hub.q("UPDATE server_jobs SET step='service' WHERE id=?", (job["id"],))
        self.assertEqual(self.rename("piper", "ace")[0], 409)               # one that stopped earlier is not done
        hub.q("UPDATE server_jobs SET step='sign_in' WHERE id=?", (job["id"],))
        status, receipt = self.rename("piper", "ace")
        self.assertEqual(status, 200, receipt)
        self.assertEqual(self.servers()[1]["mini"]["job"]["kind"], "rename")

    def test_team_json_takes_a_kept_user_only_for_a_worker_or_a_lead_and_one_agent_to_a_user(self):
        good = json.loads(json.dumps(hub.TEAM))
        good["agents"]["scout"]["user"] = "fleet-vps-old"
        hub.validate_team(good)
        for agent, user in (("scout", "vps"), ("scout", "fleet-Vps"), ("scout", "fleet-" + "a" * 27), ("scout", 5),
                            ("manager", "fleet-manager")):
            bad = json.loads(json.dumps(good))
            bad["agents"][agent]["user"] = user
            with self.assertRaises(ValueError, msg=(agent, user)):
                hub.validate_team(bad)
        twice = json.loads(json.dumps(good))
        twice["agents"]["vps"]["user"] = "fleet-lead"           # vps and lead are both on the machine vps
        # One OS user for each agent: the rule itself, without the running team's own breaches (test_os_users)
        with self.assertRaisesRegex(ValueError, "would share an account on vps"):
            hub.validate_team(twice, shared_ok=set())

    def test_team_json_takes_no_agent_named_owner_or_hub_and_no_name_with_a_final_newline(self):
        """The audit of 7 November 2026: `$` let "scout\\n" through every AGENT_NAME.match, and team.json took an
        agent named "owner" or "hub", which only the rename route refused. And a spelling is the name with other
        capitals, or absent (owner feature agent_spelling): a team.json written by hand with another one is refused,
        so that no app shows another agent's name. The Kelvin sign is "k" in small letters, and no letter of a name."""
        for spelling in ("ScOut", "SCOUT", "scout"):
            good = json.loads(json.dumps(hub.TEAM))
            good["agents"]["scout"]["spelling"] = spelling
            hub.validate_team(good)
        for spelling in ("Nova", "Scout ", "", None, 5, "Sco-ut"):
            bad = json.loads(json.dumps(hub.TEAM))
            bad["agents"]["scout"]["spelling"] = spelling
            with self.assertRaisesRegex(ValueError, "For agent scout, use the same capitalization the owner entered", msg=spelling):
                hub.validate_team(bad)
        self.assertEqual((hub.spelling_fits("kai", "\u212aai"), hub.spelling_fits("kai", "KAI")), (False, True))
        # the name in small letters passes, and is no spelling: the name with a capital stays
        self.assertEqual((hub.agent_spelling("scout", {"scout": {"spelling": "scout"}}),
                          hub.agent_name("scout", {"scout": {"spelling": "scout"}})), (None, "Scout"))
        for name in ("owner", "hub", "scout\n"):
            bad = json.loads(json.dumps(hub.TEAM))
            bad["agents"][name] = bad["agents"].pop("scout")
            with self.assertRaisesRegex(ValueError, "Check the agent name", msg=name):
                hub.validate_team(bad)
        self.assertIsNone(hub.AGENT_NAME.match("scout\n"))
        self.assertTrue(hub.AGENT_NAME.match("scout"))
        # The same `$` in the SSH user and the revision rules (Door's triage of 3 December 2026), through their callers
        machine = "vps"                                        # the fixture's machine with an access entry
        for user in ("root\n", "root"):
            team = json.loads(json.dumps(hub.TEAM))
            team["access"] = {machine: {"ssh_user": user}}
            if user == "root":
                hub.validate_team(team)
                continue
            with self.assertRaisesRegex(ValueError, "Check the username for remote access to vps", msg=user):
                hub.validate_team(team)
        for good, bad, said in (({"revision": "a" * 40}, {"revision": "a" * 40 + "\n"}, "Choose a valid saved version"),
                                ({"access": {"user": "root"}}, {"access": {"user": "root\n"}}, "access.user must be"),
                                ({"agents": {"scout": {"user": "fleet-scout"}}},
                                 {"agents": {"scout": {"user": "fleet-scout\n"}}}, "agents")):
            hub.validate_status(good)
            with self.assertRaisesRegex(ValueError, said, msg=bad):
                hub.validate_status(bad)


class Columns(unittest.TestCase):
    """The junction: every column whose name can hold an agent's name is one a rename moves (hub.AGENT_COLUMNS) or
    one named here with what it holds, so a lane that adds a table with an agent in it decides which it is."""

    NOT_AGENTS = {
        ("agent_keys", "agent"): "the key follows the name only with its server's job (hub.rename_rows)",
        ("server_made", "by"): "the SHA-256 of the client key that signed a server's record (F17 SP1)",
        ("owner_knowledge", "by"): "who wrote an owner's knowledge file in the hub's store (R15): the owner, also for "
                                   "a pressed team card and the hub's move of the files off the configuration ref",
        ("server_made_swept", "by"): "the SHA-256 of a client key whose files' records moved (F17 SP1)",
        ("attachments", "name"): "a file", ("calls", "name"): "a tool", ("chat_ignored", "sender"): "a chat handle",
        ("chat_ignored", "name"): "a person", ("chat_in", "sender"): "a chat handle", ("chat_out", "sender"): "a chat handle",
        ("chat_out", "recipient"): "a Discord user", ("chat_status", "name"): "a bot",
        ("chat_places", "added_by"): "the Telegram user who put a bot in a group or a channel (CHAT-APPS.md 19.5)",
        ("conversation_messages", "who"): "person, agent, owner or action", ("conversations", "sender"): "a chat handle",
        ("deposits", "machine"): "a machine", ("deposits", "recipient"): "a vault key", ("jobs", "target"): "a site",
        ("join_codes", "name"): "a server", ("join_codes", "agent"): "a first agent that does not exist yet", ("link_failures", "sender"): "a chat handle", ("owner_handles", "name"): "the owner",
        ("people", "name"): "a person", ("person_handles", "name"): "a person", ("place_codes", "machine"): "a machine",
        ("needs", "person"): "a person's id: the person of a join item (Founderizer for Teams, decision D72 a)",
        ("roles", "name"): "a role of people",
        ("place_hosts", "machine"): "a machine", ("placements", "target"): "a target", ("placements", "name"): "a variable",
        ("history_fts", "agent"): "the index's own key for an agent, which a rename keeps (hub.history_key)",
        ("placements", "machine"): "a machine", ("withdrawals", "machine"): "a machine",
        ("faults", "name"): "an exception class, or a tool of the hub's list (diagnostics.py)",
        ("first_stores", "machine"): "a machine",
        ("token_slots", "machine"): "a machine (UI-API.md 1.260)",
        ("egress_names", "name"): "a host's full name in the outgoing gate's records (UI-API.md 1.220)",
        ("home_items", "name"): "a file, process or port in an agent's home reading (UI-API.md 1.253)",
        ("door_record", "target"): "a host or a provider account of the door (DevOps plan C4)",
        ("door_record", "caller"): "the door's own record of who called it, kept as the door keeps it (plan C4)",
        ("needs", "replaced_by"): "the id of the item that took its place (owner API 1.274)",
        ("standing", "name"): "a KPI's title (lanes/agent-kpis.md)",
        ("kpi_changes", "asked_by"): "the owner's message (M-n) that asked for a KPI change (lanes/agent-kpis.md)",
        ("capp_clients", "name"): "a connected app's own name", ("capp_connections", "name"): "a connected app",
        ("capp_grants", "name"): "the connected app of an authorization code",
        ("capp_connections", "ended_by"): "what ended a connected app: owner, reuse, code_reuse, off, client or "
                                          "restore",
        ("acts", "by"): "who answered an act: a person ('P-<id>') or the owner (P1 T1, UI-API.md 1.366)",
        ("invite_asks", "name"): "the name that a person who asks to join gives (the join wire, section 8)",
        ("config_reads", "name"): "the reader of a keyed fetch of the configuration ref: an agent, a server, a "
                                  "server's vault program or the owner; a row counts only with the reader's key of "
                                  "now (key_made), so a name used again starts anew (hub.config_keyed_waits)",
        ("sqlite_sequence", "name"): "a table with AUTOINCREMENT, in SQLite's own count of its ids: state_changes, the "
                                     "journal of the owner's state, which a rename resets (hub.apply_team)",
        ("pages", "name"): "an artifact's folder name under pages/ (artifacts stage 1)",
        ("store_keys", "name"): "the name of a Secret in a cluster's store (the door's stage B, piece H-S)",
        ("store_keys", "target"): "a store's manifest and its project, as JSON (B-525)",
        ("pages", "made_by"): "the person id (people.id, NO_PERSON, or NULL) whose session made an artifact",
        ("page_versions", "made_by"): "the person id (people.id, NO_PERSON, or NULL) whose session wrote a version",
        ("page_lists", "name"): "a declared list name inside an artifact's page.json",
        ("page_rows", "by"): "who wrote an artifact row: owner, keeper, or a person id (P-<id>)",
        ("page_rows", "made_by"): "the person id (people.id, NO_PERSON, or NULL) whose session wrote a row",
        ("page_record", "by"): "who wrote an artifact audit record entry: owner, keeper, or P-<id>",
        ("page_record", "made_by"): "the person id (people.id, NO_PERSON, or NULL) whose session wrote an entry",
        ("page_usage", "by"): "whose kept bytes of an artifact a row counts: keeper, keeper:<person>, owner or P-<id> "
                              "(hub.page_writer); '' for the fleet's totals",
        ("needs", "later_by"): "which hand snoozed the card (request_hand: mac, iphone, api, etc.; owner API 1.428)",
    }
    WORDS = {"agent", "owner", "requester", "asker", "from_agent", "to_agent", "decided_by", "by", "sender", "recipient",
             "released_by", "paused_by", "created_by", "closed_by", "dropped_by", "name", "who", "machine", "target",
             "holder", "author", "runner", "approver", "caller",           # and every column whose name ends in _by
             "give_agent", "sign_in_agent",             # the agent of a card's Give, and of a card's sign-in (F6)
             "writer_agent",                            # the one agent that writes a list of an artifact (page_lanes)
             "checker"}                                 # the agent that checks an unknown outcome (owner API 1.324)
    NOT_AGENT_KV = {
        "answer_task:": "an answer task: its question's id (hub.ANSWER_KEY, B5's way up)",
        "project_case:": "a routed request's key: its case, with each routing attempt (hub.PROJECT_CASE)",
        "project_before:": "a task: the earlier task that a redacted handoff takes over (hub.PROJECT_BEFORE)",
        "project_task:": "a task: the routed request key that it carries (hub.PROJECT_TASK)",
        "readiness:": "a project's name: its readiness record's environments and repositories (hub.readiness_meta)",
        "readiness_denials:": "a project's name: GitHub's numbered denials of its readiness reads, newest 500, which a "
                              "pending read checks before it is saved (hub.readiness_denials); the agent inside each "
                              "follows readiness_agent_reads, so a rename moves it and a removal clears it "
                              "(hub.readiness_history_agents)",
        "readiness_changes:": "a project's name: the service, holder and grant changes of its readiness record",
        "readiness_target:": "a repository: the hub's newest reading of its build target, its default branch's head and "
                             "each workflow's id and newest run, with their history (hub.readiness_target)",
        "readiness_read_history:": "a project's name: the reads that a newer read of the same agent replaced; the "
                                   "agent inside each follows readiness_agent_reads, so a rename moves it and a "
                                   "removal deletes it (hub.readiness_history_agents)",
        "answer_raised:": "an answer task: the time of the raise of its card (hub.ANSWER_RAISED)",
        "browser_step:": "a task: the mark of a browser step (hub.STEP_KEY, B5 piece 4)",
        "mail_taint:": "a task: external email participants seen during the task (hub.MAIL_TAINT_KEY, Wave 5A)",
        "install_ended:": "a server: the mark of its install's end (hub.INSTALL_ENDED, F17 SP1)",
        "w1_held:": "a duty with a person: its person was told of a hold (hub.W1_HELD)",
        "w1_manager_held:": "a duty with a person: the manager was told of its runtime's hold (hub.W1_MANAGER_HELD)",
        "w1_sent:": "an unknown outcome of a run of a duty with a person: the hub's looks in Sent for it",
        "task_gmail_threads:": "a waking Gmail read-check task's authorized threads (hub.TASK_GMAIL_THREADS)",
        "task_gmail_shown:": "the mails of those threads that the task was shown (hub.TASK_GMAIL_SHOWN)",
        "check_fails:": "a wake-up rule",
        "wake_refused:": "a wake-up rule and the hash of the reason that its run could not wake (hub.WAKE_REFUSED)",
        "check_lost:": "a run of a check", "check_running:": "a machine check",
        "check_after:": "a machine check", "check_probe:": "a machine check",
        "check_queued:": "a machine check", "chat_removed:": "a chat app account",
        "chat_token_confirmed:": "a chat app account: the mark of the token that the owner's own hand saved "
                                 "(UI-API.md 1.395)",
        "conversation_brief:": "a conversation",
        "labels_filled:": "a kind of rows of the start's label fill: tasks or messages (b5-privacy.md, R1)",
        "outcome_seen:": "the first turn end after an unread question of an outcome check (an event id)",
        "deliver_files:": "a task", "deliver_secret:": "a task", "deliver_held:": "a task",
        "deliver_running:": "a task", "desktop_click:": "a Mac", "desktop_seen:": "a Mac", "desktop_told:": "a Mac",
        "desktop_linked:": "a Mac",
        "door_mode:": "a server of the door", "door_host:": "a host of the door", "door_untaken:": "a host of the door",
        "door_news:": "a host of the door", "history_outside:": "a task",
        "browser_room:": "a server", "browser_refused:": "a server", "browser_place:": "a task",     # build plan 04, S3
        "browser_place_told:": "a task", "browser_wake_held:": "a Needs-you item",
        "seen:": "a task, the manager's standing session, a conversation's own session, or an owner "
                 "chat's session (chat_seen_key), by its credential (seen_get)",
        "door_untaken_seen:": "a host of the door", "github_app_asked:": "a GitHub account or organization",
        "install_told:": "a server job", "key_swap_answered:": "a server", "key_swap_asked:": "a server",
        "key_swap_read:": "a server", "knowledge_read:": "a knowledge file", "read_base:": "a wake-up rule",
        "read_gap:": "a wake-up rule", "sign_in_refused:": "a task",
        "history:": "a stream of the history", "knowledge_asked:": "a knowledge file", "lead_unread:": "an unread item",
        "held_cut:": "a task",
        "limit_freed:": "a provider account: when usage readings ended a hold of it before its reset, and that reset "
                        "(hub.limit_freed)",
        "lost:": "a task", "mcp_renew:": "an MCP server: the manager's notice that its access ended or ends soon",
        "name_told:": "a machine", "owner_pin:": "a machine", "park_ended:": "a reminder",
        "review_rota_hold:": "a pull request and its head: why the opener of the reviews holds it",
        "row_floor:": "a table", "screen_frozen:": "a task", "screen_limit:": "a task", "screen_question:": "a task",
        "question_record:": "a task",
        "removal_kept:": "a task: open work of a removed person, whose result goes to the owner (hub.chat_result)",
        "screen_restart:": "a task", "standing_told:": "a conversation", "start_failed:": "a task",
        "stuck_notice:": "a task", "team_plan:": "a team card (a Needs-you item)", "team_plan_job:": "a server job",
        "turn_ack:": "a task", "turn_checked:": "a task", "turn_empty:": "a task", "no_tools:": "a task",
        "takeover_tries:": "a take-over's stop (an event)", "takeover_told:": "the owner's held answer (an event)",
        "kpi_spell:": "a KPI's standing item (lanes/agent-kpis.md)",
        "kpi_name_who:": "a KPI's standing item (lanes/agent-kpis.md)",
        "outputs_sent:": "a task: the digest and id of its folder in the hub's store (UI-API.md 1.365, R15)",
        "outputs_cleared:": "a task whose folder in the hub's store holds no file: a send or a removal cleared it",
        "outputs_early:": "a task: the attempt and count of its sends before delivery (UI-API.md 1.365)",
        "kpi_link_step:": "a KPI's standing item (lanes/agent-kpis.md)",
        "kpi_resetup_step:": "a KPI's standing item (lanes/agent-kpis.md)",
        "tags_told:": "a message of the owner's whose tagged agents the manager was told of (hub.tags_check)"}

    def test_every_column_that_can_hold_an_agent_is_placed(self):
        kept = hub.DB
        self.addCleanup(setattr, hub, "DB", kept)
        hub.DB = sqlite3.connect(":memory:", check_same_thread=False)
        hub.DB.row_factory = sqlite3.Row
        hub.DB.executescript(hub.SCHEMA)
        hub.migrate()
        found = set()
        for (table,) in hub.DB.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
            found |= {(table, c[1]) for c in hub.DB.execute(f"PRAGMA table_info({table})").fetchall()}
        moved = set(hub.AGENT_COLUMNS)
        self.assertEqual(len(moved), len(hub.AGENT_COLUMNS), "a column is named twice")
        self.assertEqual(moved - found, set(), "a column that the schema does not have")
        self.assertEqual(moved & set(self.NOT_AGENTS), set())
        self.assertEqual({c for c in found if c[1] in self.WORDS or c[1].endswith("_by")} - moved - set(self.NOT_AGENTS),
                         set(), "a column that can hold an agent's name and is on neither side: add it to "
                                "hub.AGENT_COLUMNS, or to NOT_AGENTS with what it holds")
        self.assertLessEqual(set(hub.AGENT_ROWS.items()), moved)
        self.assertLessEqual(set(hub.AGENT_LISTS), found)

    def test_every_kv_key_built_from_a_value_is_placed(self):
        """The audit of 7 November 2026: chased:, untaken:, listed:, duty_review:, checks_brief:, chat_team:, presence:
        and turn_ended: hold an agent's name, and a rename left them under the old one, so the agent was chased again
        or reviewed again. Every prefix the code builds a key from is placed: a rename moves it (hub.AGENT_KV,
        hub.AGENT_KV_SCOPED, hub.AGENT_KV_PAIRS), or it is named here with what it holds."""
        found = kv_prefixes(hub_source())
        placed = set(hub.AGENT_KV) | set(hub.AGENT_KV_SCOPED) | set(hub.AGENT_KV_PAIRS)
        self.assertEqual(len(placed), len(hub.AGENT_KV) + len(hub.AGENT_KV_SCOPED) + len(hub.AGENT_KV_PAIRS))
        self.assertEqual(placed & set(self.NOT_AGENT_KV), set())
        self.assertGreater(len(found), 30)              # the scan reads the keys, and not nothing
        # and the keys built from a string of the module (MEMORY_CLOSE_KEY + agent, f"{SEEN_KEY}{key}") or in a
        # variable first, also of a tuple (talk_guard, door_news)
        self.assertLessEqual({"memory_close:", "seen:", "talk_guard:", "door_news:"}, found)
        self.assertEqual(found - placed - set(self.NOT_AGENT_KV), set(),
                         "a kv key built from a value that is on neither side: add its prefix to hub.AGENT_KV (or "
                         "hub.AGENT_KV_SCOPED) when the value is an agent's name, or to NOT_AGENT_KV with what it holds")


class KeptUser(unittest.TestCase):
    """The OS user an agent keeps after a rename, as the installers and verify read it."""

    TEAM = {"hub": {"machine": "hub", "port": 8765},
            "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "box": "127.0.0.3"},
            "servers": {"box": {"kind": "linux", "user": "fleet"}},
            "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                       "nova": {"role": "worker", "runtime": "codex", "machine": "box", "can": [], "user": "fleet-scout"}}}

    def test_the_installers_make_and_list_the_kept_user(self):
        self.assertEqual(hubsetup.agent_user("nova", self.TEAM["agents"]["nova"]), "fleet-scout")
        self.assertEqual(hubsetup.agent_user("nova"), "fleet-nova")
        self.assertEqual(hubsetup.agent_user("nova", {"user": "root"}), "fleet-nova")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "team.json"
            path.write_text(json.dumps(self.TEAM))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                hubsetup.cmd_agent_list(type("Args", (), {"team": str(path), "machine": "box"})())
            self.assertEqual(out.getvalue(), "nova codex fleet-scout\n")
            with contextlib.redirect_stdout(io.StringIO()):
                made = hubsetup.agent_users(self.TEAM, "box", check=True, run=lambda script: (0, "exists=no\n", ""))
            self.assertEqual(made, [("nova", "fleet-scout", "would make")])

    def test_verify_reads_the_kept_user(self):
        users = {"fleet-scout": (4001, "/home/fleet-scout")}
        check = verify.Verify(hub.CODE_DIR, self.TEAM, "", platform="linux", me=("fleet", 1001),
                              passwd=users.get)
        self.assertEqual(check.agent_user("nova"), "fleet-scout")
        self.assertEqual(check.os_user("nova"), "fleet-scout")
        users.pop("fleet-scout")
        self.assertEqual(check.agent_user("nova"), check.me)         # a machine from before the move reads as before


class RenameService(ServerService):
    """server.py's rename job against this hub: scout is installed by the service, the owner renames it nova, and
    the service moves it under the OS user it has. `mv` runs for real here, as git does."""

    write_team = Rename.write_team

    def runner(self, answers=None):
        inner = super().runner(answers)

        def run(argv, cwd=None, timeout=120, env=None):
            user, folder, rest = self.becomes(argv)
            if rest[:1] == ["mv"] and (not user or user in self.made):
                self.commands.append((rest, folder or cwd, user))
                return self.mod.Service.command(rest, cwd=folder or cwd, timeout=timeout)
            return inner(argv, cwd, timeout, env)
        return run

    def renamed(self, svc, runtime):
        self.installed_agent(svc, runtime)
        status, receipt = self.owner("/ui/team/agents/scout/rename", base_sha256=self.team_sha(), name="nova")
        self.assertEqual(status, 200, receipt)
        return receipt

    def ran(self):
        return [" ".join(argv[1:] if argv[0] == __import__("sys").executable else argv)
                for argv, _cwd, _user in self.commands]

    def shared_key(self, home):
        """Scout shares its machine with vps, and has the key that `fleet.py key` made there and the owner registered,
        which is how an agent on a shared machine gets one. Returns the key."""
        team = self.origin_team()
        team["agents"]["vps"]["machine"] = "mini"
        self.write_team(team)
        self.assertTrue(hub.shared_machine("scout"))
        with patch.object(fleet, "HOME", str(home / ".fleet")):
            digest = fleet.make_key("scout")
        status, answer = self.owner("/ui/team/agents/scout/key", sha256=digest)
        self.assertEqual(status, 200, answer)
        return (home / ".fleet" / "agent-scout.key").read_text().strip()

    def helper_is_back(self, home, key, held=False):
        """The helper of nova on that machine: it has its key, so it asks to register nothing and leaves no pending
        key, and the hub knows it. On a shared machine a key that a helper made stays refused: the owner registers
        those. `held`: nova shares its OS user with another agent, so no session of it opens (test_os_users)."""
        with patch.object(fleet, "HOME", str(home / ".fleet")), \
                patch.object(fleet, "http", side_effect=AssertionError("a helper with its key registers nothing")):
            self.assertEqual(fleet.load_agent_key("nova"), key)
            self.assertTrue(fleet.enroll_key("nova"))
        self.assertEqual([p.name for p in (home / ".fleet").glob("agent-*")], ["agent-nova.key"])
        self.assertEqual(oct((home / ".fleet" / "agent-nova.key").stat().st_mode & 0o777), "0o600")
        headers = {"Content-Type": "application/json", "X-Fleet-Client": "test", "Authorization": "Bearer " + key}
        status, answer = self.request("/events/nova?after=-1&wait=0", None, headers=headers, source=NEW)
        self.assertEqual(status, 200, answer)
        status, answer = self.request("/helper/session/nova", {"kind": "chat", "generation": "test-generation"},
                                      headers=headers, source=NEW)
        self.assertEqual((status, answer.get("auth")), (403, "os_user_shared") if held else (200, None), answer)
        self.assertEqual(self.request("/helper/key/nova", {"sha256": sha("a key of its own")}, source=NEW),
                         (409, {"error": "this machine has several agents: the owner registers their keys"}))
        self.assertEqual(hub.q1("SELECT sha256 FROM agent_keys WHERE agent='nova'")["sha256"], sha(key))

    def test_on_a_shared_mac_the_key_keeps_the_agent_in_the_hub(self):
        """30 October 2026: an agent renamed on a Mac that runs five agents under one OS user. Its job ended done and
        the agent stayed out, with "agent key not registered (409)" in its log, until a key was registered by hand.
        Since 10 November 2026 a Mac runs one agent, and the agents of a Mac from before that are held until each
        moves (test_os_users): the renamed one keeps its key all the same."""
        self.join_by_script(self.code()["code"])
        svc = self.service(platform="darwin", answers={"launchctl print": (1, "", "not loaded")})
        self.installed_agent(svc, "claude")
        key = self.shared_key(self.home)
        status, receipt = self.owner("/ui/team/agents/scout/rename", base_sha256=self.team_sha(), name="nova")
        self.assertEqual(status, 200, receipt)
        svc.loop(rounds=1)
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.helper_is_back(self.home, key, held=True)

    def test_on_a_shared_linux_server_the_key_moves_in_the_home_of_the_kept_user(self):
        self.join_by_script(self.code("mini", "linux")["code"], kind="linux")
        svc = self.service()
        self.installed_agent(svc, "codex")
        home = self.homes / "fleet-scout"
        key = self.shared_key(home)
        status, receipt = self.owner("/ui/team/agents/scout/rename", base_sha256=self.team_sha(), name="nova")
        self.assertEqual(status, 200, receipt)
        svc.loop(rounds=1)
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.helper_is_back(home, key)
        ran, moved = self.ran(), f"mv -f {home}/.fleet/agent-scout.key {home}/.fleet/agent-nova.key"
        self.assertLess(ran.index("tmux kill-session -t =fleet-scout:"), ran.index(moved))    # the old helper has stopped
        self.assertLess(ran.index(moved), ran.index("fleet.py service nova"))               # the new one has its key
        self.assertEqual({user for _argv, _cwd, user in self.commands}, {"fleet-scout"})

    def test_a_key_that_does_not_move_fails_the_job_and_the_second_try_ends_it(self):
        self.join_by_script(self.code("mini", "linux")["code"], kind="linux")
        svc = self.service()
        self.installed_agent(svc, "codex")
        home = self.homes / "fleet-scout"
        key = self.shared_key(home)
        (home / ".fleet").chmod(0o500)
        self.addCleanup((home / ".fleet").chmod, 0o700)
        status, receipt = self.owner("/ui/team/agents/scout/rename", base_sha256=self.team_sha(), name="nova")
        self.assertEqual(status, 200, receipt)
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"], shown["detail"]),
                         ("failed", "service", "The key of Nova could not take its new name. Try again."))
        self.assertNotIn("fleet.py service nova", self.ran())       # never a helper without its key
        (home / ".fleet").chmod(0o700)
        self.assertEqual(self.add_agent(agent="nova", runtime="codex")[0], 200)
        svc.loop(rounds=1)
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.helper_is_back(home, key)

    def test_on_linux_the_agent_keeps_its_user_its_runtime_and_its_sign_in(self):
        self.join_by_script(self.code("mini", "linux")["code"], kind="linux")
        svc = self.service()
        receipt = self.renamed(svc, "codex")
        made = dict(self.made)
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["kind"], shown["state"], shown["step"]),
                         (receipt["job"], "rename", "done", "service"), shown)
        self.assertEqual(self.made, made, "no new OS user, so no new runtime and no new sign-in")
        home = self.homes / "fleet-scout"
        self.assertFalse((home / "fleet-scout").exists())
        self.assertEqual((home / "fleet-nova" / ".git" / "fleet-server").read_text(), "nova\n")
        self.assertIn("nova", json.loads((home / "fleet-nova" / "team.json").read_text())["agents"])
        self.assertEqual(self.ran(), [
            f"mv {home}/fleet-scout {home}/fleet-nova",
            "systemctl --user disable --now fleet-scout.service", "systemctl --user is-active fleet-scout.service",
            f"rm -f {home}/.config/systemd/user/fleet-scout.service", "systemctl --user daemon-reload",
            "tmux kill-session -t =fleet-scout:",
            # the key that its install made in its home takes the new name (carry_key)
            f"mv -f {home}/.fleet/agent-scout.key {home}/.fleet/agent-nova.key",
            "-c import worker_install; print(worker_install.trust_codex_checkout())", "fleet.py service nova",
            "systemctl --user enable --now fleet-nova.service"])
        self.assertEqual({user for _argv, _cwd, user in self.commands}, {"fleet-scout"})
        self.assertEqual(self.count("signin_jobs"), 0)
        svc.loop(rounds=1)                                  # nothing more to do
        self.assertEqual(len(self.commands), 10)

    def test_a_rename_that_stopped_between_its_move_and_its_mark_ends_at_its_next_try(self):
        """The rename moves the checkout to the new name, then marks it as the new name's. A try that stopped between
        the two (a stop of this service, a restart of the machine) left the folder of the new name with the old
        name's mark, and each next try stopped at the checkout: "was not made by Founderizer". Now the next try marks
        it as the new name's and ends the rename."""
        self.join_by_script(self.code("mini", "linux")["code"], kind="linux")
        svc = self.service()
        self.renamed(svc, "codex")
        home, real = self.homes / "fleet-scout", svc.mark

        def mark(folder, agent, user=None):     # the service stops right after the move
            svc.mark = real
            raise RuntimeError("the service stopped")
        svc.mark = mark
        with patch("sys.stderr", new_callable=io.StringIO):
            svc.loop(rounds=1)
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "failed")
        self.assertFalse((home / "fleet-scout").exists())
        self.assertEqual((home / "fleet-nova" / ".git" / "fleet-server").read_text(), "scout\n")
        status, again = self.add_agent(agent="nova", runtime="codex")       # Try again: the rename's job again
        self.assertEqual(status, 200, again)
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["kind"], shown["state"], shown["step"]), ("rename", "done", "service"), shown)
        self.assertEqual((home / "fleet-nova" / ".git" / "fleet-server").read_text(), "nova\n")

    def test_on_a_mac_the_checkout_and_the_launch_agent_move(self):
        self.join_by_script(self.code()["code"])
        svc = self.service(platform="darwin", answers={"launchctl print": (1, "", "not loaded")})
        self.renamed(svc, "claude")
        svc.loop(rounds=1)
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.assertFalse((self.home / "fleet-scout").exists())
        self.assertEqual((self.home / "fleet-nova" / ".git" / "fleet-server").read_text(), "nova\n")
        uid = __import__("os").getuid()
        self.assertEqual(self.ran(), [
            f"mv {self.home}/fleet-scout {self.home}/fleet-nova", f"launchctl bootout gui/{uid}/com.agentfleet.scout",
            f"rm -f {self.home}/Library/LaunchAgents/com.agentfleet.scout.plist",
            f"launchctl print gui/{uid}/com.agentfleet.scout", "tmux kill-session -t =fleet-scout:",
            f"mv -f {self.home}/.fleet/agent-scout.key {self.home}/.fleet/agent-nova.key",
            "fleet.py service nova", f"launchctl print gui/{uid}/com.agentfleet.nova",
            f"launchctl bootstrap gui/{uid} {self.home}/Library/LaunchAgents/com.agentfleet.nova.plist"])
        self.assertNotIn("user", self.origin_team()["agents"]["nova"])

    def test_a_service_that_does_not_stop_fails_the_job_and_the_second_try_ends_it(self):
        self.join_by_script(self.code("mini", "linux")["code"], kind="linux")
        answers = {"systemctl --user is-active fleet-scout.service": (0, "active\n", "")}
        svc = self.service(answers=answers)
        self.renamed(svc, "codex")
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"]), ("failed", "service"))
        self.assertIn("The service of Scout did not stop.", shown["detail"])
        self.assertNotIn("fleet.py service nova", self.ran())
        answers.clear()
        self.assertEqual(self.add_agent(agent="nova", runtime="codex")[0], 200)
        svc.loop(rounds=1)
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.assertEqual(self.ran().count("fleet.py service nova"), 1)
        self.assertEqual(self.ran().count(f"mv {self.homes}/fleet-scout/fleet-scout {self.homes}/fleet-scout/fleet-nova"), 1)

    def test_a_prepare_job_after_a_rename_works_in_the_kept_users_home(self):
        self.join_by_script(self.code("mini", "linux")["code"], kind="linux")
        self.runtimes("codex")                              # Claude Code is installed by the prepare job
        svc = self.service()
        self.renamed(svc, "codex")
        svc.loop(rounds=1)
        self.commands.clear()
        code, answer = self.request("/ui/servers/mini/prepare", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                                 "agent": "nova", "runtime": "claude"}, source=OWNER)
        self.assertEqual(code, 200, answer)
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["kind"], shown["state"]), ("prepare", "done"), shown)
        self.assertEqual({user for _argv, _cwd, user in self.commands}, {"fleet-scout"})
        self.assertNotIn("fleet-nova", self.made)


if __name__ == "__main__":
    unittest.main()
