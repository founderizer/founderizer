"""An agent moves to an empty server (owner feature agent_move, UI-API.md 1.74, DevOps plan C7): one commit of
team.json, the install job on the new server, and the end of the old session, for a worker and for the manager; the
refusals; the second try of a failed install; and the old helper, which ends its own sessions and service when the hub
answers it `moved`."""
import json
import unittest
from unittest.mock import patch

import fleet
import hub
from test_servers import HUB, NEW, OTHER, OWNER, Servers, git
from leftovers import scratch_home

SPARE = "127.0.0.11"            # the address of the empty server that the agent moves to


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real home folder (leftovers.scratch_home)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(cls(name) for cls in (Move, OldHelper) for name in cls.__dict__
                              if name.startswith("test_"))


class Move(Servers):
    """scout is a Codex worker on the Linux server box; spare is an empty Linux server that joined with a code."""

    def setUp(self):
        super().setUp()
        self.joined("box", "linux", source=OTHER, user="fleet")
        status, receipt = self.add_agent("box", "scout", "codex")
        self.assertEqual(status, 200, receipt)
        self.job("box", receipt["job"], "done", "sign_in", source=OTHER)
        self.joined("spare", "linux", source=SPARE, user="fleet")

    def job(self, server, job, state, step, detail=None, source=SPARE):
        status, answer = self.service(f"/server/{server}/jobs/{job}", {"state": state, "step": step, "detail": detail},
                                      source=source)
        self.assertEqual(status, 200, answer)

    def move(self, agent="scout", server="spare", base=None, **extra):
        return self.owner(f"/ui/team/agents/{agent}/move", **dict(dict(base_sha256=base or self.team_sha(),
                                                                       server=server), **extra))

    def head(self):
        return git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main")

    def targets(self, agent="scout"):
        """GET /ui/team/agents/<agent>/move: the read, and its rows by server."""
        status, read = self.request(f"/ui/team/agents/{agent}/move?db=test-generation", source=OWNER)
        self.assertEqual(status, 200, read)
        return read, {s["name"]: s for s in read["servers"]}

    def test_the_read_offers_each_server_that_the_move_takes_and_no_other(self):
        """F1 P7 of the owner's feedback (22 November 2026: "The Server row becomes a menu"): the menu of an agent's
        Server row lists the servers of this read with `to` true. The read runs the move's own checks with no write
        (move_findings), so each server that it offers takes the move, and the move refuses each server that it does
        not offer: a menu with a server that the move refuses gives the owner a press that only says no. A turn and an
        open job are waits (F1 P3) and leave a server in the menu; a silent server is not in it (his approved picture);
        an open sign-in is a wait too, so a refusal's line stays while it is open."""
        head = self.head()
        with patch.object(hub, "HUB_KIND", "mac"):      # this hub's own server can take no agent at all
            read, rows = self.targets()
        self.assertEqual((read["agent"], read["server"], read["db"]), ("scout", "box", "test-generation"))
        # the own server of a hub that takes no agents: hub_machine alone while F1 P8 is held (test_hub_shared.Later)
        self.assertEqual({n: (r["to"], r["why"], r["waits"]) for n, r in rows.items()},
                         {"hub": (False, ["hub_machine"], []),
                          "vps": (False, ["no_service", "one_os_user"], []),
                          "mac-studio": (False, ["no_service"], []),
                          "box": (False, ["runs_here"], []),
                          "spare": (True, [], [])})
        self.assertEqual({k: rows["spare"][k] for k in ("kind", "hub", "agents", "share_hub")},
                         {"kind": "linux", "hub": False, "agents": 0, "share_hub": False})
        self.assertEqual((rows["hub"]["hub"], rows["box"]["agents"]), (True, 1))
        # waits leave the server in the menu (an open sign-in too), and a silent server goes
        with patch.object(hub, "running_turns", lambda owner=None, t0=None: [7] if owner == "scout" else []):
            self.assertEqual(self.targets()[1]["spare"]["waits"], ["turn"])
        t0 = hub.now()
        job = hub.ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,created,updated) VALUES(?,?,?,?,?,?,?)",
                      ("spare", "prepare", "other", "claude", "running", t0, t0))
        self.assertEqual((self.targets()[1]["spare"]["to"], self.targets()[1]["spare"]["waits"]), (True, ["job"]))
        self.assertEqual(self.move()[0], 409)                  # with no wait (F1 P3), a wait is still a refusal
        hub.q("UPDATE server_jobs SET state='done' WHERE id=?", (job,))
        with patch.object(hub, "open_login", lambda agent: {"runtime": "codex"} if agent == "scout" else None):
            spare = self.targets()[1]["spare"]          # a wait: the move refuses it until F1 P3, whose move ends it
            self.assertEqual((spare["to"], spare["waits"]), (True, ["signin"]))
        hub.q("UPDATE server_status SET reported=0 WHERE server='spare'")
        self.assertEqual((self.targets()[1]["spare"]["to"], self.targets()[1]["spare"]["why"]), (False, ["offline"]))
        status, answer = self.move()
        self.assertEqual((status, answer["code"]), (409, "server_silent"))
        self.assertEqual(self.reading("spare", source=SPARE, os_name="Ubuntu 24.04.1 LTS")[0], 200)
        # each server that the read does not offer refuses the move, and writes nothing
        with patch.object(hub, "HUB_KIND", "mac"):
            for name, row in sorted(rows.items()):
                if not row["to"]:
                    status, answer = self.move(server=name)
                    self.assertEqual(status, 409, (name, answer))
        self.assertEqual(self.head(), head)
        # the one that it offers takes it, and then the read says so: the old server is free now
        status, receipt = self.move()
        self.assertEqual(status, 200, receipt)
        read, rows = self.targets()
        self.assertEqual((read["server"], rows["spare"]["why"], rows["box"]["to"]), ("spare", ["runs_here"], True))
        # a read for an agent that the hub does not list, and for another generation of the hub
        self.assertEqual(self.request("/ui/team/agents/nobody/move?db=test-generation", source=OWNER)[0], 404)
        status, answer = self.request("/ui/team/agents/scout/move?db=another", source=OWNER)
        self.assertEqual((status, answer.get("code")), (409, "hub_changed"))
        self.assertIn("agent_move_targets", self.request(source=OWNER)[1]["ui_features"])

    def test_the_read_names_an_agent_whose_logins_a_move_would_drop(self):
        """The validator's M4 (23 November 2026): until the logins follow a move (F1 P5), the Server menu offers no move
        of an agent that a move would leave without them, so one press drops nothing with no word. `logins`: the owner
        signed a grant of one of its secrets for its server, which reaches no other server; a secret of the grantable
        pool reaches each one; while the hub cannot read the central vault's record, each agent with a secret.
        `manager_vault`: the Fleet Manager with a vault, which a move sets to none."""
        ref = "bws://00000000-0000-4000-8000-000000000001"
        self.assertEqual(self.targets()[0]["stays"], [])
        team = self.origin_team()
        team["agents"]["scout"]["secrets"] = {ref: "use"}
        team["agents"]["manager"]["vault"] = "broker"
        self.write_team(team)
        with patch.dict(hub.CENTRAL, status=None):
            self.assertEqual(self.targets()[0]["stays"], ["logins"])
        with patch.dict(hub.CENTRAL, status={"grants": [{"login": ref, "machine": "box"}], "pool": []}):
            self.assertEqual(self.targets()[0]["stays"], ["logins"])
        with patch.dict(hub.CENTRAL, status={"grants": [{"login": ref, "machine": "box"}], "pool": [ref]}):
            self.assertEqual(self.targets()[0]["stays"], [])
        with patch.dict(hub.CENTRAL, status={"grants": [{"login": ref, "machine": "vps"}], "pool": []}):
            self.assertEqual(self.targets()[0]["stays"], [])
        self.assertEqual(self.targets("manager")[0]["stays"], ["manager_vault"])

    def test_a_move_is_one_commit_an_install_job_and_the_end_of_the_old_records(self):
        team = self.origin_team()
        team["agents"]["scout"].update(vault="broker", vault_recipient="age1" + "q" * 58)
        (self.kit / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        git("commit", "-q", "-am", "scout has its machine's vault", cwd=self.kit)
        git("push", "-q", "origin", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = json.loads(json.dumps(team))         # the hub's own copy, which the move changes
        hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('scout',?,0,'enrolled')", ("a" * 64,))
        hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES('scout','{}',?)", (hub.now(),))
        hub.q("INSERT INTO session_credentials(sha256,agent,kind,generation,created) VALUES(?,?,?,?,?)",
              ("c" * 64, "scout", "task", "test-generation", hub.now()))
        hub.kv_set("default_vault:scout", 1)
        before = self.head()
        status, receipt = self.move()
        self.assertEqual(status, 200, receipt)
        self.assertEqual({k: receipt[k] for k in ("agent", "server", "was", "replayed")},
                         {"agent": "scout", "server": "spare", "was": "box", "replayed": False})
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-list", "--count", f"{before}..main"), "1")
        self.assertEqual(receipt["revision"], self.head())
        after = self.origin_team()["agents"]["scout"]
        expected = dict(team["agents"]["scout"], machine="spare", vault="none")
        expected.pop("vault_recipient")
        self.assertEqual(after, expected)
        self.assertEqual(hub.agents()["scout"]["machine"], "spare")
        job = hub.q1("SELECT * FROM server_jobs WHERE id=?", (receipt["job"],))
        self.assertEqual((job["server"], job["kind"], job["agent"], job["runtime"], job["state"]),
                         ("spare", "install", "scout", "codex", "queued"))
        self.assertIsNone(hub.agent_key("scout"))           # its helper on spare enrolls its own key
        self.assertIsNone(hub.q1("SELECT 1 FROM machine_status WHERE agent='scout'"))
        self.assertIsNotNone(hub.q1("SELECT revoked FROM session_credentials WHERE agent='scout'")["revoked"])
        self.assertIsNone(hub.kv_get("default_vault:scout"))        # the sweep gives it the new machine's vault
        self.assertEqual(hub.kv_get("moved_from:scout"), "box")
        said = hub.q1("SELECT text FROM events WHERE agent='manager' AND text LIKE '%moved scout%'")
        self.assertIn("from box to the server spare", said["text"])
        _, view = self.servers()
        self.assertEqual((view["box"]["agents"], view["spare"]["agents"]), ([], ["scout"]))

    def test_a_move_leaves_the_right_account_of_a_renewal_to_the_agents_that_stay(self):
        """The renewal of a shared sign-in ended with another account. The mover's other sign-ins go with it."""
        unit = ("box", "claude", 1001)
        for reason in ("other_account", "canceled"):
            hub.q("INSERT INTO signin_jobs(agent,runtime,state,reason,renew,unit,expected,created,updated) "
                  "VALUES('scout','claude','failed',?,1,?,'2@example.com',?,?)",
                  (reason, hub.unit_key(unit), hub.now(), hub.now()))
        with patch.object(hub, "sign_in_unit", lambda agent, runtime, reads=None: unit):
            status, receipt = self.move()
            self.assertEqual(status, 200, receipt)
            self.assertEqual([(r["agent"], r["reason"]) for r in hub.q("SELECT * FROM signin_jobs")],
                             [("manager", "other_account")])

    def test_the_old_machine_hears_moved_and_the_new_one_is_scout(self):
        status, receipt = self.move()
        self.assertEqual(status, 200, receipt)
        status, answer = self.request("/worker/install/scout", source=OTHER)
        self.assertEqual((status, answer.get("auth")), (403, "moved"))
        status, answer = self.request("/events/scout?delivery=1&after=0&wait=0", source=OTHER)      # the helper's poll
        self.assertEqual((status, answer.get("auth")), (403, "moved"))
        status, answer = self.request("/worker/install/scout", source="127.0.0.12")      # never scout's machine
        self.assertEqual(status, 403)
        self.assertNotIn("auth", answer)
        self.assertEqual(self.request("/worker/install/scout", source=SPARE)[0], 200)
        self.assertEqual(self.request("/worker/install/studio", source="127.0.0.5")[0], 200)   # the others stay

    def test_a_status_report_that_waited_for_the_move_is_not_the_new_machines(self):
        """The old machine's helper had sent it before the move, and the hub wrote it after. Until the helper on the new
        machine reported, scout's row had the readings of the old one."""
        report = {"os": {"name": "Ubuntu 24.04.1 LTS"},
                  "access": {"user": "fleet-scout", "ssh": True, "screen_sharing": None}}
        real, done = hub.validate_status, []

        def meanwhile(data):
            result = real(data)
            if not done:
                done.append(True)
                self.assertEqual(self.move()[0], 200)
            return result
        with patch.object(hub, "validate_status", meanwhile):
            status, answer = self.request("/helper/status/scout", report, source=OTHER)
        self.assertEqual((status, answer.get("auth"), done), (403, "moved", [True]), answer)
        self.assertIsNone(hub.q1("SELECT 1 FROM machine_status WHERE agent='scout'"))
        self.assertEqual(self.request("/helper/status/scout", report, source=SPARE)[0], 200)

    def test_a_failed_install_there_goes_again_with_the_same_command_and_no_new_commit(self):
        status, receipt = self.move()
        self.assertEqual(status, 200, receipt)
        self.job("spare", receipt["job"], "failed", "runtime", "Codex could not be installed.")
        head = self.head()
        status, again = self.move()
        self.assertEqual(status, 200, again)
        self.assertEqual((again["revision"], again["was"], self.head()), (head, "spare", head))
        self.assertEqual(hub.q1("SELECT kind, state FROM server_jobs WHERE id=?", (again["job"],))["state"], "queued")
        self.assertEqual(hub.kv_get("moved_from:scout"), "box")         # the machine it left is still the old one
        self.job("spare", again["job"], "done", "sign_in")
        status, answer = self.move()
        self.assertEqual((status, answer["error"]), (409, "Scout runs on spare already."))

    def test_the_manager_moves_off_the_hub(self):
        status, receipt = self.move("manager")
        self.assertEqual(status, 200, receipt)
        self.assertEqual((receipt["was"], self.origin_team()["agents"]["manager"]["machine"]), ("hub", "spare"))
        self.assertEqual(hub.server_agents("hub"), [])
        self.assertEqual(self.request("/worker/install/manager", source=HUB)[1].get("auth"), "moved")

    def test_refusals(self):
        self.assertEqual(self.move("nobody")[0], 404)
        self.assertEqual(self.move(server="nowhere")[0], 404)
        status, answer = self.move(server="vps")
        self.assertEqual((status, answer["error"]), (409, "Founderizer can't manage vps because this server was "
                                                          "connected without a connection code."))
        status, answer = self.move(server="box")            # box has scout already
        self.assertEqual((status, answer["error"]), (409, "Scout runs on box already."))
        status, answer = self.move("vps", server="box")
        # one OS user for each agent: a Linux server takes a second agent, each with its own user, once its service
        # gives a new agent its key (test_os_users.Moves)
        self.assertEqual((status, answer["error"]), (409, "box uses an older version of Founderizer. Update Founderizer "
                                                          "on that server before adding a second agent."))
        # A move between kinds is allowed since 10 November 2026 (one OS user for each agent): test_os_users.Moves
        with patch.object(hub, "running_turns", lambda owner=None, t0=None: [7] if owner == "scout" else []):
            status, answer = self.move()
        self.assertEqual((status, answer["error"]), (409, "Scout is working right now. Move the agent when it "
                                                          "finishes."))
        with patch.object(hub, "open_login", lambda agent: {"runtime": "codex"} if agent == "scout" else None):
            self.assertEqual(self.move()[0], 409)
        status, answer = self.move(base="0" * 64)
        self.assertEqual(status, 409)
        self.assertIn("sha256", answer)
        self.assertEqual(self.move(server="Spare!")[0], 400)
        self.assertEqual(self.move(name="x")[0], 400)
        hub.q("UPDATE server_status SET reported=0 WHERE server='spare'")
        status, answer = self.move()
        self.assertEqual((status, answer["error"]), (409, "spare hasn't checked in for 10 minutes. Make sure it's on."))
        self.assertEqual(self.origin_team()["agents"]["scout"]["machine"], "box")
        self.assertIsNone(hub.kv_get("moved_from:scout"))

    def test_not_to_the_hubs_own_server_or_one_with_an_open_job(self):
        # The hub's server of a hub that takes no agents has no server service, and its address cannot join with a
        # code: the true reason comes first, never "hub has no server service: it did not join with a join code" (F1
        # of the owner's feedback, 22 November 2026). With a service there: test_hub_shared, test_manager_server.
        status, answer = self.move("vps", server="hub")
        self.assertEqual((status, answer["error"], answer.get("why")),
                         (409, "No agent runs on the hub's server.", ["hub_machine"]))
        status, receipt = self.move()
        self.assertEqual(status, 200, receipt)
        status, answer = self.move("vps", server="spare")
        self.assertEqual((status, answer["error"]), (409, "spare installs scout now"))


    def test_not_while_its_own_server_works_on_a_job(self):
        """An install on its own server could still give it that server's key (hub.install_key; the review of 3
        November 2026)."""
        t0 = hub.now()
        hub.ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,created,updated) VALUES(?,?,?,?,?,?,?)",
                ("box", "prepare", "scout", "claude", "running", t0, t0))
        status, answer = self.move()
        self.assertEqual((status, answer["error"]), (409, "box prepares a provider for scout now"))

    def door_on_box(self, holder, servers):
        """`holder` holds `servers` through the door; box's service gives a new agent its key, and scout has its own
        (test_os_users.Moves), so that only the door's rule is left to refuse a move onto box."""
        self.assertEqual(self.reading("box", source=OTHER, os_name="Ubuntu 24.04.1 LTS",
                                      features=[hub.INSTALL_KEY])[0], 200)
        hub.q("INSERT OR REPLACE INTO agent_keys(agent,sha256,created,source) VALUES('scout',?,0,'server')",
              ("e" * 64,))
        team = self.origin_team()
        team["agents"][holder]["servers"] = servers
        self.write_team(team)

    def test_no_agent_moves_onto_the_server_of_an_agent_that_holds_servers_through_the_door(self):
        """The door knows a caller by its server's address alone (door.py): an agent beside scout would call the door
        as scout, with scout's servers. Add agent refuses such a server with door_caller, and since F1 of the owner's
        feedback (22 November 2026) a move does too."""
        self.door_on_box("scout", {"web-1": "fix"})
        head = self.head()
        status, answer = self.move("vps", server="box")
        self.assertEqual((status, answer.get("why"), answer.get("agents")), (409, ["door_caller"], ["scout"]), answer)
        self.assertEqual(answer["error"], "Scout holds servers through the door and runs alone on box, by which the "
                                          "door knows it: an agent goes to another server.")     # not "a new agent"
        self.assertEqual((self.head(), self.origin_team()["agents"]["vps"]["machine"]), (head, "vps"))
        # and the read of where vps can move (F1 P7) does not offer box: the same check
        box = self.targets("vps")[1]["box"]
        self.assertEqual((box["to"], box["why"]), (False, ["door_caller"]))

    def test_an_agent_that_holds_servers_through_the_door_moves_only_to_a_server_of_its_own(self):
        """The same rule from the side of the agent that moves (grant_server's shares_server): beside scout it would be
        the one caller of the door at box's address, and scout would call the door as it."""
        self.door_on_box("vps", {"web-1": "fix"})
        head = self.head()
        status, answer = self.move("vps", server="box")
        self.assertEqual((status, answer.get("why"), answer.get("agents")), (409, ["shares_server"], ["scout"]), answer)
        self.assertEqual((self.head(), self.origin_team()["agents"]["vps"]["machine"]), (head, "vps"))
        rows = self.targets("vps")[1]           # the read of where vps can move (F1 P7): the same check
        self.assertEqual({n: (rows[n]["to"], rows[n]["why"]) for n in ("box", "spare")},
                         {"box": (False, ["shares_server"]), "spare": (True, [])})
        status, receipt = self.move("vps", server="spare")      # an empty server: it runs alone there
        self.assertEqual(status, 200, receipt)
        self.assertEqual(self.origin_team()["agents"]["vps"]["servers"], {"web-1": "fix"})
        # A holding of the target at patch stays with the move (the agent's own server takes patch), so it still counts
        team = self.origin_team()
        team["agents"]["lead"]["servers"] = {"box": "patch"}
        self.write_team(team)
        status, answer = self.move("lead", server="box")
        self.assertEqual((status, answer.get("why")), (409, ["shares_server"]), answer)
        # One at read or fix ends with the move (it is the agent's own server then), so it stops nothing, and the record
        # of the grant ends with it, as a take-back's does
        del team["agents"]["lead"]["servers"]
        self.write_team(team)
        status, receipt = self.owner("/ui/servers/grant", agent="lead", server="box", level="read")
        self.assertEqual((status, hub.resource_recorded("server:box", "lead")), (200, "read"), receipt)
        status, receipt = self.move("lead", server="box")
        self.assertEqual(status, 200, receipt)
        self.assertNotIn("servers", self.origin_team()["agents"]["lead"])
        self.assertIsNone(hub.resource_recorded("server:box", "lead"))


class OldHelper(unittest.TestCase):
    """fleet.Helper.moved_away: what the helper on the machine that the agent left does with the answer `moved`."""

    def run_it(self, platform, own=False):
        h = fleet.Helper.__new__(fleet.Helper)
        h.agent, h.session = "scout", "fleet-scout"
        tmux, runs = [], []
        import tempfile
        home = tempfile.mkdtemp(prefix="fleet-moved-")
        self.addCleanup(__import__("shutil").rmtree, home, True)
        with patch.object(fleet, "HOME", home + "/.fleet"), patch.object(fleet, "SESSIONS", home + "/.fleet/sessions"), \
                patch.dict(__import__("os").environ, {"HOME": home}), \
                patch.object(fleet, "tmux", lambda *args, **kw: tmux.append(args)), \
                patch.object(fleet.sys, "platform", platform), patch.object(h, "own_user", lambda: own, create=True), \
                patch.object(fleet, "BROWSER_MOVED_WAIT", 0), \
                patch.object(fleet, "browser_suffix", lambda user=None: "scout"), \
                patch.object(fleet.subprocess, "run",
                             lambda argv, **kw: runs.append(argv) or fleet.subprocess.CompletedProcess(argv, 0, "", "")), \
                patch.object(fleet.os, "remove", lambda path: runs.append(["rm", path])):
            h.moved_away()
        return tmux, runs

    def test_on_linux_its_sessions_end_and_its_unit_is_disabled(self):
        tmux, runs = self.run_it("linux")
        self.assertEqual(tmux, [("kill-session", "-t", "=fleet-scout:")])
        self.assertEqual(runs[0][0], "rm")                              # its key goes first (test_os_users)
        self.assertTrue(runs[0][1].endswith("/.fleet/agent-scout.key"))
        self.assertEqual(runs[-1], ["systemctl", "--user", "--no-block", "disable", "--now", "fleet-scout.service"])
        # An agent with an OS user of its own: its browser and its screen-sharing server here stop too (build plan 04,
        # S2a), and never a unit of another name: root's units of its paired browser user (R05), which its sudo rule
        # names, as the helper runs as fleet-scout (browser_suffix).
        _tmux, runs = self.run_it("linux", own=True)
        self.assertEqual([r for r in runs if r[0] in ("sudo", "systemctl") and "is-active" not in r],   # S5: their end
                         [["sudo", "-n", "/usr/bin/systemctl", "stop", "fleet-browser@scout.service"],
                          ["sudo", "-n", "/usr/bin/systemctl", "stop", "fleet-vnc@scout.service"],
                          ["systemctl", "--user", "--no-block", "disable", "--now", "fleet-scout.service"]])

    def test_the_ops_command_is_put_on_the_box_once(self):
        """DevOps plan C1: the helper puts the door's command in ~/.local/bin, which every session's PATH carries."""
        import os
        import shutil
        import tempfile
        home = tempfile.mkdtemp(prefix="fleet-ops-")
        self.addCleanup(shutil.rmtree, home, True)
        with patch.dict(os.environ, {"HOME": home}):
            self.assertTrue(fleet.ensure_ops())
            self.assertFalse(fleet.ensure_ops())
            path = os.path.join(home, ".local", "bin", "ops")
            with open(path) as f:
                self.assertEqual(f.read(), f'#!/bin/sh\nexec python3 "{fleet.KIT}/ops.py" "$@"\n')
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o755)

    def test_on_a_mac_its_launch_agent_goes(self):
        tmux, runs = self.run_it("darwin")
        self.assertEqual(tmux, [("kill-session", "-t", "=fleet-scout:")])
        removed = [r[1] for r in runs if r[0] == "rm"]
        # the real LaunchAgent, in the user's own Library: it looked in ~/.fleet/Library until 10 November 2026
        self.assertTrue(any(p.endswith("/Library/LaunchAgents/com.agentfleet.scout.plist") for p in removed), removed)
        self.assertFalse(any("/.fleet/Library/" in p for p in removed))
        self.assertEqual(runs[-1][:2], ["launchctl", "bootout"])
        self.assertTrue(runs[-1][2].endswith("/com.agentfleet.scout"))


if __name__ == "__main__":
    unittest.main()
