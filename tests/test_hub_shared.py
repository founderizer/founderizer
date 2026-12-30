"""One server for all (owner feature hub_shared): the hub's own server takes agents when the owner chose that at the
install (the first step of the slider "Your fleet's servers", 14 November 2026). The installer writes the word into the
first team.json and gives that server a server service, whose key it puts into the hub's records. Then the owner adds
an agent there as on a joined server: by an install job of that service. An agent that holds servers through the door
still runs alone, and the refusal has a code that the app can read. A hub without the word behaves as before. An
agent there gets its vault when that server's broker reports, and a restore keeps the records of that server's own
keys. A local hub with a temporary Fleet repository; no AI, no machine, no systemd: what a real server proved, and
what it did not, is in UI-API.md, version 1.171."""
import contextlib
import hashlib
import json
import os
import subprocess
import unittest
import uuid
from unittest.mock import patch

import hub
import hubsetup
import server
from test_servers import HUB, NEW, OWNER, Servers, git, sha

REPO = "git://127.0.0.2/fleet-pilot.git"        # the address that the hub's git service gives its machines
LINUX = "Ubuntu 24.04.1 LTS"


def p8(test):
    """A test of the code of F1 P8, which is held (hub.HUB_MOVE_HELD): it runs with P8 on, so that P8's piece starts
    from code that its tests still hold. test_while_p8_is_held_no_path_offers_or_takes_the_hubs_own_server holds the
    hold itself."""
    return patch.object(hub, "HUB_MOVE_HELD", False)(test)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(cls(name) for cls in (NotShared, Shared, Later) for name in cls.__dict__
                              if name.startswith("test_"))


class HubService:
    """The server service of the hub's own server, as hub.sh's step makes it (hubsetup.py hub-server), with no
    systemd: the service's files go to a folder of the test, and the start of the service is only counted."""

    def hub_service(self, team=None, repo=REPO, **more):
        """Run hub-server through the program's own argument list, always with the service's files in a folder of
        the test and with no real service. Returns the service's key, or None when none was made."""
        folder = self.root / "service-home" / ".fleet"
        self.started, self.said = getattr(self, "started", []), getattr(self, "said", [])
        argv = ["hub-server", "--team", str(team or self.kit / "team.json"), "--db", self.path, "--repo", repo]
        with patch.multiple(server, FLEET=str(folder), KEY_FILE=str(folder / "server.key"),
                            CONF_FILE=str(folder / "server.json"), **more.pop("server", {})), \
                patch.object(server, "install_service", lambda: self.started.append(True)), \
                patch.multiple(hubsetup, KEY_TRIES=2, KEY_WAIT=0, say=self.said.append), \
                patch("builtins.print", lambda *a, **k: self.said.append(" ".join(map(str, a)))):
            self.ended = hubsetup.main(argv)
        key = folder / "server.key"
        self.conf = json.loads((folder / "server.json").read_text()) if (folder / "server.json").exists() else None
        return key.read_text().strip() if key.exists() else None

    def manager_has_its_key(self, agent="manager"):
        """The agent's own helper registered its agent key, which a helper alone on its server does at its start."""
        hub.ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,'helper')",
                (agent, sha(agent), hub.now()))


class NotShared(HubService, Servers):
    """A hub whose installer got no word: the fleet of every install until 14 November 2026."""

    def test_a_hub_without_the_word_takes_no_agent_as_before(self):
        team = self.fresh_fleet()
        self.assertNotIn("shared", team["hub"])
        self.assertNotIn("servers", team)
        self.assertIs(hub.hub_shared(), False)
        # also with a server service on its own server, and that service's reading: the reason is the hub's
        hub.q("INSERT INTO server_keys(server,sha256,created) VALUES('hub',?,0)", (sha("a-key"),))
        self.assertEqual(self.reading("hub", key="a-key", source=HUB, os_name=LINUX, features=[hub.INSTALL_KEY])[0], 200)
        self.manager_has_its_key()
        view, servers = self.servers()
        self.assertIs(view["hub_shared"], False)
        self.assertEqual((servers["hub"]["available"], servers["hub"]["why"]), (False, ["hub_machine"]))
        self.joined("spare", "linux", source=NEW, user="fleet")
        team = self.origin_team()
        team["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "spare", "can": ["shell"]}
        self.write_team(team)
        status, answer = self.owner("/ui/team/agents/scout/move", base_sha256=self.team_sha(), server="hub")
        self.assertEqual((status, answer["error"]), (409, "No agent runs on the hub's server."))

    def test_the_installer_gives_such_a_hub_no_server_service(self):
        self.fresh_fleet()
        self.manager_has_its_key()
        self.assertIsNone(self.hub_service())
        self.assertEqual((self.ended, self.started, self.conf), (1, [], None))
        self.assertIn("takes no agent", " ".join(self.said))
        self.assertIsNone(hub.q1("SELECT 1 FROM server_keys WHERE server='hub'"))

    def test_the_word_is_true_or_absent_and_the_door_then_has_a_server_of_its_own(self):
        team = hubsetup.template(HUB, owner=OWNER)
        for bad in (False, "yes", 1, None):
            wrong = json.loads(json.dumps(team))
            wrong["hub"]["shared"] = bad
            with self.assertRaises(ValueError, msg=repr(bad)) as refused:
                hub.validate_team(wrong)
            self.assertIn("hub.shared is true for a hub whose own server takes agents, or absent",
                          str(refused.exception))
        self.assertIn("hub_shared", hub.UI_FEATURES)
        # The hub knows the door's own calls by the door's address alone. On a hub's server that takes agents, each
        # agent calls from that address, so the door is refused there. A hub without the word keeps the door there.
        team["door"] = {"address": HUB}
        hub.validate_team(team)
        team["hub"]["shared"] = True
        with self.assertRaises(ValueError) as refused:
            hub.validate_team(team)
        self.assertIn("the door runs on a server of its own in a fleet whose hub's server takes agents",
                      str(refused.exception))
        team["addresses"]["door"] = "127.0.0.77"
        team["door"] = {"address": "127.0.0.77"}        # a server of its own, which no agent runs on
        del team["addresses"]["door"]
        hub.validate_team(team)
        self.assertIs(hub.hub_shared(team), True)

    def test_a_new_agent_gets_no_name_that_the_fleet_uses_itself_on_a_server(self):
        """Until 15 November 2026 only a new hub's manager was held to these names. Add agent took `git` on a joined
        server, where `fleet.py service git` then wrote the hub's git service and no agent's helper; `vault` there is
        the OS user of the vault broker and `agents` the group of the agents' users, so the install job failed at its
        first step. A rename moves an agent's service and folder to the new name, so it has the same rule. A team.json
        that is there keeps the names it has: validate_team does not ask."""
        self.fresh_fleet()
        self.joined("spare", "linux", source=NEW, user="fleet")
        for name in ("git", "channels", "vault", "agents", "watch", "work", "login-scout", "vault-two"):
            status, refused = self.add_agent(server="spare", agent=name, runtime="codex")
            self.assertEqual((status, refused.get("error")),
                             (409, f"Founderizer uses the name {name} itself on a server. Choose another name."), name)
        self.assertEqual(list(self.origin_team()["agents"]), ["manager"])
        self.assertEqual(hub.q("SELECT id FROM server_jobs"), [])
        # the first agent of a new Mac is named with its join code: refused there, before the Mac's setup starts
        status, refused = self.owner("/ui/servers/join", kind="mac", agent="watch", runtime="claude")
        self.assertEqual((status, refused.get("error")),
                         (400, "Founderizer reserves the name watch for its own use on servers. Choose another "
                               "name."))
        self.assertEqual(self.owner("/ui/servers/join", kind="mac", agent="watcher", runtime="claude")[0], 200)
        self.assertEqual((hub.FLEET_OWN_NAMES, hub.FLEET_OWN_STARTS),
                         (hubsetup.FLEET_OWN_NAMES, hubsetup.FLEET_OWN_STARTS))
        self.assertEqual(set(hub.HUB_OWN_NAMES) - set(hub.FLEET_OWN_NAMES), set())
        status, receipt = self.add_agent(server="spare", agent="gitte", runtime="codex")     # a name that only starts so
        self.assertEqual(status, 200, receipt)
        status, answer = self.service(f"/server/spare/jobs/{receipt['job']}", {"state": "done"}, source=NEW)
        self.assertEqual(status, 200, answer)
        for name in ("git", "channels", "vault-store"):
            status, refused = self.owner("/ui/team/agents/gitte/rename", base_sha256=self.team_sha(), name=name)
            self.assertEqual((status, refused.get("error")),
                             (409, f"Founderizer uses the name {name} itself on a server. Choose another name."), name)
        self.assertEqual(sorted(self.origin_team()["agents"]), ["gitte", "manager"])
        team = self.origin_team()
        team["agents"]["git"] = dict(team["agents"]["gitte"])       # a fleet that has such an agent keeps its team.json
        hub.validate_team(team)

    def test_a_refusal_with_a_code_is_no_conflict(self):
        """A caller that catches Conflict takes it for a team.json that moved, and tries again with no count
        (mac_setup_add). The door's refusal is true at each try, so it stays a plain refusal, with its code beside."""
        refusal = hub.refusal_why("The words of before.", ["door_caller"], agents=["scout"])
        self.assertNotIsInstance(refusal, hub.Conflict)
        self.assertEqual((refusal.status, str(refusal), refusal.extra),
                         (409, "The words of before.", {"why": ["door_caller"], "agents": ["scout"]}))


class Shared(HubService, Servers):
    """The fleet of a customer's first day when the owner chose one server for all: hub.sh with FLEET_HUB_SERVER=shared.
    The manager runs on the hub's server, and that server has its server service."""

    def setUp(self):
        super().setUp()
        self.started, self.said = [], []
        self.team = self.fresh_fleet(shared=True)
        self.manager_has_its_key()
        self.key = self.hub_service()

    def hub_reads(self, features=(hub.INSTALL_KEY,)):
        status, answer = self.reading("hub", key=self.key, source=HUB, os_name=LINUX, features=list(features))
        self.assertEqual(status, 200, answer)

    def test_the_installer_puts_the_owners_choice_on_record(self):
        team = self.origin_team()
        self.assertEqual(team["hub"], {"machine": "hub", "port": 8765, "shared": True})
        self.assertEqual(team["servers"], {"hub": {"kind": "linux", "user": "fleet"}})
        self.assertEqual(team["agents"]["manager"]["machine"], "hub")
        self.assertNotIn("placed", team["agents"]["manager"])
        self.assertIs(hub.hub_shared(), True)
        status, state = self.request(source=OWNER)
        self.assertIn("hub_shared", state["ui_features"])
        self.assertIs(self.servers()[0]["hub_shared"], True)
        # a manager with no server yet and a shared hub server are two layouts: the installer makes one of them
        with self.assertRaises(hubsetup.Stop) as refused:
            hubsetup.template(HUB, owner=OWNER, shared=True, placed=False)
        self.assertIn("one server for all", str(refused.exception))

    def test_the_hubs_server_has_a_server_service_that_the_hub_knows_by_its_key(self):
        """The hub's own address cannot join with a code (join_server refuses it), so the installer writes the key's
        SHA-256 itself, as the hub's own user. The service then calls as each server's service does."""
        self.assertEqual((self.ended, self.started), (0, [True]))
        row = hub.q1("SELECT sha256, created FROM server_keys WHERE server='hub'")
        self.assertEqual(row["sha256"], hashlib.sha256(self.key.encode()).hexdigest())
        self.assertEqual(self.conf, {"name": "hub", "hub": f"http://{HUB}:8765", "repo": REPO})
        # before the service's first reading: the codes of every server in that state, and no word of hub_machine
        self.assertEqual(self.servers()[1]["hub"]["why"], ["has_agent", "no_reading"])
        self.hub_reads()
        hub_ = self.servers()[1]["hub"]
        self.assertEqual((hub_["joined"], hub_["hub"], hub_["agents"], hub_["available"], hub_["why"]),
                         (True, True, ["manager"], True, []))
        status, answer = self.reading("hub", key="another-key", source=HUB, os_name=LINUX)
        self.assertEqual(status, 403, answer)
        status, answer = self.reading("hub", key=self.key, source=NEW, os_name=LINUX)      # the key from another address
        self.assertEqual(status, 403, answer)
        status, answer = self.request("/join", {"code": "ABCD-EFGH-JKLM", "key_sha256": sha("k"), "kind": "linux",
                                                "user": "fleet", "ssh_port": None}, source=HUB)
        self.assertEqual((status, answer["error"]), (403, "This address is the hub. It cannot join as a server."))
        # a second run of the step keeps the key and writes no record again
        self.assertEqual(self.hub_service(), self.key)
        again = hub.q1("SELECT sha256, created FROM server_keys WHERE server='hub'")
        self.assertEqual((again["sha256"], again["created"], self.started), (row["sha256"], row["created"], [True, True]))
        self.assertIn("the hub knows the server service of hub by its key already", self.said)

    def test_the_step_runs_from_the_services_own_clone_with_the_fleets_repository_address(self):
        """The service brings its own checkout up to date by itself, and the hub's checkout is the hub's to move: the
        command refuses to make the service from the hub's checkout. It takes only a git:// address for the agents'
        checkouts."""
        before = hub.q1("SELECT sha256 FROM server_keys WHERE server='hub'")["sha256"]
        self.started.clear()
        self.hub_service(server={"KIT": str(self.kit)})
        self.assertEqual((self.ended, self.started), (1, []))
        self.assertIn("run hub-server from the server service's own clone, not from the hub's checkout",
                      " ".join(self.said))
        self.said.clear()
        self.hub_service(repo="/home/fleet/fleet-pilot.git")
        self.assertEqual((self.ended, self.started), (1, []))
        self.assertIn("--repo must be the git:// address", " ".join(self.said))
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='hub'")["sha256"], before)

    def test_the_service_waits_for_the_managers_own_key(self):
        """hub.sh installs the manager with no key step: its helper registers its own key while it is alone. From
        the moment the server's service reports that it gives new agents their keys, the hub takes no such key any
        more. So the step starts the service only when the manager's key is in the hub's records, and else stops
        with the reason, with no key made and nothing written."""
        hub.q("DELETE FROM agent_keys")
        hub.q("DELETE FROM server_keys")
        self.started.clear()
        self.said.clear()
        folder = self.root / "service-home" / ".fleet"
        for name in ("server.key", "server.json"):
            (folder / name).unlink()
        self.assertIsNone(self.hub_service())
        self.assertEqual((self.ended, self.started, self.conf), (1, [], None))
        said = " ".join(self.said)
        self.assertIn("manager has no agent key in the hub's records yet", said)
        self.assertIn("so the server service of hub does not start yet", said)
        self.assertIsNone(hub.q1("SELECT 1 FROM server_keys WHERE server='hub'"))
        self.manager_has_its_key()
        self.assertIsNotNone(self.hub_service())
        self.assertEqual((self.ended, self.started), (0, [True]))
        # A second run on a server whose service the hub knows does not wait for a key: an agent that was added
        # there gets its key from that service's install job, and a job that failed leaves the agent with none.
        team = self.origin_team()
        team["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "hub", "can": ["shell"]}
        self.write_team(team)
        self.assertIsNotNone(self.hub_service())
        self.assertEqual((self.ended, self.started), (0, [True, True]))

    def test_the_owner_adds_an_agent_on_the_hubs_server_as_a_job_of_its_own_service(self):
        self.hub_reads()
        self.assertIs(self.servers()[1]["hub"]["available"], True)       # what the app reads before it offers it
        # a name that the hub's own user uses on this server is refused here: the server service runs as that user
        status, refused = self.add_agent(server="hub", agent="git", runtime="codex")
        self.assertEqual((status, refused["error"]),
                         (409, "The hub uses the name git itself on its own server. Choose another name."))
        self.assertEqual(hub.HUB_OWN_NAMES, ("channels", "git", "pilot", "server"))
        self.assertEqual(set(hub.HUB_OWN_NAMES) - set(hubsetup.FLEET_OWN_NAMES), set())
        # the same rule for each other write that could put such a name there: a rename, a move, a reload
        team = self.origin_team()
        team["agents"]["git"] = {"role": "worker", "runtime": "codex", "machine": "hub", "can": ["shell"]}
        with self.assertRaises(ValueError) as refused:
            hub.validate_team(team)
        self.assertIn("Rename git or choose another server. Founderizer already uses the name git on this server.",
                      str(refused.exception))
        team["addresses"]["spare"] = NEW
        team["agents"]["git"]["machine"] = "spare"      # on another server the name is the agent's own business
        hub.validate_team(team)
        del team["hub"]["shared"]
        team["agents"]["git"]["machine"] = "hub"        # and a hub without the word has no such rule, as before: it
        with self.assertRaises(ValueError) as refused:  # takes no worker there at all (one OS user for each agent)
            hub.validate_team(team)
        self.assertNotIn("already uses the name git on this server", str(refused.exception))
        self.assertIn("Only the manager can run there", str(refused.exception))
        status, receipt = self.add_agent(server="hub", agent="scout", runtime="codex")
        self.assertEqual(status, 200, receipt)
        team = self.origin_team()
        self.assertEqual({n: a["machine"] for n, a in team["agents"].items()}, {"manager": "hub", "scout": "hub"})
        self.assertEqual((team["agents"]["scout"]["active"], team["agents"]["scout"]["vault"]), (False, "none"))
        # its install is a job of the hub's own server service, which calls from the hub's address with its key
        self.assertEqual(self.service("/server/hub/jobs", key=self.key, source=HUB)[1]["jobs"],
                         [{"id": receipt["job"], "kind": "install", "agent": "scout", "runtime": "codex",
                           "state": "queued"}])
        # the installer's own names for the two agents of this server: one OS user for each
        self.assertEqual(hubsetup.agents_of(team, "hub"), ["manager", "scout"])
        self.assertEqual([hubsetup.agent_user(n, team["agents"][n]) for n in ("manager", "scout")],
                         ["fleet-manager", "fleet-scout"])
        status, answer = self.service(f"/server/hub/jobs/{receipt['job']}", {"state": "running", "step": "user",
                                                                           "detail": "Preparing its account."},
                                      key=self.key, source=HUB)
        self.assertEqual(status, 200, answer)
        hub_ = self.servers()[1]["hub"]
        self.assertEqual((hub_["agents"], hub_["why"]), (["manager", "scout"], ["busy"]))
        # each agent of a shared server proves itself with its own key: the manager's helper has one, the new agent's
        # comes with its install job, and until then the two cannot share
        self.assertEqual(hub.placement_missing(["manager", "scout"], team), ["agent_without_key:scout"])

    def test_an_agent_on_the_hubs_server_gets_its_vault_when_that_servers_broker_reports(self):
        """The hub gives each worker its server's vault by itself, when that server's broker has reported its key
        (default_access_sweep, vault_grant). Until 15 November 2026 hub.sh put no broker on the hub's server, so an
        agent there waited for ever with `no_vault_store`. With the broker that hub.sh's vault step installs, the
        agent's own helper reports it, and the hub pins that server's store and gives the agent its vault, as on a
        joined server. The manager has no vault of a broker, as on each hub. This is the hub's side, which needed
        no change and passed before it: the change is the installer's step, which test_hub_install.py holds. It is
        here so that the hub's side stays so for a hub's own server."""
        self.hub_reads()
        status, receipt = self.add_agent(server="hub", agent="scout", runtime="codex")
        self.assertEqual(status, 200, receipt)
        hub.ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES('scout',?,?,'server')",
                (sha("scout"), hub.now()))
        self.assertEqual(self.service(f"/server/hub/jobs/{receipt['job']}", {"state": "done"}, key=self.key,
                                      source=HUB)[0], 200)
        team = self.origin_team()
        # before the broker's first report: the reason that each hub's server had until this step
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES('scout',?,?)",
              (json.dumps({"features": ["broker_callers"], "security": {"vault": {}}}), hub.now()))
        self.assertEqual(hub.vault_grant("scout", team), {"ready": False, "missing": ["no_vault_store"]})
        store = "age1" + "h" * 58
        hub.q("UPDATE machine_status SET data=?, reported=? WHERE agent='scout'",
              (json.dumps({"features": ["broker_callers"], "os": {"name": LINUX},
                           "security": {"vault": {"broker_recipient": store, "callers": True}}}), hub.now()))
        self.assertEqual(hub.vault_grant("scout", team), {"ready": True, "missing": []})
        self.assertIsNone(hub.vault_grant("manager", team))
        hub.DEFAULT_ACCESS.update(at=0.0, retry={})
        with hub.LOCK:
            hub.default_access_sweep(hub.now())
        team = self.origin_team()
        self.assertEqual((team["agents"]["scout"]["vault"], team["agents"]["scout"]["vault_recipient"]),
                         ("broker", store))
        self.assertEqual(team["vault_stores"], {"hub": store})
        self.assertEqual(team["agents"]["manager"]["vault"], "none")
        # and the server still takes a next agent: the agent that is there has its key and a vault that serves both
        self.assertEqual(hub.not_shareable(team, ["manager", "scout"]), [])
        self.hub_reads()
        hub_ = self.servers()[1]["hub"]
        self.assertEqual((hub_["available"], hub_["why"]), (True, []))

    def test_a_restore_keeps_the_keys_of_the_hubs_own_server(self):
        """A copy's records hold the key records of the hub that made the copy. On a new machine, the key of the
        server service and the manager's agent key are other files than those records name: until 15 November 2026
        the hub then refused its own server's service (no reading, no job) and its manager, until root ran the
        installer again. The hub reads its own server's records before the copy takes their place
        (own_server_records), and the start that takes the copy puts them into it (keep_own_server_records)."""
        self.hub_reads()
        ours = {"server": hub.q1("SELECT sha256 FROM server_keys WHERE server='hub'")["sha256"],
                "manager": hub.agent_key("manager")["sha256"]}
        copy = self.origin_team()       # the team of the copy: the manager and one more agent ran on its hub's server
        copy["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "hub", "can": ["shell"]}
        own = hub.own_server_records(copy)
        self.assertEqual((own["machine"], own["server"]["sha256"], list(own["agents"])), ("hub", ours["server"], ["manager"]))
        self.assertEqual(own["here"], ["manager"])
        self.assertEqual((own["first_store"], own["vault_reset"]), (None, []))
        self.assertEqual(own["agents"]["manager"]["sha256"], ours["manager"])
        self.assertEqual(own, json.loads(json.dumps(own)))      # it goes into the file beside the staged records

        def keeps(own):
            """What that start does with the copy, here in the records that run."""
            with hub.transaction():
                return hub.keep_own_server_records(hub.DB, own)

        def the_copys_records():
            """What the start finds in the copy: each row as the hub that is gone had it."""
            hub.q("DELETE FROM server_keys")
            hub.q("DELETE FROM agent_keys")
            hub.q("INSERT INTO server_keys(server,sha256,created) VALUES('hub',?,1)", (sha("the old server's key"),))
            hub.q("INSERT OR REPLACE INTO server_status(server,data,reported) VALUES('hub',?,1)",
                  (json.dumps({"os": {"name": LINUX}, "features": [hub.INSTALL_KEY]}),))
            for agent in ("manager", "scout"):
                hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,1,'server')",
                      (agent, sha(f"the old key of {agent}")))
            hub.q("INSERT OR REPLACE INTO session_credentials(sha256,agent,kind,generation,created) "
                  "VALUES(?,?,'chat','the-copy',1)", (sha("a session of the old manager"), "manager"))
        self.write_team(copy)
        the_copys_records()
        self.assertEqual(keeps(own), ["the server service of hub is this machine's own again",
                                      "manager on hub has the agent key of this machine again"])
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='hub'")["sha256"], ours["server"])
        # the reading is this machine's own again, with what its service can do: never that of a machine that is gone
        self.assertEqual(dict(hub.q1("SELECT data, reported FROM server_status WHERE server='hub'")), own["reading"])
        self.assertGreater(own["reading"]["reported"], 1)
        self.assertIn(hub.INSTALL_KEY, hub.server_features("hub"))
        self.assertEqual(hub.agent_key("manager")["sha256"], ours["manager"])
        self.assertIsNotNone(hub.q1("SELECT revoked FROM session_credentials WHERE agent='manager'")["revoked"])
        # an agent of the copy that this machine never installed keeps the copy's key, which nobody here holds: no
        # caller from this server's address is that agent
        self.assertEqual(hub.agent_key("scout")["sha256"], sha("the old key of scout"))
        self.hub_reads()                # the service of this machine calls with its key, and the hub knows it
        hub_ = self.servers()[1]["hub"]
        self.assertEqual((hub_["joined"], hub_["available"], hub_["why"]), (True, True, []))
        # the copy on the machine that it came from: the rows are the same, and nothing changes, the reading too
        self.assertEqual(keeps(own), [])
        self.assertIsNotNone(hub.q1("SELECT 1 FROM server_status WHERE server='hub'"))
        # a hub with no server service of its own takes a copy whose hub had one: that record and its reading go
        the_copys_records()
        self.assertEqual(keeps({"machine": "hub", "server": None, "reading": None, "agents": {}, "first_store": None,
                                "vault_reset": []}),
                         ["the copy's record of a server service of hub went: this machine has none"])
        self.assertIsNone(hub.q1("SELECT 1 FROM server_keys WHERE server='hub'"))
        self.assertIsNone(hub.q1("SELECT 1 FROM server_status WHERE server='hub'"))
        self.assertEqual(hub.agent_key("manager")["sha256"], sha("the old key of manager"))
        # a copy that a hub from before this rule staged names nothing, and its records stay as they are
        the_copys_records()
        self.assertEqual(keeps({}), [])
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='hub'")["sha256"],
                         sha("the old server's key"))

    def test_an_agent_that_holds_servers_through_the_door_runs_alone_and_the_refusal_has_its_code(self):
        """The door knows a caller by its server's address. So the server of an agent that holds servers through the
        door takes no second agent, the hub's own server too, and an agent beside another gets no server through the
        door. Both refusals carry `why`, the code that the app reads."""
        self.hub_reads()
        team = self.origin_team()
        team["agents"]["manager"]["servers"] = {"app-1": "read"}        # the manager holds a server for apps
        self.write_team(team)
        hub_ = self.servers()[1]["hub"]
        self.assertEqual((hub_["available"], hub_["why"]), (False, ["door_caller"]))
        status, refused = self.add_agent(server="hub", agent="scout", runtime="codex")
        self.assertEqual(status, 409, refused)
        self.assertEqual(refused["why"], ["door_caller"])
        self.assertEqual(refused["error"], "Manager holds servers through the door and runs alone on hub, by which the "
                                           "door knows it: a new agent goes to another server.")
        self.assertEqual(list(self.origin_team()["agents"]), ["manager"])
        # the other side: two agents share the hub's server, and neither gets a server through the door
        del team["agents"]["manager"]["servers"]
        self.write_team(team)
        status, receipt = self.add_agent(server="hub", agent="scout", runtime="codex")
        self.assertEqual(status, 200, receipt)
        status, refused = self.owner("/ui/servers/grant", agent="scout", server="app-1", level="read")
        self.assertEqual(status, 409, refused)
        self.assertEqual((refused["why"], refused["agents"]), (["shares_server"], ["manager"]))
        self.assertIn("an agent that holds servers through the door runs alone on its server", refused["error"])
        self.assertNotIn("servers", self.origin_team()["agents"]["scout"])

    def test_a_move_goes_to_the_hubs_server_beside_its_manager_as_add_agent_there_does(self):
        """Since UI-API.md 1.192 (agent_move_beside) a move takes a Linux server that has agents, by the rules of Add
        agent there: the own server of a hub that takes agents takes it beside its manager, each as its own user."""
        self.hub_reads()
        self.joined("spare", "linux", source=NEW, user="fleet")
        team = self.origin_team()
        team["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "spare", "can": ["shell"]}
        self.write_team(team)
        status, answer = self.owner("/ui/team/agents/scout/move", base_sha256=self.team_sha(), server="hub")
        self.assertEqual(status, 200, answer)
        self.assertEqual((answer["server"], answer["was"]), ("hub", "spare"))
        team = self.origin_team()
        self.assertEqual({n: a["machine"] for n, a in team["agents"].items()}, {"manager": "hub", "scout": "hub"})
        self.assertEqual([hubsetup.agent_user(n, team["agents"][n]) for n in ("manager", "scout")],
                         ["fleet-manager", "fleet-scout"])
        self.assertEqual(self.service("/server/hub/jobs", key=self.key, source=HUB)[1]["jobs"],
                         [{"id": answer["job"], "kind": "install", "agent": "scout", "runtime": "codex",
                           "state": "queued"}])

    def test_an_agent_that_holds_servers_through_the_door_is_on_no_hubs_server_also_alone_there(self):
        """The door counts the hub's address as the hub's own (door.validate_access) and takes no caller there, and the
        owner's Mac gives such an agent nothing. So an agent alone on the hub's server gets no server through the door,
        and an agent that holds one does not move there, also when no other agent runs there (F1 of the owner's
        feedback, 22 November 2026: both passed)."""
        self.hub_reads()
        status, refused = self.owner("/ui/servers/grant", agent="manager", server="app-1", level="read")
        self.assertEqual((status, refused.get("why")), (409, ["shares_server"]), refused)
        self.assertEqual(refused["error"], "Manager runs on the hub's server, and the door takes no caller at the hub's "
                                           "own address: an agent that holds servers through the door runs alone on "
                                           "a server of its own.")
        self.assertNotIn("servers", self.origin_team()["agents"]["manager"])
        self.joined("spare", "linux", source=NEW, user="fleet")
        team = self.origin_team()
        team["agents"]["manager"]["machine"] = "spare"          # the hub's server has no agent now
        team["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "spare", "can": ["shell"],
                                   "servers": {"app-1": "read"}}
        self.write_team(team)
        status, refused = self.owner("/ui/team/agents/scout/move", base_sha256=self.team_sha(), server="hub")
        self.assertEqual((status, refused.get("why")), (409, ["shares_server"]), refused)
        self.assertEqual(refused["error"], "Scout holds servers through the door, and the door takes no caller at the "
                                           "hub's own address: an agent that holds servers through the door runs alone "
                                           "on a server of its own.")
        self.assertEqual(self.origin_team()["agents"]["scout"]["machine"], "spare")


class Later(HubService, Servers):
    """The owner chooses the fleet's servers for a fleet that runs (owner features fleet_shape, hub_shared_later and
    manager_rename; the owner, 15 November 2026: "Yes, start it"). The fleet keeps the step of the slider that the
    owner chose last. The step one gives a hub that runs what only a first install gave before: its own server takes
    agents. A manager that has no server yet takes a new name. The hub in these tests runs on Linux, as a hub's
    server does."""

    def setUp(self):
        super().setUp()
        kind = patch.object(hub, "HUB_KIND", "linux")
        kind.start()
        self.addCleanup(kind.stop)

    def shape(self, step, base=None):
        return self.owner("/ui/servers/shape", base_sha256=base or self.team_sha(), step=step)

    def test_the_fleet_keeps_the_step_that_the_owner_chose(self):
        team = self.fresh_fleet(placed=False)
        self.assertNotIn("shape", team)
        self.assertIsNone(self.servers()[0]["shape"])
        self.assertTrue({"fleet_shape", "hub_shared_later", "manager_rename"} <= set(hub.UI_FEATURES))
        status, answer = self.shape("two")
        self.assertEqual(status, 200, answer)
        self.assertEqual((answer["step"], answer["hub_shared"], answer["root_step"]), ("two", False, False))
        self.assertEqual(self.origin_team()["shape"], {"step": "two"})
        self.assertEqual(self.origin_team()["hub"], team["hub"])
        self.assertEqual(self.servers()[0]["shape"], {"step": "two"})
        self.assertEqual(self.team_sha(), answer["sha256"])
        # the same step again changes nothing, and makes no commit
        status, again = self.shape("two")
        self.assertEqual((status, again["revision"], again["sha256"]), (200, answer["revision"], answer["sha256"]))
        status, other = self.shape("each")
        self.assertEqual((status, other["step"], self.origin_team()["shape"]), (200, "each", {"step": "each"}))
        self.assertNotEqual(other["revision"], answer["revision"])
        # what the command refuses: another word, a field that it does not know, and a team.json that moved
        status, refused = self.shape("three")
        self.assertEqual((status, refused["error"]), (400, "Choose 1 server, 2 servers, or a server for each agent."))
        self.assertEqual(self.owner("/ui/servers/shape", base_sha256=self.team_sha(), step="two", shared=True)[0], 400)
        status, moved = self.shape("two", base=answer["sha256"])
        self.assertEqual((status, moved["sha256"]), (409, self.team_sha()))
        self.assertEqual(self.origin_team()["shape"], {"step": "each"})
        # the word in team.json is one of the three steps, or absent
        team = self.origin_team()
        for bad in ("two", {"step": "three"}, {"step": "two", "more": 1}, {}, []):
            wrong = dict(team, shape=bad)
            with self.assertRaises(ValueError, msg=repr(bad)) as refused:
                hub.validate_team(wrong)
            self.assertIn('shape is {"step": "one", "two" or "each"}', str(refused.exception))
        self.assertIsNone(hub.shape_view({"shape": {"step": "three"}}))
        # the installer keeps the step at a first install: one server for all is the step one, and the two agree
        self.assertEqual(hubsetup.template(HUB, owner=OWNER, shape="each")["shape"], {"step": "each"})
        self.assertEqual(hubsetup.template(HUB, owner=OWNER, shared=True)["shape"], {"step": "one"})
        self.assertEqual(hubsetup.template(HUB, owner=OWNER, shared=True, shape="one")["shape"], {"step": "one"})
        self.assertNotIn("shape", hubsetup.template(HUB, owner=OWNER))
        said = []
        with patch("builtins.print", lambda *a, **k: said.append(" ".join(map(str, a)))):
            self.assertEqual(hubsetup.main(["template", "--address", HUB, "--shape-step", "two"]), 0)
            self.assertEqual(json.loads(said[-1])["shape"], {"step": "two"})
            self.assertEqual(hubsetup.main(["template", "--address", HUB, "--shape-step", "one"]), 1)
        for shared, step, words in ((True, "two", "give --shared, or --shape-step two, not both"),
                                    (False, "one", "give --shared with it"), (False, "three", "is no step")):
            with self.assertRaises(hubsetup.Stop, msg=step) as refused:
                hubsetup.template(HUB, owner=OWNER, shared=shared, shape=step)
            self.assertIn(words, str(refused.exception))

    def test_the_step_one_gives_a_hub_that_runs_a_server_that_takes_agents(self):
        """The real case of 15 November 2026: a hub that was installed with FLEET_MANAGER_SERVER=later, a manager
        with no server yet, and an owner who chooses "1 server". The owner's command writes the word, root's step on
        the hub's server makes the server service (hubsetup.py one-server, which runs hub-server as the hub's user),
        and the move that the app has puts the manager there."""
        import pwd
        self.fresh_fleet(placed=False)
        self.assertEqual(self.servers()[1]["hub"]["why"], ["hub_machine", "no_service"])
        status, answer = self.shape("one")
        self.assertEqual(status, 200, answer)
        self.assertEqual((answer["step"], answer["hub_shared"], answer["root_step"]), ("one", True, True))
        team = self.origin_team()
        self.assertEqual(team["hub"], {"machine": "hub", "port": 8765, "shared": True})
        self.assertEqual(team["servers"], {"hub": {"kind": "linux", "user": pwd.getpwuid(os.getuid()).pw_name}})
        self.assertEqual((team["shape"], team["agents"]["manager"]["placed"]), ({"step": "one"}, False))
        view, servers = self.servers()
        self.assertEqual((view["hub_shared"], view["shape"], servers["hub"]["joined"], servers["hub"]["agents"]),
                         (True, {"step": "one"}, False, []))
        # The app starts root's step only from the 200 of this command, at the owner's press. A setup that was closed
        # before that step ended sends the step a second time: 200 again, and root's step is still to do.
        status, again = self.shape("one")
        self.assertEqual((status, again["step"], again["hub_shared"], again["root_step"], again["revision"]),
                         (200, "one", True, True, answer["revision"]))
        # root's step: the manager has no server, so the service waits for no key of it
        key = self.hub_service()
        self.assertEqual((self.ended, self.started), (0, [True]))
        self.assertIsNotNone(key)
        status, again = self.shape("one")
        self.assertEqual((status, again["root_step"], again["revision"]), (200, False, answer["revision"]))
        self.assertEqual(self.reading("hub", key=key, source=HUB, os_name=LINUX, features=[hub.INSTALL_KEY])[0], 200)
        hub_ = self.servers()[1]["hub"]
        self.assertEqual((hub_["joined"], hub_["available"], hub_["why"]), (True, True, []))
        # The manager still has no server, though its entry names the hub's machine, which has a service now: no
        # job of that service is for it yet, and its new name pins no OS user, because none was made.
        status, refused = self.owner("/ui/servers/hub/prepare", agent="manager", runtime="codex")
        self.assertEqual((status, refused["error"]), (409, "Manager is not on hub."))
        status, renamed = self.owner("/ui/team/agents/manager/rename", base_sha256=self.team_sha(), name="juno")
        self.assertEqual((status, renamed.get("job")), (200, None), renamed)
        self.assertEqual(self.origin_team()["agents"]["juno"],
                         dict(team["agents"]["manager"]))               # the same entry, with no "user"
        self.assertEqual(hub.q("SELECT id FROM server_jobs"), [])
        # the move of the manager, as onto each server: it has a server now, and that server's own service installs it
        status, moved = self.owner("/ui/team/agents/juno/move", base_sha256=self.team_sha(), server="hub",
                                   runtime="claude")
        self.assertEqual(status, 200, moved)
        team = self.origin_team()
        self.assertNotIn("placed", team["agents"]["juno"])
        self.assertEqual(team["agents"]["juno"]["machine"], "hub")
        self.assertEqual(self.service("/server/hub/jobs", key=key, source=HUB)[1]["jobs"],
                         [{"id": moved["job"], "kind": "install", "agent": "juno", "runtime": "claude",
                           "state": "queued"}])
        self.assertEqual(self.servers()[1]["hub"]["agents"], ["juno"])

    def test_the_step_one_is_refused_with_a_code_where_the_hubs_server_can_take_no_agent(self):
        team = self.fresh_fleet(placed=False)
        team["door"] = {"address": HUB}             # the door runs on the hub's server
        self.write_team(team)
        status, refused = self.shape("one")
        self.assertEqual((status, refused["why"]), (409, ["door_at_hub"]))
        self.assertIn("A fleet on one server has no door.", refused["error"])
        self.assertNotIn("shape", self.origin_team())               # a refusal writes nothing, the step neither
        self.assertEqual(self.shape("two")[0], 200)                 # each other step is free there
        team = self.origin_team()
        del team["door"]
        team["agents"]["git"] = {"role": "worker", "runtime": "codex", "machine": "hub", "can": ["shell"]}
        self.write_team(team)
        status, refused = self.shape("one")
        self.assertEqual((status, refused["why"], refused["agents"]), (409, ["hub_own_name"], ["git"]))
        team["agents"]["vault"] = team["agents"].pop("git")         # the name of the vault broker's own user
        self.write_team(team)
        status, refused = self.shape("one")
        self.assertEqual((status, refused["why"], refused["agents"]), (409, ["hub_own_name"], ["vault"]))
        del team["agents"]["vault"]
        # an agent that has root on the hub's server through the door, and a manager that holds servers through it:
        # the hub's server would take no second agent, so the step says so, and not Add agent one press later
        team["addresses"]["spare"] = NEW
        team["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "spare", "can": ["shell"],
                                   "servers": {"hub": "fix"}}
        self.write_team(team)
        status, refused = self.shape("one")
        self.assertEqual((status, refused["why"], refused["agents"]), (409, ["fix_holder"], ["scout"]))
        del team["agents"]["scout"]
        team["agents"]["manager"]["servers"] = {"app-1": "read"}
        self.write_team(team)
        status, refused = self.shape("one")
        self.assertEqual((status, refused["why"], refused["agents"]), (409, ["door_caller"], ["manager"]))
        del team["agents"]["manager"]["servers"]
        self.write_team(team)
        with patch.object(hub, "HUB_KIND", "mac"):
            status, refused = self.shape("one")
        self.assertEqual((status, refused["why"]), (409, ["hub_on_mac"]))
        self.assertNotIn("shared", self.origin_team()["hub"])

    def test_another_step_takes_the_word_away_when_no_agent_runs_on_the_hubs_server(self):
        """The way back. While an agent runs on the hub's server, the word stays, and the answer says so. When none
        runs there, the same command takes the word away: no new agent goes onto the hub's server, and a door can run
        there again. The server's own service keeps its record and does nothing."""
        self.fresh_fleet(shared=True)               # the manager runs on the hub's server
        self.manager_has_its_key()
        key = self.hub_service()
        self.assertEqual(self.servers()[0]["shape"], {"step": "one"})
        status, answer = self.shape("two")
        self.assertEqual((status, answer["step"], answer["hub_shared"]), (200, "two", True))
        team = self.origin_team()
        self.assertEqual((team["shape"], team["hub"].get("shared")), ({"step": "two"}, True))
        self.joined("spare", "linux", source=NEW, user="fleet")
        team = self.origin_team()
        team["agents"]["manager"]["machine"] = "spare"              # the manager moved to a server of its own
        self.write_team(team)
        status, answer = self.shape("two")
        self.assertEqual((status, answer["hub_shared"], answer["root_step"]), (200, False, False))
        team = self.origin_team()
        self.assertEqual(team["hub"], {"machine": "hub", "port": 8765})
        self.assertEqual(team["servers"]["hub"], {"kind": "linux", "user": "fleet"})
        self.assertEqual(self.reading("hub", key=key, source=HUB, os_name=LINUX, features=[hub.INSTALL_KEY])[0], 200)
        hub_ = self.servers()[1]["hub"]
        self.assertEqual((hub_["joined"], hub_["available"], hub_["why"]), (True, False, ["hub_machine"]))
        hub.validate_team(dict(self.origin_team(), door={"address": HUB}))     # a door can run there again
        # and one server again: the service is there already, so no root step is left
        status, answer = self.shape("one")
        self.assertEqual((status, answer["hub_shared"], answer["root_step"]), (200, True, False))

    def scout_on_spare(self):
        """A hub whose own server takes no agents, with its manager there (its helper has its key), the fleet's step
        two kept, and scout on spare, a Linux server that joined."""
        self.fresh_fleet()
        self.manager_has_its_key()
        self.manager_runs_as(os.getuid() + 1)           # its own user there, not the hub's
        self.joined("spare", "linux", source=NEW, user="fleet")
        team = self.origin_team()
        team["agents"]["scout"] = {"role": "worker", "runtime": "codex", "machine": "spare", "can": ["shell"]}
        team["shape"] = {"step": "two"}
        self.write_team(team)

    @staticmethod
    def manager_runs_as(uid):
        """The manager's helper reported the user that it runs as on the hub's server, by its uid."""
        hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES('manager',?,?)",
              (json.dumps({"os": {"name": LINUX}, "access": {"uid": uid}}), hub.now()))

    def move_to_hub(self, **extra):
        return self.owner("/ui/team/agents/scout/move", base_sha256=self.team_sha(), server="hub", **extra)

    def hub_target(self):
        """The hub's own row of the read of where scout can move (F1 P7)."""
        status, read = self.request("/ui/team/agents/scout/move?db=test-generation", source=OWNER)
        self.assertEqual(status, 200, read)
        return {s["name"]: s for s in read["servers"]}["hub"]

    def commits(self):
        return int(git("--git-dir", str(self.root / "origin.git"), "rev-list", "--count", "main"))

    @p8
    def test_a_move_onto_the_hubs_own_server_takes_the_owners_confirmation_and_roots_step(self):
        """F1 P8 of the owner's feedback (22 November 2026, his "Yes, with that one confirmation"): the own server of a
        hub that takes no agents takes a moved agent with his confirmation, share_hub, from his route alone. Without
        it the answer stays "No agent runs on the hub's server.". With it the hub runs the step one's checks with
        their codes before it writes anything, then writes the word as the step one does and keeps the fleet's step;
        while that server has no server service, nothing moves and the answer says root_step. After root's step and
        the service's first reading, the same move runs there, beside the manager."""
        self.scout_on_spare()
        status, answer = self.move_to_hub()
        self.assertEqual((status, answer["error"], answer["why"]),
                         (409, "No agent runs on the hub's server.", ["hub_machine"]))
        # the manager, which runs on the hub's server already, hears that, and not that the server has no service
        status, answer = self.owner("/ui/team/agents/manager/move", base_sha256=self.team_sha(), server="hub")
        self.assertEqual(status, 409, answer)
        self.assertTrue(answer["error"].endswith(" runs on hub already."), answer)
        pressed_on_the_mac = ("The move onto the hub's own server is confirmed in Founderizer on the Mac, which runs "
                              "its step there.")
        with self.assertRaises(hub.Refusal) as refused:        # the manager's tool calls move_agent so
            hub.move_agent("scout", {"server": "hub", "base_sha256": self.team_sha(), "share_hub": True,
                                     "pressed": True}, by="manager")
        self.assertEqual(str(refused.exception), pressed_on_the_mac)
        for wrong in (False, "yes", 1):
            self.assertEqual(self.move_to_hub(share_hub=wrong)[0], 400, wrong)
        # the confirmation is his press in the app: an AI session (also with the app's label), a program with the
        # owner's key and the owner's tools get the refusal of a Run card's press, and nothing is written
        before = self.commits()
        for client, session in (("founderizer-cli/1", None), ("curl/8.7.1", None),
                                ("founderizer-swift/1/test", "claude-code/a-session")):
            status, refused = self.request("/ui/team/agents/scout/move", dict(
                request_id=str(uuid.uuid4()), db="test-generation", base_sha256=self.team_sha(), server="hub",
                share_hub=True), headers={"Content-Type": "application/json", "X-Fleet-Client": client,
                                          **({"X-Fleet-Session": session} if session else {})}, source=OWNER)
            self.assertEqual((status, refused.get("error")), (409, pressed_on_the_mac), client)
        # a phone reaches no such route (device_may), and its own label is never the hand `app` (request_hand)
        self.assertFalse(hub.device_may("/ui/team/agents/scout/move", "POST"))
        self.assertEqual(hub.request_hand("founderizer-swift/1/test", "phone-1"), "device")
        with patch.object(hub, "owner_computer", lambda: {"kind": "windows", "label": "PC", "can": []}):   # a PC
            self.assertEqual(self.move_to_hub(share_hub=True)[1].get("error"), pressed_on_the_mac)
        self.assertEqual(self.commits(), before)
        # what the hub can see now is refused before the word: a turn of the agent (no move waits yet, F1 P3), and an
        # agent that holds servers through the door (the door takes no caller at the hub's address)
        with patch.object(hub, "running_turns", lambda owner=None, t0=None: [7] if owner == "scout" else []):
            status, refused = self.move_to_hub(share_hub=True)
        self.assertEqual((status, refused.get("code"), self.commits()), (409, "agent_mid_turn", before))
        team = self.origin_team()
        team["agents"]["scout"]["servers"] = {"web-1": "fix"}
        self.write_team(team)
        self.assertEqual({k: self.hub_target()[k] for k in ("to", "share_hub", "why")},
                         {"to": False, "share_hub": False, "why": ["shares_server"]})
        status, refused = self.move_to_hub(share_hub=True)
        self.assertEqual((status, refused.get("why"), self.commits()), (409, ["shares_server"], before + 1))
        del team["agents"]["scout"]["servers"]
        self.write_team(team)
        # the read offers that server, with the confirmation, and a wait for its service
        row = self.hub_target()
        self.assertEqual({k: row[k] for k in ("hub", "to", "share_hub", "why", "waits")},
                         {"hub": True, "to": True, "share_hub": True, "why": [], "waits": ["service"]})
        # a refusal of the step one keeps its code, in the read and in the move, and writes nothing
        team = self.origin_team()
        team["door"] = {"address": HUB}
        self.write_team(team)
        before = self.commits()
        self.assertEqual({k: self.hub_target()[k] for k in ("to", "share_hub", "why")},
                         {"to": False, "share_hub": False, "why": ["door_at_hub"]})
        status, refused = self.move_to_hub(share_hub=True)
        self.assertEqual((status, refused["why"]), (409, ["door_at_hub"]))
        self.assertEqual((self.commits(), "shared" in self.origin_team()["hub"]), (before, False))
        del team["door"]
        self.write_team(team)
        # with the field: the word alone, as the step one writes it, the fleet's step kept, no move and no job
        before = self.commits()
        status, answer = self.move_to_hub(share_hub=True)
        self.assertEqual(status, 200, answer)
        self.assertEqual({k: answer.get(k) for k in ("server", "was", "hub_shared", "root_step", "job")},
                         {"server": "hub", "was": "spare", "hub_shared": True, "root_step": True, "job": None})
        team = self.origin_team()
        self.assertEqual((team["hub"].get("shared"), team["servers"]["hub"]["kind"], team["shape"]),
                         (True, "linux", {"step": "two"}))
        self.assertEqual((team["agents"]["scout"]["machine"], self.commits()), ("spare", before + 1))
        self.assertEqual(hub.q("SELECT id FROM server_jobs WHERE server='hub'"), [])
        # the read's row after the word: no confirmation any more, and the step to come, which a press runs with no card
        row = self.hub_target()
        self.assertEqual({k: row[k] for k in ("to", "share_hub", "why", "waits")},
                         {"to": True, "share_hub": False, "why": [], "waits": ["service"]})
        # the manager's tool names the hub's own server only once it has its service (only the Mac's step makes it)
        self.assertNotIn("hub", hub.os_user_targets({"machine": "elsewhere", "agents": ["scout"]}))
        # the step one's checks again before the word's answer again: an agent that holds Fix there since
        team = self.origin_team()
        team["agents"]["ops"] = {"role": "worker", "runtime": "codex", "machine": "spare", "can": ["shell"],
                                 "servers": {"hub": "fix"}}
        self.write_team(team)
        status, refused = self.move_to_hub(share_hub=True)
        self.assertEqual((status, refused.get("why")), (409, ["fix_holder"]))
        del team["agents"]["ops"]
        self.write_team(team)
        # Root's step stopped (its SSH, its sudo): the confirmation again gets the word's answer again, with no commit,
        # so that the app runs that step again; it never meets "did not join with a join code". Without the
        # confirmation, such a move answers as onto each server with no service.
        before = self.commits()
        status, again = self.move_to_hub(share_hub=True)
        self.assertEqual(status, 200, again)
        self.assertEqual({k: again.get(k) for k in ("server", "was", "hub_shared", "root_step", "job", "sha256")},
                         {"server": "hub", "was": "spare", "hub_shared": True, "root_step": True, "job": None,
                          "sha256": self.team_sha()})
        self.assertEqual(self.commits(), before)
        # the same answer when the first answer was lost (the hub restarted after its commit), and to a second Mac's
        # press on its own card
        status, other = self.request("/ui/team/agents/scout/move", dict(
            request_id=str(uuid.uuid4()), db="test-generation", base_sha256=self.team_sha(), server="hub",
            share_hub=True), headers={"Content-Type": "application/json",
                                      "X-Fleet-Client": "founderizer-swift/1/another-mac"}, source=OWNER)
        self.assertEqual((status, other.get("root_step"), other.get("job"), self.commits()), (200, True, None, before))
        status, answer = self.move_to_hub()
        self.assertEqual((status, answer.get("why")), (409, ["no_service"]))
        self.assertEqual(answer["error"], "hub is the hub's own server, and its server service is not made yet: "
                                          "Founderizer on the Mac makes it at the move from the agent's Runs on.")
        # an agent with a name that the hub uses itself on its own server: the read does not offer it, and the
        # confirmation is refused before a step runs (validate_team's rule, which refused it only after root's step)
        team = self.origin_team()
        team["agents"]["git"] = {"role": "worker", "runtime": "codex", "machine": "spare", "can": ["shell"]}
        self.write_team(team)
        status, read = self.request("/ui/team/agents/git/move?db=test-generation", source=OWNER)
        row = {r["name"]: r for r in read["servers"]}["hub"]
        self.assertEqual((row["to"], row["why"]), (False, ["hub_own_name"]))
        status, refused = self.owner("/ui/team/agents/git/move", base_sha256=self.team_sha(), server="hub",
                                     share_hub=True)
        self.assertEqual((status, refused.get("why")), (409, ["hub_own_name"]))
        del team["agents"]["git"]
        self.write_team(team)
        # root's step makes the service, and after its first reading the same move runs, beside the manager. Between
        # the step and that reading the server waits for the reading: its features are not known yet, so no "older
        # Founderizer", and the move answers that the server sent no reading yet
        key = self.hub_service()
        row = self.hub_target()
        self.assertEqual({k: row[k] for k in ("to", "why", "waits")}, {"to": False, "why": ["no_reading"], "waits": []})
        status, answer = self.move_to_hub()
        self.assertEqual((status, answer.get("code")), (409, "server_silent"))
        self.assertEqual(self.reading("hub", key=key, source=HUB, os_name=LINUX, features=[hub.INSTALL_KEY])[0], 200)
        self.assertIn("hub", hub.os_user_targets({"machine": "elsewhere", "agents": ["scout"]}))
        row = self.hub_target()
        self.assertEqual((row["to"], row["share_hub"], row["waits"]), (True, False, []))
        status, moved = self.move_to_hub()
        self.assertEqual(status, 200, moved)
        self.assertEqual((moved["was"], self.origin_team()["agents"]["scout"]["machine"]), ("spare", "hub"))
        self.assertEqual(self.service("/server/hub/jobs", key=key, source=HUB)[1]["jobs"],
                         [{"id": moved["job"], "kind": "install", "agent": "scout", "runtime": "codex",
                           "state": "queued"}])

    @p8
    def test_with_its_service_there_the_word_and_the_move_are_one_commit(self):
        """The hub's own server has its server service from before (the word was given and taken away, and the
        service stays): the owner's confirmation writes the word and moves the agent in one commit. A refusal of the
        move writes neither. A Fix of the agent itself on the hub's server stops nothing: the move ends it."""
        self.scout_on_spare()
        team = self.origin_team()
        team["agents"]["scout"]["servers"] = {"hub": "fix"}
        self.write_team(team)
        hub.q("INSERT INTO server_keys(server,sha256,created) VALUES('hub',?,0)", (sha("a-key"),))
        self.assertEqual(self.reading("hub", key="a-key", source=HUB, os_name=LINUX, features=[hub.INSTALL_KEY])[0], 200)
        row = self.hub_target()
        self.assertEqual((row["to"], row["share_hub"], row["waits"]), (True, True, []))
        before = self.commits()
        with patch.object(hub, "running_turns", lambda owner=None, t0=None: [7] if owner == "scout" else []):
            status, refused = self.move_to_hub(share_hub=True)
        self.assertEqual((status, refused.get("code"), self.commits()), (409, "agent_mid_turn", before))
        self.assertNotIn("shared", self.origin_team()["hub"])
        status, moved = self.move_to_hub(share_hub=True)
        self.assertEqual(status, 200, moved)
        self.assertEqual((moved["hub_shared"], moved["was"], self.commits()), (True, "spare", before + 1))
        team = self.origin_team()
        self.assertEqual((team["hub"].get("shared"), team["agents"]["scout"]["machine"], team["shape"]),
                         (True, "hub", {"step": "two"}))
        self.assertNotIn("servers", team["agents"]["scout"])
        self.assertEqual(dict(hub.q1("SELECT kind, agent, state FROM server_jobs WHERE id=?", (moved["job"],))),
                         {"kind": "install", "agent": "scout", "state": "queued"})

    @p8
    def test_a_manager_that_runs_as_the_hubs_own_user_keeps_the_hubs_server_for_itself(self):
        """A fleet from before the per-agent move: the manager runs as the hub's own user on the hub's server. A server
        service there would run as that same user, and its first reading would make the server take no second agent
        for good, while the word could not go back with the manager there. So the read does not offer the server, and
        the confirmation and the step one are refused before anything is written (the validator's M2)."""
        self.scout_on_spare()
        hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES('manager',?,?)",
              (json.dumps({"os": {"name": LINUX}, "access": {"uid": os.getuid()}}), hub.now()))
        self.assertIs(hub.manager_hub_user(), True)
        before = self.commits()
        row = self.hub_target()
        self.assertEqual((row["to"], row["why"], row["share_hub"]), (False, ["manager_hub_user"], False))
        status, refused = self.move_to_hub(share_hub=True)
        self.assertEqual((status, refused.get("why")), (409, ["manager_hub_user"]))
        status, refused = self.shape("one")
        self.assertEqual((status, refused.get("why")), (409, ["manager_hub_user"]))
        self.assertEqual((self.commits(), "shared" in self.origin_team()["hub"]), (before, False))
        # and while the hub has no reading of the user that the manager runs as: it can be the hub's own
        hub.q("DELETE FROM machine_status WHERE agent='manager'")
        self.assertIs(hub.manager_hub_user(), False)
        row = self.hub_target()
        self.assertEqual((row["to"], row["why"]), (False, ["manager_hub_user"]))
        status, refused = self.move_to_hub(share_hub=True)
        self.assertEqual((status, refused.get("why"), self.commits()), (409, ["manager_hub_user"], before))
        # a hub that took the word before this check (an older release, the slider), with no service: no menu row,
        # so no press runs root's step there with no card
        team = self.origin_team()
        team["hub"]["shared"] = True
        team.setdefault("servers", {})["hub"] = {"kind": "linux", "user": "fleet"}
        self.write_team(team)
        row = self.hub_target()
        self.assertEqual((row["to"], row["why"]), (False, ["manager_hub_user"]))

    @p8
    def test_on_the_hubs_server_with_no_service_only_what_its_service_says_waits(self):
        """Before root's step, the hub's own server cannot say its features: for an account with a key or a model
        server, an older service there (`older`) is a wait, and every other refusal of that account stays one. The
        hub's own server runs no agent's browser, with a service or not: a Browser box is refused before a word. A
        browser that the Linux default gave goes with the move, in the read too, and the word alone keeps it in
        team.json, which only the move changes."""
        self.scout_on_spare()
        team = self.origin_team()
        team["agents"]["scout"]["account"] = "key-1"            # its account's kind comes from the patch below
        self.write_team(team)
        older = patch.object(hub, "account_placement_refusal",
                             lambda team, account, server: hub.account_refusal(409, "older", server=server))
        placement = patch.object(hub, "account_placement_refusal",
                                 lambda team, account, server: hub.account_refusal(409, "placement"))
        with patch.object(hub.lifecycle, "model_account", lambda team, a: {"runtime": "codex"}):
            with older:
                row = self.hub_target()
            self.assertEqual((row["to"], row["why"], row["waits"]), (True, [], ["service"]))
            with placement:
                row = self.hub_target()
            self.assertEqual((row["to"], row["why"]), (False, ["account"]))
        team = self.origin_team()
        del team["agents"]["scout"]["account"]
        team["agents"]["scout"]["can"] = ["shell", "browser"]
        self.write_team(team)
        before = self.commits()
        row = self.hub_target()
        self.assertEqual((row["to"], row["why"], row["share_hub"]), (False, ["browser"], False))
        status, refused = self.move_to_hub(share_hub=True)
        self.assertEqual((status, refused.get("code"), self.commits()), (409, "browser_server", before))
        hub.kv_set(hub.BROWSER_DEFAULT + "scout", "1")      # the Linux default gave it
        row = self.hub_target()
        self.assertEqual((row["to"], row["share_hub"]), (True, True))
        status, answer = self.move_to_hub(share_hub=True)
        self.assertEqual((status, answer.get("root_step")), (200, True), answer)
        team = self.origin_team()
        self.assertEqual((team["hub"].get("shared"), team["agents"]["scout"]["can"]), (True, ["shell", "browser"]))

    def test_while_p8_is_held_no_path_offers_or_takes_the_hubs_own_server(self):
        """F1 P8 is held (the reads of the areas "Vault, keys and access" and "Door and security", 23 November 2026)
        until its piece closes their musts: no path offers or takes the own server of a hub that takes no agents as a
        move's target. The read gives it as hub_machine alone, as GET /ui/servers does, so no row of the Server menu
        shows it, and the hub lists no feature agent_move_share_hub. The move refuses it with and without share_hub,
        from the owner's app, an AI session, the owner's tools and the manager's tool, and writes nothing; the
        manager's options do not name it; a phone has no move. The step one of the slider writes the word only at the
        owner's own press in the app on a computer that runs commands (the Door area's M3): an AI session, the
        owner's tools, a program, a phone and a PC get 409, and nothing is written. After that word, while the
        server has no server service, it is a server with no service, as before P8: nothing waits for root's step,
        which only the slider runs, and share_hub is still refused."""
        self.assertIs(hub.HUB_MOVE_HELD, True)
        self.assertNotIn("agent_move_share_hub", hub.UI_FEATURES)
        self.scout_on_spare()
        before = self.commits()
        row = self.hub_target()
        self.assertEqual({k: row[k] for k in ("hub", "to", "why", "waits", "share_hub")},
                         {"hub": True, "to": False, "why": ["hub_machine"], "waits": [], "share_hub": False})
        status, refused = self.move_to_hub()
        self.assertEqual((status, refused.get("error"), refused.get("why")),
                         (409, "No agent runs on the hub's server.", ["hub_machine"]))

        def send(path, client, session=None, **body):
            return self.request(path, dict(request_id=str(uuid.uuid4()), db="test-generation",
                                           base_sha256=self.team_sha(), **body),
                                headers={"Content-Type": "application/json", "X-Fleet-Client": client,
                                         **({"X-Fleet-Session": session} if session else {})}, source=OWNER)
        # share_hub is no field of this version: the owner's app, an AI session and the owner's tools get 400
        for client, session in (("founderizer-swift/1/test", None), ("founderizer-swift/1/test", "claude-code/a"),
                                ("founderizer-mcp/1", None)):
            status, refused = send("/ui/team/agents/scout/move", client, session, server="hub", share_hub=True)
            self.assertEqual((status, refused.get("error")), (400, "unknown field share_hub"), (client, session))
        # move_agent itself, as the route and the manager's tool (t_move_agent) call it, takes no confirmation
        for by in ("owner", "manager"):
            with self.assertRaises(hub.Refusal) as caught:
                hub.move_agent("scout", {"server": "hub", "base_sha256": self.team_sha(), "share_hub": True,
                                         "pressed": True}, by=by)
            self.assertEqual((str(caught.exception), getattr(caught.exception, "extra", {}).get("why")),
                             ("No agent runs on the hub's server.", ["hub_machine"]), by)
        self.assertNotIn("hub", hub.os_user_targets({"machine": "elsewhere", "agents": ["scout"]}))
        self.assertFalse(hub.device_may("/ui/team/agents/scout/move", "POST"))     # a phone has no move
        self.assertEqual(self.commits(), before)
        # the step one of the slider: the owner's own press in the app, on a computer that runs commands
        only = ("Only the owner chooses one server for the fleet, in Founderizer on the Mac: that app runs the step on "
                "the hub's server.")
        for client, session in (("founderizer-swift/1/test", "claude-code/a"), ("founderizer-mcp/1", None),
                                ("founderizer-cli/1", None), ("curl/8.7.1", None)):
            status, refused = send("/ui/servers/shape", client, session, step="one")
            self.assertEqual((status, refused.get("error")), (409, only), (client, session))
        self.assertFalse(hub.device_may("/ui/servers/shape", "POST"))                  # a phone has no such route
        with patch.object(hub, "owner_computer", lambda: {"kind": "windows", "label": "PC", "can": []}):   # a PC
            self.assertEqual(self.shape("one")[1].get("error"), only)
        self.assertEqual((self.commits(), "shared" in self.origin_team()["hub"]), (before, False))
        status, answer = self.shape("one")
        self.assertEqual((status, answer.get("hub_shared"), answer.get("root_step")), (200, True, True), answer)
        self.assertEqual(send("/ui/servers/shape", "founderizer-mcp/1", step="one")[0], 200)    # it is there now
        # after the word, with no service there: a server with no service, as before P8, and no wait for root's step
        row = self.hub_target()
        self.assertEqual({k: row[k] for k in ("to", "why", "waits", "share_hub")},
                         {"to": False, "why": ["no_service"], "waits": [], "share_hub": False})
        status, refused = self.move_to_hub()
        self.assertEqual((status, refused.get("code")), (409, "server_no_service"))
        self.assertEqual(self.move_to_hub(share_hub=True)[0], 400)
        self.assertNotIn("hub", hub.os_user_targets({"machine": "elsewhere", "agents": ["scout"]}))
        self.assertEqual(self.commits(), before + 1)
        # what only the new service's first reading says (an account's `older`) is a refusal there, no wait
        team = self.origin_team()
        team["agents"]["scout"]["account"] = "key-1"
        self.write_team(team)
        with patch.object(hub.lifecycle, "model_account", lambda team, a: {"runtime": "codex"}), \
                patch.object(hub, "account_placement_refusal",
                             lambda team, account, server: hub.account_refusal(409, "older", server=server)):
            row = self.hub_target()
        self.assertEqual((row["to"], row["why"], row["waits"]), (False, ["no_service", "account"], []))

    def test_a_manager_with_no_server_takes_a_new_name(self):
        """The first run's page "Name your manager" for a fleet that exists. Nothing of such a manager is on a
        server, so its rename is one commit and one move of its records, with no job. Its name has the installer's
        rule, because its OS user is made from the name when it gets its server. A manager that has a server keeps
        its name, as before."""
        self.fresh_fleet(placed=False)
        hub.q("INSERT INTO tasks(id,title,owner,requester,state,created,done_when) VALUES(7,'Say hello','manager',"
              "'manager','submitted',1,'said')")       # a task of a manager that never had a session waits for nothing
        for name, code, words in (("a" + "b" * 26, 409, "at most 26 characters"),
                                  ("git", 409, "Founderizer uses the name git itself on a server"),
                                  ("vault-keeper", 409, "Founderizer uses the name vault-keeper itself on a server")):
            status, refused = self.owner("/ui/team/agents/manager/rename", base_sha256=self.team_sha(), name=name)
            self.assertEqual(status, code, refused)
            self.assertIn(words, refused["error"])
        status, receipt = self.owner("/ui/team/agents/manager/rename", base_sha256=self.team_sha(), name="juno")
        self.assertEqual(status, 200, receipt)
        self.assertEqual((receipt["agent"], receipt["was"], receipt["server"], receipt["job"]),
                         ("juno", "manager", None, None))
        team = self.origin_team()
        self.assertEqual(list(team["agents"]), ["juno"])
        self.assertEqual((team["agents"]["juno"]["role"], team["agents"]["juno"]["placed"]), ("manager", False))
        self.assertEqual(hub.manager_name(), "juno")
        origin = str(self.root / "origin.git")
        self.assertIn("juno", git("--git-dir", origin, "show", "main:profiles/juno.md").splitlines()[0])
        self.assertNotIn("profiles/manager.md", git("--git-dir", origin, "ls-tree", "-r", "--name-only", "main"))
        self.assertEqual(hub.q("SELECT id FROM server_jobs"), [])
        self.assertEqual(hub.q1("SELECT owner, requester FROM tasks WHERE id=7")["owner"], "juno")
        # a second name while it still has no server, and then none after it has one
        status, receipt = self.owner("/ui/team/agents/juno/rename", base_sha256=self.team_sha(), name="iris")
        self.assertEqual((status, receipt["agent"]), (200, "iris"))
        team = self.origin_team()
        del team["agents"]["iris"]["placed"]
        self.write_team(team)
        status, refused = self.owner("/ui/team/agents/iris/rename", base_sha256=self.team_sha(), name="juno")
        self.assertEqual((status, refused["error"]), (409, "The manager keeps its name."))

    def test_roots_step_makes_the_vault_and_the_server_service_of_a_hub_that_runs(self):
        """hubsetup.py one-server, which the owner's Mac runs as root from root's own clone after the owner's
        command: first the kernel rule of the hub's ports (ports.py), then the root helpers, the vault broker from
        root's clone, its key swap and its outgoing gate, and, as the hub's user, the service's own clone and
        hub-server. The clone comes from the hub's own bare repository by its path, and only then gets the git://
        address as its origin: git:// proves no server, and while the hub's git service does not run, a listener of
        an agent's user on 9418 would give the hub's user its code (MUST 1 and MUST 3 of the read "F1 P8" of the area
        "Vault, keys and access"). Without the owner's word in team.json it stops and runs nothing, and a rule that
        does not hold stops it before any other part. A hub on another port than 8765 gets the rule on its own port.
        The key swap and the gate come after the broker and before the service, as hub.sh's vault step has them:
        until 23 November 2026 this step made neither, so an agent there got each API key as a value and no host of
        it was recorded (the reads of the areas "Vault, keys and access", MUST 2, and "Door and security", M2). Each
        goes on when it stops, and the answer says so."""
        home = self.root / "home-of-fleet"
        checkout = home / "fleet-pilot"
        checkout.mkdir(parents=True)
        git("init", "-q", str(checkout))
        git("remote", "add", "origin", str(home / "fleet-pilot.git"), cwd=checkout)
        ran, parts = [], []
        account = lambda user: {"uid": 1000, "group": user, "home": str(home)}
        held = json.dumps({"ok": True, "state": "made", "said": ["the kernel rule holds"],
                           "lines": ["port 8765: own (fleet)"]})

        def run(script, timeout=None):
            ran.append(script)
            ports = "/ports.py install" in script
            parts.append(("ports",) if ports else ("run",))
            return (0, held, "") if ports else (0, "Founderizer: the server service of hub runs", "")
        fakes = dict(kit="/usr/local/lib/founderizer-kit", run=run, account=account,
                     vault=lambda **given: (parts.append(("vault", given["kit"], given["hub_address"])),
                                            {"state": "made"})[1],
                     known=lambda db, name: (parts.append(("known", db, name)), False)[1],
                     swap=lambda run: (parts.append(("swap",)), "made")[1],
                     gate=lambda run: (parts.append(("egress",)), "made")[1],
                     source_step=lambda kind, run: (parts.append(("source", kind)), "made")[1])
        helper = patch.multiple(hubsetup, agent_helper=lambda **given: parts.append(
            ("helper", given["service_user"], given["repo"], given["kit"])),
            first_floor=lambda kit, run: parts.append(("floor", kit)))
        quiet = patch.object(hubsetup, "say", lambda *_a: None)
        with helper, quiet:
            (checkout / "team.json").write_text(json.dumps(hubsetup.template(HUB, owner=OWNER, placed=False)))
            with self.assertRaises(hubsetup.Stop) as refused:
                hubsetup.one_server(**fakes)
            self.assertIn("the owner chooses one server in Founderizer first", str(refused.exception))
            self.assertEqual((ran, parts), ([], []))
            team = hubsetup.template(HUB, owner=OWNER, placed=False)
            team["hub"]["shared"] = True
            team["servers"] = {"hub": {"kind": "linux", "user": "fleet"}}
            (checkout / "team.json").write_text(json.dumps(team))
            done = hubsetup.one_server(**fakes)
        self.assertEqual(done, {"server": "hub", "vault": "made", "service": "made", "swap": "made", "egress": "made"})
        repo = f"git://{HUB}/fleet-pilot.git"
        self.assertEqual(parts, [("ports",), ("helper", "fleet", repo, "/usr/local/lib/founderizer-kit"),
                                 ("vault", "/usr/local/lib/founderizer-kit", f"http://{HUB}:8765"),
                                 ("swap",), ("egress",), ("source", "local"),       # the vault program's source
                                 ("floor", "/usr/local/lib/founderizer-kit"),       # after it: a signed release wins
                                 ("known", str(home / ".fleet" / "pilot.db"), "hub"), ("run",), ("run",)])
        as_user = (f"runuser -u fleet -- env HOME={home} XDG_RUNTIME_DIR=/run/user/1000 "
                   f"PATH={home}/.local/bin:/usr/local/bin:/usr/bin:/bin ")
        self.assertEqual(ran, ["python3 -I /usr/local/lib/founderizer-kit/ports.py install --hub-user fleet "
                               "--hub-port 8765",
                               f"cd / && {as_user}git clone -q -b config {home}/fleet-pilot.git {home}/fleet-server "
                               f"</dev/null && {as_user}git -C {home}/fleet-server remote set-url origin {repo} "
                               f"</dev/null",
                               f"cd / && {as_user}python3 {home}/fleet-server/hubsetup.py hub-server --team "
                               f"{checkout}/team.json --repo {repo} </dev/null"])
        # a second run: the rule is loaded again, the vault is there, the hub knows the service, and the service's
        # clone is not made again
        (home / "fleet-server" / ".git").mkdir(parents=True)
        ran.clear()
        again = dict(fakes, vault=lambda **given: {"state": "there"}, known=lambda db, name: True,
                     swap=lambda run: "there", gate=lambda run: "there")
        with helper, quiet:
            self.assertEqual(hubsetup.one_server(**again), {"server": "hub", "vault": "there", "service": "there",
                                                           "swap": "there", "egress": "there"})
            self.assertEqual([("/ports.py install" in one, "hub-server" in one) for one in ran],
                             [(True, False), (False, True)])
            # a hub on another port (hub.sh --port, team.json's hub.port): the rule keeps that port, not 8765 (the
            # coordinator's validator, 24 November 2026)
            moved = json.loads((checkout / "team.json").read_text())
            moved["hub"]["port"] = 8800
            (checkout / "team.json").write_text(json.dumps(moved))
            ran.clear()
            hubsetup.one_server(**again)
            self.assertIn("install --hub-user fleet --hub-port 8800", ran[0])
            (checkout / "team.json").write_text(json.dumps(dict(moved, hub=dict(moved["hub"], port=8765))))
        # a key swap that stops: the gate and the service still come, and the answer and a line say so
        def stops(run):
            raise hubsetup.Stop("This machine has no vault broker of its own to configure.")
        said = []
        with helper, patch.object(hubsetup, "say", said.append):
            done = hubsetup.one_server(**dict(again, swap=stops))
        self.assertEqual((done["swap"], done["egress"], done["service"]), ("stopped", "there", "there"))
        self.assertIn("the key swap is not switched on: This machine has no vault broker of its own to configure. The "
                      "step goes on, and this server gives each API key to a session as a value.", said)
        # a step that runs past its time (_shell's time-out) goes on too, as hub.sh does, and the service still comes
        def slow(run):
            raise subprocess.TimeoutExpired("python3 -I /usr/local/lib/fleet-vault/vault.py configure", 300)
        said.clear()
        with helper, patch.object(hubsetup, "say", said.append):
            done = hubsetup.one_server(**dict(again, gate=slow))
        self.assertEqual((done["swap"], done["egress"], done["service"]), ("there", "stopped", "there"))
        self.assertIn("the outgoing gate is not switched on: Command 'python3 -I /usr/local/lib/fleet-vault/vault.py "
                      "configure' timed out after 300 seconds. The step goes on, and the agents of this server connect "
                      "with no record of their hosts.", said)
        # an agent runs on the hub's server already (a manager from an install before 0.1.112): root switches no key of
        # it to a placeholder with no word of the owner's (C31; the validator's R3-S3), and the gate still comes
        del team["agents"]["manager"]["placed"]
        (checkout / "team.json").write_text(json.dumps(team))
        said.clear()
        with helper, patch.object(hubsetup, "say", said.append):
            done = hubsetup.one_server(**dict(again, swap=stops))
        self.assertEqual((done["swap"], done["egress"], done["service"]), ("left", "there", "there"))
        self.assertIn("the key swap is left to the owner's Mac: an agent runs on this server already, and the Mac "
                      "switches it on by the fleet's rule, which asks the owner first where an agent here reads a key "
                      "with a site.", said)
        with helper, quiet:
            # each stop has its reason: a hub-server that failed, a rule of the hub's ports that does not hold (before
            # any other part), and a checkout whose origin is no repository of the hub
            failed = dict(again, run=lambda script, timeout=None: (0, held, "") if "/ports.py" in script
                          else (1, "", "the hub keeps no records yet"))
            with self.assertRaisesRegex(hubsetup.Stop, "the server service of hub could not be made: the hub keeps"):
                hubsetup.one_server(**failed)
            parts.clear()
            refused = dict(again, run=lambda script, timeout=None: (parts.append(script), (1, json.dumps(
                {"ok": False, "reason": "this server has no /usr/sbin/nft"}), ""))[1])
            with self.assertRaisesRegex(hubsetup.Stop, "the hub's ports are not kept for their own users: this "
                                                       "server has no /usr/sbin/nft"):
                hubsetup.one_server(**refused)
            self.assertEqual(len(parts), 1)
            git("remote", "set-url", "origin", "https://example.com/another place", cwd=checkout)
            with self.assertRaisesRegex(hubsetup.Stop, "is not the hub's own repository"):
                hubsetup.one_server(**again)
        # the command itself is root's, on Linux, from root's own clone: anywhere else its last line says why
        def last_line(**patches):
            said = []
            more = patch.multiple(hubsetup, **patches) if patches else contextlib.nullcontext()
            with patch("builtins.print", lambda *a, **k: said.append(" ".join(map(str, a)))), more:
                ended = hubsetup.main(["one-server"])
            return ended, json.loads([line for line in said if line.startswith("{")][-1])
        linux = patch.object(hubsetup.platform, "system", lambda: "Linux")
        with patch.object(hubsetup.platform, "system", lambda: "Darwin"):
            ended, last = last_line()
        self.assertEqual((ended, last["ok"]), (1, False))
        self.assertIn("for a hub on a Linux server", last["error"])
        with linux, patch.object(hubsetup.os, "geteuid", lambda: 1000):
            ended, last = last_line()
        self.assertEqual(ended, 1)
        self.assertIn("run it as root on the hub's machine", last["error"])
        with linux, patch.object(hubsetup.os, "geteuid", lambda: 0):
            ended, last = last_line()
            self.assertEqual(ended, 1)
            self.assertIn("only from root's own clone", last["error"])
        import fcntl
        import tempfile
        lock = os.path.join(tempfile.mkdtemp(prefix="one-server-"), "one-server.lock")
        self.addCleanup(__import__("shutil").rmtree, os.path.dirname(lock), True)
        with linux, patch.object(hubsetup.os, "geteuid", lambda: 0):
            ended, last = last_line(ROOT_KIT=os.path.realpath(hubsetup.KIT), root_owned=lambda path: True,
                                    ONE_SERVER_LOCK=lock,
                                    one_server=lambda hub_user: {"server": "hub", "vault": "made", "service": "made"})
        self.assertEqual((ended, last), (0, {"ok": True, "server": "hub", "vault": "made", "service": "made"}))
        # One run at a time (the validator's read of 23 November 2026): a second Mac's run while one runs changes
        # nothing and says why, and the lock ends with the run that holds it. The lock is root's own file in /run, a
        # folder that only root writes: in /run/lock or /tmp (mode 1777) another user of the server could make it
        # first and block root's step; a symbolic link at its path is refused.
        self.assertEqual(hubsetup.ONE_SERVER_LOCK, "/run/founderizer-one-server.lock")
        link = os.path.join(os.path.dirname(lock), "planted.lock")
        os.symlink(os.path.join(os.path.dirname(lock), "chosen-by-another-user"), link)
        with linux, patch.object(hubsetup.os, "geteuid", lambda: 0):
            ended, last = last_line(ROOT_KIT=os.path.realpath(hubsetup.KIT), root_owned=lambda path: True,
                                    ONE_SERVER_LOCK=link, one_server=lambda hub_user: {})
        self.assertEqual(ended, 1)
        self.assertIn("could not be opened as root's own file", last["error"])
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(lock), "chosen-by-another-user")))
        ran = []
        holder = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(holder, fcntl.LOCK_EX)
        with linux, patch.object(hubsetup.os, "geteuid", lambda: 0):
            ended, last = last_line(ROOT_KIT=os.path.realpath(hubsetup.KIT), root_owned=lambda path: True,
                                    ONE_SERVER_LOCK=lock, one_server=lambda hub_user: ran.append(hub_user) or {})
        self.assertEqual((ended, ran), (1, []))
        self.assertIn("this step runs on this server already", last["error"])
        os.close(holder)
        with linux, patch.object(hubsetup.os, "geteuid", lambda: 0):
            ended, last = last_line(ROOT_KIT=os.path.realpath(hubsetup.KIT), root_owned=lambda path: True,
                                    ONE_SERVER_LOCK=lock, one_server=lambda hub_user: ran.append(hub_user) or {})
        self.assertEqual((ended, ran), (0, ["fleet"]))


if __name__ == "__main__":
    unittest.main()
