"""Owner API 1.5: hub health and the owner's copy of the fleet. In-process hub; no fleet or AI calls."""
import hashlib
import io
import json
import os
import re
import unittest
import unittest.mock
import urllib.request
import uuid
import zipfile

import hub
from test_ui_api import OwnerAPI


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(Health(name) for name in Health.__dict__ if name.startswith("test_"))


class Health(OwnerAPI):
    def setUp(self):
        super().setUp()
        # The copy carries the owner's own configuration from the checkout, so give this hub a checkout of its own
        # instead of the one these tests run in.
        kit = os.path.join(self.tmp.name, "kit")
        os.makedirs(os.path.join(kit, "profiles"))
        os.makedirs(os.path.join(kit, "knowledge", "owner"))
        with open(os.path.join(kit, "team.json"), "w") as f:
            json.dump(hub.TEAM, f)
        with open(os.path.join(kit, "profiles", "manager.md"), "w") as f:
            f.write("# Profile: manager\n")
        with open(os.path.join(kit, "knowledge", "owner", "brand.md"), "w") as f:
            f.write("# Brand\n\nBlue.\n")
        hub.CFG["team_path"] = os.path.join(kit, "team.json")
        self.addCleanup(hub.CFG.pop, "team_path", None)
        # The copy's manifest counts what the hub machine holds in `~/.fleet` — the Google accounts, the App
        # key, the MCP servers, the attachments. Here that folder is this test's own and empty, never the real
        # one of the developer running it.
        for key, name in (("google_file", "google.json"), ("mcp_file", "mcp.json"),
                          ("github_app", "github-app.pem"), ("attachment_dir", "attachments")):
            hub.CFG[key] = os.path.join(self.tmp.name, "fleet-home", name)
            self.addCleanup(hub.CFG.pop, key, None)

    def health(self):
        code, data = self.request("/ui/health?db=test-generation")
        self.assertEqual(code, 200)
        return data

    def download(self, db="test-generation"):
        req = urllib.request.Request(self.base + "/ui/backup?db=" + db,
                                     headers={"X-Fleet-Client": "founderizer-swift/1/test"})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers), e.read()

    def confirm(self, sha256, size, request_id=None, client="founderizer-swift/1/test", **fields):
        """The confirm of a saved copy; with no `keyed` and `maker`, as an older app sends it; `client` its label."""
        return self.request("/ui/backups/confirm", dict(request_id=request_id or str(uuid.uuid4()), db="test-generation",
                                                        sha256=sha256, bytes=size, **fields),
                            headers={"Content-Type": "application/json", "X-Fleet-Client": client})

    def served(self):
        """One copy downloaded: its SHA-256 and its size."""
        code, _headers, data = self.download()
        self.assertEqual(code, 200)
        return hashlib.sha256(data).hexdigest(), len(data)

    def test_backups_are_on_unless_the_team_turns_them_off(self):
        """They were off until 18 October 2026, and nothing in the app could press them: a product whose records
        have one copy on one disk cannot ship that way. The hub still writes nothing on its own machine."""
        self.assertTrue(self.health()["backups_enabled"])
        self.assertEqual(self.download()[0], 200)
        hub.TEAM["backup"] = {"enabled": False}
        data = self.health()
        self.assertFalse(data["backups_enabled"])
        self.assertNotIn("backup_missing", [w["kind"] for w in data["warnings"]])
        self.assertEqual(self.download()[0], 403)
        self.assertEqual(self.confirm("0" * 64, 1)[0], 403)

    def test_health_names_what_is_missing(self):
        data = self.health()
        self.assertFalse(data["ok"])
        kinds = [w["kind"] for w in data["warnings"]]
        self.assertIn("backup_missing", kinds)
        self.assertIn("helper_offline", kinds)
        self.assertIsNone(data["backup"])
        self.assertGreater(data["hub"]["db_bytes"], 0)
        self.assertIn("health", self.request()[1]["ui_features"])
        self.assertEqual(self.request("/ui/health?db=old")[0], 409)

    def test_a_confirmed_copy_is_the_whole_fleet_and_clears_the_warning(self):
        self.assertEqual(self.download("old")[0], 409)
        code, headers, data = self.download()
        self.assertEqual(code, 200)
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual((headers["X-Fleet-Backup-SHA256"], headers["X-Fleet-DB"]), (digest, "test-generation"))
        zf = zipfile.ZipFile(io.BytesIO(data))
        self.assertEqual(sorted(zf.namelist()),
                         ["RESTORE.md", "config/knowledge/owner/brand.md", "config/profiles/manager.md",
                          "config/team.json", "fleet.json", "fleet.sqlite3"])
        manifest = json.loads(zf.read("fleet.json"))
        self.assertEqual(manifest["format"], hub.BACKUP_FORMAT)
        self.assertEqual(manifest["fleet_id"], hub.fleet_id())
        for name, says in manifest["files"].items():
            self.assertEqual(hashlib.sha256(zf.read(name)).hexdigest(), says["sha256"], name)
        notes = zf.read("RESTORE.md").decode()
        self.assertIn("## What is NOT in it", notes)                    # it says what it does not carry
        self.assertIn("what no copy can carry, and what this one leaves out on purpose", notes)
        records = os.path.join(self.tmp.name, "copy.records")
        with open(records, "wb") as f:
            f.write(zf.read("fleet.sqlite3"))
        with hub.records_opened(records) as copy:
            self.assertEqual(copy.execute("SELECT v FROM kv WHERE k='db_id'").fetchone()[0], "test-generation")
        self.assertIn("backup_missing", [w["kind"] for w in self.health()["warnings"]])   # served is not saved
        self.assertEqual(self.confirm("0" * 64, len(data))[0], 409)
        code, result = self.confirm(digest, len(data))
        self.assertEqual((code, result["backup"]["sha256"]), (200, digest))
        health = self.health()
        self.assertEqual(health["backup"]["sha256"], digest)
        self.assertNotIn("backup_missing", [w["kind"] for w in health["warnings"]])

    def test_each_copy_that_the_hub_served_lately_can_be_confirmed(self):
        """The audit's finding 9 (24 November 2026): the hub kept one receipt, the copy that it served last, so an
        automatic copy that started while the save panel waited for a person made the first copy's confirm a 409, and
        its retry another. Now the newest BACKUP_RECEIPTS copies can each be confirmed, in any order; `backup` stays the
        newest of them, and of its maker's, and the answer names the copy that was confirmed. A copy that the hub never
        served, or one that sixteen later copies pushed out, is still refused. The one receipt that a hub before this
        version kept (a dict) is confirmed across the update. A time ahead of the hub's clock is replaced by the next
        copy. The bugs that it catches: a second download that refuses the first copy's confirm; an older copy's
        confirm that takes `backup` or its maker's copy back to it; a set with no bound; a 409 for the copy served
        before the update; a `backup` from a clock that was ahead, which no later copy replaces, so that "Your copy is
        old" never comes."""
        before = self.served()
        hub.kv_set("backup_served", json.dumps(hub.served_copies()[-1]))      # as a hub before this version kept it
        self.assertEqual(self.confirm(*before)[0], 200)
        first, second = self.served(), self.served()
        code, result = self.confirm(*second)
        self.assertEqual((code, result["backup"]["sha256"]), (200, second[0]))
        again = str(uuid.uuid4())
        code, result = self.confirm(*first, request_id=again)
        self.assertEqual((code, result["backup"]["sha256"], result["backup"]["bytes"]), (200, first[0], first[1]))
        health = self.health()
        self.assertEqual(health["backup"]["sha256"], second[0])                 # the newer copy stays the one
        self.assertEqual(health["copies"]["older"]["sha256"], second[0])        # and its maker's too
        self.assertTrue(self.confirm(*first, request_id=again)[1]["replayed"])
        self.assertEqual(self.confirm("0" * 64, first[1])[0], 409)               # never served
        for n in range(hub.BACKUP_RECEIPTS - 2):
            hub.copy_served(f"{n:064x}", 10, hub.now())
        self.assertEqual(self.confirm(*first)[0], 200)                          # the oldest of sixteen
        hub.copy_served("f" * 64, 10, hub.now())
        self.assertEqual(self.confirm(*first)[0], 409)                          # the seventeenth pushed it out
        self.assertEqual(len(hub.served_copies()), hub.BACKUP_RECEIPTS)
        hub.kv_set("backup_at", hub.now() + 365 * 86400)                        # a clock that was a year ahead
        today = self.served()
        self.assertEqual(self.confirm(*today)[0], 200)
        self.assertEqual(self.health()["backup"]["sha256"], today[0])

    def test_only_a_copy_with_the_access_key_answers_the_copy_warnings(self):
        """The audit's finding 1 and G7 H4: a Mac whose key step failed kept the bare copy and confirmed it, and the hub
        cleared its warning, so nobody learned that no copy could give a new Mac its servers back. Now the confirm says
        whether the copy carries the key and who saved it: `backup_missing` stands until a copy with the key is
        confirmed, and `backup_old` judges the newest such copy, also after newer copies with no key. Only the Mac app
        may say that a copy carries the key. `copies` keeps the newest copy of each maker. The bugs that it catches: a
        copy with no key that clears or refreshes the warning; a phone or a command that says it holds the key; a client
        that names its maker and leaves out `keyed`, whose copy would count as one with the key."""
        bare = self.served()
        self.assertEqual(self.confirm(*bare, keyed=False, maker="mac")[0], 200)
        health = self.health()
        warnings = {w["kind"]: w for w in health["warnings"]}
        self.assertIsNone(health["backup"])
        self.assertEqual(warnings["backup_missing"]["detail"],
                         "Your copies hold your records, but none holds the key to your servers.")
        self.assertEqual((health["copies"]["mac"]["sha256"], health["copies"]["mac"]["keyed"]), (bare[0], False))
        keyed = self.served()
        self.assertEqual(self.confirm(*keyed, keyed=True, maker="mac")[0], 200)
        health = self.health()
        self.assertEqual(health["backup"]["sha256"], keyed[0])
        self.assertFalse({"backup_missing", "backup_old"} & {w["kind"] for w in health["warnings"]})
        hub.kv_set("backup_at", hub.now() - hub.BACKUP_WARN - 3600)            # that copy is a day old now
        later = self.served()
        self.assertEqual(self.confirm(*later, keyed=False, maker="command")[0], 200)
        health = self.health()
        warnings = {w["kind"]: w for w in health["warnings"]}
        self.assertEqual(health["backup"]["sha256"], keyed[0])
        self.assertTrue(warnings["backup_old"]["detail"].startswith("The last copy with the key to your servers is "))
        self.assertEqual(sorted(health["copies"]), ["command", "mac"])
        for maker in ("command", "phone", None):
            fields = {"keyed": True} if maker is None else {"keyed": True, "maker": maker}
            self.assertEqual(self.confirm(*later, **fields)[0], 400, maker)
        self.assertEqual(self.confirm(*later, keyed=False, maker="tablet")[0], 400)
        silent = self.served()
        self.assertEqual(self.confirm(*silent, maker="phone")[0], 200)          # a maker, and no word of the key
        health = self.health()
        self.assertEqual((health["backup"]["sha256"], health["copies"]["phone"]["keyed"]), (keyed[0], False))

    def test_an_older_apps_confirm_counts_until_a_mac_app_says_what_its_copy_holds(self):
        """An older Mac app sends no `keyed` and cannot be changed. Read as a copy with no key, its own Save copy could
        never clear "Your copy is old"; read as one with the key for ever, an older owner command (which never adds the
        key) or an older Mac whose key step failed would hide the gap. So such a confirm counts as one with the key only
        from the hand of the Mac app ("app": an older owner command's, "tool", never adds the key), and only until a Mac
        app that says what its copy holds has confirmed on this hub, with or without the key; a confirm of an owner
        command of this version sets nothing. The bugs that it catches: a hub that breaks the older app's Save copy; one
        that lets an older owner command's copy clear the warning; one that lets an older client hide a missing key once
        a Mac says the truth, also a Mac whose key always fails; one where a command's confirm stops the older Mac's."""
        tool = self.served()
        self.assertEqual(self.confirm(*tool, client="founderizer-mcp/1/test")[0], 200)
        health = self.health()
        self.assertIsNone(health["backup"])
        self.assertEqual(health["copies"]["older"]["keyed"], False)
        older = self.served()
        self.assertEqual(self.confirm(*older)[0], 200)
        health = self.health()
        self.assertEqual(health["backup"]["sha256"], older[0])
        self.assertNotIn("backup_missing", [w["kind"] for w in health["warnings"]])
        self.assertIsNone(health["copies"]["older"]["keyed"])
        command = self.served()
        self.assertEqual(self.confirm(*command, keyed=False, maker="command", client="founderizer-mcp/1/test")[0], 200)
        still = self.served()
        self.assertEqual(self.confirm(*still)[0], 200)
        self.assertEqual(self.health()["backup"]["sha256"], still[0])           # a command set no contract
        bare = self.served()
        self.assertEqual(self.confirm(*bare, keyed=False, maker="mac")[0], 200)
        hub.kv_set("backup_at", hub.now() - hub.BACKUP_WARN - 3600)
        newer = self.served()
        self.assertEqual(self.confirm(*newer)[0], 200)
        health = self.health()
        self.assertEqual(health["backup"]["sha256"], still[0])                  # not the older client's copy
        self.assertIn("backup_old", [w["kind"] for w in health["warnings"]])
        self.assertEqual(health["copies"]["older"]["sha256"], newer[0])

    def test_every_warning_carries_the_way_out(self):
        """The owner, 19 October 2026: a screen that reports something wrong must carry the way to put it right.
        So the ones that are about one agent name it, which is what lets the app put a button beside the line
        instead of inventing one, and `fix` says what that button does not: a warning whose button says it all
        ("Save a copy", "Open Mini") has none (T-37, 28 October 2026)."""
        hub.TEAM["hub"] = {"machine": "hub", "port": 8765}
        hub.kv_set("integrity", "row 3 missing from index")
        hub.kv_set("schema_problems", json.dumps(["CREATE UNIQUE INDEX one: UNIQUE constraint failed"]))
        hub.kv_set("mgr_flag", hub.MANAGER_NOT_RUNNING)
        hub.kv_set("mgr_flag_kind", "down")
        hub.kv_set("mgr_flag_since", hub.now())
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"],
                                     "vault": "broker"}
        hub.touch("vps")                            # its helper is checking in, so only its vault is behind
        self.vault_report("vps", "c" * 64)
        with unittest.mock.patch.object(hub, "DISK_LOW", 1 << 62), \
                unittest.mock.patch.object(hub, "vault_source", return_value="a" * 64), \
                unittest.mock.patch.object(hub, "kit_revision", return_value=self.REVISION):
            warnings = {w["kind"]: w for w in self.health()["warnings"]}
        self.assertEqual(sorted(warnings), ["backup_missing", "disk_low", "helper_offline", "integrity",
                                            "machine_stale", "manager_down", "schema", "vault_behind"])
        for kind, w in warnings.items():
            if kind in ("backup_missing", "helper_offline", "machine_stale", "manager_down"):
                self.assertIsNone(w["fix"], kind)
            else:
                self.assertTrue(w["fix"].strip(), kind)
            self.assertTrue(w["detail"].strip(), kind)
        # The agent is there exactly when the warning is about one, and it is an agent this fleet has.
        named = {kind: w.get("agent") for kind, w in warnings.items()}
        self.assertEqual(named, {"backup_missing": None, "integrity": None, "schema": None,
                                 "helper_offline": "manager", "machine_stale": "manager",
                                 "manager_down": "manager", "disk_low": "manager", "vault_behind": "vps"})
        for kind, agent in named.items():
            if agent:
                self.assertIn(agent, hub.agents(), kind)
        # His voice, in few words: the app's title says who and what, and its button the way out.
        self.assertEqual(warnings["backup_missing"]["detail"], "None saved yet.")     # the title: No copy of your fleet
        self.assertEqual(warnings["helper_offline"]["detail"], "Silent since the hub started.")
        self.assertEqual(warnings["machine_stale"]["detail"], "No status for ten minutes.")
        # A session that is not running: its helper starts it again by itself, so it has no fix of the owner's, and
        # the app's button is Report a problem (16 November 2026). Its detail is the flag until the helper says why
        # its own start failed, and then the helper's own words, until a window list shows the session again.
        self.assertEqual(warnings["manager_down"]["detail"], "The manager session is not running.")
        hub.kv_set("mgr_start_failed", hub.now())
        hub.kv_set("mgr_start_failed_why", "the session did not start or ended at its start (tmux: command too long)")
        down = next(w for w in self.health()["warnings"] if w["kind"] == "manager_down")
        self.assertEqual((down["detail"], down["fix"]),
                         ("Its server's helper could not start it, twice in a row: the session did not start or ended "
                          "at its start (tmux: command too long).", None))
        hub.kv_set("mgr_flag", "The manager's server has been silent since 12:00; a message waits.")
        down = next(w for w in self.health()["warnings"] if w["kind"] == "manager_down")
        self.assertEqual(down["detail"], "The manager's server has been silent since 12:00; a message waits.")
        hub.kv_set("mgr_start_failed", None)
        hub.kv_set("mgr_start_failed_why", None)
        hub.kv_set("mgr_flag_kind", "limited")
        hub.kv_set("mgr_flag", "The manager reached its usage limit.")
        limited = next(w for w in self.health()["warnings"] if w["kind"] == "manager_limited")
        self.assertEqual(limited["fix"], "If its session shows a limit menu, answer it there.")
        hub.kv_set("mgr_flag_kind", "silent")
        silent = next(w for w in self.health()["warnings"] if w["kind"] == "manager_silent")
        self.assertIn("Open Manager", silent["fix"])
        # the vault: his words, and no revision, path or command (those are WORKER-INSTALL.md's)
        self.assertEqual((warnings["vault_behind"]["detail"], warnings["vault_behind"]["fix"]),
                         ("The vault on vps has not taken the last update.",
                          "It updates itself within ten minutes; tell us if it does not."))
        # The hub's disk is the hub machine's disk, so that warning leads to the agent on that machine; a hub
        # whose machine carries no agent names none, and the app then has nowhere to send him.
        hub.TEAM["hub"] = {"machine": "nowhere", "port": 8765}
        with unittest.mock.patch.object(hub, "DISK_LOW", 1 << 62):
            disk = next(w for w in self.health()["warnings"] if w["kind"] == "disk_low")
        self.assertNotIn("agent", disk)
        self.assertTrue(disk["fix"])

    def test_the_hub_s_disk_says_its_size_and_the_server_it_is_on(self):
        """The owner, 4 November 2026: "it is also not clear what Free Space means, and how much we're using, and where
        it is"."""
        hub.TEAM["hub"] = {"machine": "worker-2", "port": 8765}
        self.addCleanup(hub.TEAM.pop, "hub", None)
        disk = type("Stat", (), {"f_bavail": 16490426, "f_blocks": 19602196, "f_frsize": 4096})
        with unittest.mock.patch.object(hub.os, "statvfs", lambda path: disk):
            facts = self.health()["hub"]
        self.assertEqual((facts["disk_free_bytes"], facts["disk_total_bytes"], facts["machine"]),
                         (16490426 * 4096, 19602196 * 4096, "worker-2"))

    def allowance(self, agent, used, hours_left, key="anthropic:" + "d" * 32, minutes=10080, age=0, windows=None):
        """One account reading of one agent: one weekly window that many hours from its reset, with hours_left
        negative for a reset that has passed and None for a window the account gave no reset time for. `age` is how
        old the reading is, and `windows` replaces the one window with the windows the account actually reported."""
        hub.q("INSERT INTO agent_usage(name,data) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET data=excluded.data",
              (agent, json.dumps({"tokens": None, "limits": {
                  "collected_at": hub.now() - age, "source": "test", "plan": "max", "account_key": key,
                  "error": None,
                  "windows": windows if windows is not None else
                  [{"id": "w", "label": "7 days", "used_percent": used,
                    "resets_at": None if hours_left is None else hub.now() + hours_left * 3600,
                    "window_minutes": minutes}]}})))

    def screen(self, agent, used, hours_left, key, error=None):
        """The reading of one agent's screen route, beside its own (allowance): one weekly window of the account `key`,
        that many hours from its reset, with the reading's own error."""
        data = json.loads(hub.q1("SELECT data FROM agent_usage WHERE name=?", (agent,))["data"])
        data["screen"] = {"tokens": None, "limits": {
            "collected_at": hub.now(), "source": "test", "plan": "plus", "account_key": key, "error": error,
            "windows": [{"id": "w", "label": "7 days", "used_percent": used, "resets_at": hub.now() + hours_left * 3600,
                         "window_minutes": 10080}]}}
        hub.q("UPDATE agent_usage SET data=? WHERE name=?", (json.dumps(data), agent))

    def hold(self, agent, hours_left=31):
        """The hub's own usage-limit hold on one agent: written only when a session was actually refused and its
        helper reported it, which is the thing the reading cannot tell us."""
        hub.q("INSERT INTO agent_limits(agent,since,until,reset_known) VALUES(?,?,?,1)",
              (agent, hub.now(), hub.now() + hours_left * 3600))

    def kinds(self):
        return [w["kind"] for w in self.health()["warnings"]]

    def test_an_allowance_that_runs_out_before_it_resets_reaches_the_owner_while_he_can_act(self):
        """The readings were in the hub all along -- used_percent and resets_at per window -- and nothing read them
        until a session had already been held. His live manager on 20 October 2026: 92% of its weekly window with
        42 hours to go, and neither the manager nor the owner was told."""
        self.allowance("manager", 92, 42.7)
        warnings = {w["kind"]: w for w in self.health()["warnings"]}
        self.assertIn("allowance_pace", warnings)
        w = warnings["allowance_pace"]
        # T-37: in his words, with the time in the fleet's own zone; its reset is 42 hours off, so it has its day
        reset = hub.now() + 42.7 * 3600
        self.assertEqual(w["detail"], f"92% of its 7-day limit is used; it runs out before {hub.owner_clock(reset)}.")
        self.assertRegex(w["detail"], r"before [A-Z][a-z]+day \d\d:\d\d\.$")
        self.assertLessEqual(len(w["detail"].split()), 13)
        self.assertEqual(w["fix"], "Keep your own sessions off this account until it resets.")
        self.assertEqual(w["agent"], "manager")                 # so the app can draw a button to its page
        # One line per provider account and not per agent: the allowance belongs to the account, and the agents
        # that share one are named in that one line.
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "claude", "machine": "vps", "can": ["shell"]}
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        self.allowance("vps", 92, 42.7)
        lines = [x for x in self.health()["warnings"] if x["kind"] == "allowance_pace"]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0]["detail"].startswith("Manager and Vps: 92% of their 7-day limit is used; "),
                        lines[0]["detail"])

    def test_the_owner_is_told_nothing_about_an_allowance_he_can_do_nothing_about(self):
        self.allowance("manager", 40, 100)                      # a slow week recovers
        self.assertNotIn("allowance_pace", self.kinds())
        self.allowance("manager", 92, 1)                         # nearly reset: 92% is almost a full window
        self.assertNotIn("allowance_pace", self.kinds())
        self.allowance("manager", 99, 2, minutes=300)            # a five-hour window resets itself
        self.assertNotIn("allowance_pace", self.kinds())

    def test_a_week_that_reads_as_spent_says_so_before_any_session_has_been_refused(self):
        """The gap he found himself, 21 October 2026: "manager is NOT at 97% - not updated! it is concerning". His
        manager's weekly window read 100% with the reset 31 hours off, its hold was null because no session had
        been refused yet, and /ui/health answered ok with no warnings at all. The reading and the hold do not
        arrive together, and the warning that existed stood aside for a hold that was not there."""
        self.allowance("manager", 100, 31.5)        # his 31 hours, clear of the hour boundary this test rounds to
        warnings = {w["kind"]: w for w in self.health()["warnings"]}
        self.assertIn("allowance_spent", warnings)
        self.assertNotIn("allowance_pace", warnings)             # one state, said once, and never two voices
        w = warnings["allowance_spent"]
        # The reset says how far off it is, not a clock: a clock carries no date, so "at 14:00" for a reset 31 hours
        # away reads as this afternoon, and whether to wait or sign in elsewhere turns on that day. Nothing is left,
        # so there is nothing to project.
        self.assertEqual(w["detail"], "All of its 7-day limit is used; it resets in 31 hours.")
        # The manager's way out, minus the one that no longer helps: keeping sessions off the login saves what is
        # left of a window, and this one has nothing left.
        self.assertEqual(w["fix"], "Sign Manager in to another account.")
        self.assertEqual(w["agent"], "manager")
        # A worker's spent week is no line of his: the manager hears of it by itself (test_capacity), moves the work
        # or lets it wait, and asks him only for money or a new account. The bug: his screen said "Tell Manager what
        # must not wait." under it, and the owner, 24 November 2026: "it needs to MANAGE the team, not ask me to
        # send a message".
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        self.allowance("vps", 100, 31.5, key="openai:" + "a" * 32)
        self.assertEqual([(x["kind"], x["agent"]) for x in self.health()["warnings"]
                          if x["kind"].startswith("allowance_")], [("allowance_spent", "manager")])

    def test_one_hour_or_one_minute_is_said_in_the_singular(self):
        """Review A11: a spent window that resets 1.5 to 2 hours away said "it resets in 1 hours"."""
        self.allowance("manager", 100, 1.6)
        w = next(x for x in self.health()["warnings"] if x["kind"] == "allowance_spent")
        self.assertEqual(w["detail"], "All of its 7-day limit is used; it resets in 1 hour.")
        self.allowance("manager", 100, 1.5 / 60)            # 90 seconds
        w = next(x for x in self.health()["warnings"] if x["kind"] == "allowance_spent")
        self.assertEqual(w["detail"], "All of its 7-day limit is used; it resets in 1 minute.")

    def test_an_agent_with_a_hyphen_is_named_as_the_apps_name_it(self):
        """Review A9: the apps show "acme-dev" as "Acme-Dev" (Swift's capitalized), and the hub wrote "Acme-dev"."""
        hub.TEAM["agents"]["acme-dev"] = {"role": "worker", "runtime": "claude", "machine": "hub", "can": ["shell"]}
        self.allowance("manager", 92, 42.7)
        self.allowance("acme-dev", 92, 42.7)                 # one account, two agents: both named first
        w = next(x for x in self.health()["warnings"] if x["kind"] == "allowance_pace")
        self.assertTrue(w["detail"].startswith("Acme-Dev and Manager: ") or
                        w["detail"].startswith("Manager and Acme-Dev: "), w["detail"])
        self.assertEqual(hub.silent_words("acme-dev", None), "Acme-Dev has never answered")

    def test_once_the_hold_is_there_the_banner_carries_it_and_this_falls_silent(self):
        """The author's rule, and it is right: while an agent is held the owner has his banner and the agent its own
        start text, and a third voice saying the same thing is noise. So this covers the span before the hold and
        hands over the moment the hold exists."""
        self.allowance("manager", 100, 31)
        self.assertIn("allowance_spent", self.kinds())
        self.hold("manager")
        self.assertNotIn("allowance_spent", self.kinds())
        # And it is the hold that silences it, not the hold's own banner: the banner is written by the tick, and
        # this answer must not depend on a tick having run.
        self.assertNotIn("manager_limited", self.kinds())

    def test_a_reading_the_hub_cannot_trust_and_a_window_nobody_reported_stay_silent(self):
        """100% from a reading an hour old is not a fact, and a window the account does not report is not a window
        at zero. His Studio reports no weekly window at all; it must not come out as a week at 0% or as a week at
        all, because the product never knew it."""
        self.allowance("manager", 100, 31, age=4000)             # older than USAGE_STALE: awaiting a new reading
        self.assertNotIn("allowance_spent", self.kinds())
        self.allowance("manager", 100, -2)                       # that window has reset; this reading is behind it
        self.assertNotIn("allowance_spent", self.kinds())
        self.allowance("manager", 100, 2, minutes=300)           # a five-hour window resets itself
        self.assertNotIn("allowance_spent", self.kinds())
        # The Studio's own reading, 21 October 2026: a five-hour window with no reset time and a Fable week, and no
        # weekly window of its own anywhere in it.
        self.allowance("manager", 0, None, windows=[
            {"id": "s", "label": "5 hours", "used_percent": 0, "resets_at": None, "window_minutes": 300},
            {"id": "f", "label": "7 days (Fable)", "used_percent": 0,
             "resets_at": hub.now() + 55 * 3600, "window_minutes": 10080}])
        self.assertNotIn("allowance_spent", self.kinds())
        self.assertNotIn("allowance_pace", self.kinds())
        # A window the account gave no reset time for is still spent when it says it is spent, and the line invents
        # no reset.
        self.allowance("manager", 100, None)
        spent = next(x for x in self.health()["warnings"] if x["kind"] == "allowance_spent")
        self.assertEqual(spent["detail"], "All of its 7-day limit is used.")

    def test_a_workers_account_is_no_line_of_his_and_an_account_names_each_agent_by_the_route_that_spends_it(self):
        """The owner, 24 November 2026, on his System status: "it is concerning that the fleet has wrong data about an
        agent", and of the way on, "Tell Manager what must not wait.": "should definitely be gone!! The manager should
        proactively know and ASK me ONLY when it has a question that's important". One agent spent 74% of its own
        ChatGPT account, which a second agent's screen route also used; the second agent's own account was at 5%,
        and the line named both as if the 74% were theirs. A worker's account is the manager's to manage now
        (test_capacity has its message), and the manager's own account names each agent by the route that spends
        it."""
        chatgpt = "openai:" + "a" * 32
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}
        hub.TEAM["agents"]["seo"] = {"role": "worker", "runtime": "claude", "machine": "vps",
                                     "can": ["shell", "screen"], "screen_command": "codex app-server"}
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        self.allowance("vps", 96, 30.5, key=chatgpt)
        self.assertEqual([x for x in self.health()["warnings"] if x["kind"].startswith("allowance_")], [])
        # vps does all its work on the ChatGPT account and seo only its screen work; seo's own account is at 5%.
        self.allowance("vps", 74, 60, key=chatgpt)
        self.allowance("seo", 5, 60, key="anthropic:" + "c" * 32)
        self.screen("seo", 74, 60, key=chatgpt)
        self.assertEqual([x for x in self.health()["warnings"] if x["kind"].startswith("allowance_")], [])
        # The same desktop route on the account of a manager that runs on Codex: his line, which names seo by that
        # route alone, in his apps' word for it.
        own = "openai:" + "e" * 32
        hub.TEAM["agents"]["manager"]["runtime"] = "codex"
        self.allowance("manager", 74, 60, key=own)
        self.screen("seo", 74, 60, key=own)
        lines = [x for x in self.health()["warnings"] if x["kind"].startswith("allowance_")]
        self.assertEqual([(x["kind"], x["agent"], x["fix"]) for x in lines],
                         [("allowance_pace", "manager", "Keep your own sessions off this account until it resets.")])
        self.assertTrue(lines[0]["detail"].startswith("Manager, and Seo's desktop tasks: 74% of their 7-day limit is "
                                                      "used; "), lines[0]["detail"])
        # A route that is signed out of the account spends it no more, though the hub keeps its reading under it.
        self.screen("seo", 74, 60, key=own, error="CLI sign-in is required.")
        self.allowance("manager", 74, 60, key=own)          # the newest reading of the account is the manager's own
        line = next(x for x in self.health()["warnings"] if x["kind"] == "allowance_pace")
        self.assertTrue(line["detail"].startswith("74% of its 7-day limit is used; "), line["detail"])

    def test_the_words_are_his_and_few(self):
        """T-37, the owner's System status: "What to do" held about 246 words, "The owner has no confirmed backup
        of the hub database.", internal words ("helper", "UTC", a provider's quoted window name) and a sentence of
        36 words. Each warning of that screen now says one fact in his voice, in about 70 words for the screen."""
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        hub.touch("vps")
        hub.q("UPDATE agents SET last_seen=? WHERE name='vps'", (hub.now() - 3600,))    # silent for an hour
        # 92% of the manager's week with 15 hours to go runs out before the reset (a worker's account is no line of
        # his since 24 November 2026); the provider's own name of the window was "codex / 7 days", which his screen
        # showed in quotes
        self.allowance("manager", 92, 15, windows=[
            {"id": "w", "label": "codex / 7 days", "used_percent": 92, "resets_at": hub.now() + 15 * 3600,
             "window_minutes": 10080}])
        with unittest.mock.patch.object(hub, "STARTED", hub.now() - 7200):    # a hub that has heard it go quiet
            warnings = self.health()["warnings"]
        said = [(w["kind"], w["detail"], w["fix"]) for w in warnings
                if w["kind"] in ("backup_missing", "helper_offline", "machine_stale", "allowance_pace")]
        self.assertEqual(sorted({k for k, _d, _f in said}),
                         ["allowance_pace", "backup_missing", "helper_offline", "machine_stale"])
        words = " ".join(d + " " + (f or "") for _k, d, f in said)
        for wrong in ("owner", "UTC", "helper", '"', "Fleet", "allowance"):
            self.assertNotIn(wrong, words)
        for sentence in re.split(r"(?<=[.;])\s+", words.strip()):
            self.assertLessEqual(len(sentence.split()), 16, sentence)
        self.assertRegex(next(d for k, d, _f in said if k == "helper_offline" and "since" in d and ":" in d),
                         r"^Silent since \d\d:\d\d\.$")
        self.assertLessEqual(len(words.split()), 70)

    def test_a_server_that_is_behind_or_whose_update_failed_is_said_without_a_revision(self):
        """T-37: the app's title says "Vps is behind" or "The update of Vps failed" and its button "Update Vps", so
        the line is the one fact behind them, with no revision hash and no second way on."""
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}
        hub.touch("vps")
        self.vault_report("vps", None)                  # it reports revision b…, and the hub serves d…
        with unittest.mock.patch.object(hub, "kit_revision", return_value="d" * 40):
            behind = next(w for w in self.health()["warnings"] if w["kind"] == "machine_behind")
            hub.q("UPDATE machine_updates SET state='failed' WHERE agent='vps'")
            failed = next(w for w in self.health()["warnings"] if w["kind"] == "machine_failed")
        self.assertEqual((behind["detail"], behind["fix"], behind["agent"]),
                         ("It runs an older version than the hub.", None, "vps"))
        self.assertEqual((failed["detail"], failed["fix"], failed["agent"]),
                         ("It still runs the version it had.", None, "vps"))

    def test_no_machine_is_behind_while_it_still_takes_a_release(self):
        """The hub's checkout moves before the release asks the machines, so every machine looked behind for a moment.
        A machine that runs what a release replaced is not said while that run lasts and for UPDATE_SETTLES after it;
        one that was behind before the release is said at once, and so is every one with automatic releases off."""
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}
        t0, left = hub.now(), "b" * 40

        def behind():
            with unittest.mock.patch.object(hub, "kit_revision", return_value="d" * 40):
                return [w["agent"] for w in self.health()["warnings"] if w["kind"] == "machine_behind"]
        self.vault_report("vps", None, revision=left)
        self.assertEqual(behind(), ["vps"])                         # and no release explains it
        hub.ins("INSERT INTO releases(seen,revision,version,hold,state,started,pinned,reached) VALUES(?,?,?,0,?,?,?,?)",
                (t0, "e" * 40, "2026.11.442", "updating", t0 - 3600, left, "d" * 40))
        self.assertEqual(behind(), [])                              # its run has not asked the machines yet
        hub.q("UPDATE releases SET state=?, finished=?", (hub.releases.DONE, t0 - 10))
        self.assertEqual(behind(), [])
        self.vault_report("vps", None, revision="c" * 40)           # behind before this release
        self.assertEqual(behind(), ["vps"])
        self.vault_report("vps", None, revision=left)
        hub.set_releases_automatic(False)
        self.assertEqual(behind(), ["vps"])
        hub.set_releases_automatic(True)
        hub.q("UPDATE releases SET finished=?", (t0 - hub.UPDATE_SETTLES - 1,))
        self.assertEqual(behind(), ["vps"])                         # its time is over: said as before

    def test_a_helper_that_restarts_for_its_update_is_not_said_to_be_silent(self):
        """An update ends in the helper's own restart, which "Silent since" reported as a fault. It is held back for
        UPDATE_QUIET, only while the update runs; a machine that stays silent past it is said."""
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"]}
        hub.touch("vps")
        self.vault_report("vps", None)

        def silent(state, seconds):
            hub.q("UPDATE machine_updates SET state=? WHERE agent='vps'", (state,))
            hub.q("UPDATE agents SET last_seen=? WHERE name='vps'", (hub.now() - seconds,))
            return "vps" in [w.get("agent") for w in self.health()["warnings"] if w["kind"] == "helper_offline"]
        after = hub.CFG.get("offline_after", 90)
        with unittest.mock.patch.object(hub, "STARTED", hub.now() - 7200):
            self.assertFalse(silent("updating", after + 30))
            self.assertTrue(silent("updating", after + hub.UPDATE_QUIET + 30))
            for state in ("requested", "waiting_idle", "failed", "current"):
                self.assertTrue(silent(state, after + 30), state)
            hub.set_releases_automatic(False)
            self.assertTrue(silent("updating", after + 30))

    def vault_report(self, agent, source, reported=None, revision="b" * 40):
        """One machine report of an agent whose machine has a vault broker that says what its program hashes to."""
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?) "
              "ON CONFLICT(agent) DO UPDATE SET data=excluded.data, reported=excluded.reported",
              (agent, json.dumps({"revision": revision, "access": {"user": "fleet"},
                                  "security": {"vault": {"mode": "broker", "isolated": True,
                                                         "broker_source": source, "broker_read_at": hub.now()}}}),
               reported if reported is not None else hub.now()))
        hub.q("INSERT INTO machine_updates(agent,state,requested,desired) VALUES(?,'current',?,?) "
              "ON CONFLICT(agent) DO UPDATE SET state='current'", (agent, hub.now(), revision))

    REVISION = "b" * 40             # the revision this hub serves and every machine of these tests reports

    def vault_warnings(self, want="a" * 64):
        """The vault warnings of a hub that can read its revision and its own vault.py. These tests have no git
        checkout of their own, so both are stood in for; test_machines proves them against a real repository."""
        with unittest.mock.patch.object(hub, "vault_source", return_value=want), \
                unittest.mock.patch.object(hub, "kit_revision", return_value=self.REVISION):
            return [w for w in self.health()["warnings"] if w["kind"] == "vault_behind"]

    def test_a_vault_broker_that_a_release_never_reached_is_said_once_for_its_machine(self):
        """The vault broker runs a root-owned copy of vault.py that no release reinstalls, and lifecycle.OWNER_ONLY
        lets a commit that changes only that file advance the revision a machine reports. So the machine says
        "current" while its broker runs the copy installed by hand, and the broker's own checksum is the only thing
        that says so. One warning for each machine, because one broker serves all of its agents."""
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        for name in ("vps", "vps-lead"):
            hub.TEAM["agents"][name] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"],
                                        "vault": "broker"}
        hub.q("INSERT INTO machine_updates(agent,state,requested,desired) VALUES('manager','current',?,?)",
              (hub.now(), "b" * 40))
        hub.q("INSERT INTO machine_status(agent,data,reported) VALUES('manager',?,?)",
              (json.dumps({"revision": "b" * 40, "security": {}}), hub.now()))
        # The broker that runs the fleet's own vault.py says nothing is wrong.
        self.vault_report("vps", "a" * 64)
        self.vault_report("vps-lead", "a" * 64)
        self.assertEqual(self.vault_warnings(), [])
        # One that runs another copy is one warning, for the machine and not for each of its agents.
        self.vault_report("vps", "c" * 64)
        self.vault_report("vps-lead", "c" * 64)
        behind = self.vault_warnings()
        self.assertEqual(len(behind), 1)
        self.assertIn("vps", behind[0]["detail"])
        self.assertIn(behind[0]["agent"], ("vps", "vps-lead"))
        # The machine brings its own broker onto a release, so a warning that stays means it could not. T-37: he
        # reads which server and the one way on, in a few words: no revision, no path and no command. The steps by
        # hand are WORKER-INSTALL.md's ("When a release changes vault.py"), for whoever he tells.
        self.assertEqual(behind[0]["detail"], "The vault on vps has not taken the last update.")
        self.assertEqual(behind[0]["fix"], "It updates itself within ten minutes; tell us if it does not.")
        said = behind[0]["detail"] + " " + behind[0]["fix"]
        for wrong in ("/", "`", "vault.py", "hubsetup", "journalctl", "root", "c" * 12, "b" * 12):
            self.assertNotIn(wrong, said)
        # A broker that says nothing about its program raises nothing: a Mac's signed helper, which the app updates
        # itself, and a broker older than this one. Unknown is not behind.
        self.vault_report("vps", None)
        self.vault_report("vps-lead", None)
        self.assertEqual(self.vault_warnings(), [])
        # Nor does the hub guess when it cannot read its own vault.py.
        self.vault_report("vps", "c" * 64)
        self.vault_report("vps-lead", "c" * 64)
        self.assertEqual(len(self.vault_warnings()), 1)
        self.assertEqual(self.vault_warnings(want=None), [])
        # A machine that has not taken the release at all raises its own warning and not this one too: two lines
        # for one cause say less than one.
        hub.q("UPDATE machine_updates SET state='behind' WHERE agent='vps'")
        hub.q("UPDATE machine_status SET data=? WHERE agent='vps'",
              (json.dumps({"revision": "d" * 40, "access": {"user": "fleet"},
                           "security": {"vault": {"mode": "broker", "broker_source": "c" * 64,
                                                  "broker_read_at": hub.now()}}}),))
        self.assertEqual(self.vault_warnings(), [])
        hub.q("UPDATE machine_updates SET state='current' WHERE agent='vps'")
        hub.q("UPDATE machine_status SET reported=? WHERE agent='vps'", (hub.now() - hub.MACHINE_STALE - 1,))
        self.assertEqual(self.vault_warnings(), [])

    def test_no_vault_warning_while_each_server_still_catches_its_broker_up_after_a_release(self):
        """A release that changed vault.py: each server learns the new revision at its next status report, catches its
        broker up at once, and its agent's helper carries the new checksum at its own next report. On the owner's
        fleet that was six minutes after release 2026.11.442 (14 November 2026), and System status said "The vault
        on app-1 has not taken the last update" for four servers all that time, with the dot on Settings, about a
        release that had gone well: "seems stuck, not a great ux". So a broker that still runs the vault.py that a
        release replaced is not said for VAULT_SETTLES after that release; a broker that runs anything else was behind
        before it, and is said at once, however often releases come."""
        hub.TEAM["addresses"]["vps"] = "127.0.0.3"
        hub.TEAM["agents"]["vps"] = {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell"],
                                     "vault": "broker"}
        left = "d" * 40                                             # the revision the release left (`pinned`)
        sources = {self.REVISION: "a" * 64, left: "c" * 64}        # the vault.py of each revision

        def warnings():
            with unittest.mock.patch.object(hub, "vault_source", side_effect=sources.get), \
                    unittest.mock.patch.object(hub, "kit_revision", return_value=self.REVISION):
                return [w["agent"] for w in self.health()["warnings"] if w["kind"] == "vault_behind"]
        self.vault_report("vps", "c" * 64)
        self.assertEqual(warnings(), ["vps"])                       # behind, and no release explains it
        t0 = hub.now()
        hub.ins("INSERT INTO releases(seen,revision,version,hold,state,started,finished,pinned,reached) "
                "VALUES(?,?,?,0,?,?,?,?,?)", (t0, "e" * 40, "2026.11.442", hub.releases.DONE, t0 - 140, t0 - 10, left,
                                              self.REVISION))
        self.assertEqual(warnings(), [])                            # its own server catches it up by itself
        self.vault_report("vps", "f" * 64)                          # a broker that was behind before the release
        self.assertEqual(warnings(), ["vps"])
        self.vault_report("vps", "c" * 64)
        hub.q("UPDATE releases SET finished=?", (t0 - hub.VAULT_SETTLES - 1,))
        self.assertEqual(warnings(), ["vps"])                       # still behind after its time: said as before
        # A run that reached nothing (rolled back) changed no vault.py, and a finish ahead of this clock holds nothing.
        hub.ins("INSERT INTO releases(seen,revision,version,hold,state,started,finished,pinned) "
                "VALUES(?,?,?,0,?,?,?,?)", (t0, "f" * 40, "2026.11.443", hub.releases.ROLLED_BACK, t0 - 60, t0 - 5, left))
        self.assertEqual(warnings(), ["vps"])
        hub.q("UPDATE releases SET finished=? WHERE state=?", (t0 + 3600, hub.releases.DONE))
        self.assertEqual(warnings(), ["vps"])

    def test_the_integrity_check_runs_and_reports(self):
        hub.integrity_check(hub.now())
        self.assertEqual(self.health()["hub"]["integrity"]["result"], "ok")
        hub.kv_set("integrity", "row 3 missing from index")
        self.assertIn("integrity", [w["kind"] for w in self.health()["warnings"]])

    # ---- a task that nothing is moving (tasks_stuck), and the hub's own heartbeat (tick_heartbeat)

    def worker(self, name="studio", address="127.0.0.4", online=True):
        hub.TEAM["agents"][name] = {"role": "worker", "runtime": "claude", "machine": name, "can": ["shell"]}
        hub.TEAM["addresses"][name] = address
        if online:
            hub.touch(name)             # its helper is checking in
        return name

    def task(self, **cols):
        cols = dict({"title": "Build the thing", "owner": "studio", "requester": "manager", "state": "working",
                     "created": hub.now(), "attempt": 1, "nudge_level": 2}, **cols)
        return hub.ins(f"INSERT INTO tasks({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                       tuple(cols.values()))

    def told(self, tid, at, agent="manager", filed=None):
        """The notice about a stuck task, as the hub sends it to its requester (stuck_told)."""
        eid = hub.ins("INSERT INTO events(agent,kind,task,text,created,extra) VALUES(?,'say',?,?,?,'{}')",
                      (agent, filed if filed is not None else tid, f"[hub] T-{tid} is stuck.", at))
        hub.stuck_told(tid, eid)
        return eid

    def stuck(self):
        return [w for w in self.health()["warnings"] if w["kind"] == "tasks_stuck"]

    def test_a_task_that_nothing_is_moving_is_the_manager_s_and_no_row_of_the_owner_s(self):
        """Plan C10: no clock. Every alarm about one task goes to its requester once, and tasks_stuck lists the task
        while that requester had a turn after the notice and left it unread: then nobody is acting on it. The owner,
        24 November 2026: the manager manages the team, so his System status has no row that asks him to tell it what
        to do with the task (owner API 1.331)."""
        self.worker()
        t0 = hub.now()
        gone = self.task(stalled_since=t0 - 2 * 3600, stalled_reason="its session is not running")
        self.assertEqual(hub.tasks_stuck(hub.now()), [])    # nobody was told
        notice = self.told(gone, t0 - 60)
        self.assertEqual(hub.tasks_stuck(hub.now()), [])    # told, and the manager has had no turn since
        hub.kv_set("turn_ended:manager", t0 - 30)
        self.assertIn(f"T-{gone} (Build the thing, owner studio) has no live path and is still working: its session "
                      f"is not running", " ".join(line for _, line in hub.tasks_stuck(hub.now())))
        # Bug: the tasks_stuck row comes back and asks the owner to tell the manager what to do with the task.
        self.assertEqual(self.stuck(), [])
        hub.q("UPDATE events SET read_at=? WHERE id=?", (t0, notice))
        self.assertEqual(hub.tasks_stuck(hub.now()), [])    # it read it: the decision is its own
        # Two more kinds, the oldest notice first: two empty turns (plan C9), and losses that stopped its restarts.
        wedged = self.task(live_path="live session", nudged_at=t0 - 3 * 3600)
        self.told(wedged, t0 - 3 * 3600)
        lost = self.task(live_path="live session", restarts=hub.LOST_IN_A_ROW, nudge_level=0)
        self.told(lost, t0 - 600)
        lines = " ".join(line for _, line in hub.tasks_stuck(hub.now()))
        self.assertIn(f"T-{wedged} (Build the thing, owner studio) ended two turns in a row with nothing waiting "
                      f"for it", lines)
        self.assertIn(f"T-{lost} (Build the thing, owner studio) lost its session again and again", lines)
        self.assertLess(lines.index(f"T-{wedged}"), lines.index(f"T-{lost}"))

    def test_a_task_that_is_quiet_on_purpose_is_not_stuck(self):
        """The case that must not regress. Three kinds of task are quiet because something said so, and none of
        them is stuck: one that the owner or the manager held, one whose agent is at its usage limit, and one parked
        until the time its own agent named. A session inside one long call ends no turn, so nothing tells anybody
        that it is stuck."""
        t0 = hub.now()
        # One agent each, so that no task is quiet for another task's reason and each is proved alone.
        for i, name in enumerate(("studio", "vps", "mini", "box")):
            self.worker(name, address="127.0.0." + str(10 + i))
        held = self.task(owner="studio", live_path="paused by the owner")
        hub.q("INSERT INTO holds(task,kind,by,state,created,attempt) VALUES(?,'pause','owner','confirmed',?,1)",
              (held, t0 - 3 * 3600))
        limited = self.task(owner="vps", live_path="waiting for vps's usage limit to reset")
        hub.q("INSERT INTO agent_limits(agent,since,until,reset_known) VALUES('vps',?,?,1)", (t0 - 3 * 3600, t0 + 3600))
        parked = self.task(owner="mini", live_path="waiting until tomorrow, as mini asked")
        hub.q("INSERT INTO reminders(due,note,agent,task,created) VALUES(?,'the build',?,?,?)",
              (t0 + 7200, "mini", parked, t0 - 3 * 3600))
        busy = self.task(owner="box", live_path="live session", nudge_level=0)
        for tid in (held, limited, parked):
            self.told(tid, t0 - 3 * 3600)
        hub.kv_set("turn_ended:manager", t0)
        self.assertEqual(hub.tasks_stuck(hub.now()), [])
        # Each of the three is quiet for its own reason: take that one reason away and its line appears.
        hub.q("UPDATE holds SET state='released' WHERE task=?", (held,))
        hub.q("UPDATE agent_limits SET ended=? WHERE agent='vps'", (t0 - 3 * 3600,))
        hub.q("UPDATE reminders SET done=1 WHERE task=?", (parked,))
        lines = " ".join(line for _, line in hub.tasks_stuck(hub.now()))
        for tid in (held, limited, parked):
            self.assertIn(f"T-{tid}", lines)
        self.assertNotIn(f"T-{busy}", lines)

    def test_a_task_whose_requester_was_not_told_or_had_no_turn_since_is_not_stuck(self):
        """tasks_stuck lists only what the manager (or a lead) already had in front of it and did not settle. A lead
        is measured by the turns of its own task's session, where its notice is filed, and what it leaves unread goes
        to the manager (lead_unread_sweep)."""
        self.worker()
        t0 = hub.now()
        tid = self.task(stalled_since=t0 - 2 * 3600, stalled_reason="its session is not running")
        hub.kv_set("turn_ended:manager", t0)
        self.assertEqual(hub.tasks_stuck(hub.now()), [])    # never told: the hub is still starting it again
        self.told(tid, t0 + 1)
        self.assertEqual(hub.tasks_stuck(hub.now()), [])    # told after the manager's last turn
        hub.TEAM["agents"]["lead"] = {"role": "lead", "runtime": "claude", "machine": "studio", "can": ["shell"]}
        parent = self.task(owner="lead", live_path="live session", nudge_level=0)
        hub.q("INSERT INTO attempts(task,attempt,created,reason) VALUES(?,1,?,'created')", (parent, t0))
        sub = self.task(requester="lead", parent=parent, stalled_reason="its session is not running")
        self.told(sub, t0 + 1, agent="lead", filed=parent)
        self.assertNotIn(f"T-{sub}", " ".join(line for _, line in hub.tasks_stuck(hub.now())))
        hub.q("UPDATE attempts SET turn=? WHERE task=?", (json.dumps({"session": "s", "seq": 4, "turns": 1,
                                                                      "running": False, "how": "end_turn",
                                                                      "at": t0 + 2, "calls": {}, "said": None}),
                                                          parent))
        # The owner, 29 October 2026: what a lead leaves unread goes to the manager (lead_unread_sweep), and
        # tasks_stuck lists it only when the manager had a turn after that and left it unread too.
        self.assertNotIn(f"T-{sub}", " ".join(line for _, line in hub.tasks_stuck(hub.now())))
        hub.lead_unread_sweep(hub.now())
        told = hub.q1("SELECT text FROM events WHERE agent='manager' ORDER BY id DESC LIMIT 1")["text"]
        self.assertIn(f"T-{sub} (Build the thing, owner studio): lead was told that it is stuck", told)
        self.assertNotIn(f"T-{sub}", " ".join(line for _, line in hub.tasks_stuck(hub.now())))
        hub.kv_set("turn_ended:manager", hub.now() + 1)
        self.assertIn(f"T-{sub}", " ".join(line for _, line in hub.tasks_stuck(hub.now())))

    def test_the_hub_says_when_its_own_timers_stopped(self):
        """The sweeper's own sweeper. In the review's S13 one raising callee ended the whole pass every five seconds,
        and the journal was the only record: 20 minutes with a dead session not restarted, no nudge and no warning
        anywhere. Each step runs on its own now, and a step that restarts work and raises holds this up."""
        hub.TEAM["hub"] = {"machine": "hub", "port": 8765}
        self.assertNotIn("timers_stalled", [w["kind"] for w in self.health()["warnings"]])    # nothing has ticked here
        hub.kv_set("tick_ok", hub.now() - 5)
        self.assertNotIn("timers_stalled", [w["kind"] for w in self.health()["warnings"]])
        hub.kv_set("tick_ok", hub.now() - 20 * 60)
        w = next(x for x in self.health()["warnings"] if x["kind"] == "timers_stalled")
        # T-37: since when and what it costs him, and the one way on, with no command
        self.assertEqual(w["detail"], f"Since {hub.owner_clock(hub.now() - 20 * 60)}, no stuck task or session is "
                                      f"restarted.")
        self.assertEqual(w["fix"], "Restart the hub's server, and tell us if this comes back.")
        self.assertEqual(w["agent"], "manager")             # the agent on the hub's own machine
        # A record that is not a time says nothing, rather than taking the whole screen down with it.
        hub.kv_set("tick_ok", "the hub was here")
        self.assertNotIn("timers_stalled", [w["kind"] for w in self.health()["warnings"]])

    def test_a_complete_pass_of_the_timers_records_itself_and_a_broken_one_does_not(self):
        with unittest.mock.patch.dict(hub.CFG, {"silence": 180, "question_wait": 120, "manager_silence": 120,
                                                "stop_after": 60, "offline_after": 90, "tick": 5}):
            hub.tick()
            first = float(hub.kv_get("tick_ok"))
            self.assertAlmostEqual(first, hub.now(), delta=10)
            # A step that raises stops only itself: every step after it still runs, the restarts too, and so the
            # heartbeat moves. Before, this one bad row ended the pass at chat_sweep, every five seconds. (Since R13
            # chat_sweep and restart_sweep run only when their own read finds a row: these are steps with none.)
            ran = []
            with unittest.mock.patch.object(hub, "chat_late_sweep", side_effect=RuntimeError("a bad row")), \
                    unittest.mock.patch.object(hub, "liveness", side_effect=ran.append), \
                    unittest.mock.patch.object(hub, "trigger_sweep", side_effect=ran.append), \
                    unittest.mock.patch.object(hub.traceback, "print_exc"):
                hub.tick()
            self.assertEqual(len(ran), 2)
            second = float(hub.kv_get("tick_ok"))
            self.assertGreaterEqual(second, first)
            # A step that restarts work and raises holds the heartbeat, so the warning above is what the owner reads,
            # and what it says is then true: no stuck task or session is restarted. This is S13: nothing else says it.
            with unittest.mock.patch.object(hub, "liveness", side_effect=RuntimeError("a bad row")), \
                    unittest.mock.patch.object(hub, "trigger_sweep", side_effect=ran.append), \
                    unittest.mock.patch.object(hub.traceback, "print_exc"):
                hub.tick()
            self.assertEqual(len(ran), 3)              # the rest of the pass ran
            self.assertEqual(float(hub.kv_get("tick_ok")), second)

    # ------------------------------------------------ stored values of a restored or hand-edited database (T-8123)

    HUGE = 10 ** 400        # a whole number too large for a float: json.loads gives it back as an int (T-8161)
    NO_TIME = ("abc", " ", "nan", "NaN", "inf", "-inf", "1e999", HUGE, -HUGE)   # stored_time reads each as none
    MISSING = "None saved yet."
    BARE = "Your copies hold your records, but none holds the key to your servers."

    def strict_json(self, view):
        """`view` as GET /ui/health writes it, with no NaN or Infinity, which the apps cannot read (json.dumps writes
        both by default, and json.load reads both without a word). In process: each bad value is checked here, and the
        route once per test, as the reset noise of an HTTP call at each value makes a test flaky."""
        try:
            return json.loads(json.dumps(view, allow_nan=False))
        except ValueError as e:
            raise AssertionError(f"no strict JSON: {e}") from None

    def strict_health(self):
        """GET /ui/health as the apps read it: 200, and JSON with no NaN or Infinity."""
        def strict(constant):
            raise AssertionError(f"{constant} in the health answer")
        asked = urllib.request.Request(self.base + "/ui/health?db=test-generation",
                                       headers={"X-Fleet-Client": "founderizer-swift/1/test"})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(asked, timeout=self.patience) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            with e:
                status, raw = e.code, e.read()
        self.assertEqual(status, 200, raw[:300])
        return json.loads(raw, parse_constant=strict)

    def good_backup(self, at=None):
        hub.kv_set("backup_at", hub.now() - 60 if at is None else at)
        hub.kv_set("backup_bytes", 4096)
        hub.kv_set("backup_sha256", "ab" * 32)

    def test_a_kept_copy_that_the_apps_refuse_reads_as_no_copy(self):
        """health's `backup` is an object or null, and both apps' validate() throw the whole reading away for a backup
        whose time is no finite number above 0, whose size is no whole number from 1 to Int64's top or whose digest is
        no 64 lowercase hex. Such a kept record (a restored or hand-edited database) raised on the page or reached it as
        NaN; now it is no copy, with backup_missing in its own words. The bugs that it catches: float() or int() on
        text; a NaN or Infinity in the JSON; a record that the apps refuse, which takes the whole screen down."""
        bad = [("backup_at", v) for v in self.NO_TIME + ("0", "-5")] + \
              [("backup_bytes", v) for v in ("abc", " ", "1.5", "nan", "0", "-1", str(2 ** 63))] + \
              [("backup_sha256", v) for v in ("abc", "AB" * 32, "ab" * 31, None)]
        for key, value in bad:
            with self.subTest(key=key, value=value):
                self.good_backup()
                hub.kv_set(key, value)
                view = self.strict_json(hub.health_view())
                self.assertIsNone(view["backup"])
                missing = [w for w in view["warnings"] if w["kind"] == "backup_missing"]
                self.assertEqual([(w["detail"], w["fix"]) for w in missing], [(self.MISSING, None)])
        self.good_backup()
        hub.kv_set("backup_at", "nan")
        self.assertIsNone(self.strict_health()["backup"])                       # the route, once
        at = hub.now() - hub.BACKUP_WARN - 3600                                 # a good record still reads, and ages
        self.good_backup(at)
        view = hub.health_view()
        self.assertIsNotNone(view["backup"])
        self.assertEqual({k: view["backup"][k] for k in ("at", "bytes", "sha256")}, {"at": at, "bytes": 4096,
                                                                                    "sha256": "ab" * 32})
        self.assertAlmostEqual(view["backup"]["age"], hub.now() - at, delta=60)
        old = [w for w in view["warnings"] if w["kind"] == "backup_old"]
        self.assertEqual(len(old), 1)
        self.assertTrue(old[0]["detail"].startswith("The last copy with the key to your servers is "), old[0])
        self.assertTrue(old[0]["detail"].endswith(" old."), old[0])
        self.assertEqual(old[0]["fix"], "Save a new copy on your own Mac.")

    def test_a_makers_copy_with_no_time_keeps_its_line(self):
        """`copies` holds each maker's newest confirmed copy; a kept "at" that is no finite number (text, or NaN or
        Infinity, which json.loads reads) raised on the page or reached it as NaN. Now that copy keeps its line with no
        time and no age, and backup_missing says what it said. The bugs that it catches: float() on text; a NaN or
        Infinity in the JSON; a maker that drops out of `copies` and turns the words into "None saved yet."."""
        for at in self.NO_TIME + (float("nan"), float("inf"), None, True, False):
            with self.subTest(at=at):
                hub.kv_set("backup_makers", json.dumps({"mac": {"at": at, "bytes": 10, "sha256": "cd" * 32,
                                                                "keyed": False}}))
                view = self.strict_json(hub.health_view())
                self.assertEqual(view["copies"], {"mac": {"at": None, "age": None, "bytes": 10, "sha256": "cd" * 32,
                                                          "keyed": False}})
                missing = [w for w in view["warnings"] if w["kind"] == "backup_missing"]
                self.assertEqual([(w["detail"], w["fix"]) for w in missing], [(self.BARE, None)])
        self.assertEqual(self.strict_health()["copies"]["mac"]["at"], None)    # the route, once (at None)
        hub.kv_set("backup_makers", json.dumps({"mac": {"at": hub.now() - 30, "bytes": 10, "sha256": "cd" * 32}}))
        self.assertAlmostEqual(hub.health_view()["copies"]["mac"]["age"], 30, delta=30)

    def test_a_confirm_replaces_a_kept_time_that_is_no_finite_number(self):
        """A confirm compares the served copy's time with the kept ones (its maker's, and `backup_at`), and a kept time
        that was text raised there, so no copy could be confirmed again; a NaN one was never replaced, so the page
        kept a copy that the apps refuse. Now such a time is none, and the confirmed copy takes its place. Each case
        calls copy_confirmed with a receipt as the route does; the route itself once. The bugs that it catches:
        float() on text at either kept time; a NaN that no copy replaces."""
        def kept(which, at):
            hub.kv_set("backup_at", at if which != "maker" else "")
            hub.kv_set("backup_bytes", 4096)
            hub.kv_set("backup_sha256", "ab" * 32)
            hub.kv_set("backup_makers", json.dumps({"older": {"at": at if which != "backup_at" else 1.0,
                                                              "bytes": 4096, "sha256": "ab" * 32}}))
        for n, (which, at) in enumerate((w, a) for w in ("backup_at", "maker", "both") for a in self.NO_TIME):
            with self.subTest(which=which, at=at):
                kept(which, at)
                receipt = {"sha256": f"{n + 1:064x}", "bytes": 500 + n, "at": hub.now()}
                self.assertEqual(hub.copy_confirmed(receipt, None, None)["sha256"], receipt["sha256"])
                self.assertEqual(hub.kv_get("backup_at"), str(receipt["at"]))
                view = self.strict_json(hub.health_view())
                self.assertEqual(((view["backup"] or {}).get("sha256"), view["copies"]["older"]["sha256"]),
                                 (receipt["sha256"], receipt["sha256"]))
        kept("both", "abc")
        copy = self.served()
        code, result = self.confirm(*copy)                                      # the route, once
        self.assertEqual((code, result.get("backup", {}).get("sha256")), (200, copy[0]), result)
        self.assertEqual(self.strict_health()["backup"]["sha256"], copy[0])

    def test_a_served_receipt_with_no_time_is_no_receipt(self):
        """The receipts of the served copies (kv backup_served) carry the time that a confirm compares and keeps; one
        with no finite number there (a restored or hand-edited database) raised in the confirm, or confirmed a copy
        that the page could not show. Now it is no receipt, so the confirm answers 409, as for a copy that was not
        served lately, and the receipts with a time stay. The bugs that it catches: a 500 for the confirm; a NaN or
        text time that reaches `backup_at`."""
        good = {"sha256": "ee" * 32, "bytes": 77, "at": hub.now() - 5}
        for at in ("abc", "1799999990", None, True, float("nan"), float("inf"), [], {}):
            with self.subTest(at=at):
                bad = {"sha256": "dd" * 32, "bytes": 66, "at": at}
                hub.kv_set("backup_served", json.dumps([good, bad]))
                self.assertEqual(hub.served_copies(), [good])
        hub.kv_set("backup_served", json.dumps([good, {"sha256": "dd" * 32, "bytes": 66, "at": "abc"}]))
        code, result = self.confirm("dd" * 32, 66)                              # the route, once for each
        self.assertEqual(code, 409, result)
        self.assertIsNone(hub.kv_get("backup_at"))
        self.assertEqual(self.confirm("ee" * 32, 77)[0], 200)
        self.assertEqual(hub.kv_get("backup_at"), str(good["at"]))

    def test_a_served_receipt_whose_time_is_too_large_for_a_float_is_no_receipt(self):
        """A receipt's `at` that is a JSON whole number too large for a float (1 and 400 zeros) comes back from
        json.loads as an int, and math.isfinite raised OverflowError on it: one such receipt took down every download
        (copy_served reads the receipts first) and every confirm with a 500. Now it is no receipt, as one with no
        finite time: the confirm answers 409, a download answers and drops it, and the good receipts stay. The bugs
        that it catches: a 500 for the download or the confirm; such a receipt kept or reaching `backup_at`."""
        good = {"sha256": "ee" * 32, "bytes": 77, "at": hub.now() - 5}
        for at in (self.HUGE, -self.HUGE, 2 * 10 ** 308):
            with self.subTest(at=str(at)[:12]):
                hub.kv_set("backup_served", json.dumps([good, {"sha256": "dd" * 32, "bytes": 66, "at": at}]))
                self.assertEqual(hub.served_copies(), [good])
                hub.copy_served("cc" * 32, 55, hub.now())
                self.assertEqual([r["sha256"] for r in json.loads(hub.kv_get("backup_served"))],
                                 ["ee" * 32, "cc" * 32])
        hub.kv_set("backup_served", json.dumps([good, {"sha256": "dd" * 32, "bytes": 66, "at": self.HUGE}]))
        code, result = self.confirm("dd" * 32, 66)                              # the routes, once each
        self.assertEqual(code, 409, result)
        self.assertIsNone(hub.kv_get("backup_at"))
        digest, size = self.served()
        self.assertEqual([r["sha256"] for r in json.loads(hub.kv_get("backup_served"))], ["ee" * 32, digest])
        self.assertEqual(self.confirm("ee" * 32, 77)[0], 200)
        self.assertEqual(hub.kv_get("backup_at"), str(good["at"]))

    def test_a_heartbeat_before_any_clock_says_nothing(self):
        """tick_ok is the time of the timers' last complete pass. A kept value below the clock's range ("-inf", a huge
        negative number) passed the old test and raised in owner_clock, which took the page down; one at or below 0
        is no time that the hub wrote. Now each reads as no beat, as text already did, and a real late beat keeps its
        warning in its words. The bugs that it catches: owner_clock reached with such a beat; NaN or Infinity in the
        JSON; a good beat that no longer warns."""
        hub.TEAM["hub"] = {"machine": "hub", "port": 8765}
        for beat in self.NO_TIME + ("-1e12", "-1e300", "-5", "0", "-0"):
            with self.subTest(beat=beat):
                hub.kv_set("tick_ok", beat)
                view = self.strict_json(hub.health_view())
                self.assertNotIn("timers_stalled", [w["kind"] for w in view["warnings"]])
        hub.kv_set("tick_ok", "-inf")
        self.assertNotIn("timers_stalled", [w["kind"] for w in self.strict_health()["warnings"]])    # the route, once
        late = hub.now() - 20 * 60
        hub.kv_set("tick_ok", repr(late))
        stalled = [(w["detail"], w["fix"]) for w in hub.health_view()["warnings"] if w["kind"] == "timers_stalled"]
        self.assertEqual(stalled, [(f"Since {hub.owner_clock(late)}, no stuck task or session is restarted.",
                                    "Restart the hub's server, and tell us if this comes back.")])


if __name__ == "__main__":
    unittest.main()
