"""The hub installer (hub.sh, hubsetup.py): the steps it would take, the refusals it makes, the first team.json, the
owner claim, and the rule that nothing in it touches a model provider credential.

Nothing here reaches a real machine: hub.sh runs in its check mode against a temporary folder that stands in for /,
the claim listener runs on the loopback with a free port, and the provider refusals go through the hub's own tools
with the in-process hub of test_create_login. No apt, no Tailscale, no systemd, no Chrome, no vault, no AI call.

The rule the last class measures is the condition on which this product is lawful to sell: Anthropic permits an
operator to host the unmodified Claude Code only while each end user signs in through Anthropic's own flow and the
operator never collects, stores or intermediates the credential. So the installer may not sign in for the customer,
and no Founderizer login may be a provider's own site.
"""
import base64
import contextlib
import datetime
import fcntl
import hashlib
import http.server
import inspect
import io
import itertools
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import patch

import fleet
import hub
import hubsetup
import ports
import vault
from leftovers import ROOT
KIT = Path(ROOT)
SCRIPT = KIT / "hub.sh"
HUB_IP = "100.80.1.2"           # a Tailscale address that is not this machine's
LOOP = "127.0.0.1"              # a hub's address that this machine has: a hub that runs and a claim can meet on it
OLD_MAC, NEW_MAC = "100.90.3.4", "100.90.9.9"   # the owner's Mac from before, and the Mac that claims the hub now
REAL_HUB_SERVICE = getattr(hubsetup, "hub_service", None)       # SecondClaim puts a service manager of its own there
REAL_SERVICE_CALL = getattr(hubsetup, "service_call", None)     # and a command that does nothing
CODE = "ABCDEFGHJKLM"           # a claim code of hub.LINK_ALPHABET, as new_code makes one
SHOWN = "ABCD-EFGH-JKLM"        # the same code as the installer prints it
# The steps of hub.sh, in the order the installer takes them. The claim and the services come after the private
# network and the firewall, because the owner's Mac must reach the hub's port while the install still runs.
STEPS = ["this server and this copy of Founderizer", "base packages", "the user fleet", "the private network (Tailscale)",
         "the firewall", "the Founderizer repository on this hub", "the first team.json",
         "the root helpers that make an agent's OS user and update this machine's vault broker",
         "one OS user for each agent of this machine",
         "the services fleet-hub, fleet-git and fleet-channels", "each agent of this machine, under its own OS user",
         "the checks the owner can act on", "this fleet's own id", "security updates", "this server's own hardening",
         "the network: a kept connection keeps its speed", "verify: is this machine of the fleet healthy?"]
PROMPT = KIT / "INSTALL-PROMPT.md"      # the text a customer pastes into the agent they already run
# The systems a VPS may run, as `ID` and `VERSION_ID` of its /etc/os-release: both installers take these, and the words
# after them are how each of them names the list to a server that runs another system.
SYSTEMS = {("ubuntu", "22.04"), ("ubuntu", "24.04"), ("ubuntu", "26.04"), ("debian", "12"), ("debian", "13")}
SYSTEMS_SAID = "Ubuntu 22.04, 24.04 or 26.04, or Debian 12 or 13"


def shell_function(script, name):
    """One function of a POSIX shell script, as its text. The installers run main() at the end of the file, so a
    test cannot source them; it takes the function it measures and gives it its own stubs."""
    out, taking = [], False
    for line in script.read_text().splitlines():
        if re.match(r"^%s\(\) *\{" % re.escape(name), line):
            taking = True
        if taking:
            out.append(line)
            if line == "}":
                return "\n".join(out) + "\n"
    raise AssertionError(f"{script.name} has no function {name}()")


def run_shell(body, extra=""):
    """A fragment of a shell installer with its own stubs: (exit code, output)."""
    text = ("set -eu\n"
            "say() { printf 'Founderizer: %s\\n' \"$*\"; }\n"
            "stop() { printf 'Founderizer stopped: %s\\n' \"$*\" >&2; exit 1; }\n"
            "step=0\n"
            "heading() { step=$((step + 1)); printf '\\nFounderizer step %d: %s\\n' \"$step\" \"$*\"; }\n"
            "plan() { [ \"$check\" = yes ] && printf 'Founderizer:   would %s\\n' \"$*\" || true; }\n"
            "check=no\nready=yes\nkit=/kit\nHUB_USER=fleet\nWORKER=fleet\ncaller_verifies=no\n" + extra + body)
    done = subprocess.run(["sh", "-c", text], capture_output=True, text=True, timeout=60,
                          stdin=subprocess.DEVNULL)
    return done.returncode, done.stdout + done.stderr


def load_tests(loader, _tests, _pattern):
    suite = unittest.TestSuite()
    for cls in (Template, Repository, Claim, SecondClaim, AgentUsers, FleetId, VerifyStep, Prompt, PromptThroughSudo,
                CheckMode, Systems, ZoneData, NoProviderCredential, ProviderToolsRefuse, RuntimeInstall, Firewall,
                Harden, HardenMemory, AgentsApart, Upkeep, ProcHidden, HardenRestart, HubTcp, NetworkStep, PackageStops,
                PackageLists, AptUpdate, ReleasesReach, PortStep, OwnerAccess, HubStartNoWait):
        suite.addTests(loader.loadTestsFromTestCase(cls))
    return suite


class HubStartNoWait(unittest.TestCase):
    """Bug (the I-249 reads of 16 December 2026): the hub's unit is Type=notify (lifecycle.HUB_WATCH), so a
    `systemctl start` or `restart` that waits ends only at the hub's READY=1, after its migrations, up to 30 minutes,
    and fails when the first try ends before it. A claim's 60 s and a cloud call's 120 s then read a hub that starts
    as one that did not, and the reviewer's guard restarted it in the middle of its start. Each start and restart of
    the hub's service by the setup asks with --no-block; each other word stays as it was."""

    def test_the_setup_starts_the_hub_without_waiting_for_its_ready(self):
        for word in ("start", "restart"):
            self.assertEqual(REAL_SERVICE_CALL(word)[0], ["systemctl", "--user", word, "--no-block", hubsetup.HUB_SERVICE])
        for word in ("is-active", "stop"):
            self.assertEqual(REAL_SERVICE_CALL(word)[0], ["systemctl", "--user", word, hubsetup.HUB_SERVICE])

    def test_a_cloud_hubs_start_from_root_does_not_wait_for_its_ready(self):
        scripts = []

        def run(script, timeout=None):
            scripts.append(script)
            return 0, "", ""
        for word in ("start", "restart", "is-active", "stop"):
            hubsetup.cloud_hub_service(word, "fleet", run, lambda _user: (1001, 1001))
        self.assertEqual([script.split("systemctl --user ", 1)[1] for script in scripts],
                         [f"start --no-block {hubsetup.HUB_SERVICE} 2>&1", f"restart --no-block {hubsetup.HUB_SERVICE} 2>&1",
                          f"is-active {hubsetup.HUB_SERVICE} 2>&1", f"stop {hubsetup.HUB_SERVICE} 2>&1"])


class RuntimeInstall(unittest.TestCase):
    """hubsetup.py runtime (T-35): the vendor installer runs again by itself when it could not reach the internet,
    three times, and the line that stops the install says what failed in plain words. The installer's own words
    stay in the install's log."""

    def install(self, answers, runtime="codex"):
        """(the Stop it raised or None, the installer's runs, the waits, what it printed)."""
        runs, waits, printed = [], [], io.StringIO()

        def run(argv, **_kw):
            if "install.sh" not in argv[-1]:
                return subprocess.CompletedProcess(argv, 0, "", "")
            code, err = answers[min(len(runs), len(answers) - 1)]
            runs.append(code)
            return subprocess.CompletedProcess(argv, code, "", err)
        with patch.object(hubsetup.subprocess, "run", run), patch.object(hubsetup.time, "sleep", waits.append), \
                patch.object(hubsetup.lifecycle, "exe", lambda *_a: "/home/fleet/.local/bin/x" if 0 in runs else None), \
                contextlib.redirect_stdout(printed):
            try:
                hubsetup.install_runtime(runtime)
                stopped = None
            except hubsetup.Stop as e:
                stopped = str(e)
        return stopped, runs, waits, printed.getvalue()

    def test_a_network_error_is_tried_again_and_then_said_in_plain_words(self):
        stopped, runs, waits, log = self.install([(1, "curl: (6) Could not resolve host: chatgpt.com")])
        self.assertEqual(stopped, "Codex did not install: this server could not reach the internet.")
        self.assertEqual((runs, waits), ([1, 1, 1, 1], [hubsetup.onboard.NETWORK_WAIT] * 3))
        self.assertEqual(log.count("Could not resolve host: chatgpt.com"), 4)      # the cause is in the log
        self.assertIn("(again: 3 of 3)", log)
        stopped, runs, waits, _log = self.install([(1, "npm ERR! code ECONNRESET"), (0, "")], runtime="claude")
        self.assertEqual((stopped, runs, len(waits)), (None, [1, 0], 1))

    def test_any_other_failure_stops_at_once(self):
        stopped, runs, waits, log = self.install([(1, "error: this system is not supported")], runtime="claude")
        self.assertEqual((stopped, runs, waits), ("Claude Code did not install.", [1], []))
        self.assertIn("error: this system is not supported", log)


class Template(unittest.TestCase):
    """The first team.json: one manager (on this machine, or with no server yet when the app gives it one), this
    machine's address, and the owner's Mac. The hub must be able to run it, and nothing in it may hold a credential."""

    def test_the_template_is_a_team_the_hub_can_run(self):
        team = hubsetup.template(HUB_IP, owner="100.90.3.4", timezone="Europe/Madrid")
        hub.validate_team(team)             # raises ValueError when the hub could not run it
        self.assertEqual(team["addresses"], {"hub": HUB_IP, "owner": "100.90.3.4"})
        self.assertEqual(team["hub"], {"machine": "hub", "port": 8765})
        self.assertEqual(list(team["agents"]), ["manager"])
        self.assertEqual(team["agents"]["manager"]["role"], "manager")
        self.assertEqual(team["agents"]["manager"]["machine"], "hub")
        self.assertEqual(team["goals"]["timezone"], "Europe/Madrid")
        self.assertEqual(team["access"]["hub"], {"ssh_user": "fleet", "ssh_port": 22})

    def test_the_manager_has_no_server_yet_so_the_hub_runs_no_agent(self):
        """No agent runs on the hub's server (the owner, 2 November 2026): the install makes the fleet, and the
        manager's own setup in the app gives it a server of its own (hub.unplaced, owner feature manager_server). Its
        machine names the hub only so that the hub finds an address for it; no installer finds it there."""
        team = hubsetup.template(HUB_IP, owner="100.90.3.4", runtime="codex", placed=False)
        self.assertIs(team["agents"]["manager"]["placed"], False)
        self.assertTrue(hub.unplaced("manager", team))
        self.assertEqual((team["agents"]["manager"]["runtime"], team["agents"]["manager"]["start"]),
                         ("codex", hubsetup.STARTS["codex"]))
        self.assertEqual(hubsetup.agents_of(team, "hub"), [])
        self.assertEqual(hub.server_agents("hub", team), [])
        said = []
        with patch.object(hubsetup, "say", said.append):
            self.assertEqual(hubsetup.agent_users(team, "hub", run=lambda _s: self.fail("it read a user")), [])
        self.assertIn("no agent yet", said[0])
        # a hub from before keeps its manager on its own machine, and the installers keep installing it there
        del team["agents"]["manager"]["placed"]
        hub.validate_team(team)
        self.assertEqual(hubsetup.agents_of(team, "hub"), ["manager"])

    def test_without_the_apps_word_the_manager_runs_on_the_hub_as_before(self):
        """A new hub clones the newest release, which reaches it before the app that the download page gives does,
        and an app from before has no page that gives the manager a server: so only --manager-later (hub.sh's
        FLEET_MANAGER_SERVER=later, which Founderizer 0.1.112 and later set) leaves the manager without one."""
        team = hubsetup.template(HUB_IP, owner="100.90.3.4")
        self.assertNotIn("placed", team["agents"]["manager"])
        self.assertFalse(hub.unplaced("manager", team))
        self.assertEqual(hubsetup.agents_of(team, "hub"), ["manager"])
        for more, placed in (([], None), (["--manager-later"], False)):
            done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "template", "--address", HUB_IP,
                                   "--timezone", "UTC", *more], capture_output=True, text=True, timeout=120,
                                  stdin=subprocess.DEVNULL)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(json.loads(done.stdout)["agents"]["manager"].get("placed"), placed)

    def test_the_manager_has_the_name_that_the_installer_is_given(self):
        """The manager's name is the owner's own choice, which the installer is given (the app's page "Name your
        manager" has the owner's yes of 14 November 2026 and is in no flow yet). The name is the agent's key in the
        first team.json and nothing else changes: the hub finds the manager by its role."""
        named = hubsetup.template(HUB_IP, owner="100.90.3.4", manager="juno")
        plain = hubsetup.template(HUB_IP, owner="100.90.3.4")
        self.assertEqual(list(named["agents"]), ["juno"])
        self.assertEqual(named["agents"]["juno"], plain["agents"]["manager"])
        self.assertEqual({k: v for k, v in named.items() if k != "agents"},
                         {k: v for k, v in plain.items() if k != "agents"})
        hub.validate_team(named)
        self.assertEqual(hubsetup.agents_of(named, "hub"), ["juno"])
        self.assertEqual(hubsetup.agent_user("juno", named["agents"]["juno"]), "fleet-juno")
        later = hubsetup.template(HUB_IP, owner="100.90.3.4", manager="juno", placed=False)
        self.assertIs(later["agents"]["juno"]["placed"], False)
        hub.validate_team(later)
        self.assertEqual(hubsetup.template(HUB_IP, manager=None), hubsetup.template(HUB_IP))     # none: as before

    def test_one_server_for_all_is_one_word_of_the_first_team_json(self):
        """`shared` (hub.sh's FLEET_HUB_SERVER=shared): the owner chose one server for all. The file says that the hub's
        own server takes agents, and names that server as a joined server is named, because its own server service
        installs the agents that the owner adds there. Nothing else changes, and a template with no word is the
        template of before. It does not go with a manager that has no server yet."""
        plain = hubsetup.template(HUB_IP, owner="100.90.3.4", ssh_user="fleet")
        shared = hubsetup.template(HUB_IP, owner="100.90.3.4", ssh_user="fleet", shared=True)
        self.assertEqual(shared["hub"], dict(plain["hub"], shared=True))
        self.assertEqual(shared["servers"], {"hub": {"kind": "linux", "user": "fleet"}})
        self.assertEqual(shared["shape"], {"step": "one"})          # one server for all is the step one
        self.assertEqual({k: v for k, v in shared.items() if k not in ("hub", "servers", "shape")},
                         {k: v for k, v in plain.items() if k != "hub"})
        self.assertNotIn("servers", plain)
        self.assertNotIn("shared", plain["hub"])
        hub.validate_team(shared)
        self.assertIs(hub.hub_shared(shared), True)
        self.assertIs(hub.hub_shared(plain), False)
        with self.assertRaisesRegex(hubsetup.Stop, "give --shared or --manager-later, not both"):
            hubsetup.template(HUB_IP, owner="100.90.3.4", shared=True, placed=False)
        done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "template", "--address", HUB_IP, "--shared"],
                              capture_output=True, text=True)
        self.assertEqual((done.returncode, json.loads(done.stdout)["hub"].get("shared")), (0, True), done.stderr)
        done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "template", "--address", HUB_IP, "--shared",
                               "--manager-later"], capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout), (1, ""), done.stderr)

    def test_a_name_that_the_manager_cannot_have_stops_before_anything_is_written(self):
        """The hub's own rule for an agent's name, and room for its OS user fleet-<name> in 32 characters: nobody can
        rename the manager afterwards, so the installer refuses the name and never changes it for the owner."""
        self.assertEqual(hubsetup.manager_name(), "manager")
        longest = "a" + "2" * 25
        self.assertEqual((hubsetup.manager_name(longest), len(hubsetup.AGENT_USER % longest)), (longest, 32))
        for bad in ("Juno", "j", "owner", "hub", "ju no", "9lives", "-juno", "jüno", "juno\n", "", 7, longest + "x",
                    *hubsetup.FLEET_OWN_NAMES, "vault-central", "login-scout"):
            with self.assertRaises(hubsetup.Stop, msg=repr(bad)) as refused:
                hubsetup.template(HUB_IP, manager=bad)
            self.assertIn("26 characters", str(refused.exception), repr(bad))
        for good in ("vaults", "logins", "workx", "a-", "a--b"):       # only the whole name or the whole start counts
            self.assertEqual(hubsetup.manager_name(good), good)
        # The names that the fleet uses itself on a server, as fleet-<name>. Each one would stop the manager there,
        # after the first team.json: the vault broker's user, the group of the agents' users, the services that
        # `fleet.py service` makes under their names, and the folders that a helper keeps beside its agent's checkout.
        self.assertIn(hubsetup.AGENT_USER % "vault", hubsetup.RESERVED_USERS)
        self.assertEqual(hubsetup.AGENT_USER % "agents", hubsetup.AGENT_GROUP)
        self.assertEqual(hubsetup.AGENT_USER % "vault-central", hubsetup.CENTRAL_SERVICE)
        self.assertEqual({os.path.basename(folder) for folder in (fleet.WORK, fleet.CHATS)},
                         {hubsetup.AGENT_USER % "work", hubsetup.AGENT_USER % "chats"})
        self.assertEqual(hubsetup.lifecycle.CHECK_STORE, hubsetup.AGENT_USER % "checks")
        self.assertEqual(fleet.LOGIN_SESSION % "scout", hubsetup.AGENT_USER % "login-scout")
        service = (KIT / "fleet.py").read_text()
        self.assertIn('if name not in ("hub", "git", "channels") and name not in TEAM["agents"]:', service)
        self.assertIn('if args.name != "watch" and', service)
        # hub.sh has the same names, in its check and in its words: the hub's two and this list, then the starts
        names = (*hub.RESERVED_AGENT_NAMES, *hubsetup.FLEET_OWN_NAMES)
        starts = [start + "*" for start in hubsetup.FLEET_OWN_STARTS]
        script = " ".join(SCRIPT.read_text().replace("\\\n", "").split())
        self.assertIn(f"{'|'.join((*names, *starts))}) stop \"$name_rule\" ;;", script)
        self.assertIn(f"({', '.join(names)}, and each name that starts with "
                      f"{' or '.join(hubsetup.FLEET_OWN_STARTS)})", script)
        done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "template", "--address", HUB_IP,
                               "--manager-name", "juno"], capture_output=True, text=True)
        self.assertEqual((done.returncode, list(json.loads(done.stdout)["agents"])), (0, ["juno"]), done.stderr)
        done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "template", "--address", HUB_IP,
                               "--manager-name", "Juno"], capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout), (1, ""))
        self.assertIn("Founderizer install stopped: 'Juno' is not a name that the manager can have", done.stderr)

    def test_the_manager_holds_no_credential(self):
        """"vault": "none" is the line that says it: the manager's runtime is the owner's own subscription, signed in
        by the owner, so Founderizer gives that agent no vault access at all."""
        team = hubsetup.template(HUB_IP, owner="100.90.3.4")
        self.assertEqual(team["agents"]["manager"]["vault"], "none")
        text = json.dumps(team).lower()
        for word in ("api_key", "token", "secret", "password", "bws://", "oauth", "anthropic", "openai", "xai"):
            self.assertNotIn(word, text, f"the template mentions {word}")
        for agent in team["agents"].values():
            self.assertNotIn("secrets", agent)
            self.assertNotIn("vault_create", agent)

    def test_a_hub_without_a_proved_owner_is_no_team_the_hub_can_run(self):
        """Why the claim exists at all: the owner is one computer, known first by its address, so the hub refuses to
        run without that address and the installer must prove it before it finishes."""
        with self.assertRaises(ValueError) as refused:
            hub.validate_team(hubsetup.template(HUB_IP))
        self.assertIn("owner", str(refused.exception))

    def test_it_refuses_what_it_cannot_write(self):
        """A runtime of the table that runs no manager (manager_access None), and a name that no table knows, are
        refused: a team.json with either would give the hub a manager that it cannot start."""
        no_manager = sorted(n for n, e in hubsetup.lifecycle.RUNTIMES.items() if not e["manager_access"])
        for bad in ({"hub_ip": "not-an-address"}, {"hub_ip": HUB_IP, "owner": "100.90.3"},
                    {"hub_ip": HUB_IP, "timezone": "Mars/Olympus"}, {"hub_ip": HUB_IP, "runtime": "no-such-runtime"},
                    *({"hub_ip": HUB_IP, "runtime": n} for n in no_manager)):
            with self.assertRaises(hubsetup.Stop, msg=bad):
                hubsetup.template(**bad)

    def test_the_runtime_start_carries_no_key(self):
        """A manager's start holds no key, token or sign-in. A command-line runtime takes its brief in {prompt}; an
        ACP runtime (Grok Build since Wave 4B) starts as its acp_command, and fleet.acp_standing_command gives its
        runner (acp_runner.py) the brief in a --prompt-file."""
        for runtime, start in hubsetup.STARTS.items():
            self.assertNotIn("KEY", start.upper().replace("{PROMPT}", ""))
            self.assertNotIn("TOKEN", start.upper())
            self.assertNotIn("login", start)
            acp = hubsetup.lifecycle.RUNTIMES[runtime]["acp_command"]
            if acp:
                self.assertEqual(start, acp, runtime)
            else:
                self.assertIn("{prompt}", start, runtime)

    def test_write_team_refuses_a_team_the_hub_could_not_run_and_leaves_the_old_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "team.json")
            good = hubsetup.template(HUB_IP, owner="100.90.3.4")
            hubsetup.write_team(path, good)
            with self.assertRaises(hubsetup.Stop):
                hubsetup.write_team(path, hubsetup.template(HUB_IP))        # no owner
            with open(path, encoding="utf-8") as f:
                self.assertEqual(json.load(f), good)


class Repository(unittest.TestCase):
    """The hub's own repository, made for real in a temporary folder: the bare repository that every machine of the
    fleet fetches from, and the hub's checkout on the configuration ref. Real git, no machine."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-repo-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.tree = self.tmp / "tree"
        (self.tree / "profiles").mkdir(parents=True)
        (self.tree / "hub.py").write_text("# the hub\n")
        (self.tree / "team.json").write_text(json.dumps(hubsetup.template(HUB_IP, owner="100.90.3.4"), indent=2) + "\n")
        self.git("init", "-q", "-b", "main", str(self.tree))
        self.git("add", "-A", folder=self.tree)
        self.git("commit", "-q", "-m", "the Founderizer code", folder=self.tree)
        self.commit = self.git("rev-parse", "HEAD", folder=self.tree)
        self.bare, self.kit = str(self.tmp / "fleet-pilot.git"), str(self.tmp / "fleet-pilot")
        quiet = patch.object(hubsetup, "say", lambda *_a: None)
        quiet.start()
        self.addCleanup(quiet.stop)

    def git(self, *args, folder=None):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *(["-C", str(folder)] if folder else []),
                               *args], check=True, capture_output=True, text=True).stdout.strip()

    def make(self):
        return hubsetup.repository(str(self.tree), self.bare, self.kit)

    def test_the_hubs_checkout_stands_on_the_ref_the_hub_writes(self):
        self.make()
        self.assertEqual(self.git("symbolic-ref", "--short", "HEAD", folder=self.kit), hub.CONFIG_BRANCH)
        self.assertEqual(self.git("rev-parse", "HEAD", folder=self.kit), self.commit)
        self.assertEqual(self.git("remote", "get-url", "origin", folder=self.kit), self.bare)

    def test_a_second_run_changes_nothing(self):
        """Also with a tag of the configuration ref's name in the checkout (a clone or a fetch of a bare repository
        that holds one brings it in): with --short its check read "heads/config" and stopped."""
        self.make()
        (Path(self.kit) / "team.json").write_text("the owner's own change\n")
        self.git("update-ref", "refs/tags/" + hub.CONFIG_BRANCH, "HEAD", folder=self.kit)
        self.make()
        self.assertEqual((Path(self.kit) / "team.json").read_text(), "the owner's own change\n")
        self.assertEqual(self.git("rev-parse", "HEAD", folder=self.kit), self.commit)

    def test_a_bare_repository_that_a_failed_first_push_left_empty_is_filled_by_the_next_run(self):
        real = hubsetup.git

        def push_fails(*args, **kw):
            return (1, "", "the push stopped half way") if args[:1] == ("push",) else real(*args, **kw)
        with patch.object(hubsetup, "git", push_fails), self.assertRaisesRegex(hubsetup.Stop, "could not put"):
            self.make()
        self.assertTrue(os.path.isdir(self.bare))                   # made, and holding no branch
        self.assertEqual(self.make(), self.commit)
        for branch in (hub.CODE_BRANCH, hub.CONFIG_BRANCH):
            self.assertEqual(self.git("rev-parse", branch, folder=self.bare), self.commit, branch)
        self.assertEqual(self.git("rev-parse", "HEAD", folder=self.kit), self.commit)

    def test_a_bare_repository_that_holds_only_the_code_ref_gets_the_configuration_ref_too(self):
        """A run that stopped between the two refs of one push left the code ref alone, and the hub's checkout is a
        clone of the configuration ref: the next run fills it."""
        self.git("init", "-q", "--bare", self.bare)
        self.git("push", "-q", self.bare, f"{self.commit}:refs/heads/{hub.CODE_BRANCH}", folder=self.tree)
        self.assertEqual(self.make(), self.commit)
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), self.commit)
        self.assertEqual(self.git("rev-parse", "HEAD", folder=self.kit), self.commit)

    def test_it_refuses_a_checkout_that_is_not_on_the_configuration_ref(self):
        self.make()
        self.git("checkout", "-q", "-B", "elsewhere", folder=self.kit)
        with self.assertRaises(hubsetup.Stop) as refused:
            self.make()
        self.assertIn("config-ref.sh", str(refused.exception))

    def test_the_bare_repository_is_one_git_daemon_serves(self):
        """Every machine of a fleet clones its code over git://, and `git daemon` refuses a repository that is not
        marked as exported (fleet.py `service git` passes no --export-all). So the installer must mark it, or no
        agent, worker or joined server ever gets its checkout."""
        self.make()
        self.assertTrue(Path(self.bare, hubsetup.EXPORT_OK).exists())
        self.assertIn(b"refs/heads/" + hub.CONFIG_BRANCH.encode(), self.served())

    def test_a_bare_repository_from_before_the_marker_is_repaired_by_a_second_run(self):
        self.make()
        Path(self.bare, hubsetup.EXPORT_OK).unlink()
        self.assertIn(b"not exported", self.served())       # what every machine of such a fleet is told
        self.make()
        self.assertIn(b"refs/heads/" + hub.CONFIG_BRANCH.encode(), self.served())

    def served(self):
        """What `git daemon` answers a machine that asks for this fleet's repository. --inetd speaks the protocol on
        standard input and output, so this needs no port and leaves no process behind."""
        ask = b"git-upload-pack /%s\x00host=fleet\x00" % os.path.basename(self.bare).encode()
        done = subprocess.run(["git", "daemon", "--inetd", "--forbid-override=receive-pack",
                               "--base-path=" + os.path.dirname(self.bare), self.bare],
                              input=b"%04x" % (len(ask) + 4) + ask, capture_output=True, timeout=30)
        return (done.stdout or b"") + (done.stderr or b"")

    def test_a_second_run_reads_a_checkout_that_belongs_to_the_service_user(self):
        """From its second run on, the installer is root and the hub's repositories belong to the service user.
        git refuses such a repository as dubious ownership, and that refusal reads exactly like "there is no
        checkout here": the installer would then clone over the checkout that is there and stop at step 6. It must
        read them instead, which is what it does on the one run that made them."""
        self.make()
        other = dict(os.environ, GIT_TEST_ASSUME_DIFFERENT_OWNER="1")
        plain = subprocess.run(["git", "-C", self.kit, "rev-parse", "--git-dir"], env=other, capture_output=True)
        if plain.returncode == 0:
            self.skipTest("this git does not refuse a repository of another owner in a test")
        with patch.dict(os.environ, {"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"}):
            self.assertEqual(hubsetup.repository(str(self.tree), self.bare, self.kit), self.commit)

    def test_a_run_that_fills_the_service_users_bare_repository_runs_none_of_its_programs(self):
        """Bug (C2c-S3): a run again as root finds the bare repository of the service user without a ref and pushes
        into it, and git runs that repository's hooks, or a core.alternateRefsCommand of its config, as root: a hub
        user that is taken gets root (a -c of the push does not reach git's local receive-pack). Or the push is
        refused as dubious ownership (its safe.directory does not reach it either), and the ref stays missing."""
        self.make()
        self.git("update-ref", "-d", f"refs/heads/{hub.CONFIG_BRANCH}", folder=self.bare)
        ran = self.tmp / "ran-as-root"
        for name in ("pre-receive", "update", "post-receive", "post-update", "reference-transaction"):
            hook = Path(self.bare, "hooks", name)
            hook.write_text(f'#!/bin/sh\necho {name} >> "{ran}"\n')
            hook.chmod(0o755)
        self.git("init", "-q", "--bare", str(self.tmp / "other.git"))
        Path(self.bare, "objects", "info", "alternates").write_text(f"{self.tmp / 'other.git' / 'objects'}\n")
        self.git("config", "core.alternateRefsCommand", f'echo alternate >> "{ran}"', folder=self.bare)
        other = dict(os.environ, GIT_TEST_ASSUME_DIFFERENT_OWNER="1")
        refused = subprocess.run(["git", "-C", self.kit, "rev-parse", "--git-dir"], env=other, capture_output=True)
        with patch.dict(os.environ, {"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"} if refused.returncode else {}):
            self.assertEqual(self.make(), self.commit)
        self.assertFalse(ran.exists(), ran.read_text() if ran.exists() else "")
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), self.commit)
        self.assertEqual(self.git("symbolic-ref", "HEAD", folder=self.bare), f"refs/heads/{hub.CODE_BRANCH}")

    def test_it_refuses_a_copy_of_fleet_without_a_commit(self):
        loose = self.tmp / "loose"
        loose.mkdir()
        with self.assertRaises(hubsetup.Stop) as refused:
            hubsetup.repository(str(loose), str(self.tmp / "b.git"), str(self.tmp / "k"))
        self.assertIn("not a git checkout", str(refused.exception))

    def test_the_first_team_json_is_committed_on_the_ref_and_pushed(self):
        self.make()
        team = hubsetup.template(HUB_IP, owner="100.90.3.4")
        team["goals"]["review_hour"] = 7            # a change, so there is something to commit
        hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
        commit = hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT)
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), commit)
        self.assertEqual(json.loads(self.git("show", f"{commit}:team.json", folder=self.kit)), team)
        self.assertEqual(self.git("log", "-1", "--format=%s", folder=self.kit), hubsetup.FIRST_COMMIT)
        self.assertIsNone(hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT))     # again: nothing to commit
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), commit)

    def test_a_first_commit_whose_push_failed_is_pushed_by_the_same_line_again(self):
        """Until 15 November 2026 the second run found team.json as it was, said "nothing to commit" and went on:
        the commit of the first run stayed in the hub's checkout only. The hub's repository then had no team of
        this fleet for the machines that clone it, and the hub refused each write, because its checkout held a
        commit that its ref lacks."""
        self.make()
        start = self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare)
        team = hubsetup.template(HUB_IP, owner="100.90.3.4")
        team["goals"]["review_hour"] = 7
        hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
        real = hubsetup.git

        def no_push(*args, **more):
            return (1, "", "the hub's own repository did not answer") if args[0] == "push" else real(*args, **more)
        with patch.object(hubsetup, "git", no_push):
            with self.assertRaisesRegex(hubsetup.Stop, "could not push team.json to this hub's own repository"):
                hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT)
            made = self.git("rev-parse", "HEAD", folder=self.kit)
            self.assertNotEqual(made, start)
            self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), start)
            # the same line again while the repository still does not answer: it stops again, with the commit named
            with self.assertRaisesRegex(hubsetup.Stop, f"could not push the commit {made[:7]} of an earlier run"):
                hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT)
        said = []
        with patch.object(hubsetup, "say", said.append):
            self.assertEqual(hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT), made)
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), made)
        self.assertEqual(json.loads(self.git("show", f"{hub.CONFIG_BRANCH}:team.json", folder=self.bare)), team)
        self.assertIn("could not push it: it is pushed to the hub's own repository now", " ".join(said))
        # and a third run has nothing to do, as each second run of before
        said.clear()
        with patch.object(hubsetup, "say", said.append):
            self.assertIsNone(hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT))
        self.assertEqual(said, ["team.json is as it was; nothing to commit"])
        # A ref that is ahead of the checkout (the hub is in the middle of a write of its own) is left alone: this
        # run pushes nothing over it.
        other = self.tmp / "another-clone"
        self.git("clone", "-q", "-b", hub.CONFIG_BRANCH, self.bare, str(other))
        (other / "note.md").write_text("a write of the hub's own\n")
        self.git("add", "-A", folder=str(other))
        self.git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "the hub's own write",
                 folder=str(other))
        self.git("push", "-q", "origin", f"HEAD:refs/heads/{hub.CONFIG_BRANCH}", folder=str(other))
        ahead = self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare)
        with patch.object(hubsetup, "say", said.append):
            self.assertIsNone(hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT))
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), ahead)

    def test_only_an_installs_own_commit_is_pushed_for_an_earlier_run(self):
        """The hub's checkout also holds the code. A commit that a person made there by hand is no commit of an
        install: the same line again leaves it where it is, and says what it said before."""
        self.make()
        start = self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare)
        (Path(self.kit) / "hub.py").write_text("# the hub, changed by hand\n")
        self.git("commit", "-q", "-am", "A change by hand in the hub's checkout", folder=self.kit)
        said = []
        with patch.object(hubsetup, "say", said.append):
            self.assertIsNone(hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT))
        self.assertEqual(said, ["team.json is as it was; nothing to commit"])
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), start)
        # also when an install's own commit stands on top of it: what the ref lacks is then not an install's alone
        team = hubsetup.template(HUB_IP, owner="100.90.3.4")
        team["goals"]["review_hour"] = 7
        hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
        self.git("commit", "-q", "-m", hubsetup.FIRST_COMMIT, "--", "team.json", folder=self.kit)
        with patch.object(hubsetup, "say", said.append):
            self.assertIsNone(hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT))
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), start)

    def test_a_second_claims_commit_whose_push_failed_is_pushed_too(self):
        self.make()
        team = hubsetup.template(HUB_IP, owner="100.90.3.9")
        hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
        self.git("commit", "-q", "-m", hubsetup.OWNER_COMMIT, "--", "team.json", folder=self.kit)
        made = self.git("rev-parse", "HEAD", folder=self.kit)
        self.assertEqual(hubsetup.commit_team(self.kit, hubsetup.OWNER_COMMIT), made)
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), made)

    def named_tree(self):
        """The installer's copy with the published profile of the manager, as publish.py seeds it."""
        (self.tree / "profiles" / "manager.md").write_text(
            "# Profile: manager\n\nWritten by the owner. The manager reads it at every start.\n\n"
            "**Character.** Calm.\n\n**Responsible for.** Managing Fleet.\n")
        self.git("add", "-A", folder=self.tree)
        self.git("commit", "-q", "-m", "the published profile", folder=self.tree)
        self.commit = self.git("rev-parse", "HEAD", folder=self.tree)

    def first_team(self, name="juno", written=True):
        """The hub's checkout with the first team.json of a manager named `name`, written and not committed."""
        self.named_tree()
        self.make()
        team = hubsetup.template(HUB_IP, owner="100.90.3.4", manager=name)
        if written:
            hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
        return team, Path(self.kit) / "profiles" / "manager.md", Path(self.kit) / "profiles" / f"{name}.md"

    def test_a_named_managers_profile_goes_with_the_first_commit(self):
        """The hub and the manager's helper read profiles/<agent>.md. So the first commit moves the published
        profiles/manager.md to the manager's own name, with that name in its title and every other word as it was."""
        team, old, new = self.first_team()
        more = hubsetup.manager_profile(self.kit, team, "juno")
        self.assertEqual(more, ("profiles/juno.md", "profiles/manager.md"))
        commit = hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT, more=more)
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), commit)
        self.assertEqual(self.git("ls-tree", "-r", "--name-only", commit, "--", "profiles", folder=self.kit),
                         "profiles/juno.md")
        self.assertEqual(sorted(self.git("diff", "--name-only", "--no-renames", f"{commit}~1", commit,
                                         folder=self.kit).split()),
                         ["profiles/juno.md", "profiles/manager.md", "team.json"])
        profile = self.git("show", f"{commit}:profiles/juno.md", folder=self.kit)
        self.assertEqual(profile.split("\n")[0], "# Profile: juno")
        self.assertIn("**Responsible for.** Managing Fleet.", profile)
        self.assertEqual(list(json.loads(self.git("show", f"{commit}:team.json", folder=self.kit))["agents"]), ["juno"])
        self.assertEqual(self.git("status", "--porcelain", folder=self.kit), "")
        # the hub's own reading of it, by the manager's name
        with patch.dict(hub.CFG, {"team_path": os.path.join(self.kit, "team.json")}):
            view = hub.profile_view("juno", commit)
        self.assertEqual([s["key"] for s in view["sections"]][:2], ["character", "responsible_for"], view)
        # From the first commit on the file is the owner's own. A later run of any line has nothing to commit, and
        # the owner's later words in that file stay, also when a published profile is there again beside it.
        new.write_text(profile + "\n\n**Other.** The owner's own words.\n")
        self.git("commit", "-q", "-am", "the owner's change", folder=self.kit)
        old.write_text("# Profile: manager\n\n**Character.** Calm.\n")
        for named, first in (("juno", True), (None, True), ("nova", True), ("juno", False)):
            self.assertEqual(hubsetup.manager_profile(self.kit, team, named, first=first), (), (named, first))
        self.assertIn("The owner's own words.", new.read_text())
        self.assertTrue(old.exists())

    def test_a_manager_named_manager_keeps_the_published_profile_where_it_is(self):
        team, old, _new = self.first_team("manager", written=False)
        team["goals"]["review_hour"] = 7
        hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
        self.assertEqual(hubsetup.manager_profile(self.kit, team, None), ())
        self.assertEqual(hubsetup.manager_profile(self.kit, team, "manager"), ())
        commit = hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT)
        self.assertEqual(self.git("diff", "--name-only", f"{commit}~1", commit, folder=self.kit), "team.json")
        self.assertEqual(self.git("ls-tree", "-r", "--name-only", commit, "--", "profiles", folder=self.kit),
                         "profiles/manager.md")

    def test_a_first_run_that_stopped_is_finished_by_the_next_run_whatever_its_line_names(self):
        """The write of team.json, the move and the commit are three steps, and a run can stop after each. The next
        run finishes the work: the same line, a line with no name, a line with another name, and a second owner
        claim, which moves no file itself. Each leaves a checkout with nothing changed, because the hub refuses each
        owner write while its checkout has a change (hub.commit_kit_file)."""
        for stopped in ("after the write", "after the move"):
            for named, first in (("juno", True), (None, True), ("nova", True), ("juno", False)):
                with self.subTest(stopped=stopped, named=named, first=first):
                    shutil.rmtree(self.kit, True)
                    shutil.rmtree(self.bare, True)
                    self.git("checkout", "-q", "--", ".", folder=self.tree)
                    team, old, new = self.first_team() if not (self.tree / "profiles" / "manager.md").exists() \
                        else (hubsetup.template(HUB_IP, owner="100.90.3.4", manager="juno"), None, None)
                    if old is None:
                        self.make()
                        hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
                        old, new = (Path(self.kit) / "profiles" / n for n in ("manager.md", "juno.md"))
                    if stopped == "after the move":
                        hubsetup.manager_profile(self.kit, team, "juno")        # the first run stopped here
                    more = hubsetup.manager_profile(self.kit, team, named, first=first)
                    commit = hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT, more=more)
                    self.assertEqual(self.git("status", "--porcelain", folder=self.kit), "", "a change is left")
                    # A second owner claim after a stop BEFORE the move moves no file and says that the profile is
                    # missing: the manager then has the published profile under the name `manager`, and the same
                    # first line again moves it.
                    moved = not (stopped == "after the write" and first is False)
                    self.assertEqual(self.git("ls-tree", "-r", "--name-only", commit, "--", "profiles",
                                              folder=self.kit),
                                     "profiles/juno.md" if moved else "profiles/manager.md")
                    if not moved:
                        again = hubsetup.manager_profile(self.kit, team, "juno")
                        self.assertEqual(again, ("profiles/juno.md", "profiles/manager.md"))
                        hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT, more=again)
                        self.assertEqual(self.git("status", "--porcelain", folder=self.kit), "")
                        self.assertTrue(new.exists() and not old.exists())

    def test_a_run_that_stopped_between_its_add_and_its_commit_is_finished_too(self):
        """`git add` and `git commit` are two commands. A run that stopped between them, or whose commit failed, left
        the two profile paths added and not committed. The next run of any line takes them into its commit: else it
        would commit team.json alone, and the hub refuses each owner write while its checkout has a change."""
        team, old, new = self.first_team()
        more = hubsetup.manager_profile(self.kit, team, "juno")
        self.git("add", "-A", "--", "team.json", *more, folder=self.kit)       # the first run stopped here
        self.assertEqual([self.git("status", "--porcelain", "--", path, folder=self.kit) for path in more],
                         ["A  profiles/juno.md", "D  profiles/manager.md"])
        for named, first in ((None, True), ("nova", True), ("juno", False)):
            self.assertEqual(hubsetup.manager_profile(self.kit, team, named, first=first), more, (named, first))
        commit = hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT,
                                      more=hubsetup.manager_profile(self.kit, team, None, first=False))
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=no", folder=self.kit), "")
        self.assertEqual(self.git("ls-tree", "-r", "--name-only", commit, "--", "profiles", folder=self.kit),
                         "profiles/juno.md")

    def test_a_second_owner_claim_says_when_the_named_managers_profile_is_still_missing(self):
        """A first run that stopped before the move, and then a second owner claim: the claim moves no file, so the
        manager has no profile under its name. The run says so, with the line that makes it."""
        team, old, new = self.first_team()
        said = []
        with patch.object(hubsetup, "say", said.append):
            self.assertEqual(hubsetup.manager_profile(self.kit, team, None, first=False), ())
        self.assertEqual((old.exists(), new.exists()), (True, False))
        self.assertEqual(said, ["the manager juno has no profile under its name yet: the published profile is still "
                                "profiles/manager.md. Run the line again with --manager-name juno, and the installer "
                                "moves it."])

    def test_a_fleet_that_is_there_keeps_its_files_unless_the_same_line_names_its_manager(self):
        """A team.json in a commit, with a manager that got its name another way and the published profile still
        there: a run with no name, with another name, or a second owner claim moves nothing. The line that names that
        manager moves the file, as it does in a first run."""
        team, old, new = self.first_team()
        self.git("commit", "-q", "-m", "a fleet that is there", "--", "team.json", folder=self.kit)
        for named, first in ((None, True), ("nova", True), ("juno", False)):
            self.assertEqual(hubsetup.manager_profile(self.kit, team, named, first=first), (), (named, first))
            self.assertEqual((old.exists(), new.exists()), (True, False), (named, first))
        self.assertEqual(hubsetup.manager_profile(self.kit, team, "juno"), ("profiles/juno.md", "profiles/manager.md"))
        self.assertEqual((old.exists(), new.exists()), (False, True))

    def test_a_move_that_stopped_half_way_is_finished_and_a_file_that_cannot_move_stops_with_words(self):
        """The move is a write and a remove. A run that stopped between them left both files, the new one the copy
        of the old and in no commit: the next run removes the old one and names both paths for the commit. A file
        system that refuses the move stops the installer with its words, and a terminal that is gone does not."""
        team, old, new = self.first_team()
        new.write_bytes(hub.renamed_profile(old.read_bytes(), "manager", "juno"))      # written, and not removed
        self.assertEqual(hubsetup.manager_profile(self.kit, team, None, first=False),
                         ("profiles/juno.md", "profiles/manager.md"))
        self.assertEqual((old.exists(), new.read_text().split("\n")[0]), (False, "# Profile: juno"))
        self.git("checkout", "-q", "--", "profiles/manager.md", folder=self.kit)
        new.unlink()
        with patch.object(hubsetup.os, "remove", side_effect=PermissionError("read-only file system")):
            with self.assertRaisesRegex(hubsetup.Stop, "could not move from profiles/manager.md to profiles/juno.md "
                                                       ".*read-only file system"):
                hubsetup.manager_profile(self.kit, team, "juno")
        new.unlink()

        def gone(_text):
            raise BrokenPipeError("the terminal is gone")
        with patch.object(hubsetup, "say", gone):
            self.assertEqual(hubsetup.manager_profile(self.kit, team, "juno"),
                             ("profiles/juno.md", "profiles/manager.md"))
        self.assertEqual((old.exists(), new.exists()), (False, True))

    def test_with_no_profile_path_the_commit_runs_the_commands_of_before(self):
        """An install with no name gives commit_team no `more`. It then runs the three git commands that it ran
        before this option, and no other: the status of team.json, the commit of team.json, and the push."""
        team, _old, _new = self.first_team("manager", written=False)
        team["goals"]["review_hour"] = 7
        hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
        real, ran = hubsetup.git, []

        def watched(*args, **kw):
            ran.append(args)
            return real(*args, **kw)
        with patch.object(hubsetup, "git", watched):
            hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT)
        self.assertEqual(ran, [("status", "--porcelain", "--", "team.json"),
                               ("commit", "-q", "-m", hubsetup.FIRST_COMMIT, "--", "team.json"),
                               ("push", "-q", "origin", f"HEAD:refs/heads/{hub.CONFIG_BRANCH}"),
                               ("rev-parse", "HEAD")])

    def test_the_code_ref_is_not_moved_by_the_owners_first_write(self):
        """main is the code and config is what the fleet runs: the hub writes only the second one."""
        self.make()
        team = hubsetup.template(HUB_IP, owner="100.90.3.4")
        team["goals"]["review_hour"] = 7
        hubsetup.write_team(os.path.join(self.kit, "team.json"), team)
        hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT)
        self.assertEqual(self.git("rev-parse", hub.CODE_BRANCH, folder=self.bare), self.commit)


class Claim(unittest.TestCase):
    """The owner claim: a one-time code made on the new hub, sent back from the owner's Mac. The address of that call
    becomes addresses.owner, which is the whole of the owner's identity (hub.py allowed("owner"))."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-install-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.out = str(self.tmp / "team.json")
        self.said, self.owner, self.error = [], [], []
        for one in (patch.object(hubsetup, "new_code", lambda: (CODE, SHOWN)),
                    patch.object(hubsetup, "say", self.said.append),
                    patch("builtins.print", lambda *a, **k: None)):     # the block with the code stays out of the log
            one.start()
            self.addCleanup(one.stop)

    # ---- helpers
    def start(self, wait=20, hub_ip=HUB_IP):
        """The claim, in a thread, on the loopback with a free port. Returns its base address."""
        def run():
            try:
                self.owner.append(hubsetup.claim(hub_ip, 8765, wait=wait, where=("127.0.0.1", 0)))
            except Exception as e:              # shown by the test
                self.error.append(e)
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        deadline = time.time() + 10
        while time.time() < deadline:
            found = re.search(r"http://%s:(\d+)" % re.escape(hub_ip), " ".join(self.said))
            if found:
                return "http://127.0.0.1:" + found.group(1)
            time.sleep(0.02)
        self.fail("the claim did not say where it listens: " + " ".join(self.said) + " ".join(map(str, self.error)))

    def post(self, base, body):
        request = urllib.request.Request(base + "/claim", data=body, method="POST")
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5) as answer:
                return answer.status, answer.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def get(self, base, path="/claim"):
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(base + path, timeout=5) as answer:
                return answer.status, answer.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    # ---- the checks
    def test_the_owners_mac_claims_the_hub_with_the_code(self):
        base = self.start()
        status, text = self.post(base, SHOWN.encode())
        self.assertEqual(status, 200, text)
        self.thread.join(5)
        self.assertEqual(self.owner, ["127.0.0.1"], self.error)
        self.assertIn("127.0.0.1", text)

    def test_the_code_is_taken_as_the_owner_can_have_pasted_it(self):
        base = self.start()
        self.assertEqual(self.post(base, b"  abcd-efgh jklm \n")[0], 200)
        self.thread.join(5)
        self.assertEqual(self.owner, ["127.0.0.1"], self.error)

    def test_another_code_is_refused_and_counted_until_the_address_must_wait(self):
        base = self.start()
        for _ in range(hubsetup.CLAIM_TRIES):
            status, text = self.post(base, b"ZZZZ-ZZZZ-ZZZZ")
            self.assertEqual(status, 403, text)
        self.assertEqual(self.post(base, b"ZZZZ-ZZZZ-ZZZZ")[0], 429)
        self.assertEqual(self.post(base, SHOWN.encode())[0], 429)       # the right code too: the address waits
        self.assertEqual(self.owner, [])

    def test_the_code_works_once(self):
        base = self.start()
        self.assertEqual(self.post(base, SHOWN.encode())[0], 200)
        self.thread.join(5)
        self.assertEqual(self.owner, ["127.0.0.1"], self.error)
        try:                                    # the listener stops with the claim, so a second call reaches nothing
            self.assertEqual(self.post(base, SHOWN.encode())[0], 410)
        except (urllib.error.URLError, OSError):
            pass

    def test_the_hub_cannot_claim_itself(self):
        """A claim from the hub's own address is no proof of anything: the owner's Mac is another machine."""
        base = self.start(hub_ip="127.0.0.1")
        status, text = self.post(base, SHOWN.encode())
        self.assertEqual(status, 403, text)
        self.assertIn("the Mac that will own it", text)
        self.assertEqual(self.owner, [])

    def test_it_serves_the_owners_script_and_nothing_else(self):
        base = self.start()
        status, script = self.get(base)
        self.assertEqual(status, 200)
        self.assertIn("/claim", script)
        self.assertIn("/ui/state", script)      # the owner's own machine makes the end check
        # the address goes to the first-run window, which connects at once: the app has no Settings field for it
        self.assertIn(f"Paste this address in Founderizer: http://{HUB_IP}:{base.rsplit(':', 1)[1]}", script)
        self.assertNotIn("Settings", script)
        # a hub that is slow to come up: his words, with the address and no route of the hub (T-18)
        printed = " ".join(line for line in script.splitlines() if line.lstrip().startswith(("echo", "http")))
        self.assertIn("the hub does not answer yet. When its install is done, paste this address in Founderizer",
                      printed)
        self.assertNotIn("/ui/state", printed)
        self.assertNotIn("owner", printed)
        self.assertIn("--data-binary @-", script)       # the code goes to curl on standard input
        self.assertNotIn(CODE, script)                  # and never into the script
        self.assertNotIn(SHOWN, script)
        self.assertEqual(self.get(base, "/anything")[0], 404)
        self.assertEqual(self.post(base, b"x")[0], 403)

    def test_the_printed_line_keeps_the_code_out_of_the_url(self):
        self.start()
        line = next(s for s in self.said if "claim" in s)
        self.assertNotIn(CODE, line)        # say() prints where it listens; the code is in the block print()s
        script = hubsetup.claim_script(HUB_IP, 8765)
        self.assertNotRegex(script, r"https?://[^\s\"']*" + CODE)

    def test_a_connection_that_sends_a_byte_now_and_then_cannot_hold_the_claim(self):
        """One connection gets the listener's time limit in all, and not for each read. The listener takes one
        request at a time and reads the claim's own time between two requests, so a caller that sent a byte now and
        then held the claim open for as long as it liked, and with it a hub that a second claim had stopped. Each
        machine of the private network can be that caller."""
        with patch.object(hubsetup.ClaimHandler, "timeout", 0.5):
            port = int(self.start(wait=1.5).rsplit(":", 1)[1])
            began = time.time()

            def slow():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as caller:
                        for _ in range(40):         # eight seconds of it
                            caller.sendall(b"G")
                            time.sleep(0.2)
                except OSError:
                    pass                            # the listener cut it off
            threading.Thread(target=slow, daemon=True).start()
            self.thread.join(6)
            took = time.time() - began
        self.assertFalse(self.thread.is_alive(), "one slow connection held the claim past its time")
        self.assertLess(took, 5)
        self.assertEqual([type(e) for e in self.error], [hubsetup.Stop])    # the claim's own end: no Mac claimed

    def test_nothing_is_written_when_no_mac_claims_the_hub(self):
        with self.assertRaises(hubsetup.Stop):
            hubsetup.claim(HUB_IP, 8765, wait=0.2, where=("127.0.0.1", 0))
        self.assertFalse(os.path.exists(self.out))

    def test_the_claim_writes_the_owner_into_team_json(self):
        base = self.start()
        self.assertEqual(self.post(base, SHOWN.encode())[0], 200)
        self.thread.join(5)
        team = hubsetup.template(HUB_IP)
        team["addresses"]["owner"] = self.owner[0]
        hubsetup.write_team(self.out, team)
        self.assertEqual(hubsetup.claimed_by(self.out, HUB_IP, 8765), "127.0.0.1")

    def test_a_hub_renamed_after_its_name_in_tailscale_is_still_claimed(self):
        """The hub follows its machine's name in Tailscale (hub.rename_machine), so its machine is not "hub" for long.
        A second run finds its own team.json by the hub's machine, or it would start a new claim over the live one."""
        hubsetup.write_team(self.out, hub.renamed_machine_team(hubsetup.template(HUB_IP, owner="100.90.3.4"), "hub",
                                                               "worker-2"))
        self.assertEqual(hubsetup.claimed_by(self.out, HUB_IP, 8765), "100.90.3.4")

    def test_a_second_run_on_a_claimed_hub_makes_no_code_and_changes_nothing(self):
        hubsetup.write_team(self.out, hubsetup.template(HUB_IP, owner="100.90.3.4"))
        before = Path(self.out).read_text()
        args = type("A", (), {"address": HUB_IP, "port": 8765, "out": self.out, "reclaim": False, "timezone": None,
                              "runtime": "claude", "ssh_user": "fleet", "ssh_port": 22, "wait": 1, "commit": False,
                              "manager_later": False})()
        with patch.object(hubsetup, "claim", lambda *a, **k: self.fail("it made a second claim")):
            hubsetup.cmd_claim(args)
        self.assertIn("100.90.3.4", " ".join(self.said))
        self.assertEqual(Path(self.out).read_text(), before)

    def test_the_first_team_json_is_not_the_one_the_repository_ships(self):
        """The installer runs from a checkout of Founderizer, and that checkout carries a team.json of its own: the fleet
        it was published from. A new hub must take none of it. It would otherwise run as that fleet - its git daemon
        listens on the address team.json gives the hub, which this machine does not have, and `agent-users` makes
        the users of another fleet's agents."""
        other = hubsetup.template("100.111.0.10", owner="100.111.0.40")
        other["addresses"]["worker4"] = "100.111.0.50"
        other["agents"]["worker4"] = {"role": "worker", "machine": "worker4", "runtime": "codex", "can": ["shell"],
                                      "vault": "none", "start": "codex --no-daemon --sandbox danger-full-access --ask-for-approval never {prompt}"}
        hubsetup.write_team(self.out, other)
        args = type("A", (), {"address": HUB_IP, "port": 8765, "out": self.out, "reclaim": False, "timezone": "UTC",
                              "runtime": "claude", "ssh_user": "fleet", "ssh_port": 22, "wait": 1, "commit": False,
                              "manager_later": False})()
        with patch.object(hubsetup, "claim", lambda *a, **k: "100.90.3.4"):
            hubsetup.cmd_claim(args)
        written = json.loads(Path(self.out).read_text())
        self.assertEqual(written["addresses"], {"hub": HUB_IP, "owner": "100.90.3.4"})
        self.assertEqual(sorted(written["agents"]), ["manager"])

    def test_the_claim_names_the_manager_and_a_later_run_keeps_that_name(self):
        """`claim --manager-name juno`, as hub.sh runs it: the first team.json has the manager under that name, and
        its profile is beside it under the same name. A name that the manager cannot have stops the claim before it
        makes a code. A later run with another name changes nothing and says so: a hub that is there keeps its fleet,
        and nobody can rename the manager."""
        (self.tmp / "profiles").mkdir()
        (self.tmp / "profiles" / "manager.md").write_text("# Profile: manager\n\n**Character.** Calm.\n")

        def args(**changed):
            return type("A", (), dict({"address": HUB_IP, "port": 8765, "out": self.out, "reclaim": False,
                                       "timezone": "UTC", "runtime": "claude", "ssh_user": "fleet", "ssh_port": 22,
                                       "wait": 1, "commit": False, "manager_later": False, "manager_name": "juno"},
                                      **changed))()
        with patch.object(hubsetup, "claim", lambda *a, **k: self.fail("it made a code for a name it refuses")):
            with self.assertRaisesRegex(hubsetup.Stop, "not a name that the manager can have"):
                hubsetup.cmd_claim(args(manager_name="Juno"))
        self.assertFalse(Path(self.out).exists())
        with patch.object(hubsetup, "claim", lambda *a, **k: "100.90.3.4"):
            hubsetup.cmd_claim(args())
        written = json.loads(Path(self.out).read_text())
        self.assertEqual((list(written["agents"]), written["agents"]["juno"]["role"]), (["juno"], "manager"))
        self.assertEqual(written["addresses"], {"hub": HUB_IP, "owner": "100.90.3.4"})
        self.assertEqual(sorted(p.name for p in (self.tmp / "profiles").iterdir()), ["juno.md"])
        self.assertEqual((self.tmp / "profiles" / "juno.md").read_text(), "# Profile: juno\n\n**Character.** Calm.\n")
        before = Path(self.out).read_text()
        self.said.clear()
        with patch.object(hubsetup, "claim", lambda *a, **k: self.fail("it made a second claim")):
            hubsetup.cmd_claim(args(manager_name="nova"))
            hubsetup.cmd_claim(args(manager_name=None))
        self.assertEqual(Path(self.out).read_text(), before)
        self.assertEqual(sorted(p.name for p in (self.tmp / "profiles").iterdir()), ["juno.md"])
        self.assertEqual([line for line in self.said if "nova" in line],
                         ["this hub's manager has the name juno already, so the name nova is not used."])
        # A second owner claim changes the owner only: it says the same of another name, and it moves no file, also
        # in a fleet whose manager got its name another way and has the published profile still there.
        (self.tmp / "profiles" / "juno.md").unlink()
        (self.tmp / "profiles" / "manager.md").write_text("# Profile: manager\n\n**Character.** Calm.\n")
        self.said.clear()
        with patch.object(hubsetup, "claim", lambda *a, **k: "100.90.9.9"), \
                patch.object(hubsetup, "HubPause", lambda *a, **k: type("P", (), {
                    "__enter__": lambda p: p, "__exit__": lambda p, *e: False,
                    "claim": lambda p, wait: "100.90.9.9"})()):
            hubsetup.cmd_claim(args(manager_name="nova", reclaim=True))
            hubsetup.cmd_claim(args(manager_name="juno", reclaim=True))
        self.assertEqual(json.loads(Path(self.out).read_text())["addresses"]["owner"], "100.90.9.9")
        self.assertEqual(sorted(p.name for p in (self.tmp / "profiles").iterdir()), ["manager.md"])
        self.assertEqual([line for line in self.said if "nova" in line],
                         ["this hub's manager has the name juno already, so the name nova is not used."])

    def test_a_second_run_on_this_hub_keeps_what_the_first_wrote(self):
        """The same hub, so the file is this hub's own: a new claim replaces the owner and nothing else."""
        mine = hubsetup.template(HUB_IP, owner="100.90.3.4")
        mine["goals"]["review_hour"] = 7                    # something only this fleet has
        hubsetup.write_team(self.out, mine)
        args = type("A", (), {"address": HUB_IP, "port": 8765, "out": self.out, "reclaim": True, "timezone": None,
                              "runtime": "claude", "ssh_user": "fleet", "ssh_port": 22, "wait": 1, "commit": False,
                              "manager_later": False})()
        with patch.object(hubsetup, "claim", lambda *a, **k: "100.90.9.9"):
            hubsetup.cmd_claim(args)
        written = json.loads(Path(self.out).read_text())
        self.assertEqual(written["addresses"]["owner"], "100.90.9.9")
        self.assertEqual(written["goals"]["review_hour"], 7)

    def test_a_hub_whose_address_changed_is_not_taken_as_claimed(self):
        hubsetup.write_team(self.out, hubsetup.template(HUB_IP, owner="100.90.3.4"))
        self.assertIsNone(hubsetup.claimed_by(self.out, "100.80.9.9", 8765))
        self.assertIsNone(hubsetup.claimed_by(self.out, HUB_IP, 9000))
        self.assertIsNone(hubsetup.claimed_by(str(self.tmp / "nothing.json"), HUB_IP, 8765))


class HubAnswers(http.server.BaseHTTPRequestHandler):
    """What a second claim needs of a hub that runs: it holds the hub's address and port, and it answers /health."""

    def log_message(self, *_args):
        return

    def do_GET(self):
        live = self.path == "/health"
        body = json.dumps({"ok": True, "agents": ["manager"]} if live else {"error": "not here"}).encode()
        self.send_response(200 if live else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SecondClaim(unittest.TestCase):
    """A second owner claim (`--reclaim`) on a hub that runs: the owner's Mac is lost, or it has a new address.

    The claim listens on the hub's own address and port, and the hub that runs holds them: until 10 November 2026 the
    claim ended there with "Address already in use", so the one documented way to give a hub a new owner did not work
    on a hub that runs. The tests of `Claim` could not show it, because each gives the listener a free port (`where=`).
    Here the hub is a real listener on the address and port of team.json, the claim gets no `where=`, and
    `systemctl --user ... fleet-hub.service` is this test's own: stop closes that listener and start opens it again.
    The hub's repository is a real one, because the claim commits team.json on it while the hub is stopped."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-reclaim-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.said, self.error, self.calls, self.started_on = [], [], [], []
        self.hub, self.managed, self.at_stop, self.stops_after = None, True, None, 0
        self.mac, self.answers = NEW_MAC, {}
        real = hubsetup.ClaimServer.get_request

        def from_the_new_mac(server):       # the call comes from the Mac, not from the hub's own address
            request, (_address, port) = real(server)
            return request, (self.mac, port)
        for one in (patch.object(hubsetup, "new_code", lambda: (CODE, SHOWN)),
                    patch.object(hubsetup, "say", self.said.append),
                    patch("builtins.print", lambda *a, **k: None),      # the block with the code stays out of the log
                    # create: on a hubsetup.py from before, these tests then show the fault itself
                    patch.object(hubsetup, "hub_service", self.service, create=True),
                    # The guard of a claim runs this command when the claim's program ends with no word. A test run
                    # that is killed in the middle of a claim must not restart a real fleet-hub of this machine.
                    patch.object(hubsetup, "service_call", lambda word: ([sys.executable, "-c", "pass"],
                                                                         dict(os.environ)), create=True),
                    patch.object(hubsetup.ClaimServer, "get_request", from_the_new_mac)):
            one.start()
            self.addCleanup(one.stop)
        self.addCleanup(self.hub_stops)
        self.port = self.hub_starts(0)                  # the hub runs, on a port of its own that team.json then names
        tree = self.tmp / "tree"                        # the copy of Founderizer that the installer ran from
        tree.mkdir()
        (tree / "hub.py").write_text("# the hub\n")
        (tree / "team.json").write_text(json.dumps(hubsetup.template("100.111.0.10", owner="100.111.0.40")) + "\n")
        self.git("init", "-q", "-b", "main", str(tree))
        self.git("add", "-A", folder=tree)
        self.git("commit", "-q", "-m", "the Founderizer code", folder=tree)
        self.bare, self.kit = str(self.tmp / "fleet-pilot.git"), str(self.tmp / "fleet-pilot")
        hubsetup.repository(str(tree), self.bare, self.kit)
        self.out = os.path.join(self.kit, "team.json")
        mine = hubsetup.template(LOOP, self.port, owner=OLD_MAC)
        mine["goals"]["review_hour"] = 7                # something only this fleet has
        hubsetup.write_team(self.out, mine)
        hubsetup.commit_team(self.kit, hubsetup.FIRST_COMMIT)
        self.first = self.git("rev-parse", "HEAD", folder=self.kit)
        self.said.clear()

    # ---- helpers
    def git(self, *args, folder=None):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *(["-C", str(folder)] if folder else []),
                               *args], check=True, capture_output=True, text=True).stdout.strip()

    def hub_starts(self, port):
        self.hub = http.server.HTTPServer((LOOP, port), HubAnswers)
        threading.Thread(target=self.hub.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        return self.hub.server_address[1]

    def hub_stops(self):
        hub_, self.hub = self.hub, None
        if hub_ is not None:
            hub_.shutdown()
            hub_.server_close()

    def service(self, word, wait=60):
        """`systemctl --user <word> fleet-hub.service`, for a hub that is this test's own listener. A test can give
        one word its own answer (`answers`), and then nothing is done for that word."""
        self.calls.append(word)
        if word in self.answers:
            return self.answers[word]
        if word == "is-active":
            return (0, "active") if self.managed and self.hub is not None else (3, "inactive")
        if word == "stop":
            if self.stops_after:        # the port is free a moment after systemctl answered
                threading.Timer(self.stops_after, self.hub_stops).start()
            else:
                self.hub_stops()
            if self.at_stop:
                self.at_stop()
        elif word == "restart":     # what the hub finds at its start: the owner, a clean checkout, and the ref at it
            self.hub_stops()
            self.started_on.append((self.owner(), self.git("status", "--porcelain", folder=self.kit),
                                    self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare) == self.head()))
            self.hub_starts(self.port)
        return 0, ""

    def args(self, **changed):
        return type("A", (), dict({"address": LOOP, "port": self.port, "out": self.out, "reclaim": True,
                                   "timezone": None, "runtime": "claude", "ssh_user": "fleet", "ssh_port": 22,
                                   "wait": 20, "commit": True, "manager_later": False}, **changed))()

    def owner(self):
        return json.loads(Path(self.out).read_text())["addresses"].get("owner")

    def head(self):
        return self.git("rev-parse", "HEAD", folder=self.kit)

    def claim_in_a_thread(self, **changed):
        """The claim, as hub.sh runs it, in a thread. Returns the thread when the claim is open."""
        def run():
            try:
                hubsetup.cmd_claim(self.args(**changed))
            except Exception as e:              # shown by the test
                self.error.append(e)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.wait_for_the_claim(thread)
        return thread

    def wait_for_the_claim(self, thread=None):
        deadline = time.time() + 10
        while time.time() < deadline and not self.error and (thread is None or thread.is_alive()):
            if f"the owner claim is open on http://{LOOP}:{self.port} " in " ".join(self.said):
                return True
            time.sleep(0.02)
        if thread is not None:
            self.fail("the claim did not open on the hub's own address and port: "
                      + " | ".join([*self.said, *map(repr, self.error)]))
        return False

    def post(self, body=SHOWN.encode(), path="/claim"):
        request = urllib.request.Request(f"http://{LOOP}:{self.port}{path}", data=body, method="POST")
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5) as answer:
                return answer.status, answer.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def a_call_of_the_fleet(self):
        """What a machine or an agent of the fleet gets from the hub's port while the claim holds it: (GET, POST)."""
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                    f"http://{LOOP}:{self.port}/ui/state", timeout=5) as answer:
                got = answer.status
        except urllib.error.HTTPError as e:
            got = e.code
        return got, self.post(b"{}", "/helper/session/manager")[0]

    def ref_gets_a_commit_of_the_hubs_own(self):
        """The hub pushed a write of its own to its configuration ref, and its checkout does not have it yet."""
        other = self.tmp / "a-write-of-the-hub"
        self.git("clone", "-q", "-b", hub.CONFIG_BRANCH, self.bare, str(other))
        (other / "knowledge.md").write_text("a write of the hub's own\n")
        self.git("add", "-A", folder=other)
        self.git("commit", "-q", "-m", "a write of the hub's own", folder=other)
        self.git("push", "-q", "origin", f"HEAD:{hub.CONFIG_BRANCH}", folder=other)
        shutil.rmtree(str(other))

    def nothing_changed(self):
        self.assertEqual(self.owner(), OLD_MAC)
        self.assertEqual(self.head(), self.first)
        self.assertEqual(self.git("status", "--porcelain", folder=self.kit), "")

    # ---- the checks
    def test_the_claim_stops_a_hub_that_runs_and_starts_it_again_on_the_new_owner(self):
        """The fault of 10 November 2026: with a hub on the address and port of team.json, this ended with
        OSError "Address already in use" before the claim opened."""
        thread = self.claim_in_a_thread()
        self.assertEqual(self.calls, ["is-active", "stop"])
        self.assertIsNone(self.hub)                     # the claim has the hub's own address and port to itself
        self.assertIn("is stopped for the time of the claim", " ".join(self.said))
        # The fleet goes on calling that port. 404 would tell a helper "a hub from before this route" or "gone", and
        # it would start a session without its credential or give a job up: 503 is what it waits out.
        self.assertEqual(self.a_call_of_the_fleet(), (503, 503))
        status, text = self.post()
        self.assertEqual(status, 200, text)
        self.assertIn(NEW_MAC, text)
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.error, [])
        self.assertEqual(self.calls, ["is-active", "stop", "restart"])
        team = json.loads(Path(self.out).read_text())
        self.assertEqual(team["addresses"], {"hub": LOOP, "owner": NEW_MAC})
        self.assertEqual(team["goals"]["review_hour"], 7)       # the claim changed the owner and nothing else
        # The hub started after team.json was written, committed and pushed: it reads the new owner at its start, and
        # its checkout is one that it can write from.
        self.assertEqual(self.started_on, [(NEW_MAC, "", True)])
        self.assertEqual(self.git("log", "-1", "--format=%s", folder=self.kit), hubsetup.OWNER_COMMIT)
        self.assertEqual(self.git("rev-list", "--count", f"{self.first}..HEAD", folder=self.kit), "1")
        self.assertTrue(hubsetup.health(LOOP, self.port, timeout=2)[0])     # and it answers again
        self.assertIn(f"the owner is the Mac at {NEW_MAC}, and the address from before is refused",
                      " ".join(self.said))

    def test_the_owners_other_computer_that_claims_the_hub_is_its_owner_and_no_device_any_more(self):
        """--reclaim from the owner's other computer, which team.json holds as an owner device (a PC, a second Mac):
        its address becomes the owner's, and team.json allows no device at a machine's address (validate_team). The
        claim stopped on that rule after its code was used, and the owner of a lost Mac reached the hub from none of
        their computers. Now that device leaves owner_devices, the claim says so, and each other device stays."""
        team = json.loads(Path(self.out).read_text())
        team["owner_devices"] = {"pc": {"label": "PC", "address": NEW_MAC},
                                 "iphone": {"label": "iPhone", "address": "100.90.7.7"}}
        hubsetup.write_team(self.out, team)
        hubsetup.commit_team(self.kit, "the owner's devices")
        self.first = self.head()
        thread = self.claim_in_a_thread()
        status, text = self.post()
        self.assertEqual(status, 200, text)
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.error, [])
        team = json.loads(Path(self.out).read_text())
        self.assertEqual(team["addresses"], {"hub": LOOP, "owner": NEW_MAC})
        self.assertEqual(team["owner_devices"], {"iphone": {"label": "iPhone", "address": "100.90.7.7"}})
        self.assertEqual(self.started_on, [(NEW_MAC, "", True)])            # committed before the hub started
        self.assertIn("the owner device pc has the address of the owner's computer now", " ".join(self.said))

    def test_the_hub_starts_again_when_no_mac_claims_in_time(self):
        before = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGHUP), signal.getsignal(signal.SIGINT)
        with self.assertRaisesRegex(hubsetup.Stop, "no Mac claimed this hub"):
            hubsetup.cmd_claim(self.args(wait=0.3))
        self.assertEqual(self.calls, ["is-active", "stop", "restart"])
        self.assertEqual(self.started_on, [(OLD_MAC, "", True)])            # as it was: the old owner keeps the hub
        self.nothing_changed()
        self.assertTrue(hubsetup.health(LOOP, self.port, timeout=2)[0])
        self.assertEqual((signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGHUP),
                          signal.getsignal(signal.SIGINT)), before)         # and this program's signals are its own

    def ends_the_claim(self, number):
        """A thread that sends this program the signal `number` when the claim is open, and only then: a signal that
        went out later would end another test, or the whole run. The caller joins it."""
        def end():
            if self.wait_for_the_claim():
                os.kill(os.getpid(), number)
        thread = threading.Thread(target=end, daemon=True)
        thread.start()
        return thread

    def test_a_claim_that_is_ended_from_outside_starts_the_hub_again(self):
        """A terminal that closed, or a kill, while the claim waits for the Mac: the hub must not stay stopped. The
        claim's own listener is closed by then, or the hub could not open its port."""
        for name in ("SIGHUP", "SIGTERM"):
            with self.subTest(signal=name):
                self.calls.clear(), self.said.clear(), self.started_on.clear()
                number, missed = getattr(signal, name), []

                def mine(*_args):       # a claim that catches nothing must not end the whole test run
                    missed.append(1)
                before = signal.signal(number, mine)
                self.addCleanup(signal.signal, number, before)
                thread = self.ends_the_claim(number)
                try:
                    with self.assertRaises(SystemExit) as stopped:
                        hubsetup.cmd_claim(self.args(wait=20))
                finally:
                    thread.join(15)
                self.assertIn(f"the owner claim was ended from outside ({name}), so nothing was written",
                              str(stopped.exception.code))
                self.assertEqual(missed, [])
                self.assertEqual(self.calls, ["is-active", "stop", "restart"])
                self.assertIs(signal.getsignal(number), mine)       # the program has its own handler again
                self.nothing_changed()
                self.assertTrue(hubsetup.health(LOOP, self.port, timeout=2)[0])
                self.assertIn("accepted the restart request", " ".join(self.said))

    def test_ctrl_c_while_the_claim_waits_starts_the_hub_again(self):
        before = signal.signal(signal.SIGINT, signal.default_int_handler)   # a run in the background ignores it
        self.addCleanup(signal.signal, signal.SIGINT, before)
        thread = self.ends_the_claim(signal.SIGINT)
        try:
            with self.assertRaises(KeyboardInterrupt):
                hubsetup.cmd_claim(self.args(wait=20))
        finally:
            thread.join(15)
        self.assertEqual(self.calls, ["is-active", "stop", "restart"])
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)
        self.nothing_changed()
        self.assertTrue(hubsetup.health(LOOP, self.port, timeout=2)[0])

    def test_nothing_ends_the_claim_between_the_owner_and_the_start_of_the_hub(self):
        """The Mac has claimed the hub. From there to the hub's start, a signal ends nothing: a commit of team.json
        that stopped half done, or a hub that stayed stopped, would cost more than the seconds that are left."""
        missed, real = [], hubsetup.write_team

        def mine(*_args):
            missed.append(1)
        before = signal.signal(signal.SIGTERM, mine)
        self.addCleanup(signal.signal, signal.SIGTERM, before)

        def write_with_a_kill(path, team):
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(0.2)                     # the signal is delivered while the claim still has work
            return real(path, team)

        def the_mac():
            if self.wait_for_the_claim():
                self.post()
        mac = threading.Thread(target=the_mac, daemon=True)
        mac.start()
        try:
            with patch.object(hubsetup, "write_team", write_with_a_kill):
                hubsetup.cmd_claim(self.args(wait=20))          # it ends as a claim that nothing disturbed
        finally:
            mac.join(15)
        self.assertEqual(missed, [])
        self.assertEqual(self.started_on, [(NEW_MAC, "", True)])
        self.assertIs(signal.getsignal(signal.SIGTERM), mine)

    def test_a_claim_whose_own_program_is_killed_gets_its_hub_started_by_its_guard(self):
        """A SIGKILL cannot be caught, so the claim cannot start the hub then. Its guard does: a small program in a
        session of its own, which starts the hub's service when the claim's program ends with no word. A claim that
        ended by itself gives that word, and the guard starts nothing."""
        code = ("import os, signal, sys\n"
                "import hubsetup\n"
                "mark = [sys.executable, '-c', 'import sys; open(sys.argv[1], \"w\").write(sys.argv[2])', sys.argv[1]]\n"
                "hubsetup.service_call = lambda word: (mark + [word], dict(os.environ))\n"
                "pause = hubsetup.HubPause('127.0.0.1', 1, sys.argv[2], True, before='100.90.3.4')\n"
                "pause.watch()\n"
                "if sys.argv[3] == 'killed':\n"
                "    os.kill(os.getpid(), signal.SIGKILL)\n"
                "pause.release()\n")
        for how, wanted in (("killed", "restart"), ("ended", None)):
            with self.subTest(how=how):
                marker = self.tmp / f"the-guard-ran-{how}"
                done = subprocess.run([sys.executable, "-B", "-c", code, str(marker), self.out, how], cwd=str(KIT),
                                      capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
                self.assertEqual(done.returncode, -signal.SIGKILL if how == "killed" else 0, done.stderr)
                deadline = time.time() + (15 if wanted else 2)
                while time.time() < deadline and not marker.exists():
                    time.sleep(0.05)
                time.sleep(0.2)
                self.assertEqual(marker.read_text() if marker.exists() else None, wanted)

    def test_a_port_that_another_program_holds_stops_the_claim_in_words_and_stops_nothing(self):
        self.managed = False            # the listener is not this user's fleet-hub
        with self.assertRaisesRegex(hubsetup.Stop, "is in use.*the service fleet-hub of the user .* does not run.*"
                                                   "Nothing changed"):
            hubsetup.cmd_claim(self.args())
        self.assertEqual(self.calls, ["is-active"])
        self.assertIsNotNone(self.hub)
        self.nothing_changed()

    def test_the_service_is_asked_in_the_users_own_folder_whatever_the_caller_gave(self):
        """`runuser -u fleet --` from a root login keeps root's XDG_RUNTIME_DIR, /run/user/0. With it, systemctl
        cannot reach the service manager of the hub's user, and the claim read a hub that runs as "not the service
        fleet-hub": the line that HUB-INSTALL.md gives for the claim alone was refused. Here the real hub_service
        runs, against a systemctl of this test's own."""
        folder = self.tmp / "bin"
        folder.mkdir()
        (folder / "systemctl").write_text('#!/bin/sh\nprintf "%s|%s" "$*" "$XDG_RUNTIME_DIR" > "$ASKED"\necho active\n')
        (folder / "systemctl").chmod(0o755)
        asked = self.tmp / "asked"
        with patch.dict(os.environ, {"PATH": f"{folder}:/usr/bin:/bin", "XDG_RUNTIME_DIR": "/run/user/0",
                                     "ASKED": str(asked)}), patch.object(hubsetup, "service_call", REAL_SERVICE_CALL):
            self.assertEqual(REAL_HUB_SERVICE("is-active"), (0, "active"))
        self.assertEqual(asked.read_text(), f"--user is-active fleet-hub.service|/run/user/{os.getuid()}")

    def test_a_hub_that_somebody_stopped_before_is_claimed_as_always_and_not_started(self):
        """The app's own restore stops the hub, runs the claim and starts the hub: the claim then finds the port free,
        asks the service manager nothing, and starts nothing. A first claim finds the same."""
        self.hub_stops()
        thread = self.claim_in_a_thread()
        self.assertEqual(self.a_call_of_the_fleet(), (503, 503))    # the fleet is there all the same, and it waits
        self.assertEqual(self.post()[0], 200)
        thread.join(30)
        self.assertEqual((self.error, self.calls), ([], []))
        self.assertIsNone(self.hub)
        self.assertEqual(self.owner(), NEW_MAC)
        self.assertEqual(self.git("rev-parse", hub.CONFIG_BRANCH, folder=self.bare), self.head())

    def test_the_team_of_a_fleet_that_runs_is_never_replaced_by_a_first_team_json(self):
        """A claim writes the first team.json when the file is not this hub's own. With a hub that runs on that
        address and port, that would put one manager in the place of a whole fleet: a file that the hub cannot run
        any more, and a file that names another port."""
        team = json.loads(Path(self.out).read_text())
        for what, why in (("no owner", "team.json needs the owner address"),
                          ("another port", "it names another hub address or port")):
            with self.subTest(what=what):
                self.calls.clear()
                if what == "no owner":
                    changed = dict(team, addresses={"hub": LOOP})       # by hand: the hub cannot run it any more
                else:
                    changed = dict(team, hub=dict(team["hub"], port=self.port + 1))
                Path(self.out).write_text(json.dumps(changed, indent=2) + "\n")
                before = Path(self.out).read_text()
                with self.assertRaisesRegex(hubsetup.Stop, "not a team.json of that hub that the hub can run ."
                                            + re.escape(why) + ".*nothing was stopped and nothing changed"):
                    hubsetup.cmd_claim(self.args(reclaim=False))
                self.assertEqual(self.calls, ["is-active"])
                self.assertIsNotNone(self.hub)
                self.assertEqual(Path(self.out).read_text(), before)

    def test_a_reclaim_takes_only_the_hubs_own_team_json_also_on_a_port_that_is_free(self):
        """--reclaim is the word for a hub that has an owner. On a port that is free the claim stops no hub, so
        nothing else stood between a wrong --port (the line of HUB-INSTALL.md, on a hub that was installed with
        another port) and a first team.json over the team of a fleet."""
        with socket.socket() as free:           # a port that team.json does not name, and that is free
            free.bind((LOOP, 0))
            other = free.getsockname()[1]
        before = Path(self.out).read_text()
        with patch.object(hubsetup, "claim", lambda *a, **k: self.fail("it made a code")):
            for port, why in ((other, "it names another hub address or port"), (self.port, "team.json needs the owner")):
                with self.subTest(port=port == other and "another" or "the hub's own, with no owner"):
                    if port == self.port:
                        team = json.loads(before)
                        Path(self.out).write_text(json.dumps(dict(team, addresses={"hub": LOOP})) + "\n")
                    kept = Path(self.out).read_text()
                    with self.assertRaisesRegex(hubsetup.Stop, "--reclaim gives a new owner to a hub that has one.*"
                                                + re.escape(why) + ".*no code was made and nothing changed"):
                        hubsetup.cmd_claim(self.args(port=port))
                    self.assertEqual(Path(self.out).read_text(), kept)
        self.assertEqual(self.calls, [])
        self.assertIsNotNone(self.hub)

    def test_a_hub_that_runs_is_stopped_only_for_a_claim_that_commits(self):
        """The hub refuses every write while its checkout has a change that is not committed (commit_kit_file)."""
        with self.assertRaisesRegex(hubsetup.Stop, "Run the claim with --commit. Nothing was stopped"):
            hubsetup.cmd_claim(self.args(commit=False))
        self.assertEqual(self.calls, ["is-active"])
        self.assertIsNotNone(self.hub)
        self.nothing_changed()

    def test_a_hub_in_the_middle_of_a_write_of_its_own_is_not_stopped(self):
        """The hub pushes a write, and a release, to its configuration ref before it moves its checkout. A commit of
        team.json on a checkout without that commit cannot be pushed, and the hub then refuses every write."""
        self.ref_gets_a_commit_of_the_hubs_own()
        with self.assertRaisesRegex(hubsetup.Stop, "in the middle of a write or an update of its own.*Nothing was "
                                                   "stopped and nothing changed. Run this again"):
            hubsetup.cmd_claim(self.args())
        self.assertEqual(self.calls, ["is-active"])
        self.assertIsNotNone(self.hub)
        self.nothing_changed()

    def test_a_hub_that_the_stop_met_in_the_middle_of_a_write_starts_again_with_nothing_written(self):
        self.at_stop = self.ref_gets_a_commit_of_the_hubs_own       # between the claim's look and its stop
        with self.assertRaisesRegex(hubsetup.Stop, "was stopped in the middle of a write or an update of its own.*"
                                                   "Nothing was written.*Run this again"):
            hubsetup.cmd_claim(self.args())
        self.assertEqual(self.calls, ["is-active", "stop", "restart"])
        self.assertNotIn("the owner claim is open", " ".join(self.said))    # no code was made for it
        self.nothing_changed()
        self.assertTrue(hubsetup.health(LOOP, self.port, timeout=2)[0])

    def claimed_from_the_mac(self, **changed):
        """A whole claim, with the Mac's call: what the claim ended with, an error or None."""
        self.calls.clear(), self.said.clear(), self.started_on.clear(), self.error.clear()
        thread = self.claim_in_a_thread(**changed)
        self.assertEqual(self.post()[0], 200)
        thread.join(30)
        self.assertFalse(thread.is_alive())
        return self.error[0] if self.error else None

    def test_a_claim_that_cannot_commit_or_push_is_taken_back(self):
        """With team.json changed and not committed, or with a commit that its ref does not have, the hub refuses
        every write from then on. So a second claim that fails there leaves the checkout as it found it, and the
        hub starts on what it ran before."""
        real = hubsetup.git
        for word in ("push", "commit"):
            with self.subTest(fails=word):
                def fails(*args, **kw):
                    return (1, "", f"the {word} was refused") if args[:1] == (word,) else real(*args, **kw)
                with patch.object(hubsetup, "git", fails):
                    error = self.claimed_from_the_mac()
                self.assertRegex(str(error), f"could not {word} team.json")
                self.assertEqual(self.calls, ["is-active", "stop", "restart"])
                self.assertEqual(self.started_on, [(OLD_MAC, "", True)])
                self.nothing_changed()
                self.assertIn("team.json is as it was before the claim.", self.said)

    def test_a_commit_that_cannot_be_taken_back_is_said_with_the_command_that_does_it(self):
        real = hubsetup.git

        def fails(*args, **kw):
            return (1, "", f"the {args[0]} was refused") if args[:1] in (("push",), ("reset",)) else real(*args, **kw)
        with patch.object(hubsetup, "git", fails):
            self.assertRegex(str(self.claimed_from_the_mac()), "could not push team.json")
        said = " ".join(self.said)
        self.assertIn("is still on the branch", said)
        self.assertIn(f"reset --soft {self.first[:12]}", said)
        self.assertNotIn("team.json is as it was before the claim.", said)
        self.assertEqual(self.owner(), OLD_MAC)         # the file itself is the one from before

    def test_a_port_that_another_program_takes_after_the_stop_is_said_in_words(self):
        """The claim's second try to open its listener. A program from before this change said "Address already in
        use" there, and the Mac app reads those words as an installer from before, which it must help."""
        self.answers["stop"] = (0, "")                  # systemctl says stopped, and the port stays in use
        with patch.object(hubsetup, "port_taken", lambda *_a: False), \
                self.assertRaisesRegex(hubsetup.Stop, "another program took .* before the claim could") as stopped:
            hubsetup.cmd_claim(self.args())
        self.assertNotIn("Address already in use", str(stopped.exception))
        self.assertEqual(self.calls, ["is-active", "stop", "restart"])
        self.nothing_changed()

    def test_a_commit_that_reached_the_ref_stays_when_a_later_step_fails(self):
        """The write is whole then. Taking it back would leave the hub on the old owner with the new one on its ref."""
        def say(text):
            if text.startswith("team.json is committed"):
                raise OSError(5, "the terminal is gone")
            self.said.append(text)
        with patch.object(hubsetup, "say", say):
            error = self.claimed_from_the_mac()
        self.assertIsInstance(error, OSError)
        self.assertEqual(self.started_on, [(NEW_MAC, "", True)])
        self.assertEqual(self.owner(), NEW_MAC)

    def test_a_hub_that_does_not_come_back_ends_the_claim_with_a_failure_that_says_what_to_do(self):
        self.answers["restart"] = (1, "Job for fleet-hub.service failed")
        self.assertRegex(str(self.claimed_from_the_mac()), "did not start again .Job for fleet-hub.service failed.*"
                                                           "systemctl --user start fleet-hub.service")
        self.assertEqual(self.owner(), NEW_MAC)         # the claim itself is done, and committed
        self.hub_starts(self.port)                      # somebody started it, and the next claim finds it
        self.answers["restart"] = (0, "")               # this time systemctl is content, and no hub listens
        self.mac = OLD_MAC
        with patch.object(hubsetup, "BACK_TRIES", 2):
            self.assertRegex(str(self.claimed_from_the_mac(reclaim=True)),
                             f"was started again, and the hub does not answer at http://{LOOP}:{self.port}/health")

    def test_the_claim_waits_for_the_port_after_the_stop(self):
        self.stops_after = 1.3          # systemctl has answered, and the hub's listener closes a moment later
        self.assertIsNone(self.claimed_from_the_mac())
        self.assertEqual(self.owner(), NEW_MAC)

    def test_a_stop_that_is_broken_off_or_fails_still_starts_the_hub(self):
        def broken_off():
            raise KeyboardInterrupt
        self.at_stop = broken_off
        with self.assertRaises(KeyboardInterrupt):
            hubsetup.cmd_claim(self.args())
        self.assertEqual(self.calls, ["is-active", "stop", "restart"])
        self.at_stop, self.answers["stop"] = None, (1, "Failed to stop fleet-hub.service")
        self.calls.clear()
        with self.assertRaisesRegex(hubsetup.Stop, "did not stop for the claim .Failed to stop fleet-hub.service"):
            hubsetup.cmd_claim(self.args())
        self.assertEqual(self.calls, ["is-active", "stop", "restart"])
        self.nothing_changed()
        self.assertTrue(hubsetup.health(LOOP, self.port, timeout=2)[0])

    def test_the_same_mac_that_claims_again_keeps_the_hub_and_reads_that(self):
        self.mac = OLD_MAC
        self.assertIsNone(self.claimed_from_the_mac())
        self.nothing_changed()
        said = " ".join(self.said)
        self.assertIn(f"the owner is the Mac at {OLD_MAC}, as before.", said)
        self.assertNotIn("the address from before is refused", said)


class AgentUsers(unittest.TestCase):
    """One OS user for each agent of a machine (hub.sh, join.sh): `fleet-<agent>`, a locked password, no sudo,
    lingering on, and a home of mode 700 that belongs to it alone, so that no agent's user can read another agent's
    runtime credential or vault token. Nothing here makes a user: every command goes through a reader that answers
    from a table, so the test measures the commands and the refusals."""

    def setUp(self):
        self.ran = []
        self.state = {}                 # user -> the reading it answers with, before anything is made

    def reader(self, script):
        self.ran.append(script)
        for user, reading in self.state.items():
            if f"id -u {user} " in script.split("\n")[0]:
                if "useradd --create-home" in script:   # the making script: the user is as needed afterwards
                    self.state[user] = self.good(user)
                    return 0, "", ""
                return 0, reading, ""
        return 0, "", ""

    @staticmethod
    def good(user, **changed):
        reading = {"exists": "yes", "locked": "L", "sudo": "no", "linger": "yes", "mode": "700", "owner": user,
                   "group": "yes", "subids": "yes"}
        reading.update(changed)
        return "\n".join(f"{k}={v}" for k, v in reading.items())

    @staticmethod
    def team(**agents):
        return {"agents": {name: {"machine": machine} for name, machine in agents.items()}}

    def made(self, out):
        return [(agent, user) for agent, user, what in out if what == "made"]

    def test_each_agent_of_this_machine_gets_its_own_user(self):
        team = self.team(manager="hub", writer="hub", vps="vps")
        self.state = {"fleet-manager": "exists=no", "fleet-writer": "exists=no"}
        out = hubsetup.agent_users(team, "hub", run=self.reader)
        self.assertEqual(out, [("manager", "fleet-manager", "made"), ("writer", "fleet-writer", "made")])
        made = "\n".join(self.ran)
        for user in ("fleet-manager", "fleet-writer"):
            self.assertIn(f"useradd --create-home --shell /bin/bash --user-group {user}", made)
            self.assertIn(f"passwd -l {user}", made)
            self.assertIn(f"chmod 700 /home/{user}", made)
            self.assertIn(f"chown {user}:{user} /home/{user}", made)
            self.assertIn(f"loginctl enable-linger {user}", made)
            self.assertIn(f"for g in sudo admin wheel; do gpasswd -d {user} $g", made)
            # the group the service user may become, which is how the agent is installed and read under its own user
            self.assertIn(f"usermod -aG {hubsetup.AGENT_GROUP} {user}", made)
        self.assertIn(f"groupadd -f {hubsetup.AGENT_GROUP}", made)
        self.assertNotIn("fleet-vps", made, "an agent of another machine got a user here")

    def test_a_second_run_changes_nothing(self):
        self.state = {"fleet-manager": self.good("fleet-manager")}
        out = hubsetup.agent_users(self.team(manager="hub"), "hub", run=self.reader)
        self.assertEqual(out, [("manager", "fleet-manager", "there")])
        self.assertEqual(self.ran, [hubsetup.user_reading("fleet-manager")])          # the reading alone

    def test_a_user_that_is_not_as_fleet_needs_it_is_made_right(self):
        """A home that is readable by other users, a password that is not locked, sudo, or sub-ids that hold another
        user's ID, or whose check could not say (R06: also for a user that is there already): each one is put right."""
        for broken in ({"mode": "755"}, {"locked": "P"}, {"sudo": "yes"}, {"owner": "root"}, {"subids": "no"},
                       {"subids": "unknown"}):
            self.ran, self.state = [], {"fleet-manager": self.good("fleet-manager", **broken)}
            out = hubsetup.agent_users(self.team(manager="hub"), "hub", run=self.reader)
            self.assertEqual(self.made(out), [("manager", "fleet-manager")], broken)
            self.assertIn("chmod 700 /home/fleet-manager", "\n".join(self.ran), broken)

    def test_a_user_that_stays_wrong_stops_the_install(self):
        """R06: also sub-ids whose check after the repair gives no positive yes (`unknown`: a file that it could not
        read), so an agent never runs with sub-uids that may hold a host daemon's UID."""
        for broken, words in (({"mode": "755"}, "mode is '755'"), ({"subids": "unknown"}, "subids is 'unknown'"),
                              ({"subids": "no"}, "subids is 'no'")):
            self.state = {"fleet-manager": "exists=no"}
            bad = lambda script, b=broken: (0, "", "") if "useradd --create-home" in script else \
                (0, self.good("fleet-manager", **b), "")
            with self.assertRaises(hubsetup.Stop) as stopped:
                hubsetup.agent_users(self.team(manager="hub"), "hub", run=bad)
            self.assertIn(words, str(stopped.exception))

    def test_a_machine_with_no_agent_yet_makes_no_user(self):
        out = hubsetup.agent_users(self.team(manager="hub"), "box", run=self.reader)
        self.assertEqual((out, self.ran), ([], []))

    def test_check_mode_says_what_it_would_make_and_runs_nothing_that_changes(self):
        self.state = {"fleet-manager": "exists=no"}
        out = hubsetup.agent_users(self.team(manager="hub"), "hub", check=True, run=self.reader)
        self.assertEqual(out, [("manager", "fleet-manager", "would make")])
        self.assertEqual([s for s in self.ran if "useradd --create-home" in s], [])

    def test_the_user_name_comes_from_one_place_and_both_installers_use_it(self):
        """The convention is in hubsetup.AGENT_USER and nowhere else: both installers call the one command, so no
        second copy of the name can drift from it."""
        self.assertEqual((hubsetup.AGENT_USER, hubsetup.agent_user("manager")), ("fleet-%s", "fleet-manager"))
        for script in (SCRIPT, KIT / "join.sh"):
            text = script.read_text()
            self.assertIn("hubsetup.py\" agent-users", text, script.name)
            self.assertNotRegex(text, r"useradd --create-home[^\n]*fleet-",
                                f"{script.name} makes an agent's user itself instead of through the one command")

    def test_the_agents_session_runs_as_that_user(self):
        """From 17 October 2026 the service moves with the user: each agent's session runs as `fleet-<agent>`, so
        its runtime credential and its vault token are in a home no other agent can open. (PRODUCT.md P2 and 4.1
        carried the decision; the file left the repository on 7 December 2026, so its half of this test went too.)"""
        self.assertIn("each agent of this machine, under its own OS user", SCRIPT.read_text())
        self.assertNotIn("leave every service as it is", SCRIPT.read_text())
        self.assertIn("mode 700", hubsetup.agent_users.__doc__ or "")

    def test_an_agent_name_that_would_not_fit_is_refused(self):
        for name, why in (("", "no agent name"), ("Manager", "no agent name"), ("a", "no agent name"),
                          ("x" * 27, "longer than the 32 characters")):
            with self.assertRaises(hubsetup.Stop) as stopped:
                hubsetup.agent_user(name)
            self.assertIn(why, str(stopped.exception), name)
        self.assertEqual(hubsetup.agent_user("x" * 26), "fleet-" + "x" * 26)

    def test_the_command_reads_the_team_json_it_is_given(self):
        tmp = Path(tempfile.mkdtemp(prefix="fleet-agent-users-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        team = tmp / "team.json"
        first = hubsetup.template(HUB_IP, owner="100.90.3.4", placed=False)
        team.write_text(json.dumps(first))
        done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "agent-users", "--team", str(team),
                               "--check"], capture_output=True, text=True, timeout=120,
                              stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("gives the machine hub no agent yet", done.stdout)       # a new fleet's manager has no server
        del first["agents"]["manager"]["placed"]                              # a hub from before keeps it here
        team.write_text(json.dumps(first))
        done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "agent-users", "--team", str(team),
                               "--check"], capture_output=True, text=True, timeout=120,
                              stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("would make the user fleet-manager for the agent manager", done.stdout)
        team.write_text("not a team.json")
        done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "agent-users", "--team", str(team),
                               "--check"], capture_output=True, text=True, timeout=120,
                              stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, 1)
        self.assertIn("is not a team.json the hub can run", done.stderr)

    def test_with_no_machine_it_lists_the_agents_of_the_hubs_machine_whatever_it_is_called(self):
        """hub.sh lists the hub's own agents with no --machine: the hub's machine takes its name in Tailscale. A new
        fleet's manager has no server, so a new hub lists none (and hub.sh says so); a hub from before lists its
        own manager."""
        tmp = Path(tempfile.mkdtemp(prefix="fleet-agent-list-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        team = tmp / "team.json"
        renamed = hub.renamed_machine_team(hubsetup.template(HUB_IP, owner="100.90.3.4", placed=False), "hub",
                                           "worker-2")
        for placed, listed in ((False, []), (None, ["manager"])):
            if placed is None:
                del renamed["agents"]["manager"]["placed"]
            hub.validate_team(renamed)          # the rename keeps an unplaced manager on the hub's machine
            team.write_text(json.dumps(renamed))
            done = subprocess.run([sys.executable, str(KIT / "hubsetup.py"), "agent-list", "--team", str(team)],
                                  capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
            self.assertEqual((done.returncode, done.stdout.split()[:1]), (0, listed), done.stderr)

    def test_the_installers_make_the_users_from_the_team_json_of_the_fleet(self):
        """Both installers call the one command, with the machine whose agents they are."""
        self.assertIn("hubsetup.py\" agent-users --team \"$kit/team.json\" \\\n", SCRIPT.read_text())   # its machine
        join = (KIT / "join.sh").read_text()
        self.assertIn('hubsetup.py" agent-users --team "$1/team.json" --machine "$name"', join)
        self.assertNotIn("useradd", shell_function(KIT / "join.sh", "mac"),
                         "a Mac agent's service is a LaunchAgent of a desktop session, so a Mac keeps one user")

    def test_the_hub_installer_marks_each_agents_checkout_as_the_server_service_reads_it(self):
        """hub.sh clones each agent's checkout of the hub's own server itself. The server service of a hub whose own
        server takes agents (one server for all) prepares another AI provider for an agent, renames it or moves it
        back only in a checkout whose .git/fleet-server names it (server.py ours), as its own install marks one. The
        manager of each such fleet had none, so each of those jobs stopped: "was not made by Founderizer". The step
        marks a new checkout and one of an earlier run, as the agent's own user, and leaves a mark that is there. The
        agents' list is root's run of the installer's own copy, with the hub's team.json as data."""
        import server
        tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-agents-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        (tmp / "run").mkdir()
        body = (shell_function(SCRIPT, "agents").replace("/run/user/$uid", f"{tmp}/run")
                .replace('folder="/home/$user/fleet-$agent"', f'folder="{tmp}/$user/fleet-$agent"') + "agents\n")
        stubs = (f'RAN="{tmp / "ran"}"\nTMPDIR="{tmp}"\ntree=/root/fleet-kit\naddress=100.80.1.2\n'
                 "repo_name=founderizer\nid() { echo 1000; }\nsleep() { :; }\n"
                 # root's run of the list, which prints this machine's agents
                 "python3() { printf 'ROOT: python3 %s\\n' \"$*\" >> \"$RAN\"; printf '%s\\n' \"$AGENTS\"; }\n"
                 # each command as the agent's user: the mark runs for real, the runtime and the service are named
                 "as_agent() { printf 'AS %s: %s\\n' \"$1\" \"$2\" >> \"$RAN\"; shift\n"
                 "    case \"$1\" in python3|systemctl) ;; *) \"$@\" ;; esac; }\n"
                 'fleet_clone() { mkdir -p "$2/.git"; }\ntake() { :; }\n')
        marks = [tmp / f"fleet-{name}" / f"fleet-{name}" / ".git" / "fleet-server" for name in ("scout", "nova")]
        marks[1].parent.mkdir(parents=True)                         # a checkout of an earlier run, with no mark
        code, out = run_shell(body, extra=stubs + "AGENTS='scout claude fleet-scout\nnova codex fleet-nova'\n")
        self.assertEqual(code, 0, out)
        for name, mark in zip(("scout", "nova"), marks):
            self.assertEqual(mark.read_text(), f"{name}\n")
            self.assertTrue(server.Service.ours(None, str(mark.parent.parent), name), name)   # the service's read
            self.assertIn(f"AS fleet-{name}: sh", (tmp / "ran").read_text())
        self.assertIn("ROOT: python3 /root/fleet-kit/hubsetup.py agent-list --team /kit/team.json",
                      (tmp / "ran").read_text())
        marks[1].write_text("somebody\n")                           # a mark that is there stays as it is
        code, out = run_shell(body, extra=stubs + "AGENTS='nova codex fleet-nova'\n")
        self.assertEqual((code, marks[1].read_text()), (0, "somebody\n"), out)


class FleetId(unittest.TestCase):
    """This fleet's own id (PRODUCT.md 4.2): sixteen hex characters in the hub's key store, made by the installer
    once and never again, because a second id would orphan the fleet's subscription. The records are a temporary
    SQLite file with the hub's own schema; no hub runs."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-id-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.db = self.tmp / "pilot.db"

    def store(self, schema=True):
        made = sqlite3.connect(str(self.db))
        if schema:
            made.executescript(hub.SCHEMA)
        made.close()
        return str(self.db)

    def test_the_installer_makes_one_id_and_never_a_second(self):
        path = self.store()
        first = hubsetup.keep_fleet_id(path)
        self.assertRegex(first, r"^[0-9a-f]{16}$")
        self.assertEqual(hubsetup.keep_fleet_id(path), first, "a second run made another id")
        kept = sqlite3.connect(path)
        self.assertEqual(kept.execute("SELECT v FROM kv WHERE k='fleet_id'").fetchall(), [(first,)])
        kept.close()

    def test_it_is_the_id_the_hub_and_the_app_read(self):
        """The same key of the same store the hub's own fleet_id() reads, so the app and we agree on one id."""
        path = self.store()
        made = hubsetup.keep_fleet_id(path)
        hub.DB = sqlite3.connect(path)
        hub.DB.row_factory = sqlite3.Row
        try:
            self.assertEqual((hub.kv_get("fleet_id"), hub.fleet_id()), (made, made))
        finally:
            hub.DB.close()
            hub.DB = None

    def test_the_id_says_nothing_about_its_owner(self):
        """It is made of random bytes (releases.new_fleet_id), so no address, name or account is in it."""
        import releases
        self.assertRegex(releases.new_fleet_id(), r"^[0-9a-f]{16}$")
        path = self.store()
        with patch.object(releases, "new_fleet_id", return_value="0123456789abcdef") as asked:
            self.assertEqual(hubsetup.keep_fleet_id(path), "0123456789abcdef")
        self.assertEqual(asked.call_count, 1)
        team = json.dumps(hubsetup.template(HUB_IP, owner="100.90.3.4"))
        self.assertNotIn("0123456789abcdef", team)

    def test_it_says_what_is_wrong_when_the_hub_keeps_no_records(self):
        with self.assertRaises(hubsetup.Stop) as stopped:
            hubsetup.keep_fleet_id(str(self.db))
        self.assertIn("keeps no records", str(stopped.exception))
        self.assertFalse(self.db.exists(), "it made an empty records file")
        self.store(schema=False)
        with self.assertRaises(hubsetup.Stop) as stopped:
            hubsetup.keep_fleet_id(str(self.db))
        self.assertIn("could not be kept", str(stopped.exception))

    def test_the_installer_claims_no_entitlement(self):
        """A claim key works once, so the claim has exactly one caller and that is the app (PRODUCT.md 4.5). An
        installer that claimed too would leave the customer with a key that has to be re-issued."""
        for script in (SCRIPT, KIT / "join.sh", KIT / "hubsetup.py"):
            text = script.read_text()
            # Not "/releases" itself: a Mac's join reads /releases/app, the Mac build's manifest that every Mac's
            # vault updater reads with the fleet's id alone, for its signed vault (join.sh mac_vault). That is no
            # claim; the claim is POST /api/entitlement/claim, and the hub's own check is /releases/latest.
            for word in ("claim_key", "claim-key", "/releases/latest", "entitlement/"):
                self.assertNotIn(word, text, f"{script.name} would claim a subscription")
            for line in text.splitlines():           # a command, not a line that only says something
                if any(word in line for word in ("curl ", "hubsetup.py", "fleet.py ", "urlopen")) \
                        and not line.lstrip().startswith(("#", "plan ", "say ", '"""')):
                    self.assertNotIn("entitlement", line, f"{script.name} runs a claim: {line.strip()}")
        self.assertIn("claim no entitlement with it", SCRIPT.read_text())
        self.assertIn("claims no entitlement", hubsetup.keep_fleet_id.__doc__)
        self.assertIn("one caller", hubsetup.keep_fleet_id.__doc__)

    def test_a_joining_machine_makes_no_fleet_id(self):
        """A fleet is one hub and its machines, so the id belongs to the hub and to no machine that joins it."""
        self.assertNotIn("fleet-id", (KIT / "join.sh").read_text())

    def test_the_step_comes_after_the_hub_answers(self):
        """The hub writes its records when it starts, so the id is kept after the end checks proved it answers."""
        main = shell_function(SCRIPT, "main")
        steps = [line.strip() for line in main.splitlines() if re.fullmatch(r" {4}[a-z_]+", line)]
        self.assertEqual(steps[steps.index("checks") + 1], "fleet_identity")


class VerifyStep(unittest.TestCase):
    """The last step of both installers is `python3 fleet.py verify` (PRODUCT.md 4.1), and its lines are printed, so
    an install that half worked says which check failed instead of looking finished."""

    def test_the_hub_installer_ends_with_verify_and_prints_its_lines(self):
        code, out = run_shell(shell_function(SCRIPT, "verify_step") + "\nverify_step\n",
                              extra='as_user() { shift 2; printf "  ok    disk: room\\nREADY\\n"; }\n')
        self.assertEqual(code, 0, out)
        self.assertIn("ok    disk: room", out)
        self.assertIn("READY", out)
        self.assertIn("this machine of the fleet is healthy", out)

    def test_a_failing_check_makes_the_installer_say_so_and_end_with_a_failure(self):
        for script, who in ((SCRIPT, "as_user"), (KIT / "join.sh", "as_worker")):
            body = shell_function(script, "verify_step")
            call = "verify_step\n" if script == SCRIPT else "verify_step /kit as_worker\n"
            code, out = run_shell(body + "\n" + call + '[ "$ready" = yes ] || exit 1\n',
                                  extra='%s() { shift 2; printf "  fail  services: The hub is not running.  '
                                        '(fix: Start it again on this server.)  (run: systemctl --user restart '
                                        'fleet-hub)\\nNOT READY: services\\n"; return 1; }\n' % who)
            self.assertEqual(code, 1, out)
            self.assertIn("NOT READY: services", out)
            self.assertIn("(fix: Start it again on this server.)  (run: systemctl --user restart fleet-hub)", out)
            self.assertIn("NOT ready", out)

    def test_the_apps_word_leaves_verify_to_the_app_and_the_log_still_says_ready(self):
        """FLEET_VERIFY=caller is the word of an app whose own next step is verify: the installer runs none, so the
        self-test runs one time, and its log still holds the READY that the app waits for."""
        code, out = run_shell(shell_function(SCRIPT, "verify_step") + '\nverify_step\n[ "$ready" = yes ] || exit 1\n',
                              extra='caller_verifies=yes\nas_user() { echo "verify ran"; return 1; }\n')
        self.assertEqual(code, 0, out)
        self.assertNotIn("verify ran", out)
        self.assertIn("READY", out)
        self.assertNotIn("NOT", out)
        text = SCRIPT.read_text()
        self.assertIn('if [ "${FLEET_VERIFY:-}" = caller ]; then caller_verifies=yes; fi', text)
        self.assertIn("caller_verifies=no ", text)                  # without the word it ends with verify, as before

    def test_the_installers_check_step_leaves_the_self_test_to_verify(self):
        """`checks` ran selftest.py and verify ran it again, about a minute each: the step now reads only /health."""
        self.assertIn('--kit "$kit" --no-selftest', shell_function(SCRIPT, "checks"))
        with patch.object(hubsetup, "selftest", side_effect=AssertionError("the self-test ran")), \
                patch.object(hubsetup, "health", return_value=(True, "manager")), \
                contextlib.redirect_stdout(io.StringIO()) as said:
            hubsetup.main(["check", "--address", "100.64.0.1", "--no-selftest"])
        self.assertNotIn("selftest.py", said.getvalue())
        with patch.object(hubsetup, "selftest", return_value=(True, "passed 3 of 3")) as ran, \
                patch.object(hubsetup, "health", return_value=(True, "manager")), \
                contextlib.redirect_stdout(io.StringIO()) as said:
            hubsetup.main(["check", "--address", "100.64.0.1"])
        self.assertEqual(ran.call_count, 1)
        self.assertIn("selftest.py: passed 3 of 3", said.getvalue())

    def test_the_check_reads_health_until_a_hub_that_just_started_answers(self):
        """hub.sh's `services` ends when systemd calls the hub's service active, which is before the hub listens, and
        with FLEET_MANAGER_SERVER=later no agent is installed between that step and `check`. On 13 November 2026 the
        one reading of `check` came 8 seconds before a new hub listened, and a first install stopped over a hub that
        was in order. Here a real listener opens at the port only after the first reading: `check` reads again."""
        class Health(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"ok": True, "agents": ["manager"]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        # The port is the hub's from the start, and nothing listens there: a connection is refused, as at a hub that
        # has not come to the end of its start.
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Health, bind_and_activate=False)
        server.server_bind()
        port, pauses, serving = server.server_address[1], [], []
        self.addCleanup(server.server_close)

        def the_hub_starts_to_listen(seconds):        # the pause after the first reading: the hub's start ends in it
            pauses.append(seconds)
            if not serving:
                server.server_activate()
                serving.append(threading.Thread(target=server.serve_forever, daemon=True))
                serving[0].start()
                self.addCleanup(server.shutdown)
        with patch.object(hubsetup.time, "sleep", the_hub_starts_to_listen), \
                contextlib.redirect_stdout(io.StringIO()) as said, contextlib.redirect_stderr(io.StringIO()) as stopped:
            code = hubsetup.main(["check", "--address", "127.0.0.1", "--port", str(port), "--no-selftest"])
        self.assertEqual(code, 0, said.getvalue() + stopped.getvalue())
        self.assertEqual(pauses, [1])
        self.assertEqual(said.getvalue().count("the hub does not answer yet"), 1, said.getvalue())
        self.assertIn(f"/health is read up to {hubsetup.START_TRIES} times, a second apart", said.getvalue())
        self.assertIn("the hub answers /health: manager", said.getvalue())

    def test_the_check_stops_at_its_count_of_readings_and_a_hub_that_answers_is_read_once(self):
        """No time ends the wait for the hub's first answer: a hub that never answers stops `check` after START_TRIES
        readings, a second apart, with the words of the last reading, and one line said that it waits. A hub that
        answers at the first reading gets one reading, no pause and no such line."""
        readings, pauses = [], []

        def silent(hub_ip, port, timeout=10):
            readings.append((hub_ip, port, timeout))
            return False, "<urlopen error [Errno 111] Connection refused>"
        with patch.object(hubsetup, "health", silent), patch.object(hubsetup.time, "sleep", pauses.append), \
                contextlib.redirect_stdout(io.StringIO()) as said, contextlib.redirect_stderr(io.StringIO()) as stopped:
            code = hubsetup.main(["check", "--address", "100.64.0.1", "--no-selftest"])
        self.assertEqual(code, 1)
        self.assertEqual(readings, [("100.64.0.1", 8765, 3)] * hubsetup.START_TRIES)     # 3 seconds a reading
        self.assertEqual(pauses, [1] * (hubsetup.START_TRIES - 1))
        self.assertEqual(said.getvalue().count("the hub does not answer yet"), 1, said.getvalue())
        self.assertIn("the hub does not answer /health: <urlopen error [Errno 111] Connection refused>",
                      said.getvalue())
        self.assertIn("the hub is not serving", stopped.getvalue())
        pauses.clear()
        with patch.object(hubsetup, "health", return_value=(True, "manager")) as read, \
                patch.object(hubsetup.time, "sleep", pauses.append), \
                contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(hubsetup.first_health("100.64.0.1", 8765), (True, "manager"))
        self.assertEqual((read.call_count, pauses, said.getvalue()), (1, [], ""))

    def test_verify_is_the_last_step_of_the_hub_installer(self):
        main = shell_function(SCRIPT, "main")
        steps = [line.strip() for line in main.splitlines() if re.fullmatch(r" {4}[a-z_]+", line)]
        self.assertEqual(steps[-1], "done_text")
        self.assertEqual(steps[-2], "verify_step")
        self.assertEqual(steps[steps.index("first_team") + 1], "agent_helper")
        self.assertEqual(steps[steps.index("agent_helper") + 1], "agent_users")
        self.assertEqual(steps[steps.index("services") + 1], "agents")
        self.assertIn('[ "$ready" = yes ] || exit 1', main)

    def test_the_join_script_ends_both_kinds_of_machine_with_verify(self):
        join = (KIT / "join.sh").read_text()
        for kind in ("linux", "mac"):
            body = shell_function(KIT / "join.sh", kind)
            self.assertIn("verify_step", body, kind)
            lines = [line for line in body.splitlines() if "verify_step" in line or "say \"done." in line]
            self.assertTrue(lines[0].strip().startswith("verify_step"), lines)
        self.assertIn('[ "$ready" = yes ] || exit 1', shell_function(KIT / "join.sh", "main"))
        # A machine's checkout stands on the configuration ref, over git:// or over the hub's own port (`clone`).
        self.assertIn('git clone -q -o origin -b config -- "$3" "$1.partial"', shell_function(KIT / "join.sh", "clone"))
        self.assertIn('clone "$1" "$2" "$REPO"', join)


# A stand-in for ufw, as the firewall script uses it: its state in a JSON file, its rules numbered as ufw numbers them
# (the IPv4 rules first, then the IPv6 ones), and the comment at the end of a rule's line.
FAKE_UFW = r"""#!/usr/bin/env python3
import json, os, sys
path = os.environ["UFW_STATE"]
state = json.load(open(path))
args = [a for a in sys.argv[1:] if a != "--force"]
state.setdefault("log", []).append(" ".join(sys.argv[1:]))

def save():
    json.dump(state, open(path, "w"))

def line(rule):
    six = " (v6)" if rule["v6"] else ""
    text = "%-26s %-11s %s" % (rule["to"] + six, "ALLOW IN", "Anywhere" + six)
    return text + ("   # " + rule["comment"] if rule.get("comment") else "")

if args[0] == "status":
    if not state["active"]:
        print("Status: inactive")
    else:
        print("Status: active")
        if "verbose" in args:
            print("Default: %s (incoming), allow (outgoing), disabled (routed)" % state["incoming"])
        print()
        print("     To                         Action      From")
        print("     --                         ------      ----")
        for n, rule in enumerate(state["rules"], 1):
            print(("[%2d] " % n if "numbered" in args else "") + line(rule))
elif args[0] == "default":
    state[args[2]] = args[1]
elif args[0] == "allow":
    comment = args[args.index("comment") + 1] if "comment" in args else ""
    to = "Anywhere on tailscale0" if args[1:4] == ["in", "on", "tailscale0"] else args[1]
    for six in (False, True):
        rule = {"to": to, "v6": six, "comment": comment}
        if rule not in state["rules"]:
            at = len(state["rules"]) if six else len([r for r in state["rules"] if not r["v6"]])
            state["rules"].insert(at, rule)
elif args[0] == "delete":
    del state["rules"][int(args[1]) - 1]
elif args[0] == "enable":
    state["active"] = True
save()
"""


# `ss -H -ltnup` as root on a VPS that serves a website with its firewall off: nginx on 80 and 443, an app on 8080 on
# both stacks and Tailscale's own port, beside what must not open: sshd (on its own and as the socket that systemd
# holds for it), loopback, the resolver, a DHCP client, the hub on its Tailscale address, an IPv6 link-local and a
# Tailscale address, and loopback seen through IPv6.
SS_ON_A_USED_VPS = """\
udp   UNCONN 0      0           127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=568,fd=13))
udp   UNCONN 0      0      116.203.1.2%eth0:68         0.0.0.0:*    users:(("systemd-network",pid=541,fd=22))
udp   UNCONN 0      0     [fe80::9400:ff:fe12:3456]%eth0:546      [::]:*    users:(("systemd-network",pid=541,fd=24))
udp   UNCONN 0      0               0.0.0.0:41641      0.0.0.0:*    users:(("tailscaled",pid=1203,fd=12))
tcp   LISTEN 0      4096          127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=568,fd=14))
tcp   LISTEN 0      4096              0.0.0.0:22         0.0.0.0:*    users:(("systemd",pid=1,fd=103))
tcp   LISTEN 0      511               0.0.0.0:80         0.0.0.0:*    users:(("nginx",pid=1400,fd=6),("nginx",pid=1401,fd=6))
tcp   LISTEN 0      128             127.0.0.1:5432       0.0.0.0:*    users:(("postgres",pid=900,fd=7))
tcp   LISTEN 0      4096           100.90.1.2:8765       0.0.0.0:*    users:(("python3",pid=2000,fd=5))
tcp   LISTEN 0      4096                 [::]:22            [::]:*    users:(("sshd",pid=1000,fd=4))
tcp   LISTEN 0      511                  [::]:443           [::]:*    users:(("nginx",pid=1400,fd=8))
tcp   LISTEN 0      4096                    *:8080             *:*    users:(("app",pid=3000,fd=9))
tcp   LISTEN 0      4096   [fd7a:115c:a1e0::1]:8765          [::]:*    users:(("python3",pid=2000,fd=6))
tcp   LISTEN 0      128    [::ffff:127.0.0.1]:6379          [::]:*    users:(("redis-server",pid=950,fd=6))
"""


# `ufw status verbose` as ufw 0.36.2's own printer gives it, for a firewall that its owner set up before the install:
# application profiles, a limit, a list and a range of ports, a rule for one source address, a rule that closes, a log
# mark, a comment, and the IPv6 rules after the IPv4 ones.
UFW_OF_AN_OWNER = """\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
Anywhere on tailscale0     ALLOW IN    Anywhere                   # fleet tailscale
22/tcp (OpenSSH)           ALLOW IN    Anywhere                  
2222/tcp                   LIMIT IN    Anywhere                  
80,443/tcp (Nginx Full)    ALLOW IN    Anywhere                  
53/udp                     ALLOW IN    Anywhere                  
60000:61000/udp            ALLOW IN    Anywhere                  
5432/tcp                   ALLOW IN    203.0.113.4               
3306                       DENY IN     Anywhere                  
8443/tcp                   ALLOW IN    Anywhere                   (log) # our app # 2
9000                       ALLOW IN    Anywhere                  
Anywhere (v6) on tailscale0 ALLOW IN    Anywhere (v6)              # fleet tailscale
22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)             
80,443/tcp (Nginx Full (v6)) ALLOW IN    Anywhere (v6)             
53/udp (v6)                ALLOW IN    Anywhere (v6)             
3306 (v6)                  DENY IN     Anywhere (v6)             

123                        ALLOW OUT   Anywhere                  

22 on eth1                 ALLOW FWD   Anywhere on eth0          
"""


def shell_of_sshd(script, said):
    """`script`, a read of sshd's settings with its whole shell, on a machine whose `sshd -T` prints `said`."""
    done = subprocess.run(["sh", "-c", f"sshd() {{ printf %s {shlex.quote(said)}; }}\n{script}"], capture_output=True,
                          text=True, timeout=60)
    return done.returncode, done.stdout.strip(), done.stderr.strip()


class Firewall(unittest.TestCase):
    """hubsetup.py firewall: incoming traffic over the private network only, SSH included. Both installers call it as
    their firewall step, and a machine that an earlier installer set up takes it once, as root, in its own checkout.
    The script itself runs here against a stand-in ufw, so the rules it leaves are read and not guessed."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-firewall-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        (self.tmp / "bin").mkdir()
        ufw = self.tmp / "bin" / "ufw"
        ufw.write_text(FAKE_UFW)
        ufw.chmod(0o755)
        self.state = self.tmp / "ufw.json"
        self.ran = []
        self.listening, self.ssh_ports = "", ""
        # sshd's own folder in a /run of the test's own, there as on a machine whose SSH service runs
        self.sshd_run = self.tmp / "run/sshd"
        self.sshd_run.mkdir(parents=True)
        patched = patch.object(hubsetup, "SSHD_RUN", str(self.sshd_run))
        patched.start()
        self.addCleanup(patched.stop)

    def machine(self, active, rules, incoming="allow"):
        self.state.write_text(json.dumps({"active": active, "incoming": incoming, "outgoing": "allow",
                                          "rules": rules}))

    def rule(self, to, comment="", six=False):
        return {"to": to, "v6": six, "comment": comment}

    def run_on_machine(self, address="100.90.1.2", backend="Running", status_json=None):
        """The machine's shell. Its Tailscale gives `address` and is in the state `backend`, as Tailscale 1.104.6 does
        it (cmd/tailscale/cli/status.go): plain `status` ends with 1 in each state but Running and Starting, and
        `status --json` ends with 0 in each state and names it in BackendState, or prints `status_json`."""
        def run(script, timeout=120):
            self.ran.append(script)
            if script.startswith("tailscale ip -4"):
                return 0, address, ""
            if script.startswith("tailscale status --json"):
                if status_json is not None:
                    return 0, status_json, ""
                return 0, json.dumps({"Version": "1.104.6", "BackendState": backend}, indent=2), ""
            if script.startswith("tailscale status"):
                return (0, "", "") if backend in ("Running", "Starting") else (1, "", "")
            if script.startswith("ss -H"):
                return 0, self.listening, ""
            if script.startswith("sshd -T"):
                # Without its folder sshd stops before it prints a setting, and its words go to /dev/null. This
                # server's sshd_config has a Match block, so a read that names no connection prints none either.
                read = self.sshd_run.is_dir() and script.startswith(hubsetup.SSHD_READ + " ")
                return 0, self.ssh_ports if read else "", ""
            env = dict(os.environ, PATH=f"{self.tmp / 'bin'}:{os.environ['PATH']}", UFW_STATE=str(self.state))
            done = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60, env=env)
            return done.returncode, done.stdout.strip(), done.stderr.strip()
        return run

    def left(self):
        return json.loads(self.state.read_text())

    def test_a_new_machine_lets_in_the_private_network_and_no_public_ssh(self):
        self.machine(False, [])
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(hubsetup.firewall(run=self.run_on_machine()), "set")
        state = self.left()
        self.assertTrue(state["active"])
        self.assertEqual(state["incoming"], "deny")
        self.assertEqual(state["rules"], [self.rule("Anywhere on tailscale0", "fleet tailscale"),
                                          self.rule("Anywhere on tailscale0", "fleet tailscale", six=True)])
        self.assertFalse(any("/tcp" in line for line in state["log"]), state["log"])
        self.assertIn("SSH included, at 100.90.1.2", said.getvalue())

    def test_the_public_ssh_rule_of_an_earlier_installer_goes_and_every_other_rule_stays(self):
        """The rules as his machines held them on 2 November 2026, with a rule of the owner's own that names port 22
        too: only the two lines with the installers' comment go, IPv4 and IPv6."""
        mine = [self.rule("41641/udp"), self.rule("22/tcp", "fleet ssh"),
                self.rule("Anywhere on tailscale0", "fleet tailscale"), self.rule("22/tcp")]
        self.machine(True, mine + [dict(r, v6=True) for r in mine], incoming="deny")
        with contextlib.redirect_stdout(io.StringIO()) as said:
            hubsetup.firewall(run=self.run_on_machine())
        rules = self.left()["rules"]
        self.assertNotIn("fleet ssh", [r["comment"] for r in rules])
        self.assertEqual([r for r in rules if not r["v6"]], [self.rule("41641/udp"),
                                                            self.rule("Anywhere on tailscale0", "fleet tailscale"),
                                                            self.rule("22/tcp")])
        self.assertEqual(len(rules), 6)
        self.assertNotIn("default deny incoming", " ".join(self.left()["log"]), "an active firewall keeps its defaults")
        self.assertIn("removed (2 lines)", said.getvalue())

    def test_a_second_run_changes_nothing(self):
        self.machine(False, [])
        with contextlib.redirect_stdout(io.StringIO()):
            hubsetup.firewall(run=self.run_on_machine())
            first = self.left()["rules"]
            hubsetup.firewall(run=self.run_on_machine())
        self.assertEqual(self.left()["rules"], first)

    def test_the_ports_that_answer_from_the_internet_are_read_and_ssh_is_not(self):
        self.assertEqual(hubsetup.public_listeners(SS_ON_A_USED_VPS), ["80/tcp", "443/tcp", "8080/tcp", "41641/udp"])
        moved = SS_ON_A_USED_VPS + 'tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("systemd",pid=1,fd=110))\n'
        self.assertIn("2222/tcp", hubsetup.public_listeners(moved))
        self.assertNotIn("2222/tcp", hubsetup.public_listeners(moved, ssh_ports={"22", "2222"}),
                         "SSH on a port of its own, which `sshd -T` names, moves to the private network too")
        self.assertEqual(hubsetup.public_listeners(""), [])

    def test_a_firewall_that_was_off_keeps_the_website_and_moves_only_ssh(self):
        """A VPS that a customer already uses, with its firewall off: what answered from the internet before the
        install still answers after it, and SSH answers over the private network only (the owner, 4 November 2026,
        of adding a VPS: "it needs to work")."""
        self.machine(False, [])
        self.listening = SS_ON_A_USED_VPS
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(hubsetup.firewall(run=self.run_on_machine()), "set")
        state = self.left()
        self.assertTrue(state["active"])
        self.assertEqual(state["incoming"], "deny")
        self.assertCountEqual([r for r in state["rules"] if not r["v6"]],
                              [self.rule("80/tcp", "fleet kept"), self.rule("443/tcp", "fleet kept"),
                               self.rule("8080/tcp", "fleet kept"), self.rule("41641/udp", "fleet kept"),
                               self.rule("Anywhere on tailscale0", "fleet tailscale")])
        self.assertNotIn("22/tcp", [r["to"] for r in state["rules"]])
        self.assertIn("these ports stay open as they were: 80/tcp, 443/tcp, 8080/tcp, 41641/udp", said.getvalue())

    def test_ssh_on_a_port_of_its_own_moves_also_while_its_service_is_stopped(self):
        """Ubuntu 24.04 and 26.04 start OpenSSH from ssh.socket, so systemd holds SSH's port, and only `sshd -T` says
        that the port is SSH's. `sshd -T` names no port while sshd's own folder is missing (hubsetup.SSHD_RUN), and the
        folder is gone while the service is stopped: an update of openssh-server in the join's security updates
        leaves it so. Until 14 November 2026 the firewall step then read SSH's own port as a service that the internet
        reaches, and kept it open (measured on Ubuntu 24.04 with SSH on port 2222)."""
        self.machine(False, [])
        self.listening = SS_ON_A_USED_VPS + 'tcp LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:* users:(("systemd",pid=1,fd=110))\n'
        self.ssh_ports = "2222"
        self.sshd_run.rmdir()
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(hubsetup.firewall(run=self.run_on_machine()), "set")
        self.assertCountEqual([r["to"] for r in self.left()["rules"] if not r["v6"]],
                              ["80/tcp", "443/tcp", "8080/tcp", "41641/udp", "Anywhere on tailscale0"])
        self.assertNotIn("2222", said.getvalue())
        self.assertEqual(self.sshd_run.stat().st_mode & 0o777, 0o755, "the folder as SSH's service makes it")

    def test_an_active_firewall_keeps_its_own_rules_and_gets_no_kept_port(self):
        self.machine(True, [self.rule("22/tcp")], incoming="deny")
        self.listening = SS_ON_A_USED_VPS
        with contextlib.redirect_stdout(io.StringIO()) as said:
            hubsetup.firewall(run=self.run_on_machine())
        rules = self.left()["rules"]
        self.assertNotIn("fleet kept", [r["comment"] for r in rules])
        self.assertEqual([r for r in rules if not r["v6"]], [self.rule("22/tcp"),
                                                            self.rule("Anywhere on tailscale0", "fleet tailscale")])
        self.assertNotIn("stay open", said.getvalue())

    # The step's last line. Until 30 December 2026 it said "incoming traffic over the private network only, SSH
    # included" on every machine, also where the firewall's own rules, which stay, let SSH in from the internet.
    PRIVATE_ONLY = ("Founderizer: the firewall is on: incoming traffic over the private network only, SSH included, "
                    "at 100.90.1.2")
    CANNOT_TELL = ("Founderizer: the firewall is on. Your own rules stay, but this step cannot tell whether they let "
                   "in SSH or another port from the internet. `ufw status verbose` lists them. On the private network "
                   "this machine is at 100.90.1.2")

    SSH_AS_IT_COMES = "port 22\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\n"
    # `ListenAddress 0.0.0.0:2222` with no Port line, as sshd of OpenSSH 9.6 prints it: it answers on 2222 alone
    SSH_IN_LISTENADDRESS = "port 22\naddressfamily any\nlistenaddress 0.0.0.0:2222\n"

    def last_line(self, read=None, sshd=SSH_AS_IT_COMES):
        """The last line of the step. `read` answers in place of the stand-in's `ufw status verbose`, and `sshd` is what
        `sshd -T` prints: the step's own shell reads it."""
        machine = self.run_on_machine()

        def run(script, timeout=120):
            if read and script == hubsetup.UFW_READ:
                return read()
            return shell_of_sshd(script, sshd) if script.startswith("sshd -T") else machine(script, timeout)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(hubsetup.firewall(run=run), "set")
        return said.getvalue().splitlines()[-1]

    def openings(self, *rules, incoming="deny", ssh_ports=("22",)):
        """ufw_openings of an active firewall with `rules`, each (to, action, from) as ufw prints them."""
        text = f"Status: active\nDefault: {incoming} (incoming), allow (outgoing), disabled (routed)\n\n" + "".join(
            "%-26s %-12s%-26s\n" % rule for rule in rules)
        return hubsetup.ufw_openings(lambda script: (0, text, ""), ssh_ports)

    def test_the_last_line_names_what_an_active_firewalls_own_rules_let_in(self):
        self.machine(True, [self.rule("22/tcp"), self.rule("443/tcp"), self.rule("443/tcp", six=True)], incoming="deny")
        self.assertEqual(self.last_line(), "Founderizer: the firewall is on. Your own rules stay, and they let in from "
                                           "the internet: SSH, 443. On the private network this machine is at "
                                           "100.90.1.2")

    def test_the_last_line_names_a_port_with_ssh_closed_and_ssh_on_a_port_of_its_own(self):
        self.machine(True, [self.rule("443/tcp")], incoming="deny")
        self.assertIn("Your own rules stay, and they let in from the internet: 443. On", self.last_line())
        self.machine(True, [self.rule("2222/tcp")], incoming="deny")
        for sshd in ("port 2222\nlistenaddress 0.0.0.0:2222\n", self.SSH_IN_LISTENADDRESS):
            self.assertIn("Your own rules stay, and they let in from the internet: SSH. On", self.last_line(sshd=sshd))
        self.machine(True, [self.rule("22/tcp")], incoming="deny")
        self.assertIn("Your own rules stay, and they let in from the internet: 22. On",
                      self.last_line(sshd=self.SSH_IN_LISTENADDRESS), "sshd answers on 2222 alone")

    def test_ssh_that_only_a_listenaddress_line_names_stays_open_and_is_named(self):
        """systemd holds the port, so only sshd's `listenaddress` line says that it is SSH's. The step keeps it open like
        a website's, and the words say that SSH is open. The socket can stand on another address than sshd's file says
        (the file was edited, the socket not restarted): then a closed port would leave no way in."""
        for address in ("0.0.0.0", "203.0.113.9"):
            with self.subTest(address):
                self.machine(False, [])
                self.listening = f'tcp LISTEN 0 4096 {address}:2222 0.0.0.0:* users:(("systemd",pid=1,fd=110))\n'
                self.assertEqual(self.last_line(sshd=self.SSH_IN_LISTENADDRESS),
                                 "Founderizer: the firewall is on. Your own rules stay, and they let in from the "
                                 "internet: SSH. On the private network this machine is at 100.90.1.2; these ports stay "
                                 "open as they were: 2222/tcp")
                self.assertEqual([r["to"] for r in self.left()["rules"] if not r["v6"]],
                                 ["2222/tcp", "Anywhere on tailscale0"])

    def test_a_website_on_a_port_that_ssh_has_on_another_address_stays_up(self):
        """SSH on every address at 22 and on 203.0.113.10 at 443, a website on 203.0.113.9 at 443: the port is SSH's on
        its own address only. The same for a VPN on 443/udp beside `ListenAddress 0.0.0.0:443`."""
        sshd = 'tcp LISTEN 0 128 %s 0.0.0.0:* users:(("sshd",pid=801,fd=3))\n'
        for said, listening, kept in (
                ("port 22\nlistenaddress 0.0.0.0:22\nlistenaddress 203.0.113.10:443\n",
                 sshd % "0.0.0.0:22" + sshd % "203.0.113.10:443"
                 + 'tcp LISTEN 0 511 203.0.113.9:443 0.0.0.0:* users:(("nginx",pid=812,fd=6))\n', "443/tcp"),
                ("port 22\nlistenaddress 0.0.0.0:443\n",
                 sshd % "0.0.0.0:443" + 'udp UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:(("openvpn",pid=77,fd=5))\n', "443/udp")):
            with self.subTest(kept):
                self.machine(False, [])
                self.listening = listening
                line = self.last_line(sshd=said)
                self.assertTrue(line.endswith(f"; these ports stay open as they were: {kept}"), line)
                self.assertIn(kept, [r["to"] for r in self.left()["rules"]])

    def test_ssh_that_answers_on_a_public_address_alone_keeps_its_only_way_in(self):
        """`ListenAddress 203.0.113.9:2222`, held by systemd alone, and nothing on the private network: a step that took
        the port from the internet would let nobody in. It stays open as before, and the words say that SSH is."""
        self.machine(False, [])
        self.listening = 'tcp LISTEN 0 4096 203.0.113.9:2222 0.0.0.0:* users:(("systemd",pid=1,fd=110))\n'
        for sshd in ("port 22\nlistenaddress 203.0.113.9:2222\n", "port 22\nlistenaddress [::]:2222\n"):
            with self.subTest(sshd):
                line = self.last_line(sshd=sshd)
                self.assertIn("they let in from the internet: SSH. On", line)
                self.assertTrue(line.endswith("; these ports stay open as they were: 2222/tcp"), line)

    def test_an_sshd_that_names_no_port_gives_no_definite_word_about_ssh(self):
        """Bug: the step took port 22 for SSH's where sshd gave no answer, so 2222 had no word of SSH beside it."""
        self.machine(True, [self.rule("2222/tcp")], incoming="deny")
        self.assertIn("they let in from the internet: 2222, and maybe SSH or more. `ufw status verbose` lists them. On",
                      self.last_line(sshd=""))
        self.machine(True, [self.rule("53/udp")], incoming="deny")
        self.assertIn("they let in from the internet: 53/udp. On", self.last_line(sshd=""), "SSH uses TCP")
        self.machine(True, [], incoming="deny")
        self.assertEqual(self.last_line(sshd=""), self.PRIVATE_ONLY, "nothing comes in, whatever SSH's port is")

    def test_the_last_line_says_that_the_rules_let_some_internet_addresses_in(self):
        """`ufw allow from 203.0.113.4 to any port 22`: "private network only" is untrue there."""
        def rules(source):
            return lambda: (0, "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\n"
                            "%-26s %-12s%s\n" % ("22/tcp", "ALLOW IN", source), "")
        self.machine(True, [], incoming="deny")
        self.assertEqual(self.last_line(rules("203.0.113.4")),
                         "Founderizer: the firewall is on. Your own rules stay, and they let some internet addresses in. "
                         "`ufw status verbose` lists them. On the private network this machine is at 100.90.1.2")
        for source in ("10.0.0.0/8", "192.168.1.7", "100.64.0.7", "fd7a:115c:a1e0::7"):
            with self.subTest(source):
                self.assertEqual(self.last_line(rules(source)), self.PRIVATE_ONLY)

    def test_the_last_line_names_a_rule_that_a_firewall_that_was_off_had_stored(self):
        """`ufw allow OpenSSH` with the firewall never turned on: ufw stores the rule, and it counts once this step turns
        the firewall on."""
        self.machine(False, [self.rule("22/tcp"), self.rule("22/tcp", six=True)])
        self.listening = SS_ON_A_USED_VPS
        self.assertEqual(self.last_line(), "Founderizer: the firewall is on. Your own rules stay, and they let in from "
                                           "the internet: SSH. On the private network this machine is at 100.90.1.2; "
                                           "these ports stay open as they were: 80/tcp, 443/tcp, 8080/tcp, 41641/udp")

    def test_the_last_line_still_names_the_removed_rule_of_an_earlier_installer(self):
        self.machine(True, [self.rule("22/tcp", "fleet ssh"), self.rule("443/tcp")], incoming="deny")
        self.assertTrue(self.last_line().endswith("let in from the internet: 443. On the private network this machine "
                                                  "is at 100.90.1.2; the public SSH rule of an earlier Founderizer is "
                                                  "removed (1 lines)"))

    def test_the_last_line_stays_where_an_active_firewall_lets_in_nothing_from_the_internet(self):
        self.machine(True, [], incoming="deny")
        self.assertEqual(self.last_line(), self.PRIVATE_ONLY)
        self.machine(True, [self.rule("22/tcp", "fleet ssh")], incoming="deny")
        self.assertEqual(self.last_line(), self.PRIVATE_ONLY + "; the public SSH rule of an earlier Founderizer is "
                                                               "removed (1 lines)")

    def test_a_second_run_says_the_kept_ports_as_the_first_did(self):
        """The first run turned the firewall on with one rule for each port that answered. The second finds it on: those
        rules are this step's own, and the ports are open as before."""
        self.machine(False, [])
        self.listening = SS_ON_A_USED_VPS
        first = self.last_line()
        self.assertEqual(first, self.PRIVATE_ONLY + "; these ports stay open as they were: 80/tcp, 443/tcp, 8080/tcp, "
                                                    "41641/udp")
        self.assertEqual(self.last_line(), first)

    def test_a_default_that_allows_lets_every_port_in(self):
        self.machine(True, [], incoming="allow")
        self.assertIn("they let in from the internet: SSH, every port that no rule closes. On", self.last_line())

    def test_rules_that_cannot_be_read_never_give_private_network_only(self):
        """No answer, an answer of another kind, one that ends with an error after its first lines, and a read that runs
        out of its time. The step ends as before: the firewall is set already."""
        def slow():
            raise subprocess.TimeoutExpired("ufw", 120)
        self.machine(True, [self.rule("22/tcp")], incoming="deny")
        for read in (lambda: (1, "", "ERROR: problem running"), lambda: (0, "Status: active", ""),
                     lambda: (0, "Default: deny (incoming), allow (outgoing)", ""),
                     lambda: (1, "Status: active\nDefault: deny (incoming), allow (outgoing)\n", "ERROR"), slow):
            self.assertEqual(self.last_line(read), self.CANNOT_TELL)
        self.machine(False, [])
        self.listening = SS_ON_A_USED_VPS
        self.assertEqual(self.last_line(slow), self.CANNOT_TELL + "; these ports stay open as they were: 80/tcp, "
                                                                  "443/tcp, 8080/tcp, 41641/udp",
                         "the ports that this step itself kept are known without the read")

    def test_the_rules_of_an_owner_as_ufw_prints_them(self):
        read = (lambda script: (0, UFW_OF_AN_OWNER, ""))
        self.assertEqual(hubsetup.ufw_openings(read),
                         (True, ["2222", "80", "443", "53/udp", "60000 to 61000/udp", "8443", "9000"], [], False, True))
        self.assertEqual(hubsetup.ufw_openings(read, ("2222",)).ports[0], "22", "sshd answers on 2222 alone")

    def test_each_form_of_a_rule_that_lets_ssh_in_is_seen(self):
        world, six = "Anywhere", "Anywhere (v6)"
        for to, does, source in (("22/tcp (OpenSSH)", "ALLOW IN", world), ("22/tcp", "ALLOW IN", world),
                                 ("22", "ALLOW IN", world), ("22/tcp", "LIMIT IN", world),
                                 ("22/tcp (v6)", "ALLOW IN", six), ("22/tcp (OpenSSH (v6))", "ALLOW IN", six),
                                 ("80,22/tcp", "ALLOW IN", world), ("1:1000/tcp", "ALLOW IN", world),
                                 ("Anywhere/tcp", "ALLOW IN", "Anywhere/tcp"), (world, "ALLOW IN", world),
                                 (six, "ALLOW IN", six), ("22/tcp", "ALLOW IN", world + "                   (log)"),
                                 ("22/tcp", "ALLOW IN", "1024:65535/tcp")):
            with self.subTest(to=to, does=does, source=source):
                self.assertIs(self.openings((to, does, source)).ssh, True)
        self.assertEqual(self.openings(("22", "ALLOW IN", world)), (True, [], [], False, False), "SSH once, and no 22/udp")
        self.assertIs(self.openings(("2222/tcp", "ALLOW IN", world), ssh_ports=("2222",)).ssh, True)

    def test_a_rule_that_is_not_the_internet_or_not_ssh_opens_no_ssh(self):
        world, nothing = "Anywhere", (False, [], [], False, False)
        for to, does, source in (("22/tcp", "ALLOW IN", "192.168.0.0/16"), ("22/tcp", "ALLOW IN", "10.0.0.0/8"),
                                 ("22/tcp", "ALLOW IN", "172.16.0.0/12"), ("22/tcp", "ALLOW IN", "127.0.0.0/8"),
                                 ("22/tcp", "ALLOW IN", "169.254.0.0/16"), ("22/tcp", "ALLOW IN", "::1"),
                                 ("22/tcp", "ALLOW IN", "fe80::7"), ("22/tcp", "DENY IN", world),
                                 ("22/tcp", "DENY IN", "203.0.113.4"),
                                 ("22/tcp", "REJECT IN", world), ("22", "ALLOW OUT", world),
                                 ("22/tcp on eth1", "ALLOW FWD", "Anywhere on eth0"),
                                 ("22/tcp on tailscale0", "ALLOW IN", world), ("Anywhere on lo", "ALLOW IN", world),
                                 ("Anywhere/esp", "ALLOW IN", "Anywhere/esp")):
            with self.subTest(to=to, does=does, source=source):
                self.assertEqual(self.openings((to, does, source)), nothing)
        self.assertEqual(self.openings(("22/udp", "ALLOW IN", world)), (False, ["22/udp"], [], False, False))
        for to, source in (("22/tcp", "203.0.113.4"), ("22/tcp", "2001:db8::7"), ("22/tcp on eth0", "203.0.113.0/24"),
                           (world, "203.0.113.4/tcp"), ("22/tcp", "9.0.0.0/8")):
            with self.subTest(to=to, source=source):
                self.assertEqual(self.openings((to, "ALLOW IN", source)), (False, [], [], False, True))
        self.assertEqual(self.openings(("22", "DENY IN", world), ("22/tcp", "ALLOW IN", "203.0.113.4")), nothing)

    def test_the_first_rule_that_matches_decides_for_ipv4_and_ipv6_apart(self):
        world, six = "Anywhere", "Anywhere (v6)"
        shut, shut6 = ("22", "DENY IN", world), ("22 (v6)", "DENY IN", six)
        opened, opened6 = ("22/tcp", "ALLOW IN", world), ("22/tcp (v6)", "ALLOW IN", six)
        self.assertIs(self.openings(shut, opened, shut6, opened6).ssh, False)
        self.assertIs(self.openings(opened, shut, opened6, shut6).ssh, True)
        self.assertIs(self.openings(shut, opened, opened6).ssh, True, "IPv6 stays open")
        self.assertIs(self.openings(("22/udp", "DENY IN", world), opened).ssh, True)
        for source in ("203.0.113.4", "0.0.0.0/1", "2001:db8::7"):
            with self.subTest(source=source):
                part = ("22", "DENY IN", source)
                self.assertIs(self.openings(part, opened).ssh, True, "it closes for those addresses alone")
                self.assertIs(self.openings(part, opened6).ssh, True)
        self.assertIs(self.openings(shut, incoming="allow").ssh, False)
        self.assertIs(self.openings(shut, ("443 (v6)", "ALLOW IN", six), incoming="allow").ssh, True)

    def test_a_rule_for_a_network_card_or_an_address_of_the_machine_is_said_as_not_known(self):
        world = "Anywhere"
        for to in ("22/tcp on eth0", "22 (v6) on eth0", "203.0.113.9 22/tcp", "10.0.0.2 22/tcp", "Anywhere on eth1"):
            with self.subTest(to=to):
                found = self.openings((to, "ALLOW IN", world))
                self.assertEqual(found, (None, [], [], True, False))
                self.assertIn("cannot tell", hubsetup.own_rules(found))
        found = self.openings(("3306 on eth1", "ALLOW IN", world), ("443/tcp", "ALLOW IN", world))
        self.assertEqual(found, (False, ["443"], [], True, False))
        self.assertEqual(hubsetup.own_rules(found), "and they let in from the internet: 443, and maybe more. `ufw "
                                                    "status verbose` lists them")
        found = self.openings(("22/tcp on eth0", "ALLOW IN", world), ("443/tcp", "ALLOW IN", world))
        self.assertEqual(hubsetup.own_rules(found), "and they let in from the internet: 443, and maybe SSH or more. "
                                                    "`ufw status verbose` lists them")

    def test_a_rule_that_closes_for_some_source_ports_alone_closes_nothing(self):
        """A client chooses the port that it comes from, so `ufw deny from any port 25` keeps nobody out."""
        world, opened = "Anywhere", ("22/tcp (OpenSSH)", "ALLOW IN", "Anywhere")
        for shut in ((world, "DENY IN", "25"), ("22/tcp", "DENY IN", "1:1023/tcp"), (world, "REJECT IN", "53/udp"),
                     (world, "DENY IN", "Anywhere 25")):
            with self.subTest(shut=shut):
                self.assertEqual(self.openings(shut, opened), (True, [], [], False, False))
                self.assertEqual(self.openings(shut, incoming="allow"),
                                 (True, ["every port that no rule closes"], [], False, False))
        self.assertIs(self.openings(("22/tcp (v6)", "DENY IN", "25/tcp (v6)"),
                                    ("22/tcp (v6)", "ALLOW IN", "Anywhere (v6)")).ssh, True)

    def test_a_rule_for_the_source_ports_of_one_protocol_is_of_that_protocol(self):
        """`ufw allow proto udp from any port 53`: ufw prints the protocol beside the source port alone."""
        self.assertEqual(self.openings(("Anywhere", "ALLOW IN", "53/udp")),
                         (False, ["every UDP port that no rule closes"], [], False, False))
        self.assertIs(self.openings(("Anywhere", "ALLOW IN", "53/tcp")).ssh, True)

    def test_the_name_of_an_application_profile_is_no_rule(self):
        """ufw takes any words as a profile's name, so a name can hold those of a rule."""
        world, six = "Anywhere", "Anywhere (v6)"
        for to, source in (("22/tcp (My DENY IN App)", world), ("22/tcp (My DENY IN App (v6))", six),
                           ("22/tcp (Not on lo)", world), (world, "1024:65535/tcp (My DENY IN App)")):
            with self.subTest(to=to, source=source):
                self.assertIs(self.openings((to, "ALLOW IN", source)).ssh, True)
        self.assertEqual(self.openings(("22/tcp (My ALLOW IN App)", "DENY IN", world), ("22", "ALLOW IN", world)).ssh,
                         False)

    def test_a_source_range_as_wide_as_the_internet_is_the_internet(self):
        world, six = "Anywhere", "Anywhere (v6)"
        for source in ("2000::/3", "0.0.0.0/1", "128.0.0.0/1"):
            with self.subTest(source=source):
                self.assertIs(self.openings(("22/tcp", "ALLOW IN", source)).ssh, True)
                self.assertIs(self.openings(("22", "DENY IN", source), ("22", "ALLOW IN", world),
                                            ("22 (v6)", "ALLOW IN", six)).ssh, True, "it closes for a part alone")
        for source, some in (("10.0.0.0/8", False), ("100.64.0.0/10", False), ("fc00::/7", False), ("2600::/12", True)):
            with self.subTest(source=source):
                self.assertEqual(self.openings(("22/tcp", "ALLOW IN", source)), (False, [], [], False, some))
        self.assertIs(self.openings(("22 (v6)", "DENY IN", six), ("22", "ALLOW IN", "2000::/3")).ssh, False,
                      "an IPv6 rule, which ufw prints without its mark here")

    def test_a_wide_source_counts_with_a_protocol_behind_it_and_in_each_form_of_its_mask(self):
        """ufw prints the protocol behind an address where the rule names no port, it keeps an IPv6 address with /0 as
        it was typed, and it keeps a mask with holes, which can take in half the internet, and one with a zero before."""
        world, six = "Anywhere", "Anywhere (v6)"
        for to, source in ((six, "2000::/3/tcp"), (world, "0.0.0.0/1/tcp"), (six, "2001:db8::1/0"), (six, "fe80::1/0"),
                           (six, "fe80::1/0/tcp"), ("22/tcp", "2001:db8::1/0"), ("22/tcp", "0.0.0.0/0.0.0.1"),
                           ("22/tcp", "0.0.0.0/00"), ("22/tcp", "0.0.0.0/01"), (six, "2000::/03/tcp"),
                           (world, "0.0.0.0/0.0.0.1/tcp")):
            with self.subTest(source=source):
                self.assertIs(self.openings((to, "ALLOW IN", source)).ssh, True)
        self.assertEqual(self.openings((world, "ALLOW IN", "0.0.0.0/1/udp")),
                         (False, ["every UDP port that no rule closes"], [], False, False))
        self.assertEqual(self.openings(("203.0.113.9/udp", "ALLOW IN", world)), (False, [], [], True, False))
        for source, some in (("203.0.113.4/tcp", True), ("10.0.0.0/8/tcp", False), ("fc00::/7/tcp", False)):
            with self.subTest(source=source):
                self.assertEqual(self.openings((world, "ALLOW IN", source)), (False, [], [], False, some))

    def test_a_profile_with_the_name_v6_makes_no_ipv6_rule(self):
        """ufw marks both sides of an IPv6 rule that names no address, and a profile's name stands on its own side."""
        world, six = "Anywhere", "Anywhere (v6)"
        self.assertIs(self.openings(("22/tcp (v6)", "DENY IN", world), ("22 (v6)", "ALLOW IN", six)).ssh, True)
        self.assertIs(self.openings(("22/tcp (v6)", "DENY IN", world), ("22", "ALLOW IN", world)).ssh, False)
        self.assertIs(self.openings(("22/tcp (v6 (v6))", "DENY IN", six), ("22 (v6)", "ALLOW IN", six)).ssh, False)

    def test_the_check_names_the_ports_that_a_firewall_that_is_off_keeps(self):
        self.machine(False, [])
        self.listening = SS_ON_A_USED_VPS
        before = self.state.read_text()
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(hubsetup.firewall(check=True, run=self.run_on_machine()), "would set")
        self.assertEqual(self.state.read_text(), before)
        self.assertIn("keeps open the ports that answer now: 80/tcp, 443/tcp, 8080/tcp, 41641/udp", said.getvalue())

    def test_the_script_takes_a_port_and_its_protocol_and_nothing_else(self):
        for bad in ("80/tcp; reboot", "80", "http", "99999999/tcp"):
            with self.assertRaises(ValueError):
                hubsetup.firewall_script([bad])

    def test_a_rule_that_an_inactive_firewall_kept_does_not_come_back_on(self):
        """ufw lists no rule while it is off, so the public rule is looked for after the firewall is on."""
        self.machine(False, [self.rule("22/tcp", "fleet ssh"), self.rule("22/tcp", "fleet ssh", six=True)])
        with contextlib.redirect_stdout(io.StringIO()):
            hubsetup.firewall(run=self.run_on_machine())
        self.assertNotIn("fleet ssh", [r["comment"] for r in self.left()["rules"]])

    def test_a_machine_off_the_private_network_keeps_its_firewall(self):
        """A firewall that lets SSH in over Tailscale alone would leave no way into a machine that is not on it."""
        self.machine(True, [self.rule("22/tcp", "fleet ssh")], incoming="deny")
        before = self.state.read_text()
        for address in ("", "203.0.113.9", "10.0.0.4"):
            with self.assertRaises(hubsetup.Stop) as stop:
                hubsetup.firewall(run=self.run_on_machine(address))
            self.assertIn("not on the private network", str(stop.exception))
        self.assertEqual(self.state.read_text(), before)
        self.assertTrue(all(script.startswith("tailscale ip -4") for script in self.ran))

    def stops_before_the_firewall(self, words, **tailscale):
        """The firewall step, with and without --check, on a machine with the public SSH rule and the given Tailscale:
        each run stops with `words`, changes nothing, and runs only Tailscale's reads."""
        self.machine(True, [self.rule("22/tcp", "fleet ssh"), self.rule("22/tcp", "fleet ssh", six=True)],
                     incoming="deny")
        before = self.state.read_text()
        for check in (False, True):
            with self.subTest(check=check, **tailscale):
                self.ran = []
                with contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(hubsetup.Stop) as stop:
                        hubsetup.firewall(check=check, run=self.run_on_machine(**tailscale))
                self.assertIn(words, str(stop.exception))
                self.assertEqual(self.state.read_text(), before)
                self.assertTrue(all(script.startswith("tailscale ") for script in self.ran), self.ran)

    def test_a_machine_that_waits_for_an_admins_approval_keeps_its_firewall(self):
        """**An address alone is no proof of the private network.** Tailscale gives a machine its address also while
        the machine waits for an admin of the tailnet to approve it (NeedsMachineAuth), and nothing on the private
        network reaches it until then. Until 11 November 2026 the address was the only proof: on such a machine the
        firewall let SSH in over tailscale0 only and removed the public SSH rule, so no new SSH session could come in.
        Now `tailscale status` must also succeed, as in the installers' network steps, and the stop names the
        approval. A machine whose Tailscale stopped or has no login keeps its firewall too, and the stop names the
        state."""
        self.stops_before_the_firewall("waits for an admin to approve it in the fleet's Tailscale admin console",
                                       backend="NeedsMachineAuth")
        for backend in ("Stopped", "NeedsLogin"):
            self.stops_before_the_firewall("not on the private network (tailscale status failed; Tailscale's state is "
                                           f"{backend}), so", backend=backend)

    def test_a_status_that_names_no_state_keeps_the_firewall_with_the_usual_words(self):
        """A `tailscale status --json` that gives no JSON object (no text, null, a list, cut JSON) names no state. The
        step stops with the usual words, and with no traceback."""
        for text in ("", "null", '["BackendState", "NeedsMachineAuth"]', '{"BackendState": "NeedsMach'):
            self.stops_before_the_firewall("not on the private network (tailscale status failed), so",
                                           backend="NeedsMachineAuth", status_json=text)

    def test_the_check_says_what_it_would_do_and_changes_nothing(self):
        self.machine(True, [self.rule("22/tcp", "fleet ssh")], incoming="deny")
        before = self.state.read_text()
        self.sshd_run.rmdir()
        with contextlib.redirect_stdout(io.StringIO()) as said:
            self.assertEqual(hubsetup.firewall(check=True, run=self.run_on_machine()), "would set")
        self.assertEqual(self.state.read_text(), before)
        self.assertIn("remove the public SSH rule", said.getvalue())
        self.assertFalse(self.sshd_run.exists(), "the check makes no folder for sshd either")

    def test_a_script_that_fails_stops_the_installer_with_its_words(self):
        def run(script, timeout=120):
            return (0, "100.90.1.2", "") if script.startswith("tailscale") else (1, "", "ERROR: You need to be root")
        with self.assertRaises(hubsetup.Stop) as stop:
            hubsetup.firewall(run=run)
        self.assertIn("You need to be root", str(stop.exception))

    def test_both_installers_take_it_as_their_firewall_step_and_add_no_public_rule(self):
        join = shell_function(KIT / "join.sh", "firewall")
        self.assertIn('python3 "$1/hubsetup.py" firewall', join)
        self.assertIn('firewall "$ROOT_KIT"', shell_function(KIT / "join.sh", "linux"))     # root's own clone
        self.assertIn('python3 "$tree/hubsetup.py" firewall', shell_function(SCRIPT, "firewall"))
        # The Tailscale firewall (firewall_script, and firewall that writes it) and both installers: a Founderizer
        # Cloud hub's gate is the one public port of the code, in cloud_firewall_script, asserted below.
        tailscale = (inspect.getsource(hubsetup.firewall_script) + inspect.getsource(hubsetup.firewall)
                     + hubsetup.firewall_script())
        for name, text in (("hub.sh", SCRIPT.read_text()), ("join.sh", (KIT / "join.sh").read_text()),
                           ("hubsetup.firewall_script", tailscale)):
            self.assertNotRegex(text, r"ufw allow [^\n]*/tcp", f"{name} still opens a TCP port to the whole internet")
            self.assertNotRegex(text, r"comment 'fleet ssh'", name)
        cloud_hub = hubsetup.cloud_firewall_script("enp7s0", cidr="10.77.0.0/24").splitlines()
        cloud_worker = hubsetup.cloud_firewall_script("enp7s0", hub_ip="10.77.0.2").splitlines()
        for lines, public in ((cloud_hub, ["ufw allow 443/tcp comment 'fleet cloud gate' >/dev/null"]),
                              (cloud_worker, [])):
            self.assertEqual([line for line in lines if line.startswith("ufw allow") and " in on enp7s0 " not in line],
                             public, "a cloud server's one public port is the hub's gate on 443")
            self.assertIn("ufw deny 22/tcp comment 'fleet cloud: no SSH' >/dev/null", lines)
            self.assertIn("ufw default deny incoming >/dev/null", lines)
            self.assertFalse([line for line in lines if re.search(r"\bufw allow\b.*\b22\b", line)], lines)

    def test_the_hub_installer_still_records_its_ssh_port(self):
        """team.json keeps the SSH port of the hub's machine for the app's connection, read where it is used."""
        body = shell_function(SCRIPT, "first_team")
        self.assertIn("sshd -T", body)
        self.assertIn('--ssh-port "$(printf', body)

    def test_both_installers_make_sshds_folder_before_they_read_its_port(self):
        """`sshd -T` names no port while sshd's own folder is missing, and on Ubuntu 24.04 the folder is missing from a
        start of the server to its first SSH connection (measured on 14 November 2026). A join or a hub install that
        runs in the server's own console then read no port, and both scripts take 22 when the read gives none. Each
        script now makes the folder first, as SSH's service makes it, and only on a server that has sshd. The read
        names a connection, as hubsetup.SSHD_READ does: an sshd_config with a Match block answers a read with no
        connection with no setting, and the scripts recorded port 22 for a server whose SSH has another port."""
        # sshd as measured: with no folder it stops, and prints no setting; with a Match block it answers only a read
        # that names a connection
        sshd = ('sshd() { [ -d "$SSHD_RUN" ] && [ "$*" = %s ] && echo "port 2222"; }\n'
                % shlex.quote(hubsetup.SSHD_READ[len("sshd "):]))
        self.assertEqual(ports.SSHD_READ, hubsetup.SSHD_READ.split(), "the root step of the hub's ports reads alike")
        function = shell_function(SCRIPT, "sshd_folder")
        self.assertEqual(shell_function(KIT / "join.sh", "sshd_folder"), function, "the two copies differ")
        for script, reader in ((KIT / "join.sh", "linux"), (SCRIPT, "first_team")):
            with self.subTest(script=script.name):
                body = shell_function(script, reader)
                self.assertLess(body.index("    sshd_folder\n"), body.index("ports=$(sshd -T"), script.name)
                self.assertIn("\nSSHD_RUN=/run/sshd\n", script.read_text())
                read = next(line.strip() for line in body.splitlines() if "ports=$(sshd -T" in line)
                folder = self.tmp / script.name / "run" / "sshd"
                folder.parent.mkdir(parents=True)
                start = function + f'SSHD_RUN="{folder}"\n'
                code, out = run_shell(start + sshd + "umask 077\nsshd_folder\n" + read + '\necho "ports=$ports"\n')
                self.assertEqual((code, out.strip()), (0, "ports=2222"), out)
                self.assertEqual(folder.stat().st_mode & 0o777, 0o755, "the folder as SSH's service makes it")
                folder.chmod(0o700)
                code, out = run_shell(start + sshd + "sshd_folder\n")
                self.assertEqual((code, folder.stat().st_mode & 0o777), (0, 0o700), "a folder that is there stays")
                folder.rmdir()
                # A server with no sshd: its program is in no folder of this PATH, and mkdir is.
                code, out = run_shell(start + "PATH=/usr/bin:/bin\nsshd_folder\n")
                self.assertEqual((code, folder.exists()), (0, False), out)
                folder.parent.rmdir()
                code, out = run_shell(start + sshd + "sshd_folder\n" + read + '\necho "ports=$ports"\n')
                self.assertEqual((code, out.strip()), (0, "ports="), "a folder that cannot be made stops nothing")


class PortStep(unittest.TestCase):
    """The hub's ports for their own users (ports.py) in hub.sh: the firewall step puts the kernel rule in place,
    before the claim and the users' services, and a second claim runs while root holds the lock of the pause's file.
    The steps run with stand-ins for root's programs."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-ports-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)

    def test_the_firewall_step_keeps_the_hubs_ports_for_their_own_users_and_stops_when_it_cannot(self):
        """After the firewall, as root from the installer's own tree: `hubsetup.py ports`. A rule that cannot be put
        in place stops the install with its words: an agent's user on this server could otherwise answer as the hub.
        A joined server gets no such step. Bugs it catches: an install that leaves the hub's ports open to each user,
        and one that goes on with no rule and says nothing."""
        body = shell_function(SCRIPT, "firewall") + "firewall\necho after-the-step\n"
        root = ("tree=/root/fleet-kit\nport=8790\n"           # hub.sh sets port at its top, from --port
                "python3() { printf 'ROOT: python3 %s\\n' \"$*\"; case \"$*\" in *' ports '*) return ${PORTS:-0} ;; "
                "esac; }\n")
        code, out = run_shell(body, extra=root)
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith("ROOT: ")],
                         ["ROOT: python3 /root/fleet-kit/hubsetup.py firewall",
                          "ROOT: python3 /root/fleet-kit/hubsetup.py ports --hub-user fleet --hub-port 8790"])
        code, out = run_shell(body, extra=root + "PORTS=1\n")
        self.assertEqual(code, 1, out)
        self.assertIn("the step of the hub's ports for fleet did not end: the line above says why", out)
        self.assertNotIn("after-the-step", out)
        self.assertNotIn("hubsetup.py\" ports", (KIT / "join.sh").read_text())
        main = shell_function(SCRIPT, "main")
        self.assertLess(main.index("    firewall\n"), main.index("    first_team\n"))
        self.assertLess(main.index("    firewall\n"), main.index("    services\n"))

    def test_a_second_claim_runs_while_root_holds_the_lock_of_the_pause_and_the_claim_has_no_hold_of_it(self):
        """--reclaim: root makes the pause's file (mode 600, root's alone), holds its lock for the time of the claim,
        and removes it after; the claim, a program of the hub's user, gets no descriptor of it, so it can keep no lock
        alive after it. A first claim takes no lock. The file is the one that the holder reads (ports.PAUSE). Bugs it
        catches: a pause that the hub's port command never sees (no lock, or another file), and a claim that keeps the
        lock, and so the pause, after its end."""
        self.assertEqual(re.findall(r"(?m)^PAUSE_MARK=(.*)$", SCRIPT.read_text()), [ports.PAUSE])
        mark = self.tmp / "pause"
        # ( : >&9 ) in a subshell: a redirection that fails on a special builtin would end the shell itself
        stubs = ("sshd_folder() { :; }\nsshd() { :; }\n"
                 "flock() { if ( : >&9 ) 2>/dev/null; then echo \"LOCK $* on an open file\"; else echo \"LOCK $*\"; "
                 "fi; }\n"
                 "as_user() {\n"
                 "    if ( : >&9 ) 2>/dev/null; then echo 'CLAIM: fd 9 open'; else echo 'CLAIM: fd 9 closed'; fi\n"
                 "    if [ -f \"$PAUSE_MARK\" ]; then echo \"CLAIM: mark $(ls -l \"$PAUSE_MARK\" | cut -c1-10)\"; "
                 "else echo 'CLAIM: no mark'; fi\n"
                 "}\n"
                 f"PAUSE_MARK={mark}\naddress=100.80.1.2\nport=8765\ntimezone=\nmanager_later=no\nmanager_name=\n"
                 "hub_shared=no\nshape_step=\nruntime=claude\nclaim_wait=1800\n")
        body = shell_function(SCRIPT, "first_team") + "first_team\n"
        code, out = run_shell(body, extra=stubs + "reclaim=yes\n")
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith(("LOCK", "CLAIM"))],
                         ["LOCK -w 10 9 on an open file", "CLAIM: fd 9 closed", "CLAIM: mark -rw-------"])
        self.assertFalse(mark.exists(), out)
        code, out = run_shell(body, extra=stubs + "reclaim=no\n")
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith(("LOCK", "CLAIM"))],
                         ["CLAIM: fd 9 closed", "CLAIM: no mark"])


class OwnerAccess(unittest.TestCase):
    """The word FLEET_OWNER_ACCESS of hub.sh (HUB-INSTALL.md, "A hub that moves to a new server"): a hub that moves to
    a new server, which the owner's Mac did not make, gives root the fleet's owner access key, whose other half is in
    the fleet's copy, so the Mac's root steps (the central vault) can reach it again. Only a public line of one Ed25519
    key counts, and it goes in once, with its own plain comment, beside the lines that are there."""

    KEY = base64.b64encode(hubsetup.ED25519_START + bytes(range(32))).decode()
    LINE = f"ssh-ed25519 {KEY} founderizer-owner-access\n"

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        self.keys = Path(self.root, "root/.ssh/authorized_keys")

    def check(self, word):
        """The word's check at the top of hub.sh, with the line that it keeps, or its stop."""
        text = SCRIPT.read_text()
        start = text.index("owner_access=${FLEET_OWNER_ACCESS:-}\n")
        block = text[start:text.index("caller_verifies=no", start)]
        return run_shell(block + 'say "kept: $owner_access"\n', extra=f"FLEET_OWNER_ACCESS={shlex.quote(word)}\n")

    def test_a_moved_hubs_root_gets_the_fleets_key_once_beside_its_other_lines(self):
        """A bug here leaves a moved hub with no way in for the Mac's root steps, or adds the key at each run, or
        changes a line that the server's maker put there."""
        self.keys.parent.mkdir(parents=True)
        self.keys.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProviderKeyOfTheServer maker")   # no new line at its end
        hubsetup.owner_access(f"ssh-ed25519 {self.KEY} founderizer@Example-Mac.local", root=self.root)
        # the line keeps its own comment: it says whose key it is (here a Mac's own), and a removal by the fleet's
        # comment never takes a key that is not the fleet's
        self.assertEqual(self.keys.read_text(), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProviderKeyOfTheServer maker\n"
                                                f"ssh-ed25519 {self.KEY} founderizer@Example-Mac.local\n")
        hubsetup.owner_access(f"ssh-ed25519 {self.KEY}", root=self.root)
        self.assertEqual(self.keys.read_text().count(self.KEY), 1, "a second run adds it again")
        self.keys.write_text("")
        hubsetup.owner_access(f"ssh-ed25519 {self.KEY}", root=self.root)
        self.assertEqual(self.keys.read_text(), f"ssh-ed25519 {self.KEY}\n", "a line with no comment gets none")
        # The same key with options of the server's own, which the server's maker wrote, is the key already.
        self.keys.write_text(f'from="100.64.0.0/10" ssh-ed25519 {self.KEY} kept\n')
        hubsetup.owner_access(self.LINE, root=self.root)
        self.assertEqual(self.keys.read_text(), f'from="100.64.0.0/10" ssh-ed25519 {self.KEY} kept\n')
        # A key only in a line that is a comment, or as another key's comment, is not there.
        other = base64.b64encode(hubsetup.ED25519_START + bytes(32)).decode()
        self.keys.write_text(f"# ssh-ed25519 {self.KEY}\nssh-ed25519 {other} {self.KEY}\n")
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            hubsetup.owner_access(self.LINE, root=self.root)
        self.assertEqual(self.keys.read_text(), f"# ssh-ed25519 {self.KEY}\nssh-ed25519 {other} {self.KEY}\n" + self.LINE)
        # It names the key by the fingerprint that `ssh-keygen -lf` gives, so a person can compare it with the copy's.
        blob = base64.b64decode(self.KEY)
        self.assertIn("SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="), said.getvalue())

    def test_a_key_that_a_rotation_retired_never_comes_back_and_the_step_waits_for_its_lock(self):
        """The Mac's rotation of the owner access key writes the old key's fingerprint into .founderizer-retired-keys
        and takes its line out of every server, while it holds .founderizer-keys.lock (OwnerAccess.remoteRotateScript).
        A bug here: a moved hub's install with the line of an older copy's key puts that retired key back as root's,
        or writes while a rotation writes, and one of the two changes is lost."""
        named = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(self.KEY)).digest()).decode().rstrip("=")
        maker = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIProviderKeyOfTheServer maker\n"
        self.keys.parent.mkdir(parents=True)
        self.keys.write_text(maker)
        retired = self.keys.parent / ".founderizer-retired-keys"
        retired.write_text("SHA256:another\n" + named + "\n")
        with self.assertRaisesRegex(hubsetup.Stop, "is retired on this server"):
            hubsetup.owner_access(self.LINE, root=self.root)
        self.assertEqual(self.keys.read_text(), maker)
        # A key that no rotation retired goes in, and only once the rotation's lock is free.
        retired.write_text("SHA256:another\n")
        lock = os.open(self.keys.parent / ".founderizer-keys.lock", os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX)
        step = threading.Thread(target=hubsetup.owner_access, args=(self.LINE,), kwargs={"root": self.root})
        with contextlib.redirect_stdout(io.StringIO()):
            step.start()
            step.join(0.5)
            self.assertTrue(step.is_alive(), "the step did not wait for the rotation's lock")
            self.assertEqual(self.keys.read_text(), maker)
            fcntl.flock(lock, fcntl.LOCK_UN)
            step.join(10)
        self.assertFalse(step.is_alive())
        self.assertEqual(self.keys.read_text(), maker + self.LINE)

    @unittest.skipUnless((KIT / "app").is_dir(), "the published repository has no app/")
    def test_the_macs_look_at_a_servers_access_keys_runs_with_the_servers_own_tools(self):
        """Before the Mac app makes an access key or writes a line, it looks at the keys on each server
        (OwnerAccess.look, app/Sources/FleetCore/OwnerAccessFirstKey.swift). The Mac's own tests run that program with
        the Mac's tools; here it runs with GNU grep and ls, as the servers do. Bugs it catches: one NUL byte, or one
        byte that is no UTF-8, makes grep print no line and end with 0, so a server that trusts an old key reads as a
        new one; a folder that cannot be searched, or a list of retired keys that shows no entry, reads as no key."""
        text = Path(ROOT, "app/Sources/FleetCore/OwnerAccessFirstKey.swift").read_text()
        step = re.search(r'(?m)^ +"(\\\(name\)=; if .* fi; )"$', text).group(1)
        self.assertIn('read("k", "-F \\(OwnerAccessKey.comment)", ', text)
        self.assertIn('read("r", ".", ', text)
        self.keys.parent.mkdir(parents=True)
        quoted = "'" + str(self.keys) + "'"         # as InstallPlan.quote does it, also for a name that needs no quotes
        self.assertNotIn("'", str(self.keys))
        line = self.LINE.strip().encode()
        for what in ("-F founderizer-owner-access", "."):
            program = (step.replace("\\(name)", "k").replace("\\(what)", what)
                       .replace("\\(file)", quoted).replace('\\"', '"'))
            self.assertNotIn("\\", program)
            for held in (line, b"a\0b\n" + line, line + b"\n\0\0", b"Andr\xe9\n" + line, line + b" Andr\xe9"):
                self.keys.write_bytes(held + b"\n")
                for locale in ("C.UTF-8", "C"):
                    with self.subTest(what=what, held=held, locale=locale):
                        said = subprocess.run(["/bin/sh", "-c", program + "printf '%s\\n' \"$k\""], capture_output=True,
                                              env={"PATH": "/usr/bin:/bin", "LC_ALL": locale}, timeout=30)
                        self.assertEqual(said.returncode, 0, said.stderr)
                        self.assertIn(line, said.stdout)
        self.keys.unlink()

        def look(program, path="/usr/bin:/bin"):
            said = subprocess.run(["/bin/sh", "-c", program + "echo \"end:$r\""], capture_output=True, text=True,
                                  env={"PATH": path}, timeout=30)
            return said.returncode, said.stdout
        read = (step.replace("\\(name)", "r").replace("\\(what)", ".")
                .replace("\\(file)", quoted).replace('\\"', '"'))
        self.assertEqual(look(read), (0, "end:\n"), "a file that is not there shows nothing")
        # An `ls` that did not run (it lacks a library, or it is no program of this machine) can say the words of an absent
        # file, about its library or another file, with any status: no look, or a server with an old key reads as a new one.
        broken = Path(self.root, "broken")
        broken.mkdir()
        library, keys = "ls: libselinux.so.1: cannot open shared object file", str(self.keys)
        for ends, words, want in ((127, library, 14), (126, library, 14), (2, library, 14), (1, library, 14),
                                  (2, f"ls: {keys}.old", 14), (2, f"ls: cannot access '{keys}.old'", 14),
                                  (2, f"ls: cannot access '/mnt{keys}'", 14), (2, f"ls: {keys}", 0),
                                  (2, f"ls: cannot access {keys}", 0), (2, f"ls: cannot access '{keys}'", 0)):
            with self.subTest(ends=ends, words=words):
                (broken / "ls").write_text(f'#!/bin/sh\necho "{words}: No such file or directory" >&2\nexit {ends}\n')
                (broken / "ls").chmod(0o755)
                self.assertEqual(look(read, f"{broken}:/usr/bin:/bin"), (want, "" if want else "end:\n"))
        whole = re.search(r'(?m)"(\[ -n .* exit 14; )"$', text).group(1).replace('\\"', '"')
        whole = read + whole.replace("\\(InstallPlan.quote(list))", quoted)
        self.assertNotIn("\\", whole)
        self.assertEqual(look(whole), (0, "end:\n"))
        for held, want in ((b"", (0, "end:\n")), (b"SHA256:a\n", (0, "end:SHA256:a\n")), (b"\n\n", (14, "")),
                           (b"\0\0\n", (14, ""))):
            with self.subTest(held=held):
                self.keys.write_bytes(held)
                self.assertEqual(look(whole), want)
        # Its last words: a part with nothing in it says so in its mark, and no content of a list does, not blanks and not
        # the same word. The Mac reads blanks as no row, so it takes such a list for no look (OwnerAccessFirstKeyTests).
        self.assertIn('+ say("k", linesMark) + say("r", retiredMark) + "echo \\(lookedMark)"\n', text)
        say = re.search(r'(?m)^ +"(if \[ -n .* fi; )"$', text).group(1).replace('\\"', '"').replace("\\\\n", "\\n")
        shown = "".join(say.replace("\\(name)", name).replace("\\(mark)", mark).replace("\\(noneMark)", "-none")
                        for name, mark in (("k", "linesMark"), ("r", "retiredMark"))) + "echo lookedMark"
        self.assertNotIn("\\(", shown)
        said = {}
        for held in (None, b"", b" \t\n", b"\r\n", b"SHA256:a\n", b"-none\n", b"retiredMark-none\n"):
            with self.subTest(held=held):
                self.keys.unlink(missing_ok=True)
                if held is not None:
                    self.keys.write_bytes(held)
                ran = subprocess.run(["/bin/sh", "-c", "k=; " + whole + shown], capture_output=True,
                                     env={"PATH": "/usr/bin:/bin"}, timeout=30)
                self.assertEqual(ran.returncode, 0, ran.stderr)
                said[held] = ran.stdout.decode()
        for held, out in said.items():
            want = "retiredMark\n" + held.decode() if held else "retiredMark-none\n"
            self.assertEqual(out, "linesMark-none\n" + want + "lookedMark\n", held)
        if os.getuid() != 0:
            self.keys.parent.chmod(0o600)
            self.addCleanup(self.keys.parent.chmod, 0o700)
            self.assertEqual(look(read), (14, ""), "a folder that cannot be searched")

    def test_the_hardening_counts_it_as_a_key_of_the_server(self):
        """Step 15 takes keys only where a key line is there: with the word, a server that had no key now has one, so
        its password login ends (HUB-INSTALL.md says so). A bug here would let that change go unseen."""
        self.assertFalse(hubsetup.has_ssh_key(root=self.root))
        hubsetup.owner_access(self.LINE, root=self.root)
        self.assertTrue(hubsetup.has_ssh_key(root=self.root))

    def test_a_link_or_a_fifo_in_roots_place_changes_nothing(self):
        """root's authorized_keys as a link to another file, or as a FIFO: the line never goes into the file that the
        link names, and the step never waits on a FIFO."""
        target = Path(self.root, "elsewhere")
        target.write_text("kept\n")
        self.keys.parent.mkdir(parents=True)
        self.keys.symlink_to(target)
        with self.assertRaisesRegex(hubsetup.Stop, "could not be opened as a file of its own"):
            hubsetup.owner_access(self.LINE, root=self.root)
        self.assertEqual(target.read_text(), "kept\n")
        self.keys.unlink()
        os.mkfifo(self.keys)
        with self.assertRaisesRegex(hubsetup.Stop, "is not a plain file"):
            hubsetup.owner_access(self.LINE, root=self.root)
        # A link in the place of root's folder is not followed either. The rotation's lock is the one file that the
        # step made in the folder (rmdir refuses a folder that holds any other).
        self.keys.unlink()
        (self.keys.parent / ".founderizer-keys.lock").unlink(missing_ok=True)
        self.keys.parent.rmdir()
        elsewhere = Path(self.root, "folder")
        elsewhere.mkdir()
        self.keys.parent.symlink_to(elsewhere)
        with self.assertRaisesRegex(hubsetup.Stop, "could not be opened as a folder of its own"):
            hubsetup.owner_access(self.LINE, root=self.root)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_only_a_login_key_after_the_options_is_the_key(self):
        """The key in a quoted option, as an RSA line's comment, or as a cert-authority (which logs nobody in) is not
        root's login key: a bug here leaves the moved hub with no way in while the step says that the key is there."""
        other = base64.b64encode(hubsetup.ED25519_START + bytes(32)).decode()
        for held in (f'command="echo ssh-ed25519 {self.KEY}" ssh-ed25519 {other}',
                     f"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ ssh-ed25519 {self.KEY}", f"cert-authority ssh-ed25519 {self.KEY}",
                     # sshd's own reading: a backslash goes with the quote after it, and an option it does not know
                     # makes it refuse the line
                     f'command="a\\" ssh-ed25519 {self.KEY} "', f'",cert-authority ssh-ed25519 {other}; a\\" b" ssh-ed25519 {self.KEY}',
                     f"bogus ssh-ed25519 {self.KEY}", f'command="unclosed ssh-ed25519 {self.KEY}'):
            with self.subTest(held=held):
                self.keys.parent.mkdir(parents=True, exist_ok=True)
                self.keys.write_text(held + "\n")
                hubsetup.owner_access(self.LINE, root=self.root)
                self.assertEqual(self.keys.read_text(), held + "\n" + self.LINE)
        self.assertEqual(hubsetup.held_key(f'restrict,command="a b" ssh-ed25519 {self.KEY} c'), self.KEY)
        self.assertEqual(hubsetup.held_key(f'from="10.0.0.1"\tssh-ed25519\t{self.KEY}'), self.KEY)
        # A quote after a backslash stays inside the option, also before a space, as sshd reads it.
        self.assertEqual(hubsetup.held_key(f'command="echo \\"a b\\"" ssh-ed25519 {self.KEY}'), self.KEY)
        # A key that is there with options of its own stays as it is, and the step says that they limit it.
        self.keys.write_text(f'from="100.64.0.0/10" ssh-ed25519 {self.KEY}\n')
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            hubsetup.owner_access(self.LINE, root=self.root)
        self.assertEqual(self.keys.read_text(), f'from="100.64.0.0/10" ssh-ed25519 {self.KEY}\n')
        self.assertIn("its line keeps its own options, which limit root's login with it", said.getvalue())

    def test_the_command_hands_its_line_to_the_step(self):
        """`hubsetup.py owner-access --line` is the one way hub.sh reaches the step."""
        with patch.object(hubsetup, "owner_access") as step:
            hubsetup.main(["owner-access", "--line", self.LINE.strip()])
        step.assert_called_once_with(self.LINE.strip())

    def test_a_server_with_no_keys_gets_a_folder_and_a_file_that_only_root_reads(self):
        """sshd refuses keys from a file or folder that others can write, and a key file that others read says who
        may log in: a bug here makes a line that sshd never takes."""
        hubsetup.owner_access(self.LINE, root=self.root)
        self.assertEqual(self.keys.read_text(), self.LINE)
        self.assertEqual(self.keys.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.keys.parent.stat().st_mode & 0o777, 0o700)

    def test_only_one_public_ed25519_key_counts(self):
        """The word goes into root's keys, so text that is not one public key of the fleet's kind changes nothing:
        a bug here lets an install line put options, a second line or another kind of key into root's keys."""
        other = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + bytes(40)).decode()
        short = base64.b64encode(hubsetup.ED25519_START + bytes(31)).decode()
        for bad in ("", "ssh-ed25519", f"ssh-rsa {self.KEY}", f"ssh-ed25519 {other}", f"ssh-ed25519 {short}",
                    f'from="*" ssh-ed25519 {self.KEY}', f"ssh-ed25519 {self.KEY} a b", f"ssh-ed25519 {self.KEY[:-1]}*",
                    f"ssh-ed25519 {self.KEY} it's", f"ssh-ed25519 {self.KEY} " + "a" * 101, f"ssh-ed25519 {self.KEY} a$(id)",
                    f"ssh-ed25519 {self.KEY}\nssh-ed25519 {self.KEY}", "ssh-ed25519 " + self.KEY[:-2] + "==",
                    f"ssh-ed25519 {self.KEY[:-1]}", f"ssh-ed25519 {self.KEY}A",
                    f"ssh-ed25519 {self.KEY[:25]}Z{self.KEY[26:]}"):
            with self.subTest(bad=bad):
                self.assertIsNone(hubsetup.owner_access_key(bad))
                with self.assertRaises(hubsetup.Stop):
                    hubsetup.owner_access(bad, root=self.root)
                self.assertFalse(self.keys.exists())
                code, out = self.check(bad) if bad else (1, "")
                if bad:
                    self.assertEqual(code, 1, out)
                    self.assertIn("FLEET_OWNER_ACCESS is not the public line of one Ed25519 key", out)
                    self.assertNotIn("kept:", out)
        # Most real keys hold "+" or "/": a key of both passes the shell and the step alike.
        signs = base64.b64encode(hubsetup.ED25519_START + bytes([0xfb, 0xff] * 16)).decode()
        self.assertTrue("+" in signs and "/" in signs)
        self.assertEqual(hubsetup.owner_access_key(f"ssh-ed25519 {signs}"), signs)
        for good, kept in ((self.LINE.strip(), self.LINE.strip()), (f"ssh-ed25519 {self.KEY}", f"ssh-ed25519 {self.KEY}"),
                           (f"ssh-ed25519 {signs} c", f"ssh-ed25519 {signs} c")):
            code, out = self.check(good)
            self.assertEqual((code, out.strip().splitlines()[-1]), (0, f"Founderizer: kept: {kept}"), out)
        self.assertEqual(self.check("")[1].strip(), "Founderizer: kept:", "no word is no key")

    def test_the_hardening_step_adds_it_first_and_a_second_claim_leaves_it_out(self):
        """It goes in before the hardening, which then counts it as a key of this server, from root's own copy of the
        installer, and the check runs nothing. A second claim changes the owner's address and nothing else."""
        body = shell_function(SCRIPT, "harden")
        kept = f"ssh-ed25519 {self.KEY}"
        ran = f'tree=/tree\nowner_access={shlex.quote(kept)}\npython3() {{ echo "ran $*"; }}\n'
        code, out = run_shell(body + "\nharden\n", extra=ran + "reclaim=no\n")
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith("ran ")],
                         [f"ran /tree/hubsetup.py owner-access --line {kept}", "ran /tree/hubsetup.py harden --user fleet"])
        code, out = run_shell(body + "\nharden\nsay went on\n",
                              extra=ran.replace('echo "ran $*"', '[ "$2" = harden ] || return 1') + "reclaim=no\n")
        self.assertEqual(code, 0, out)
        self.assertIn("root's authorized_keys did not get the fleet's owner access key: the lines above say why", out)
        self.assertIn("Founderizer: went on", out)
        code, out = run_shell(body + "\nharden\n", extra=ran + "reclaim=no\ncheck=yes\n")
        self.assertNotIn("\nran ", out)
        self.assertIn(f"would run: python3 /tree/hubsetup.py owner-access --line '{kept}', which adds the fleet's owner "
                      f"access key to root's authorized_keys", out)
        code, out = run_shell(body + "\nharden\n", extra=ran.replace(shlex.quote(kept), "''") + "reclaim=no\n")
        self.assertEqual([line for line in out.splitlines() if line.startswith("ran ")],
                         ["ran /tree/hubsetup.py harden --user fleet"], "a word that is set and empty is no key")
        code, out = run_shell(body + "\nharden\n", extra=ran + "reclaim=yes\n")
        self.assertNotIn("ran ", out)
        self.assertIn("a second claim leaves root's authorized_keys as it is: the word FLEET_OWNER_ACCESS goes", out)


class Harden(unittest.TestCase):
    """hubsetup.py harden, the join's step after its firewall (the owner, 3 November 2026: Add server ends at the
    baseline, for any user): SSH takes keys only with no X11 forwarding, npm takes no package version newer than seven
    days, and Tailscale updates itself. Its files are written under a folder of the test's own, and its commands
    answer from a stand-in, so what it leaves is read and not guessed."""

    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOfTheOwnerForThisTest owner@mac\n"
    HARDENED = "passwordauthentication no\nkbdinteractiveauthentication no\nx11forwarding no\npermitrootlogin " \
               "prohibit-password\n"
    # The lines of the memory and restart parts where the kernel's and systemd's files are not there, as in this
    # fixture until a test of HardenMemory or HardenRestart puts them there: each part then reads and runs nothing.
    NO_KERNEL_FILES = ["swap stays as it is: this system does not say what swap it has",
                       "no memory limit for the users' processes: this system has no memory group for them that it "
                       "can set",
                       "a kernel panic stays as it is: this system does not say what it does after one",
                       "the watchdog stays as it is: systemd does not run this system"]

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-harden-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        (self.root / "etc/ssh/sshd_config.d").mkdir(parents=True)
        (self.root / "root/.ssh").mkdir(parents=True)
        (self.root / "root/.ssh/authorized_keys").write_text(self.KEY)
        self.home = self.root / "home/fleet"
        self.home.mkdir(parents=True)
        self.account = (str(self.home)[len(str(self.root)):], os.getuid(), os.getgid())
        self.sshd_run = self.root / "run/sshd"      # sshd's own folder, there while SSH's service runs
        self.sshd_run.mkdir(parents=True)
        self.hardening = self.root / hubsetup.SSHD_HARDENING.lstrip("/")
        self.ran, self.answers = [], {hubsetup.SSHD_READ: (0, self.HARDENED, ""),
                                      "systemctl is-active ssh.service ssh.socket": (0, "active\ninactive", "")}
        self.checked = []       # the hardening's file as each `sshd -t` found it: its text, or None when not there
        self.refused = None     # which files sshd's check refuses: OWN_FILES, NEW_FILE, or none
        self.entries = []       # the journal of this start, each entry with the fields that the journal sets itself
        self.waits = {}         # the time that each command was given
        self.slow = ()          # the commands, by their first word, that run out of their time

    # sshd's words for a bad line of the server's own files, in two lines as sshd prints them (OpenSSH 9.6)
    OWN_FILES = ("/etc/ssh/sshd_config: line 130: Bad configuration option: PermitRootLogn\n"
                 "/etc/ssh/sshd_config: terminating, 1 bad configuration options")
    NEW_FILE = "/etc/ssh/sshd_config.d/10-fleet-hardening.conf line 2: Bad configuration"

    def run_cmd(self, script, timeout=120):
        self.ran.append(script)
        self.waits[script] = timeout
        if script.split()[0] in self.slow:
            raise subprocess.TimeoutExpired(script, timeout)
        if script.startswith("journalctl "):
            return self.journalctl(script)
        # sshd's own checks stop here first, whatever its files say (measured on Ubuntu 24.04 and 26.04)
        if script in ("sshd -t", hubsetup.SSHD_READ) and not self.sshd_run.is_dir():
            if script == "sshd -t":
                self.checked.append(self.hardening.read_text() if self.hardening.exists() else None)
            return 255, "", "Missing privilege separation directory: /run/sshd"
        if script == "sshd -t":         # the check answers for the files that are there when it runs
            there = self.hardening.read_text() if self.hardening.exists() else None
            self.checked.append(there)
            if self.refused == self.OWN_FILES or (self.refused == self.NEW_FILE and there == hubsetup.SSHD_TEXT):
                return 255, "", self.refused
        return self.answers.get(script, (0, "", ""))

    def service_stopped(self):
        """SSH as Ubuntu 24.04 and 26.04 start it, from ssh.socket, with its service stopped: the socket waits for the
        next connection, and systemd took the service's own folder away at the stop."""
        self.answers["systemctl is-active ssh.service ssh.socket"] = (0, "inactive\nactive", "")
        if self.sshd_run.is_dir():
            self.sshd_run.rmdir()

    def harden(self, check=False):
        with contextlib.redirect_stdout(io.StringIO()) as said:
            lines = hubsetup.harden(check=check, run=self.run_cmd, root=str(self.root), account=self.account)
        self.assertEqual(said.getvalue().splitlines(), ["Founderizer: " + line for line in lines])
        return lines

    def file(self, path):
        return (self.root / path.lstrip("/")).read_text()

    def mode(self, path):
        return (self.root / path.lstrip("/")).stat().st_mode & 0o777

    def test_a_new_server_takes_keys_only_npms_seven_days_and_tailscales_own_updates(self):
        lines = self.harden()
        self.assertEqual(self.file(hubsetup.SSHD_HARDENING), hubsetup.SSHD_TEXT)
        self.assertEqual(self.mode(hubsetup.SSHD_HARDENING), 0o644)
        for setting in ("PasswordAuthentication no", "KbdInteractiveAuthentication no", "X11Forwarding no"):
            self.assertIn(setting + "\n", hubsetup.SSHD_TEXT)
        self.assertEqual(self.ran, ["systemctl is-active ssh.service ssh.socket", "sshd -t", "sshd -t",
                                    "systemctl try-reload-or-restart ssh.service", hubsetup.SSHD_READ,
                                    "tailscale set --auto-update"])
        self.assertEqual(self.checked, [None, hubsetup.SSHD_TEXT], "sshd checks before the write, and the new file")
        # The bytes that the owner's devops repository pins for /etc/npmrc (trust-anchors.tsv of its workers)
        self.assertEqual(hashlib.sha256((self.root / "etc/npmrc").read_bytes()).hexdigest(),
                         "519276feb13d043ab3c200e50cbc4136fc84c243d8cc74342afde0ce22fa502c")
        self.assertEqual(self.mode("/etc/npmrc"), 0o644)
        self.assertEqual(self.file("/home/fleet/.npmrc"), "min-release-age=7\n")
        self.assertEqual(self.mode("/home/fleet/.npmrc"), 0o600)
        self.assertEqual(lines, ["SSH takes keys only, with no X11 forwarding",
                                 "made npm take no package version newer than seven days (/etc/npmrc, "
                                 "/home/fleet/.npmrc)",
                                 "Tailscale updates itself", *self.NO_KERNEL_FILES])

    def test_a_second_run_writes_nothing_new(self):
        self.harden()
        before = {p: self.file(p) for p in (hubsetup.SSHD_HARDENING, "/etc/npmrc", "/home/fleet/.npmrc")}
        self.ran.clear()
        lines = self.harden()
        self.assertEqual({p: self.file(p) for p in before}, before)
        self.assertNotIn("sshd -t", self.ran, "an unchanged file needs no new check")
        self.assertEqual(lines[1], "npm takes no package version newer than seven days already")

    def test_a_server_where_no_account_has_an_ssh_key_keeps_password_login(self):
        (self.root / "root/.ssh/authorized_keys").write_text("# no key here\n\n")
        lines = self.harden()
        self.assertFalse((self.root / hubsetup.SSHD_HARDENING.lstrip("/")).exists())
        self.assertNotIn("sshd -t", self.ran)
        self.assertIn("SSH keeps password login: no account on this server has an SSH key", lines[0])
        self.assertEqual(self.file("/etc/npmrc"), "min-release-age=7\n", "npm's rule does not wait for SSH")
        (self.root / "home/admin/.ssh").mkdir(parents=True)
        (self.root / "home/admin/.ssh/authorized_keys").write_text(self.KEY)
        self.assertEqual(self.harden()[0], "SSH takes keys only, with no X11 forwarding", "a user's key counts too")

    def test_a_server_whose_openssh_does_not_run_gets_no_file_for_it(self):
        """A server that Tailscale's own SSH serves has OpenSSH masked: no password lets anybody in through it, and
        `sshd -t` fails there for want of the folder that its service makes."""
        self.answers["systemctl is-active ssh.service ssh.socket"] = (3, "inactive\ninactive", "")
        lines = self.harden()
        self.assertFalse((self.root / hubsetup.SSHD_HARDENING.lstrip("/")).exists())
        self.assertNotIn("sshd -t", self.ran)
        self.assertEqual(lines[0], "SSH: OpenSSH does not run on this server, so no password lets anybody in through it")
        self.assertEqual(self.file("/etc/npmrc"), "min-release-age=7\n")

    def test_ssh_whose_service_is_stopped_takes_keys_only_too(self):
        """**The first server that Add server made at a provider kept password login** (14 November 2026). Its image
        was older than an update of openssh-server, so the join's own security updates installed that update, which
        stops ssh.service and leaves ssh.socket to start it at the next connection. The join is one SSH session, so
        none came before the hardening. The service's own folder was gone, `sshd -t` stopped with "Missing privilege
        separation directory: /run/sshd", and the hardening read that as a refusal of its file and took the file
        back. Now sshd gets its folder first, so its check answers for the file, and the next connection starts sshd
        with it."""
        self.service_stopped()
        self.addCleanup(os.umask, os.umask(0o077))      # the folder's mode does not follow a narrow mode mask
        lines = self.harden()
        self.assertEqual(lines[0], "SSH takes keys only, with no X11 forwarding")
        self.assertEqual(self.file(hubsetup.SSHD_HARDENING), hubsetup.SSHD_TEXT)
        self.assertEqual(self.ran[:5], ["systemctl is-active ssh.service ssh.socket", "sshd -t", "sshd -t",
                                        "systemctl try-reload-or-restart ssh.service", hubsetup.SSHD_READ])
        self.assertEqual(self.mode("/run/sshd"), 0o755, "the folder as SSH's service makes it")
        # The service stopped again after a run (one more update): the file is there, and sshd -T still answers.
        self.service_stopped()
        self.ran.clear()
        self.assertEqual(self.harden()[0], "SSH takes keys only, with no X11 forwarding")
        self.assertNotIn("sshd -t", self.ran, "an unchanged file needs no new check")
        self.assertEqual(self.file(hubsetup.SSHD_HARDENING), hubsetup.SSHD_TEXT)

    def test_a_folder_of_sshd_that_cannot_be_made_leaves_the_server_as_it_was(self):
        """sshd's check is the proof that sshd starts with the new file. Where it cannot answer, nothing is written."""
        self.service_stopped()
        (self.root / "run").rmdir()
        lines = self.harden()
        self.assertEqual(lines[0], "SSH keeps its settings: sshd's own check fails on this server before any change "
                                   "(Missing privilege separation directory: /run/sshd)")
        self.assertEqual(self.checked, [None], "no file was there at the one check, and none came after it")
        self.assertFalse(self.hardening.exists())
        self.assertNotIn("systemctl try-reload-or-restart ssh.service", self.ran)

    def test_a_server_whose_own_sshd_files_fail_the_check_gets_no_file_and_sshds_own_words(self):
        """**sshd checks its files once before the write.** A check that fails already is a fault of the server's own
        files: the hardening writes nothing, and its line gives sshd's words and does not blame the new file. Until
        14 November 2026 the only check came after the write, so every failure read as "sshd refused the new file",
        also the one of a server whose check could not answer at all."""
        self.refused = self.OWN_FILES
        lines = self.harden()
        self.assertEqual(lines[0], "SSH keeps its settings: sshd's own check fails on this server before any change "
                                   "(/etc/ssh/sshd_config: line 130: Bad configuration option: PermitRootLogn "
                                   "/etc/ssh/sshd_config: terminating, 1 bad configuration options)",
                         "sshd's two lines, as one line of the join")
        self.assertEqual(self.checked, [None], "one check, with no file of the hardening there")
        self.assertFalse(self.hardening.exists())
        self.assertNotIn("systemctl try-reload-or-restart ssh.service", self.ran)
        self.assertEqual(self.file("/etc/npmrc"), "min-release-age=7\n", "npm's rule does not wait for SSH")
        # A file of this name that the server holds already stays as it is, byte for byte.
        old = "# the owner's own\nX11Forwarding no\n"
        self.hardening.write_text(old)
        self.checked.clear()
        self.assertIn("before any change", self.harden()[0])
        self.assertEqual((self.checked, self.hardening.read_text()), ([old], old))

    def test_a_file_that_sshd_refuses_is_taken_back(self):
        old = "# the owner's own\nX11Forwarding no\n"
        self.hardening.write_text(old)
        self.refused = self.NEW_FILE
        lines = self.harden()
        self.assertEqual(self.file(hubsetup.SSHD_HARDENING), old)
        self.assertEqual(self.checked, [old, hubsetup.SSHD_TEXT], "the check passed before the write, and not after")
        self.assertNotIn("systemctl try-reload-or-restart ssh.service", self.ran)
        self.assertEqual(lines[0], f"SSH keeps its settings: sshd refused the new file ({self.NEW_FILE})")
        self.hardening.unlink()
        self.harden()
        self.assertFalse(self.hardening.exists(), "a new file goes again")

    def test_an_earlier_file_that_lets_passwords_in_is_said_and_not_hidden(self):
        self.answers[hubsetup.SSHD_READ] = (0, self.HARDENED.replace("passwordauthentication no",
                                                                     "passwordauthentication yes"), "")
        self.assertEqual(self.harden()[0], "SSH does not take keys only yet: an earlier file of sshd sets "
                                           "passwordauthentication")

    def test_an_npm_file_of_the_owners_own_keeps_its_lines_and_its_own_rule(self):
        (self.root / "etc/npmrc").write_text("registry=https://registry.npmjs.org/")
        (self.root / "etc/npmrc").chmod(0o640)
        (self.root / "home/fleet/.npmrc").write_text("min-release-age = 14\n")
        lines = self.harden()
        self.assertEqual(self.file("/etc/npmrc"), "registry=https://registry.npmjs.org/\nmin-release-age=7\n")
        self.assertEqual(self.mode("/etc/npmrc"), 0o640)
        self.assertEqual(self.file("/home/fleet/.npmrc"), "min-release-age = 14\n")
        self.assertEqual(lines[1], "made npm take no package version newer than seven days (/etc/npmrc)")

    def test_tailscale_that_refuses_its_own_updates_is_said_and_stops_nothing(self):
        self.answers["tailscale set --auto-update"] = (1, "", "auto-updates are not supported on this platform")
        self.assertEqual(self.harden()[2], "Tailscale's own updates stay as they are: auto-updates are not supported "
                                           "on this platform")

    def test_the_check_says_what_it_would_do_and_changes_nothing(self):
        self.service_stopped()
        lines = self.harden(check=True)
        self.assertEqual(self.ran, ["systemctl is-active ssh.service ssh.socket"], "it only reads")
        self.assertFalse(self.sshd_run.exists(), "the check makes no folder for sshd either")
        self.assertFalse((self.root / hubsetup.SSHD_HARDENING.lstrip("/")).exists())
        self.assertFalse((self.root / "etc/npmrc").exists())
        self.assertEqual(lines, ["would make SSH take keys only, with no X11 forwarding",
                                 "would make npm take no package version newer than seven days (/etc/npmrc, "
                                 "/home/fleet/.npmrc)",
                                 "would turn on Tailscale's own updates", *self.NO_KERNEL_FILES])

    def test_the_join_takes_it_after_its_firewall_as_the_one_hardening_command(self):
        join = shell_function(KIT / "join.sh", "linux")
        self.assertLess(join.index('firewall "$ROOT_KIT"'), join.index('harden "$ROOT_KIT"'))
        self.assertIn('python3 "$1/hubsetup.py" harden --user "$WORKER"', shell_function(KIT / "join.sh", "harden"))
        for script in (SCRIPT, KIT / "join.sh"):
            self.assertNotIn("10-fleet-hardening", script.read_text(), f"{script.name} writes sshd's file itself")
            self.assertNotIn("min-release-age", script.read_text(), f"{script.name} writes npm's rule itself")

    def test_the_hub_installer_takes_it_after_its_security_updates_and_goes_on_when_it_fails(self):
        """**The first server of a fleet gets the same hardening as each server that joins.** hub.sh installs that
        server, and it never runs the join. Until 14 November 2026 only the join had the step: a hub's own server got
        the firewall and the security updates, and kept the SSH settings of its image. As root, the step runs the copy
        that the installer runs from, as the firewall does."""
        main = shell_function(SCRIPT, "main")
        steps = [line.strip() for line in main.splitlines() if re.fullmatch(r" {4}[a-z_]+", line)]
        self.assertEqual(steps[steps.index("updates"):],
                         ["updates", "harden", "tcp_window", "verify_step", "done_text"])
        body = shell_function(SCRIPT, "harden")
        self.assertIn('python3 "$tree/hubsetup.py" harden --user "$HUB_USER" </dev/null', body)
        self.assertNotIn("$kit", body, "the hub user's checkout is not root's to run")
        ran = 'tree=/tree\nreclaim=no\npython3() { echo "ran $*"; }\n'
        code, out = run_shell(body + "\nharden\nsay went on\n",
                              extra='tree=/tree\nreclaim=no\npython3() { echo "the stand-in failed"; return 1; }\n')
        self.assertEqual(code, 0, out)
        self.assertIn("Founderizer:   the hardening of this server did not finish: the lines above say why", out)
        self.assertIn("Founderizer: went on", out)
        code, out = run_shell(body + "\nharden\n", extra=ran)
        self.assertEqual((code, out.split("\n")[-2]), (0, "ran /tree/hubsetup.py harden --user fleet"))
        code, out = run_shell(body + "\nharden\n", extra=ran + "check=yes\n")
        self.assertEqual(code, 0, out)
        self.assertNotIn("\nran ", out, "the check runs nothing")
        self.assertIn("Founderizer:   would run: python3 /tree/hubsetup.py harden --user fleet\n", out)

    def test_a_second_claim_leaves_the_hubs_hardening_out(self):
        """`hub.sh --reclaim` is for an owner whose Mac is lost. The only SSH key of the hub's server can be that
        Mac's, so a hub from before the step, which a second claim then made take keys only, would let its owner in
        through its provider's console alone. A second claim changes the owner's address and nothing else."""
        body = shell_function(SCRIPT, "harden")
        ran = 'tree=/tree\nreclaim=yes\npython3() { echo "ran $*"; }\n'
        code, out = run_shell(body + "\nharden\nsay went on\n", extra=ran)
        self.assertEqual(code, 0, out)
        self.assertNotIn("\nran ", out, "a second claim runs no hardening")
        self.assertIn("Founderizer:   a second claim leaves this server's own settings as they are", out)
        self.assertIn("Founderizer: went on", out)
        code, out = run_shell(body + "\nharden\n", extra=ran + "check=yes\n")
        self.assertEqual(code, 0, out)
        self.assertNotIn("ran ", out)
        self.assertNotIn("would run", out)
        self.assertIn("Founderizer:   would leave this server's SSH, npm and Tailscale settings, its swap, its memory "
                      "limit and its restart settings as they are", out)

    def test_sshds_words_come_as_one_line_and_keep_their_end(self):
        """sshd says a fault of its files in two lines, and a long path makes them long. The join's line gives them
        as one line and cuts them at their start, because their end names the fault. sshd's error comes first, and
        its output only when the error holds no word."""
        self.assertEqual(hubsetup.one_line("a\n b\tc\n"), "a b c")
        self.assertEqual(hubsetup.one_line(None), "")
        words = "/etc/ssh/sshd_config.d/" + "x" * 300 + ".conf: line 1: Bad configuration option: Nope"
        self.assertEqual(hubsetup.one_line(words), words[-200:])

        def run(script, timeout=120):
            return (255, "the words on standard output", " \n") if script == "sshd -t" else self.run_cmd(script)
        with contextlib.redirect_stdout(io.StringIO()):
            lines = hubsetup.harden(run=run, root=str(self.root), account=self.account)
        self.assertEqual(lines[0], "SSH keeps its settings: sshd's own check fails on this server before any change "
                                   "(the words on standard output)")
        # The same for the line of a file that sshd refuses after the write: the first check passes, the second fails.
        checks = []

        def refuses(script, timeout=120):
            if script != "sshd -t":
                return self.run_cmd(script)
            checks.append(script)
            return (0, "", "") if len(checks) == 1 else (255, "the fault of the file on standard output", "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            lines = hubsetup.harden(run=refuses, root=str(self.root), account=self.account)
        self.assertEqual(lines[0], "SSH keeps its settings: sshd refused the new file (the fault of the file on "
                                   "standard output)")
        self.assertEqual((len(checks), self.hardening.exists()), (2, False))

    def test_both_installers_take_the_hardening(self):
        """A step that is for every server stands in both installers: join.sh for each server that joins, and hub.sh
        for the first server of a fleet. Each runs the one command of its own copy, for its own service user."""
        for script, caller, command in ((KIT / "join.sh", "linux", 'python3 "$1/hubsetup.py" harden --user "$WORKER"'),
                                        (SCRIPT, "main", 'python3 "$tree/hubsetup.py" harden --user "$HUB_USER"')):
            self.assertRegex(shell_function(script, caller), r"(?m)^ {4}harden( |$)", f"{script.name} runs no hardening")
            self.assertIn(command, shell_function(script, "harden"), script.name)

    # How the session that runs the hardening logged in (14 November 2026). The run's own process is under the test's
    # folder (/proc/self and the processes above it), and the journal is self.entries, which `journalctl` reads.

    KEEP = ("SSH keeps password login: the session that runs this step logged in with a password, so its owner may "
            "hold no key that this server takes. Log in with an SSH key and run it again.")
    ALREADY = ("SSH takes keys only already: sshd's own files let nobody in with a password, but the session that runs "
               "this step logged in with a password, so its next login with one is refused. Before you log out, add an "
               "SSH key that you hold to ~{}/.ssh/authorized_keys.")
    # sshd's lines as the hardening reads them: this start's only (process ids begin again at each start), of root's
    # processes that the journal names sshd or sshd-session, with the fields that the journal sets itself, one JSON
    # object each (measured on Ubuntu 24.04 and 26.04)
    LOG = ("journalctl -b -q --no-pager -o json --output-fields=_PID,_UID,_COMM,MESSAGE _UID=0 _COMM=sshd "
           "_COMM=sshd-session")
    TODAY = ["systemctl is-active ssh.service ssh.socket", "sshd -t", "sshd -t",
             "systemctl try-reload-or-restart ssh.service", hubsetup.SSHD_READ, "tailscale set --auto-update"]
    HARDENS = "SSH takes keys only, with no X11 forwarding"

    @staticmethod
    def logged(pid, method, port, name="sshd", user="root", address="100.64.0.7"):
        """sshd's "Accepted" line in the journal, with the fields that the journal sets itself."""
        return {"_PID": str(pid), "_UID": "0", "_COMM": name,
                "MESSAGE": f"Accepted {method} for {user} from {address} port {port} ssh2"
                           + (": ED25519 SHA256:ExampleFingerprintOfTheTestKey" if method == "publickey" else "")}

    def journalctl(self, script):
        """journalctl over self.entries: its matches (FIELD=value, where the values of one field are alternatives),
        -n, its output (-o json, or else short-iso) and a `grep -F` after it, as the real one does them."""
        command, _bar, grep = script.partition(" | grep -F ")
        words = shlex.split(command)
        matches = {}
        for key, value in (word.split("=", 1) for word in words if re.fullmatch(r"[A-Z_]+=\S*", word)):
            matches.setdefault(key, set()).add(value)
        rows = [entry for entry in self.entries                 # a string stands as it is, in every output
                if isinstance(entry, str) or all(entry.get(key) in values for key, values in matches.items())]
        if "-n" in words:
            rows = rows[-int(words[words.index("-n") + 1]):]
        lines = [entry if isinstance(entry, str) else json.dumps(entry) if "json" in words else
                 f"2026-11-14T14:08:29+00:00 app-1 {entry['_COMM']}[{entry['_PID']}]: {entry['MESSAGE']}"
                 for entry in rows]
        return 0, "\n".join(line for line in lines if not grep or shlex.split(grep)[0] in line), ""

    def in_session(self, *above, connection=None, cgroup="0::/init.scope"):
        """This run's own process in /proc: `above` are the processes above it, the nearest first, each "<id> <name>",
        and the system's first process comes after them. `connection` is SSH_CONNECTION in its environment as it
        started, and `cgroup` its cgroup."""
        shutil.rmtree(self.root / "proc", ignore_errors=True)
        chain = [("self", "python3"), *(tuple(process.split()) for process in above), ("1", "systemd")]
        for (pid, name), (parent, _name) in zip(chain, chain[1:] + [("0", "")]):
            (self.root / "proc" / pid).mkdir(parents=True)
            (self.root / "proc" / pid / "status").write_text(f"Name:\t{name}\nUmask:\t0022\nState:\tS (sleeping)\n"
                                                             f"PPid:\t{parent}\nUid:\t0\t0\t0\t0\n")
        environ = "LANG=C.UTF-8\0HOME=/root\0"
        if connection:
            address, port, _server, server_port = connection.split()
            environ += f"SSH_CLIENT={address} {port} {server_port}\0SSH_CONNECTION={connection}\0"
        (self.root / "proc/self/environ").write_bytes(environ.encode())
        (self.root / "proc/self/cgroup").write_text(cgroup + "\n")

    def keys_only_already(self, *earlier):
        """sshd's own files as Ubuntu has them, with this step's file in place: sshd_config reads its folder first.
        `earlier` are lines of a file of the owner's own that comes before this step's."""
        (self.root / "etc/ssh/sshd_config").write_text(
            f"Include {self.root}/etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\n")
        self.hardening.write_text(hubsetup.SSHD_TEXT)
        if earlier:
            (self.root / "etc/ssh/sshd_config.d/05-owner.conf").write_text("".join(line + "\n" for line in earlier))

    def test_a_session_that_logged_in_with_a_password_keeps_password_login(self):
        """**A person who logs in over SSH with a password and runs the join line or hub.sh keeps password login** (14
        November 2026). `has_ssh_key` counts any key line of any account, also one that this person does not hold (the
        provider's key of the server's creation, a lost Mac's key), so they ended with keys only and no key, and only
        the provider's console was left. sshd says how the session logged in, in the line of the session's own
        process, which is above each command of the session: on Ubuntu 24.04, root's command runs right under it."""
        self.service_stopped()
        self.in_session("718 sshd", "701 sshd")
        self.entries = [self.logged(703, "publickey", 37438), self.logged(718, "password", 37450)]
        lines = self.harden()
        self.assertEqual(lines[0], self.KEEP)
        self.assertFalse(self.hardening.exists())
        self.assertFalse(self.sshd_run.exists(), "no folder for sshd either")
        self.assertEqual(self.ran, ["systemctl is-active ssh.service ssh.socket", self.LOG + " _PID=718 _PID=701",
                                    "tailscale set --auto-update"])
        self.assertEqual(self.file("/etc/npmrc"), "min-release-age=7\n", "npm's rule does not wait for SSH")
        # Where no account has a key, the step says that as before, and it reads no log.
        (self.root / "root/.ssh/authorized_keys").write_text("")
        self.ran.clear()
        self.assertIn("SSH keeps password login: no account on this server has an SSH key", self.harden()[0])
        self.assertFalse([script for script in self.ran if script.startswith("journalctl")])

    # The firewall step runs before this one and keeps the rules of a firewall that was on. Where password login stays
    # and those rules let SSH in from the internet, the line says both (30 December 2026).
    TRY_PASSWORDS = " Your own firewall rules let SSH in from the internet, so anybody there can try passwords."
    MAY_TRY = (" This step cannot tell whether your own firewall rules let SSH in from the internet. If they do, "
               "anybody there can try passwords.")
    NO_KEY = ("SSH keeps password login: no account on this server has an SSH key, and a server that takes keys only "
              "would let nobody in")

    def firewall_with(self, rules, port="22", enabled="yes", sshd=None):
        """ufw on this server, with `rules` as ufw prints them, and sshd on `port`, or with `sshd` as its answer."""
        (self.root / "etc/ufw").mkdir(exist_ok=True)
        (self.root / "etc/ufw/ufw.conf").write_text(f"ENABLED={enabled}\nLOGLEVEL=low\n")
        self.answers[hubsetup.UFW_READ] = (0, rules and "Status: active\nDefault: deny (incoming), allow (outgoing), "
                                                        "disabled (routed)\n\n" + rules, "")
        said, bench = sshd or f"port {port}\nlistenaddress 0.0.0.0:{port}\n" * bool(port), type(self).run_cmd

        def run_cmd(script, timeout=120):
            answer = bench(self, script, timeout)
            return shell_of_sshd(script, said) if script.startswith(hubsetup.SSHD_READ + " ") else answer
        self.run_cmd = run_cmd

    def test_password_login_with_ssh_open_to_the_internet_is_said_in_both_cases(self):
        self.firewall_with("22/tcp                     ALLOW IN    Anywhere\n")
        self.in_session("718 sshd", "701 sshd")
        self.entries = [self.logged(718, "password", 37450)]
        self.assertEqual(self.harden()[0], self.KEEP + self.TRY_PASSWORDS)
        (self.root / "root/.ssh/authorized_keys").write_text("")
        self.assertEqual(self.harden()[0], self.NO_KEY + "." + self.TRY_PASSWORDS)
        self.firewall_with("2222/tcp                   LIMIT IN    Anywhere\n", port="2222")
        self.assertEqual(self.harden()[0], self.NO_KEY + "." + self.TRY_PASSWORDS)
        self.firewall_with("2222/tcp                   ALLOW IN    Anywhere\n",
                           sshd="port 22\naddressfamily any\nlistenaddress 0.0.0.0:2222\n")
        self.assertEqual(self.harden()[0], self.NO_KEY + "." + self.TRY_PASSWORDS, "`ListenAddress 0.0.0.0:2222`")

    def test_each_spelling_that_turns_ufw_on_counts_as_on(self):
        """ufw drops the quotes and the case of ENABLED in its ufw.conf, and `ufw enable` leaves that line as it is where
        the firewall was on already."""
        (self.root / "root/.ssh/authorized_keys").write_text("")
        for enabled, more in (('"yes"', "." + self.TRY_PASSWORDS), ("YES", "." + self.TRY_PASSWORDS), ('"no"', "")):
            with self.subTest(enabled):
                self.firewall_with("22/tcp                     ALLOW IN    Anywhere\n", enabled=enabled)
                self.assertEqual(self.harden()[0], self.NO_KEY + more)

    def test_password_login_with_ssh_closed_to_the_internet_keeps_its_words(self):
        (self.root / "root/.ssh/authorized_keys").write_text("")
        for rules in ("443/tcp                    ALLOW IN    Anywhere\n",
                      "22/tcp                     ALLOW IN    203.0.113.4\n"):
            self.firewall_with(rules)
            self.assertEqual(self.harden()[0], self.NO_KEY)
        self.firewall_with("22/tcp                     ALLOW IN    Anywhere\n", enabled="no")
        self.assertEqual(self.harden()[0], self.NO_KEY, "a firewall that is off has no rules to name")

    def test_password_login_with_rules_that_cannot_be_read_says_so(self):
        (self.root / "root/.ssh/authorized_keys").write_text("")
        self.firewall_with("")
        self.assertEqual(self.harden()[0], self.NO_KEY + "." + self.MAY_TRY)
        self.firewall_with("22/tcp on eth0             ALLOW IN    Anywhere\n")
        self.assertEqual(self.harden()[0], self.NO_KEY + "." + self.MAY_TRY)
        self.firewall_with("22/tcp on eth0             ALLOW IN    Anywhere\n"
                           "443/tcp                    ALLOW IN    Anywhere\n")
        self.assertEqual(self.harden()[0], self.NO_KEY + "." + self.MAY_TRY)
        self.firewall_with("2222/tcp                   ALLOW IN    Anywhere\n", port="")
        self.assertEqual(self.harden()[0], self.NO_KEY + "." + self.MAY_TRY, "sshd did not say its port")
        self.firewall_with("53/udp                     ALLOW IN    Anywhere\n", port="")
        self.assertEqual(self.harden()[0], self.NO_KEY, "SSH uses TCP, and no rule lets TCP in")

    def test_a_file_of_the_servers_own_that_keeps_passwords_on_gets_the_words_too(self):
        self.firewall_with("22/tcp                     ALLOW IN    Anywhere\n")
        self.answers[hubsetup.SSHD_READ] = (0, self.HARDENED.replace("passwordauthentication no",
                                                                    "passwordauthentication yes"), "")
        self.assertEqual(self.harden()[0], "SSH does not take keys only yet: an earlier file of sshd sets "
                                           "passwordauthentication." + self.TRY_PASSWORDS)

    def test_a_match_block_that_keeps_passwords_on_gets_the_words_too(self):
        """The files say keys only up to their first Match block, and sshd itself says that root may use a password."""
        self.match_block_with_passwords()
        self.assertEqual(self.harden()[0], "SSH does not take keys only yet: an earlier file of sshd sets "
                                           "passwordauthentication." + self.TRY_PASSWORDS)

    def match_block_with_passwords(self):
        self.firewall_with("22/tcp                     ALLOW IN    Anywhere\n")
        self.keys_only_already()
        config = self.root / "etc/ssh/sshd_config"
        config.write_text(config.read_text() + "Match User root\n    PasswordAuthentication yes\n")
        self.answers[hubsetup.SSHD_READ] = (0, self.HARDENED.replace("passwordauthentication no",
                                                                    "passwordauthentication yes"), "")

    def test_a_match_block_counts_too_where_no_account_has_a_key(self):
        self.match_block_with_passwords()
        (self.root / "root/.ssh/authorized_keys").write_text("")
        self.assertEqual(self.harden()[0], self.NO_KEY + "." + self.TRY_PASSWORDS)

    def test_an_sshd_that_never_answers_leaves_the_words_of_its_files(self):
        """sshd's files say keys only and no account has a key: sshd is asked once more, and its silence stops nothing."""
        self.match_block_with_passwords()
        (self.root / "root/.ssh/authorized_keys").write_text("")

        def run(script, timeout=120):
            if script == hubsetup.SSHD_READ:
                raise subprocess.TimeoutExpired(script, timeout)
            return self.run_cmd(script, timeout)
        said = hubsetup.harden_part("SSH", hubsetup.harden_ssh_words, False, run, str(self.root))
        self.assertEqual(said, self.NO_KEY)

    def test_a_late_read_that_stops_leaves_the_words_of_what_was_done(self):
        """The words of the SSH part are ready when the ports and the rules are read: a read that runs out of its time
        takes nothing from them. Without sshd's own port no rule tells whether SSH is open."""
        (self.root / "root/.ssh/authorized_keys").write_text("")
        self.firewall_with("22/tcp                     ALLOW IN    Anywhere\n")
        for late in ("^port", "ufw status"):
            def run(script, timeout=120, late=late):
                if late in script:
                    raise subprocess.TimeoutExpired(script, timeout)
                return self.run_cmd(script, timeout)
            with self.subTest(late):
                said = hubsetup.harden_part("SSH", hubsetup.harden_ssh_words, False, run, str(self.root))
                self.assertEqual(said, self.NO_KEY + "." + self.MAY_TRY)

    def test_keys_only_gets_no_word_of_the_firewall(self):
        self.firewall_with("22/tcp                     ALLOW IN    Anywhere\n")
        self.assertEqual(self.harden()[0], self.HARDENS)
        self.assertNotIn(hubsetup.UFW_READ, self.ran)
        self.keys_only_already()
        self.in_session("718 sshd", "701 sshd")
        self.entries = [self.logged(718, "password", 37450)]
        self.assertEqual(self.harden()[0], self.ALREADY.format("root"))
        self.assertNotIn(hubsetup.UFW_READ, self.ran)

    def test_keyboard_interactive_and_an_empty_password_keep_it_too_also_through_sudo(self):
        """sshd's keyboard-interactive login asks for the same password through PAM, and "none" is a login with an
        empty password: keys only takes both away. A user who becomes root with `sudo -n -i -- /bin/sh -c` has the
        session's sshd processes above the step too: on Ubuntu 26.04 (OpenSSH 10.2) the line is the one of
        `sshd-session: admin [priv]`, which is above `sshd-session: admin@notty`."""
        self.in_session("931 sh", "929 sudo", "928 sshd-session", "903 sshd-session", "736 sshd")
        for method in ("keyboard-interactive/pam", "none"):
            self.entries = [self.logged(903, method, 52710, name="sshd-session", user="admin")]
            self.assertEqual(self.harden()[0], self.KEEP, method)
            self.assertFalse(self.hardening.exists(), method)

    def test_a_session_that_logged_in_with_a_key_hardens_as_before(self):
        """The Mac app logs in with its own key, and the owner MCP in BatchMode: their installs harden as before."""
        self.in_session("750 sshd-session", "738 sshd-session", "736 sshd")
        self.entries = [self.logged(738, "publickey", 47994, name="sshd-session"),
                        self.logged(756, "password", 48002, name="sshd-session"),      # another session's line
                        # what the journal can also give: a message that is not text, an entry with no message, a line
                        # that is not JSON. None of them is a line of the session.
                        dict(self.logged(738, "password", 47994, name="sshd-session"), MESSAGE=[65, 99, 99]),
                        {"_PID": "738", "_UID": "0", "_COMM": "sshd-session"}, "-- No entries --", "[738]"]
        self.assertEqual(self.harden()[0], self.HARDENS)
        self.assertEqual(self.file(hubsetup.SSHD_HARDENING), hubsetup.SSHD_TEXT)
        self.assertEqual(self.ran, self.TODAY[:1] + [self.LOG + " _PID=750 _PID=738 _PID=736"] + self.TODAY[1:])

    def test_a_run_with_no_line_of_its_session_hardens_as_before(self):
        """No line of the session: a log that this system does not keep, or the server's console, whose logind
        session's leader is `login`. A command that no session started (a container's own command, cloud-init) has
        nothing to look for, so it reads no log at all."""
        self.in_session("718 sshd", "701 sshd")
        self.entries = [self.logged(756, "password", 48002)]
        self.assertEqual(self.harden()[0], self.HARDENS)
        self.assertIn(self.LOG + " _PID=718 _PID=701", self.ran)
        self.hardening.unlink()
        self.in_session("1102 bash", "1088 login", cgroup="0::/user.slice/user-0.slice/session-1.scope")
        self.answers["loginctl show-session -p Leader --value 1"] = (0, "1088", "")
        self.assertEqual(self.harden()[0], self.HARDENS)
        self.hardening.unlink()
        self.in_session()
        self.ran.clear()
        self.assertEqual(self.harden()[0], self.HARDENS)
        self.assertEqual(self.ran, self.TODAY, "it reads no log")

    def test_a_detached_run_finds_its_session_by_ssh_connection(self):
        """A run that was started detached (`setsid sh -c '...' &`) has no sshd process above it once its session
        ends: its parent is the system's first process. Without a logind session (a system with no pam_systemd), its
        environment still holds SSH_CONNECTION, whose client address and port stand in the session's line. Both
        decide: the same address has other sessions, and so can the port."""
        self.in_session("917 sh", connection="100.64.0.7 59858 100.64.0.9 22", cgroup="0::/system.slice/ssh.service")
        self.entries = [self.logged(896, "password", 59858), self.logged(901, "publickey", 59860)]
        self.assertEqual(self.harden()[0], self.KEEP)
        self.assertFalse(self.hardening.exists())
        self.entries = [self.logged(896, "publickey", 59858), self.logged(901, "password", 59860),
                        self.logged(990, "password", 59858, address="100.64.0.8")]
        self.assertEqual(self.harden()[0], self.HARDENS)

    def test_a_detached_run_through_sudo_finds_its_session_by_logind(self):
        """`sudo -i` clears SSH_CONNECTION (sudo 1.9.15 on Ubuntu 24.04 and sudo-rs 0.2.13 on 26.04, measured), so a
        detached run through sudo has neither an sshd process above it nor that variable. It keeps the cgroup of its
        session, and logind keeps the session while one of its processes runs, with the process that logged the
        session's line as its leader."""
        self.in_session("1020 sh", cgroup="0::/user.slice/user-1001.slice/session-c8.scope")
        self.answers["loginctl show-session -p Leader --value c8"] = (0, "999", "")
        self.entries = [self.logged(999, "password", 52744, name="sshd-session", user="dev")]
        self.assertEqual(self.harden()[0], self.KEEP)
        self.assertIn("loginctl show-session -p Leader --value c8", self.ran)
        self.entries = [self.logged(999, "publickey", 52744, name="sshd-session", user="dev")]
        self.assertEqual(self.harden()[0], self.HARDENS)
        # loginctl's words that are not a process id name no process
        self.answers["loginctl show-session -p Leader --value c8"] = (0, "Failed to get session", "")
        self.entries = [self.logged(999, "password", 52744, name="sshd-session", user="dev")]
        self.ran.clear()
        self.assertEqual(self.harden()[0], self.HARDENS)
        self.assertFalse([script for script in self.ran if script.startswith("journalctl")])

    def test_the_surest_sign_decides_and_its_newest_line_counts(self):
        """An sshd process above the run is the surest sign, then the leader of its logind session (both by process
        id), then SSH_CONNECTION. Each takes its newest line: a process id or a client's port can have served an older
        session."""
        self.in_session("703 sshd", "701 sshd", connection="100.64.0.7 59858 100.64.0.9 22",
                        cgroup="0::/user.slice/user-0.slice/session-26.scope")
        self.answers["loginctl show-session -p Leader --value 26"] = (0, "896", "")
        self.entries = [self.logged(703, "password", 41000), self.logged(703, "publickey", 41001),
                        self.logged(896, "password", 59858)]
        self.assertEqual(self.harden()[0], self.HARDENS)
        # No sshd process above the run: logind's leader decides before SSH_CONNECTION, by its newest line.
        self.in_session("917 sh", connection="100.64.0.7 59858 100.64.0.9 22",
                        cgroup="0::/user.slice/user-0.slice/session-26.scope")
        self.answers["loginctl show-session -p Leader --value 26"] = (0, "920", "")
        self.entries = [self.logged(880, "password", 59858), self.logged(896, "publickey", 59858),
                        self.logged(920, "publickey", 59900), self.logged(920, "password", 59901)]
        self.assertEqual(self.harden()[0], self.KEEP)
        # No line of logind's leader: SSH_CONNECTION decides, by its newest line.
        self.entries = self.entries[:2]
        self.assertEqual(self.harden()[0], self.HARDENS)

    def test_words_that_a_user_or_a_client_writes_in_sshds_log_change_nothing(self):
        """**Words in sshd's log are not proof** (round 1 of the check of 14 November 2026). A user with no root reads
        the client's port of an open SSH connection in /proc/net/tcp and sends "Accepted password for root from
        <address> port <port> ssh2" to /dev/log from its own program named sshd: the journal names it sshd too, but
        with that user's id. A client with no account offers a key exchange method named with sshd's words, which
        sshd logs in its own line of root's. And /var/log/auth.log keeps a line under the process id that its sender
        names. None of them may change what the step does."""
        # A key session started the step detached, on a system with no logind session: SSH_CONNECTION decides.
        self.in_session("917 sh", connection="100.64.0.7 59858 100.64.0.9 22", cgroup="0::/system.slice/ssh.service")
        self.entries = [self.logged(896, "publickey", 59858),
                        dict(self.logged(1440, "password", 59858), _UID="1003", SYSLOG_PID="896")]
        self.assertEqual(self.harden()[0], self.HARDENS)
        # A client's offer of a key exchange method, which sshd logs from a process of root's
        offer = ("Unable to negotiate with 100.64.0.8 port 41000: no matching key exchange method found. Their offer: "
                 "x sshd[703]: Accepted password for root from 100.64.0.7 port 37438 ssh2 [preauth]")
        self.hardening.unlink()
        self.in_session("703 sshd", "701 sshd", connection="100.64.0.7 37438 100.64.0.9 22")
        self.entries = [self.logged(703, "publickey", 37438), dict(self.logged(1069, "x", 0), MESSAGE=offer)]
        self.assertEqual(self.harden()[0], self.HARDENS)
        self.hardening.unlink()
        self.in_session("917 sh", connection="100.64.0.7 37438 100.64.0.9 22", cgroup="0::/system.slice/ssh.service")
        self.assertEqual(self.harden()[0], self.HARDENS)
        # auth.log is not read, also where the journal keeps no line of the session
        self.hardening.unlink()
        self.in_session("718 sshd", "701 sshd")
        (self.root / "var/log").mkdir(parents=True)
        (self.root / "var/log/auth.log").write_text(
            "2026-11-14T14:14:28.901231+00:00 app-1 sshd[718]: Accepted password for root from 100.64.0.7 port 37450 "
            "ssh2\n")
        self.entries = []
        self.assertEqual(self.harden()[0], self.HARDENS)

    def test_a_read_of_the_log_that_runs_out_of_time_finds_no_line_and_the_step_goes_on(self):
        """**A read of the log has a time, and its end is no line** (round 1 of the check). sshd collects a line from
        each failed login of the internet: a read of all of sshd's lines of this start took 9.0 s at a million of
        them, and one that took longer than its command's time ended the whole step with no line of SSH, npm or
        Tailscale, where the code before hardened the server. The step goes on as before when a read runs out."""
        self.in_session("718 sshd", "701 sshd", cgroup="0::/user.slice/user-0.slice/session-5.scope")
        self.answers["loginctl show-session -p Leader --value 5"] = (0, "718", "")
        self.entries = [self.logged(718, "password", 37450)]
        for slow in (("journalctl",), ("loginctl", "journalctl")):
            self.slow = slow
            self.ran.clear()
            if self.hardening.exists():
                self.hardening.unlink()
            npm = ("made npm take no package version newer than seven days (/etc/npmrc, /home/fleet/.npmrc)"
                   if slow == ("journalctl",) else "npm takes no package version newer than seven days already")
            self.assertEqual(self.harden(), [self.HARDENS, npm, "Tailscale updates itself", *self.NO_KERNEL_FILES],
                             slow)
        self.assertEqual({self.waits[script] for script in self.ran if script.startswith(("journalctl", "loginctl"))},
                         {30}, "each read of the log has 30 seconds")

    def test_each_read_of_the_log_is_by_process_id_or_of_sshds_newest_lines(self):
        """The two forms of the read (round 1 of the check). By process id, it takes the journal's own index: 0.00 s at
        a journal of a million lines of sshd. By the client, it takes sshd's newest 100,000 lines only. No read takes
        every line of sshd of this start."""
        self.in_session("928 sshd-session", "903 sshd-session", "736 sshd", connection="100.64.0.7 52710 100.64.0.9 22",
                        cgroup="0::/user.slice/user-1001.slice/session-c3.scope")
        self.answers["loginctl show-session -p Leader --value c3"] = (0, "903", "")
        self.harden()
        self.assertEqual([script for script in self.ran if script.startswith("journalctl")],
                         [self.LOG + " _PID=928 _PID=903 _PID=736", self.LOG + " -n 100000"])
        # The read of the newest lines finds the client's line at the 100,000th line of sshd's from the end, and not
        # before it. The lines of root's other programs do not count.
        self.in_session("917 sh", connection="100.64.0.7 59858 100.64.0.9 22", cgroup="0::/system.slice/ssh.service")
        noise = [{"_PID": str(5000 + n), "_UID": "0", "_COMM": "sshd",
                  "MESSAGE": f"Failed password for invalid user admin from 192.0.2.{n % 250} port {1024 + n} ssh2"}
                 for n in range(99999)]
        cron = {"_PID": "4000", "_UID": "0", "_COMM": "cron", "MESSAGE": "(root) CMD (example)"}
        for more, said in ((0, self.KEEP), (1, self.HARDENS)):
            self.entries = [self.logged(896, "password", 59858)] + noise + noise[:more] + [cron]
            self.assertEqual(self.harden()[0], said, f"the client's line with {len(self.entries) - 2} of sshd after it")

    def test_a_password_session_on_a_server_that_takes_keys_only_already_is_told_what_holds(self):
        """**The words say what holds** (round 1 of the check). A person's password session is open while a key
        session hardens the server (another run, the Mac app's own repair). When that person then runs the step, sshd's
        files let nobody in with a password already: their next login with one is refused, and the step tells them to
        put a key of their own in place before they log out. Nothing is written, and sshd is not reloaded. Where an
        earlier file of the owner's own lets passwords in, password login does stay, and the step says so."""
        self.keys_only_already()
        self.in_session("1302 sh", "1301 sudo", "1290 sshd", "1278 sshd", "701 sshd")
        self.entries = [self.logged(1278, "password", 50112, user="dev")]
        self.ran.clear()
        self.assertEqual(self.harden()[0], self.ALREADY.format("dev"))
        self.assertEqual(self.hardening.read_text(), hubsetup.SSHD_TEXT)
        self.assertFalse([script for script in self.ran if script.startswith(("sshd", "systemctl try"))])
        self.assertEqual(self.harden(check=True)[0], self.ALREADY.format("dev"))
        (self.root / "etc/ssh/sshd_config.d/05-owner.conf").write_text("PasswordAuthentication yes\n")
        self.assertEqual(self.harden()[0], self.KEEP)

    def test_the_check_reads_the_session_and_changes_nothing_in_each_case(self):
        """`harden --check` reads how the session logged in and says what it would do, and it changes nothing: no file
        of sshd's, no folder for sshd, no reload, no file of npm's."""
        would = "would make SSH take keys only, with no X11 forwarding"
        cases = [(("718 sshd", "701 sshd"), {}, [self.logged(718, "password", 37450)], self.KEEP),
                 (("903 sshd-session", "736 sshd"), {},
                  [self.logged(903, "keyboard-interactive/pam", 52710, name="sshd-session")], self.KEEP),
                 (("703 sshd", "701 sshd"), {}, [self.logged(703, "publickey", 37438)], would),
                 (("703 sshd", "701 sshd"), {}, [], would),
                 (("917 sh",), {"connection": "100.64.0.7 59858 100.64.0.9 22"},
                  [self.logged(896, "password", 59858)], self.KEEP),
                 (("1020 sh",), {"cgroup": "0::/user.slice/user-1001.slice/session-c8.scope"},
                  [self.logged(999, "password", 52744, name="sshd-session")], self.KEEP)]
        self.answers["loginctl show-session -p Leader --value c8"] = (0, "999", "")
        self.service_stopped()
        for above, where, entries, said in cases:
            self.in_session(*above, **where)
            self.entries = entries
            self.ran.clear()
            self.assertEqual(self.harden(check=True)[0], said, above)
            self.assertEqual([script for script in self.ran
                              if not script.startswith(("systemctl is-active", "journalctl", "loginctl"))], [], above)
            self.assertFalse(self.hardening.exists(), above)
            self.assertFalse(self.sshd_run.exists(), above)
            self.assertFalse((self.root / "etc/npmrc").exists(), above)


class HardenMemory(unittest.TestCase):
    """The memory parts of hubsetup.py harden (the owner, 17 November 2026, after three servers of 4 GB with no swap ran
    out of memory and each repair came to the owner as a root command): a swap file as a reserve, and one limit for all
    users' processes together, so that a job that takes all the memory is ended and the server still answers. The
    kernel's files and the server's own are under a folder of the test's own, and each command answers from a
    stand-in that does what the real one leaves behind."""

    GIB = 1 << 30
    FSTAB = "LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,commit=30,errors=remount-ro\t0 1\n"
    HEAD = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
    LIMITED = "3473678336\n"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-memory-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        for folder in ("proc", "etc", "sys/fs/cgroup/user.slice"):
            (self.root / folder).mkdir(parents=True)
        (self.root / "proc/swaps").write_text(self.HEAD)
        (self.root / "proc/meminfo").write_text("MemTotal:        3910656 kB\nMemFree:          171428 kB\n")
        (self.root / "etc/fstab").write_text(self.FSTAB)
        self.limit = self.root / "sys/fs/cgroup/user.slice/memory.max"
        self.limit.write_text("max\n")
        self.ran, self.fails, self.system, self.free = [], {}, "ext2/ext3\n", 30 * self.GIB
        self.slow, self.made = (), None
        patcher = patch.object(hubsetup, "disk_free", lambda path: self.free)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cmd(self, script, timeout=120):
        """Each command as the real one leaves the server: swapon puts the file into the kernel's list, swapoff takes
        it out, and systemd's reload makes the kernel's limit follow the file that is written."""
        self.ran.append(script)
        if script.split()[0] in self.slow:
            raise subprocess.TimeoutExpired(script, timeout)
        if script.startswith("fallocate "):     # the file as the first command finds it: there, and for root only
            self.made = (self.root / "swapfile").stat().st_mode & 0o777
        if script.split()[0] in self.fails:
            return self.fails[script.split()[0]]
        if script == "stat -f -c %T /":
            return 0, self.system, ""
        if script == "swapon /swapfile":
            (self.root / "proc/swaps").write_text(self.HEAD + "/swapfile  file\t\t4194300\t\t0\t\t-2\n")
        if script == "swapoff /swapfile":
            (self.root / "proc/swaps").write_text(self.HEAD)
        if script == "systemctl daemon-reload" and (self.root / hubsetup.MEMORY_LIMIT.lstrip("/")).exists():
            self.limit.write_text(self.LIMITED)
        return 0, "", ""

    def swap(self, check=False):
        return hubsetup.harden_swap(check, self.run_cmd, str(self.root))

    def memory(self, check=False):
        return hubsetup.harden_memory(check, self.run_cmd, str(self.root))

    def file(self, path):
        return (self.root / path.lstrip("/")).read_text()

    def mode(self, path):
        return (self.root / path.lstrip("/")).stat().st_mode & 0o777

    def test_a_server_with_no_swap_gets_a_file_as_large_as_its_memory_and_keeps_it_over_a_start(self):
        self.assertEqual(self.swap(), "added a swap file of 4 GiB (/swapfile), as a reserve")
        self.assertEqual(self.ran, ["stat -f -c %T /", f"fallocate -l {4 * self.GIB} /swapfile", "mkswap -q /swapfile",
                                    "swapon /swapfile", "sysctl -q -p /etc/sysctl.d/60-fleet-swap.conf"])
        self.assertEqual((self.made, self.mode("/swapfile")), (0o600, 0o600), "for root only, from before it has any size")
        self.assertEqual(self.file("/etc/fstab"), self.FSTAB + "/swapfile none swap sw 0 0\n")
        self.assertEqual(self.file(hubsetup.SWAP_SYSCTL), hubsetup.SWAP_SYSCTL_TEXT)
        self.assertIn("\nvm.swappiness = 10\n", hubsetup.SWAP_SYSCTL_TEXT)
        self.assertEqual(self.mode(hubsetup.SWAP_SYSCTL), 0o644)
        # A second run reads the kernel's list and changes nothing.
        del self.ran[:]
        self.assertEqual(self.swap(), "this server has swap already (/swapfile)")
        self.assertEqual((self.ran, self.file("/etc/fstab").count("swap sw")), ([], 1))

    def test_a_server_s_own_swappiness_stays_beside_a_new_swap_file(self):
        """Bug: the step sets vm.swappiness=10 with its new swap file over a value of the server's own: one in another
        sysctl file, in a file at this step's own name, behind a link there, or one that only the kernel holds."""
        path, live = self.root / hubsetup.SWAP_SYSCTL.lstrip("/"), self.root / "proc/sys/vm/swappiness"
        live.parent.mkdir(parents=True)
        path.parent.mkdir(parents=True)
        other = path.with_name("99-own.conf")

        def again(value="60\n"):
            "The server with no swap file again, and what the step then says."
            for name in (path, other, self.root / "swapfile"):
                name.unlink(missing_ok=True)
            (self.root / "etc/fstab").write_text(self.FSTAB)
            (self.root / "proc/swaps").write_text(self.HEAD)
            live.write_text(value)
            del self.ran[:]
        for case, value, words in (("another file", "60\n", "99-own.conf"), ("its name", "60\n", "60-fleet-swap.conf"),
                                   ("a link", "60\n", "60-fleet-swap.conf"), ("the kernel", "35\n", "35")):
            with self.subTest(case):
                again(value)
                if case == "another file":
                    other.write_text("vm.swappiness = 35\n")
                elif case == "its name":
                    path.write_text("vm.swappiness = 35\n")
                elif case == "a link":
                    path.symlink_to("/dev/null")
                before = path.read_text() if path.is_file() else None
                said = self.swap()
                self.assertIn("added a swap file of 4 GiB (/swapfile)", said)
                self.assertIn("own setting", said)
                self.assertIn(words, said)
                self.assertEqual([script for script in self.ran if script.startswith("sysctl")], [])
                self.assertEqual(path.read_text() if path.is_file() else None, before)
                self.assertEqual(path.is_symlink(), case == "a link")
        again()
        self.assertEqual(self.swap(), "added a swap file of 4 GiB (/swapfile), as a reserve", "60 is no choice of its own")
        self.assertEqual(self.file(hubsetup.SWAP_SYSCTL), hubsetup.SWAP_SYSCTL_TEXT)

    def test_the_file_is_the_memory_in_whole_gib_and_4_gib_at_most(self):
        for kb, gib in ((954000, 1), (1048576, 1), (1048577, 2), (3910656, 4), (16311184, 4)):
            with self.subTest(kb=kb):
                (self.root / "proc/meminfo").write_text(f"MemTotal:       {kb} kB\n")
                self.assertEqual(self.swap(check=True), f"would add a swap file of {gib} GiB (/swapfile)")
        self.assertEqual(self.ran, ["stat -f -c %T /"] * 5, "the check only reads")
        self.assertFalse((self.root / "swapfile").exists())
        self.assertEqual(self.file("/etc/fstab"), self.FSTAB)

    def test_an_fstab_with_no_last_line_end_gets_one_before_the_swap_line(self):
        (self.root / "etc/fstab").write_text(self.FSTAB.rstrip("\n"))
        os.chmod(self.root / "etc/fstab", 0o640)
        self.swap()
        self.assertEqual(self.file("/etc/fstab"), self.FSTAB + hubsetup.SWAP_LINE + "\n")
        self.assertEqual(self.mode("/etc/fstab"), 0o640, "the table keeps its mode")

    def test_a_server_keeps_the_swap_that_it_has_or_names(self):
        """Swap that is on, a swap line of the server's own in /etc/fstab that is not on, a file at the name, and a
        system that does not say: each keeps what it has, and no command runs."""
        cases = []
        (self.root / "proc/swaps").write_text(self.HEAD + "/dev/sda2  partition\t2097148\t0\t-2\n")
        cases.append(self.swap())
        (self.root / "proc/swaps").write_text(self.HEAD)
        (self.root / "etc/fstab").write_text(self.FSTAB + "# /old none swap sw 0 0\nUUID=1a2b none swap sw 0 0\n")
        cases.append(self.swap())
        (self.root / "etc/fstab").write_text(self.FSTAB + "# /swapfile none swap sw 0 0\n")       # a comment is no line
        (self.root / "swapfile").write_text("")
        cases.append(self.swap())
        (self.root / "swapfile").unlink()
        os.symlink("/etc/shadow", self.root / "swapfile")       # a link at the name is a file at the name
        cases.append(self.swap())
        (self.root / "swapfile").unlink()
        (self.root / "proc/swaps").unlink()
        cases.append(self.swap())
        self.assertEqual(cases, ["this server has swap already (/dev/sda2)",
                                 "swap stays as it is: /etc/fstab names a swap of this server's own, which is not on",
                                 "swap stays as it is: /swapfile is there and is not swap now",
                                 "swap stays as it is: /swapfile is there and is not swap now",
                                 "swap stays as it is: this system does not say what swap it has"])
        self.assertEqual(self.ran, [])

    def test_a_disk_or_a_file_system_that_cannot_take_the_file_gets_none(self):
        self.free = 9 * self.GIB        # 4 GiB of file and 5 GiB that stay free need 9: just enough
        self.assertEqual(self.swap(check=True), "would add a swap file of 4 GiB (/swapfile)")
        self.free = 9 * self.GIB - 1
        self.assertEqual(self.swap(), "no swap file: the disk has 8 GiB free, and a file of 4 GiB needs 9")
        self.free, self.system = 30 * self.GIB, "btrfs\n"
        self.assertEqual(self.swap(), "no swap file: the file system of / (btrfs) needs a way of its own for one")
        self.fails["stat"] = (1, "", "stat: cannot read file system information")
        self.assertEqual(self.swap(), "no swap file: the file system of / (not read) needs a way of its own for one")
        (self.root / "proc/meminfo").write_text("")
        self.assertEqual(self.swap(), "no swap file: this system does not say how much memory it has")
        self.assertFalse((self.root / "swapfile").exists())
        self.assertEqual(self.file("/etc/fstab"), self.FSTAB)
        self.assertFalse((self.root / hubsetup.SWAP_SYSCTL.lstrip("/")).exists())

    def test_a_step_that_fails_takes_the_file_away_and_leaves_the_table(self):
        """In a container the kernel refuses swapon, and a full disk refuses fallocate: the file leaves again, nothing
        names it, and the words are the command's own."""
        for step, said in (("swapon", "swapon: /swapfile: swapon failed: Operation not permitted"),
                           ("fallocate", "fallocate: fallocate failed: No space left on device"), ("mkswap", "")):
            with self.subTest(step=step):
                self.fails = {step: (255 if step == "swapon" else 1, "", said + "\n")}
                self.assertEqual(self.swap(), f"no swap file: {step} did not work ({said or 1})")
                self.assertEqual(self.ran[-1], "swapoff /swapfile")
                self.assertFalse((self.root / "swapfile").exists())
                self.assertEqual(self.file("/etc/fstab"), self.FSTAB)
                self.assertFalse((self.root / hubsetup.SWAP_SYSCTL.lstrip("/")).exists())

    def test_whatever_stops_a_step_takes_the_swap_and_the_file_away(self):
        """A command that runs out of its time, and a table that cannot be written after the swap is on: neither
        leaves a file that nothing names, which every later run would read as "a file at the name"."""
        for slow in ("fallocate", "mkswap", "swapon"):
            with self.subTest(slow=slow):
                self.slow = (slow,)
                self.assertRegex(self.swap(), r"^no swap file: a step stopped \(TimeoutExpired: Command '" + slow)
                self.assertEqual(self.ran[-1], "swapoff /swapfile")
                self.assertFalse((self.root / "swapfile").exists())
                self.assertEqual(self.file("/etc/fstab"), self.FSTAB)
        self.slow = ()
        real = hubsetup.put_file

        def full(path, text, mode, uid=None, gid=None):
            if path.endswith("/etc/fstab"):
                raise OSError(28, "No space left on device")
            return real(path, text, mode, uid, gid)
        with patch.object(hubsetup, "put_file", full):
            self.assertEqual(self.swap(), "no swap file: a step stopped (OSError: [Errno 28] No space left on device)")
        self.assertEqual(self.ran[-2:], ["swapon /swapfile", "swapoff /swapfile"])
        self.assertFalse((self.root / "swapfile").exists())
        self.assertEqual((self.file("/etc/fstab"), self.file("/proc/swaps")), (self.FSTAB, self.HEAD))
        self.assertFalse((self.root / hubsetup.SWAP_SYSCTL.lstrip("/")).exists())
        # A stop of the whole run takes the file away too, and goes on as the stop that it is.
        def stopped(script, timeout=120):
            if script.startswith("mkswap"):
                raise KeyboardInterrupt
            return self.run_cmd(script, timeout)
        with self.assertRaises(KeyboardInterrupt):
            hubsetup.harden_swap(False, stopped, str(self.root))
        self.assertFalse((self.root / "swapfile").exists())

    def test_a_setting_of_the_kernel_that_cannot_be_written_takes_nothing_back(self):
        real = hubsetup.put_file

        def refused(path, text, mode, uid=None, gid=None):
            if path.endswith(hubsetup.SWAP_SYSCTL):
                raise PermissionError(13, "Permission denied")
            return real(path, text, mode, uid, gid)
        with patch.object(hubsetup, "put_file", refused):
            self.assertEqual(self.swap(), "added a swap file of 4 GiB (/swapfile), as a reserve; the kernel's setting "
                                          "for it (/etc/sysctl.d/60-fleet-swap.conf) was not written (PermissionError: "
                                          "[Errno 13] Permission denied)")
        self.assertEqual(self.file("/etc/fstab"), self.FSTAB + hubsetup.SWAP_LINE + "\n")
        self.assertIn("/swapfile", self.file("/proc/swaps"))

    def test_a_table_keeps_each_byte_that_is_no_utf_8_and_one_that_cannot_be_read_gets_no_file(self):
        odd = self.FSTAB.encode() + b"# caf\xe9 \xff\n"
        (self.root / "etc/fstab").write_bytes(odd)
        self.assertEqual(self.swap(), "added a swap file of 4 GiB (/swapfile), as a reserve")
        self.assertEqual((self.root / "etc/fstab").read_bytes(), odd + b"/swapfile none swap sw 0 0\n")
        # No table: the file is not made at all, so nothing has to be taken away.
        (self.root / "proc/swaps").write_text(self.HEAD)
        (self.root / "swapfile").unlink()
        (self.root / "etc/fstab").unlink()
        del self.ran[:]
        self.assertEqual(self.swap(), "no swap file: /etc/fstab cannot be read (No such file or directory)")
        self.assertEqual(self.ran, ["stat -f -c %T /"])
        self.assertFalse((self.root / "swapfile").exists())

    def test_a_part_that_stops_takes_no_other_parts_line_with_it(self):
        """Through harden itself: a part that raises says so in its own line, and the parts after it still run."""
        (self.root / "etc/ssh/sshd_config.d").mkdir(parents=True)
        self.slow = ("mkswap",)

        def breaks(check, run):
            raise RuntimeError("tailscale\nis not well")
        with patch.object(hubsetup, "harden_tailscale", breaks), contextlib.redirect_stdout(io.StringIO()) as said:
            lines = hubsetup.harden(run=self.run_cmd, root=str(self.root), account=None)
        self.assertEqual(lines[2], "Tailscale stays as it is: this part stopped (RuntimeError: tailscale is not well)")
        self.assertRegex(lines[3], r"^no swap file: a step stopped \(TimeoutExpired: ")
        self.assertRegex(lines[4], r"^the users' processes together get at most 85% of the memory: ")
        self.assertEqual(len(said.getvalue().splitlines()), 7)
        self.assertEqual(hubsetup.harden_part("swap", lambda: 1 / 0),
                         "swap stays as it is: this part stopped (ZeroDivisionError: division by zero)")

    LIMIT_SET = ("the users' processes together get at most 85% of the memory: the kernel ends the largest of them "
                 "when that and their part of the swap are full, and SSH and Tailscale keep the rest")

    def test_all_users_together_get_one_limit_that_systemd_takes_at_once(self):
        self.assertEqual(self.memory(), self.LIMIT_SET)
        self.assertEqual(self.ran, ["systemctl daemon-reload"])
        self.assertEqual(self.file(hubsetup.MEMORY_LIMIT), hubsetup.MEMORY_TEXT)
        self.assertEqual(self.mode(hubsetup.MEMORY_LIMIT), 0o644)
        self.assertEqual(hubsetup.MEMORY_LIMIT, "/etc/systemd/system/user.slice.d/00-fleet-memory.conf")
        # systemd takes a unit's drop-ins in the order of their names, and the last one decides: this file's name is
        # before each name that a server's own file is likely to have, so that file decides, also one that comes later.
        for other in ("00-site.conf", "10-site.conf", "50-MemoryMax.conf", "50-memory-cap.conf", "memory.conf"):
            self.assertLess(os.path.basename(hubsetup.MEMORY_LIMIT), other)
        self.assertTrue(hubsetup.MEMORY_TEXT.endswith("[Slice]\nMemoryAccounting=yes\nMemoryMax=85%\n"
                                                      "MemorySwapMax=50%\n"),
                        "percents, which systemd reads at each start, so they follow a server that grows")
        # The text has its numbers as plain words (the app holds a copy of it): they are the two constants.
        self.assertIn(f"\nMemoryMax={hubsetup.MEMORY_SHARE}%\nMemorySwapMax={hubsetup.MEMORY_SWAP_SHARE}%\n",
                      hubsetup.MEMORY_TEXT)
        self.assertIn(f"at most {hubsetup.MEMORY_SHARE}% of this server's memory", hubsetup.MEMORY_TEXT)
        for text in (hubsetup.MEMORY_TEXT, hubsetup.SWAP_SYSCTL_TEXT):
            self.assertTrue(text.startswith("# Founderizer writes this file (hubsetup.py harden)"),
                            "both installers write it, not the join alone")
        # A second run reads the kernel's file and changes nothing.
        del self.ran[:]
        self.assertEqual(self.memory(), "the users' processes together have at most 85% of the memory already")
        self.assertEqual(self.ran, [])

    def test_a_limit_of_the_servers_own_stays(self):
        """A server whose owner set a limit in a file of their own (one server of this fleet had 3 GiB from 13 November
        2026): the kernel says a number and this step's file is not there, so nothing is written."""
        self.limit.write_text("3221225472\n")
        self.assertEqual(self.memory(), "the users' processes have a memory limit of this server's own already")
        self.assertEqual(self.ran, [])
        self.assertFalse((self.root / hubsetup.MEMORY_LIMIT.lstrip("/")).exists())

    def test_a_system_with_no_group_for_the_users_gets_no_file(self):
        self.limit.unlink()
        self.assertEqual(self.memory(), "no memory limit for the users' processes: this system has no memory group for "
                                        "them that it can set")
        self.assertEqual(self.ran, [])
        self.assertFalse((self.root / hubsetup.MEMORY_DIR.lstrip("/")).exists())

    def test_the_file_of_an_earlier_text_is_written_again_and_one_that_systemd_did_not_take_is_read_again(self):
        path = self.root / hubsetup.MEMORY_LIMIT.lstrip("/")
        path.parent.mkdir(parents=True)
        path.write_text("[Slice]\nMemoryMax=80%\n")
        self.limit.write_text(self.LIMITED)
        self.assertIn("get at most 85%", self.memory())
        self.assertEqual(path.read_text(), hubsetup.MEMORY_TEXT)
        # The file is right and the kernel has no limit: systemd reads its files again, and nothing is written.
        self.limit.write_text("max\n")
        before = path.stat().st_ino
        self.assertIn("get at most 85%", self.memory())
        self.assertEqual((self.ran, path.stat().st_ino), (["systemctl daemon-reload"] * 2, before))

    def test_a_reload_that_fails_says_that_the_limit_waits_for_the_next_start(self):
        self.fails["systemctl"] = (1, "", "Failed to connect to bus: No such file or directory\n")
        self.assertEqual(self.memory(), "the memory limit of the users' processes is written and not in force yet: "
                                        "systemd takes it when it reads its files again (Failed to connect to bus: No "
                                        "such file or directory)")
        self.assertEqual(self.file(hubsetup.MEMORY_LIMIT), hubsetup.MEMORY_TEXT)

    def test_a_file_of_the_servers_own_that_sets_a_limit_decides_also_before_systemd_read_it(self):
        """The owner wrote a limit and did not make systemd read it yet, so the kernel still says none: this step's
        file would win by its name and put its own number over the owner's. And a limit that `systemctl set-property`
        wrote, in the place that systemd reads first. With such a file, nothing is written, with this step's own file
        beside it too, and the line names the file."""
        own = self.root / "etc/systemd/system/user.slice.d/10-site.conf"
        own.parent.mkdir(parents=True)
        own.write_text("[Slice]\n  MemoryMax = 3G\n")
        self.assertEqual(self.memory(), "the users' processes keep this server's own setting of their memory limit "
                                        "(/etc/systemd/system/user.slice.d/10-site.conf)")
        self.assertEqual((self.ran, sorted(p.name for p in own.parent.iterdir())), ([], ["10-site.conf"]))
        (own.parent / "00-fleet-memory.conf").write_text(hubsetup.MEMORY_TEXT)
        self.limit.write_text(self.LIMITED)
        self.assertIn("keep this server's own setting of their memory limit", self.memory())
        own.unlink()
        self.assertEqual(self.memory(), "the users' processes together have at most 85% of the memory already")
        (own.parent / "00-fleet-memory.conf").unlink()
        self.limit.write_text("max\n")
        control = self.root / "etc/systemd/system.control/user.slice.d/50-MemoryMax.conf"
        control.parent.mkdir(parents=True)
        control.write_text("# This is a drop-in unit file extension, created via \"systemctl set-property\"\n[Slice]\n"
                           "MemoryMax=infinity\n")
        self.assertEqual(hubsetup.own_memory_limits(str(self.root)),
                         ["/etc/systemd/system.control/user.slice.d/50-MemoryMax.conf"])
        self.assertIn("(/etc/systemd/system.control/user.slice.d/50-MemoryMax.conf)", self.memory())
        # A file that sets another thing of the slice, a comment, and a file whose name starts with a dot (systemd
        # does not read one) are no limit.
        control.write_text("[Slice]\n# MemoryMax=1G\nMemoryHigh=2G\nTasksMax=4096\n")
        (control.parent / ".hidden.conf").write_text("[Slice]\nMemoryMax=1G\n")
        self.assertEqual(hubsetup.own_memory_limits(str(self.root)), [])
        # A file for every slice (slice.d), and the limit's old name.
        every = self.root / "etc/systemd/system/slice.d/10-all.conf"
        every.parent.mkdir(parents=True)
        for line in ("MemoryMax=2G", "MemoryLimit=2G"):
            every.write_text(f"[Slice]\n{line}\n")
            self.assertEqual(hubsetup.own_memory_limits(str(self.root)), ["/etc/systemd/system/slice.d/10-all.conf"])
            self.assertIn("(/etc/systemd/system/slice.d/10-all.conf)", self.memory())
        every.unlink()
        self.assertEqual(self.memory(), self.LIMIT_SET)

    def test_a_stop_of_the_program_in_the_middle_takes_the_file_away_first(self):
        """The session that runs the step hangs up, or the program is told to stop, between the file's making and
        the table's line: the program ends as it was told to, and the file is gone before it does. Afterwards each
        signal has its earlier handling again."""
        before = {number: signal.getsignal(number) for number in (signal.SIGHUP, signal.SIGTERM)}
        for number in before:
            with self.subTest(signal=number):
                def stopped(script, timeout=120, number=number):
                    if script.startswith("mkswap"):
                        os.kill(os.getpid(), number)
                        time.sleep(1)       # the signal's own handler ends this wait
                    return self.run_cmd(script, timeout)
                with self.assertRaises(SystemExit) as ended:
                    hubsetup.harden_swap(False, stopped, str(self.root))
                self.assertEqual(ended.exception.code, 128 + number)
                self.assertEqual(self.ran[-1], "swapoff /swapfile")
                self.assertFalse((self.root / "swapfile").exists())
                self.assertEqual(self.file("/etc/fstab"), self.FSTAB)
                self.assertEqual({n: signal.getsignal(n) for n in before}, before)

    def test_a_stop_takes_the_file_away_only_while_the_table_does_not_name_it(self):
        """The two ends of the step. A stop while the file is being made, before the step knows that it has one:
        the file goes. A stop just after the table's line is written: the swap is whole, so the file and the line
        both stay, where a cleanup would leave a line for a file that is gone and no later run would make swap
        again. And a file that is at the name when the step comes to make its own is not this step's: it stays."""
        make, put = hubsetup.make_swap_file, hubsetup.put_file

        def made_then_stops(path):
            make(path)
            os.kill(os.getpid(), signal.SIGHUP)
            time.sleep(1)       # the signal's own handler ends this wait
        with patch.object(hubsetup, "make_swap_file", made_then_stops), self.assertRaises(SystemExit):
            self.swap()
        self.assertFalse((self.root / "swapfile").exists())
        self.assertEqual(self.file("/etc/fstab"), self.FSTAB)

        def written_then_stops(path, text, mode, uid=None, gid=None):
            put(path, text, mode, uid, gid)
            if path.endswith("/etc/fstab"):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(1)
        del self.ran[:]
        with patch.object(hubsetup, "put_file", written_then_stops), self.assertRaises(SystemExit):
            self.swap()
        self.assertTrue((self.root / "swapfile").exists())
        self.assertEqual(self.file("/etc/fstab"), self.FSTAB + hubsetup.SWAP_LINE + "\n")
        self.assertNotIn("swapoff /swapfile", self.ran)
        self.assertIn("/swapfile", self.file("/proc/swaps"))
        self.assertTrue(hubsetup.swap_line_there(str(self.root)))
        self.assertFalse(hubsetup.swap_line_there(str(self.root / "nowhere")))
        # A line that only starts like the step's own is not the step's line.
        (self.root / "etc/fstab").write_text(self.FSTAB + "/swapfile none swap sw,pri=5 0 0\n# /swapfile none swap sw 0 0\n")
        self.assertFalse(hubsetup.swap_line_there(str(self.root)))

        # Another program made a file at the name in the same moment: it is not this step's to take away.
        (self.root / "proc/swaps").write_text(self.HEAD)
        (self.root / "swapfile").unlink()
        (self.root / "etc/fstab").write_text(self.FSTAB)

        def taken(path):
            Path(path).write_text("somebody else's")
            make(path)
        del self.ran[:]
        with patch.object(hubsetup, "make_swap_file", taken):
            self.assertEqual(self.swap(), "no swap file: /swapfile cannot be made (File exists)")
        self.assertEqual((self.root / "swapfile").read_text(), "somebody else's")
        self.assertEqual(self.ran, ["stat -f -c %T /"])

    def test_the_check_says_what_both_parts_would_do_and_writes_nothing(self):
        self.assertEqual((self.swap(check=True), self.memory(check=True)),
                         ("would add a swap file of 4 GiB (/swapfile)",
                          "would give the users' processes together at most 85% of the memory"))
        self.assertEqual(self.ran, ["stat -f -c %T /"])
        self.assertEqual(sorted(p.name for p in (self.root / "etc").iterdir()), ["fstab"])
        self.assertFalse((self.root / "swapfile").exists())

    def test_the_hardening_takes_both_parts_after_tailscale_and_a_fault_of_one_stops_nothing(self):
        """Through harden itself, as both installers call it: the two lines come after Tailscale's, and a swap that the
        kernel refuses leaves the limit, which protects the server alone."""
        (self.root / "etc/ssh/sshd_config.d").mkdir(parents=True)
        self.fails["swapon"] = (255, "", "swapon: /swapfile: swapon failed: Operation not permitted\n")
        self.fails["sshd"] = (0, "", "")
        with contextlib.redirect_stdout(io.StringIO()) as said:
            lines = hubsetup.harden(run=self.run_cmd, root=str(self.root), account=None)
        self.assertEqual(lines[3:5], ["no swap file: swapon did not work (swapon: /swapfile: swapon failed: Operation "
                                      "not permitted)", self.LIMIT_SET])
        self.assertEqual(said.getvalue().splitlines()[3:5], ["Founderizer: " + line for line in lines[3:5]])
        self.assertEqual(len(lines), 7)


class AgentsApart(unittest.TestCase):
    """D1 (Felix's reviewer plan, T-12848): each agent's user of a joined server apart from the others. Its slice has a
    memory limit of its own, and its manager (user@<uid>.service), which starts the agent's helper, runtime and
    sessions, gives them a /proc that hides every other user's processes, umask 0077 and a temporary folder in the
    agent's own home. Only an agent user gets them, a second run changes nothing, and a file of a removed user's uid
    goes. The server's files are under a folder of the test's own."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-apart-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        (self.root / "etc/systemd/system").mkdir(parents=True)
        self.ada, self.bob = 5001, 5002
        # fleet-ada: a member of the agents' group; fleet-bob: the group is its own; fleet-browser-ada: an agent's
        # browser, in both groups; fleet-vault: no agent; root: in the group, and still no agent.
        (self.root / "etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/bash\n"
            f"fleet-ada:x:{self.ada}:5001:,,,:/home/fleet-ada:/bin/bash\n"
            f"fleet-bob:x:{self.bob}:900:,,,:/home/fleet-bob:/bin/bash\n"
            "fleet-browser-ada:x:5003:5003:,,,:/home/fleet-browser-ada:/bin/bash\n"
            "fleet-vault:x:996:996::/var/lib/fleet-vault:/usr/sbin/nologin\n")
        (self.root / "etc/group").write_text(
            "root:x:0:\nfleet-agents:x:900:fleet-ada,fleet-browser-ada,root\nfleet-browsers:x:901:fleet-browser-ada\n"
            "fleet-ada:x:5001:\nfleet-vault:x:996:\n")
        for user in ("fleet-ada", "fleet-bob", "fleet-browser-ada"):
            (self.root / "home" / user).mkdir(parents=True, mode=0o700)
        self.ran, self.owned = [], []
        patcher = patch.object(os, "fchown", lambda fd, u, g: self.owned.append((os.fstat(fd).st_ino, u, g)))
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_cmd(self, script, timeout=120):
        self.ran.append(script)
        if script.startswith("systemctl show -p MainPID "):
            return 0, "0\n", ""         # as systemd says it of a manager that does not run; an empty answer is a wait
        return 0, "", ""

    def changes(self):
        "The commands that ran, but the readings of each user's manager (apart_manager)."
        return [script for script in self.ran if not script.startswith("systemctl show -p MainPID ")]

    def apart(self, check=False):
        return hubsetup.agents_apart(check, self.run_cmd, str(self.root))

    def unit(self, folder):
        return self.root / "etc/systemd/system" / folder / hubsetup.AGENT_APART

    def test_each_agent_user_and_no_other_gets_a_memory_limit_of_its_own(self):
        """Bug: no agent user has a limit of its own, so one agent's job takes the memory of the hub and every other
        agent; or a browser's, the vault's or root's account gets one."""
        self.apart()
        for uid in (self.ada, self.bob):
            text = self.unit(f"user-{uid}.slice.d").read_text()
            self.assertIn("[Slice]\nMemoryAccounting=yes\nMemoryMax=75%\n", text)
            self.assertEqual(self.unit(f"user-{uid}.slice.d").stat().st_mode & 0o777, 0o644)
        self.assertEqual(sorted(p.name for p in (self.root / "etc/systemd/system").iterdir()),
                         [f"user-{self.ada}.slice.d", f"user-{self.bob}.slice.d",
                          f"user@{self.ada}.service.d", f"user@{self.bob}.service.d"])
        self.assertEqual(self.changes(), ["systemctl daemon-reload"])

    def test_a_reviewers_cap_of_the_user_memory_form_decides_over_the_share(self):
        """Bug: the share's file sorts after ops-root's user-memory file, so a reviewer keeps 75% and not 1,750 MB
        (systemd: of two drop-ins of one unit, the one whose name sorts last decides)."""
        self.assertLess(hubsetup.AGENT_APART, "50-fleet-user-memory.conf")   # ops-root's USER_MEMORY_FILE

    def test_a_memory_limit_of_the_server_s_own_for_one_user_stays(self):
        """Bug: systemd takes the drop-ins of a unit in the order of their names over all its folders, so the step's
        40-... with 75% decides over a file of the server's own that sorts before it, for one user or for each."""
        ours, other = self.unit(f"user-{self.ada}.slice.d"), self.unit(f"user-{self.bob}.slice.d")
        for path, both in (("/etc/systemd/system/user-.slice.d/10-memory.conf", True),
                           (f"/etc/systemd/system/user-{self.ada}.slice.d/10-own.conf", False),
                           ("/usr/local/lib/systemd/system/slice.d/00-each.conf", True),
                           (f"/run/systemd/system/user-{self.ada}.slice", False)):
            with self.subTest(path):
                self.apart()
                self.assertTrue(ours.exists() and other.exists())
                own = self.root / path.lstrip("/")
                own.parent.mkdir(parents=True, exist_ok=True)
                own.write_text("[Slice]\nMemoryMax=3G\n")
                self.ran.clear()
                said = self.apart()
                self.assertEqual((ours.exists(), other.exists()), (False, not both))
                self.assertIn("memory limit", said)
                self.assertIn(f"fleet-ada ({path})", said)
                self.assertEqual("fleet-bob (" in said, both)
                self.assertEqual(own.read_text(), "[Slice]\nMemoryMax=3G\n")
                self.assertTrue(self.unit(f"user@{self.ada}.service.d").exists(), "the other settings are written")
                self.assertEqual(self.changes(), ["systemctl daemon-reload"], "an earlier run's limit goes at once")
                self.ran.clear()
                self.apart()
                self.assertEqual(self.changes(), [])
                own.unlink()
        for name, text in (("10-defaults.conf", "[Slice]\nTasksMax=33%\n#MemoryMax=1G\n"),
                           ("50-fleet-user-memory.conf", "[Slice]\nMemoryMax=1750M\n")):      # ops-root's own form
            with self.subTest(name):
                ours.parent.mkdir(exist_ok=True)
                ours.with_name(name).write_text(text)
                self.apart()
                self.assertIn("MemoryMax=75%", ours.read_text(), "it sets no limit, or it decides by its name")

    def test_the_manager_hides_other_users_processes_with_a_private_umask_and_temporary_folder(self):
        """Bug: an agent's processes see every other user's command line in /proc, leave files open to all in the
        shared /tmp (umask 0002), or have no temporary folder of their own."""
        self.apart()
        text = self.unit(f"user@{self.ada}.service.d").read_text()
        self.assertIn("[Service]\nProtectProc=invisible\nEnvironment=TMPDIR=/home/fleet-ada/.tmp\n", text)
        self.assertNotIn("ProtectProc=default", text)
        # Tess T-12928 finding 1: Ubuntu's pam_umask sets the manager's umask after systemd's UMask=, so the drop-in
        # says none (the helper sets its own, fleet.private_umask), and the manager is known by its mark instead
        self.assertNotIn("UMask", text)
        self.assertRegex(text, r"\nEnvironment=FLEET_AGENT_APART=[0-9a-f]{16}\n")
        tmp = self.root / "home/fleet-ada/.tmp"
        self.assertTrue(tmp.is_dir() and not tmp.is_symlink())
        self.assertEqual(tmp.stat().st_mode & 0o7777, 0o700)
        self.assertIn((tmp.stat().st_ino, self.ada, 5001), self.owned, "the folder is the agent's own")
        self.assertIn((( self.root / "home/fleet-bob/.tmp").stat().st_ino, self.bob, 900), self.owned)
        self.assertFalse((self.root / "home/fleet-browser-ada/.tmp").exists())

    def test_a_second_run_changes_nothing_and_reloads_nothing(self):
        """Bug: each run of root's maintenance writes the files again and reloads systemd."""
        first = self.apart()
        stamps = {p: p.stat().st_mtime_ns for p in (self.root / "etc/systemd/system").rglob("*.conf")}
        self.ran.clear()
        self.assertEqual(self.apart(), "keeps fleet-ada, fleet-bob apart")
        self.assertEqual(self.changes(), [])
        self.assertEqual({p: p.stat().st_mtime_ns for p in stamps}, stamps)
        self.assertTrue(first.startswith("keeps fleet-ada, fleet-bob apart: the memory limit holds now"), first)

    def test_a_check_writes_nothing(self):
        before = sorted(str(p) for p in self.root.rglob("*"))
        said = self.apart(check=True)
        self.assertTrue(said.startswith("would keep fleet-ada, fleet-bob apart ("), said)
        self.assertIn(" files would change)", said)
        self.assertEqual(sorted(str(p) for p in self.root.rglob("*")), before)
        self.assertEqual(list((self.root / "etc/systemd/system").iterdir()), [])
        self.assertFalse((self.root / "home/fleet-ada/.tmp").exists())
        self.assertEqual(self.ran, [])

    def test_a_removed_users_files_go_and_the_servers_own_stay(self):
        """Bug: a file of this step outlives its user, so a user made later with that uid takes its limits; or the
        removal takes a file of the server's own."""
        for folder in ("user-4242.slice.d", "user@4242.service.d"):
            (self.root / "etc/systemd/system" / folder).mkdir()
            self.unit(folder).write_text("old")
        own = self.root / "etc/systemd/system/user@4242.service.d/10-own.conf"
        own.write_text("[Service]\n")
        self.apart()
        self.assertFalse((self.root / "etc/systemd/system/user-4242.slice.d").exists())
        self.assertFalse(self.unit("user@4242.service.d").exists())
        self.assertEqual(own.read_text(), "[Service]\n")

    def test_a_link_in_the_agents_home_is_never_followed_by_root(self):
        """Bug: the agent turns ~/.tmp into a link to a folder of root's, and root gives that folder to the agent
        (chown) or opens it (chmod)."""
        target = self.root / "etc/secret"
        target.mkdir(mode=0o755)
        (self.root / "home/fleet-ada/.tmp").symlink_to(target)
        said = self.apart()
        self.assertEqual(target.stat().st_mode & 0o777, 0o755)
        self.assertEqual([o for o in self.owned if o[0] == target.stat().st_ino], [])
        self.assertIn("fleet-ada (", said)
        # Tess T-12928 finding 7: the limits are written all the same, with no TMPDIR that names the link
        text = self.unit(f"user@{self.ada}.service.d").read_text()
        self.assertIn("ProtectProc=invisible", text)
        self.assertNotIn("TMPDIR", text)
        self.assertTrue(self.unit(f"user@{self.bob}.service.d").exists(), "the other agent is kept apart all the same")

    def mark(self, uid):
        "The mark of the manager drop-in of `uid` as the step wrote it."
        return re.search(r"^Environment=FLEET_AGENT_APART=(\S+)$", self.unit(f"user@{uid}.service.d").read_text(),
                         re.M)[1]

    def manager(self, uid, pid, mark, *others, umask="0002", after=None):
        """The fake /proc of a manager of `uid` whose environment has the drop-in's `mark` (None: none, as a manager
        that started before the drop-in), with `umask` (pam_umask's 0002 on Ubuntu, whatever the unit says), and
        its other processes `others` ((pid, name)). `after`: whether it started after its drop-in was written; by
        default when it has the mark, as a manager that systemd started with the drop-in has."""
        for number, name, mask in ((pid, "systemd", umask), (pid + 1, "(sd-pam)", "0022")) + tuple(
                (n, name, "0002") for n, name in others):
            folder = self.root / "proc" / str(number)
            folder.mkdir(parents=True)
            (folder / "status").write_text(f"Name:\t{name}\nUmask:\t{mask}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        self.environ(pid, mark)
        self.started(pid, bool(mark) if after is None else after)
        self.pids[uid] = pid

    BOOT = int(time.time()) - 100000

    def started(self, pid, after):
        """The start of the fake process `pid` (its /proc/<pid>/stat, field 22, in clock ticks since the boot that
        /proc/stat's btime names): a minute after now (`after`), or at boot, long before any drop-in."""
        (self.root / "proc").mkdir(exist_ok=True)
        (self.root / "proc/stat").write_text(f"cpu  1 2 3 4\nbtime {self.BOOT}\nprocesses 9\n")
        ticks = int((time.time() + 60 - self.BOOT) * os.sysconf("SC_CLK_TCK")) if after else 0
        (self.root / "proc" / str(pid) / "stat").write_text(
            f"{pid} (systemd) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 {ticks} 0 0\n")

    def environ(self, pid, mark):
        (self.root / "proc" / str(pid) / "environ").write_bytes(
            b"HOME=/home/x\0" + (f"FLEET_AGENT_APART={mark}\0".encode() if mark else b""))

    def run_managers(self, script, timeout=120):
        self.ran.append(script)
        found = re.fullmatch(r"systemctl show -p MainPID --value user@([0-9]+)\.service", script)
        if found:
            return 0, f"{self.pids.get(int(found[1]), 0)}\n", ""
        found = re.fullmatch(r"systemctl try-restart user@([0-9]+)\.service", script)
        if found and int(found[1]) in getattr(self, "restart_gives", ()):     # it comes back with the drop-ins
            self.environ(self.pids[int(found[1])], self.mark(int(found[1])))
            self.started(self.pids[int(found[1])], True)
        return 0, "", ""

    def test_an_idle_manager_without_them_starts_again_and_a_busy_one_waits(self):
        """Felix (Q-2000): Add agent's fleet-agent-user turns lingering on, so the manager of a new reviewer starts
        before the drop-ins exist. Bug: root's maintenance writes them and that manager runs on without them until the
        server restarts; or it restarts a manager whose agent runs, which ends its sessions; or the wait is said
        nowhere that the reading after install can see."""
        self.pids = {}
        self.manager(self.ada, 700, None)                           # idle: only the manager and its (sd-pam)
        self.manager(self.bob, 800, None, (810, "python3"))         # its helper runs
        self.restart_gives = {self.ada}
        said = hubsetup.agents_apart(False, self.run_managers, str(self.root))
        self.assertIn(f"systemctl try-restart user@{self.ada}.service", self.ran)
        self.assertNotIn(f"systemctl try-restart user@{self.bob}.service", self.ran)
        self.assertIn("started the idle manager of fleet-ada again", said)
        self.assertIn("apart: waits for its manager's restart: fleet-bob", said)
        record = self.root / hubsetup.APART_WAITING.lstrip("/")
        self.assertEqual(record.read_text(), "apart: waits for its manager's restart: fleet-bob\n")
        # fleet-bob's manager starts again (the server restarts): it has the drop-ins, and the record goes
        shutil.rmtree(self.root / "proc")
        self.pids = {}
        self.manager(self.ada, 1000, self.mark(self.ada))
        self.manager(self.bob, 900, self.mark(self.bob), (910, "python3"))
        self.ran.clear()
        said = hubsetup.agents_apart(False, self.run_managers, str(self.root))
        self.assertEqual([r for r in self.ran if "try-restart" in r], [])
        self.assertNotIn("waits", said)
        self.assertFalse(record.exists())

    def test_a_new_agent_user_of_the_join_is_kept_apart_from_its_first_real_start(self):
        """Bug: the join's lingering starts a new agent's manager before its drop-ins exist, so a reviewer joined on a
        new server runs with the whole /proc and umask 0002 until the server next starts; or a fault of the step still
        lets the join go on; or the step changes the bytes of fleet-agent-user, which devops pins (lint_rules)."""
        self.assertNotIn(hubsetup._APART_PY, hubsetup.user_script("fleet-vera"))
        self.assertNotIn("agents_apart", hubsetup.helper_script())
        made, said = [], []
        def run(script):
            made.append(script)
            return (0, "fleet: keeps fleet-vera apart", "") if "agents_apart(" in script else (0, "exists=no", "")
        with patch.object(hubsetup, "say", said.append):
            hubsetup.agents_apart_new(["fleet-vera"], run)
        self.assertEqual(made, ["/usr/bin/python3 -I -c " + shlex.quote(hubsetup._APART_PY) + " fleet-vera"])
        self.assertEqual(said, ["keeps fleet-vera apart"])
        with self.assertRaisesRegex(hubsetup.Stop, "fleet-vera could not be kept apart"):
            hubsetup.agents_apart_new(["fleet-vera"],
                                      lambda script: (1, "", "RuntimeError: not kept apart: fleet-vera"))
        compile(hubsetup._APART_PY, "apart", "exec")

    def test_a_user_that_the_join_made_and_that_waits_is_a_fault(self):
        """Bug: a user that the join just made is skipped or left waiting, and the join says nothing of it."""
        self.pids = {}
        self.manager(self.ada, 700, None, (710, "bash"))
        with self.assertRaisesRegex(RuntimeError, "not kept apart: fleet-ada"):
            hubsetup.agents_apart(False, self.run_managers, str(self.root), must=["fleet-ada"])
        self.assertTrue(self.unit(f"user@{self.bob}.service.d").exists(), "the rest is done all the same")

    # ---- Tess's findings on PR #260 at f1ae68615 (T-12928)

    def test_finding_1_a_manager_is_known_by_its_mark_and_not_by_its_umask(self):
        """Bug: the step takes a manager's umask for the sign of its drop-ins. pam_umask sets 0002 after systemd's
        UMask=, so a manager that has them reads as one that lacks them, and one with 0077 from elsewhere as one
        that has them."""
        self.pids = {}
        self.apart()                                                # the drop-ins, and so their marks
        self.manager(self.ada, 700, self.mark(self.ada), umask="0002")      # has them: pam_umask's 0002 all the same
        self.manager(self.bob, 800, None, umask="0077")             # started before them, whatever its umask
        self.ran.clear()
        hubsetup.agents_apart(False, self.run_managers, str(self.root))
        self.assertNotIn(f"systemctl try-restart user@{self.ada}.service", self.ran)
        self.assertIn(f"systemctl try-restart user@{self.bob}.service", self.ran)

    def test_finding_1_a_restart_that_did_not_give_them_is_said_and_not_made_again(self):
        """Bug: the manager is restarted at every maintenance run (about every 15 minutes) and the words say that it
        now has them, because nobody reads it again after its restart."""
        self.pids = {}
        self.manager(self.ada, 700, None)               # idle, and its restart brings it back without them
        self.manager(self.bob, 800, None, (810, "python3"))
        record = self.root / hubsetup.APART_WAITING.lstrip("/")
        for _ in range(3):
            said = hubsetup.agents_apart(False, self.run_managers, str(self.root))
            self.assertNotIn("now has them", said)
            self.assertIn("fleet-ada", record.read_text())
        self.assertEqual([r for r in self.ran if "try-restart" in r], [f"systemctl try-restart user@{self.ada}.service"])
        self.assertIn("restart did not give them: fleet-ada", record.read_text())

    def test_finding_6_a_proc_or_a_manager_that_cannot_be_read_means_wait(self):
        """Bug: when /proc cannot be listed, no other process is found and a busy manager is restarted, which ends
        its agent's sessions; the same when the manager's own environment cannot be read."""
        self.pids = {self.ada: 700, self.bob: 800}          # systemd names a manager, and /proc has nothing of it
        said = hubsetup.agents_apart(False, self.run_managers, str(self.root))
        self.assertEqual([r for r in self.ran if "try-restart" in r], [])
        self.assertIn("waits for its manager's restart: fleet-ada", said)
        (self.root / "proc/800").mkdir(parents=True)        # /proc lists, and the manager's environ is not there
        (self.root / "proc/800/status").write_text(f"Name:\tsystemd\nUid:\t{self.bob}\t{self.bob}\t{self.bob}\n")
        self.ran.clear()
        said = hubsetup.agents_apart(False, self.run_managers, str(self.root))
        self.assertNotIn(f"systemctl try-restart user@{self.bob}.service", self.ran)
        self.assertIn("fleet-bob", (self.root / hubsetup.APART_WAITING.lstrip("/")).read_text())

    def test_finding_7_a_tmp_that_is_a_file_still_gets_the_limits_and_is_recorded(self):
        """Bug: `touch ~/.tmp` skips the user before any drop-in is written, so its agent has no memory limit and
        no hidden /proc, and only the log's words say so."""
        (self.root / "home/fleet-ada/.tmp").write_text("")
        said = self.apart()
        self.assertIn("MemoryMax=75%", self.unit(f"user-{self.ada}.slice.d").read_text())
        text = self.unit(f"user@{self.ada}.service.d").read_text()
        self.assertIn("ProtectProc=invisible", text)
        self.assertNotIn("TMPDIR", text)
        self.assertIn("fleet-ada", said)
        record = (self.root / hubsetup.APART_WAITING.lstrip("/")).read_text()
        self.assertIn("no private temporary folder: fleet-ada", record)
        self.assertNotIn("fleet-bob", record)
        with self.assertRaisesRegex(RuntimeError, "not kept apart: fleet-ada"):
            self.apart_must("fleet-ada")

    def apart_must(self, *must):
        return hubsetup.agents_apart(False, self.run_cmd, str(self.root), must=must)

    def test_finding_8_a_failed_reload_is_tried_again_at_the_next_run(self):
        """Bug: the next run finds the files unchanged, reloads nothing, and says that it keeps the agents apart, while
        systemd still has not read the limits."""
        answers = {"systemctl daemon-reload": [(1, "", "Failed to reload daemon")]}
        def run(script, timeout=120):
            self.ran.append(script)
            return (answers.get(script) or [(0, "", "")]).pop(0)
        said = hubsetup.agents_apart(False, run, str(self.root))
        self.assertIn("systemd has not read the change yet", said)
        self.ran.clear()
        said = hubsetup.agents_apart(False, run, str(self.root))     # nothing changed, and systemd reloads now
        self.assertEqual(self.changes(), ["systemctl daemon-reload"])
        self.assertIn("the memory limit holds now", said)
        self.ran.clear()
        hubsetup.agents_apart(False, run, str(self.root))
        self.assertEqual(self.changes(), [])

    def test_finding_4_agent_users_can_make_no_cron_or_at_job(self):
        """Bug: an agent's own cron or at job runs in system.slice, with the host's whole /proc and outside both
        memory limits. The server's own lines of the deny files, their mode and group stay; a job an agent made
        before leaves the spool and is kept for root; the browser's and the vault's users are not touched."""
        etc = self.root / "etc"
        (etc / "at.deny").write_text("daemon\nnobody\n")
        os.chmod(etc / "at.deny", 0o640)
        spool = self.root / "var/spool/cron/crontabs"
        spool.mkdir(parents=True)
        (spool / "fleet-ada").write_text("* * * * * sleep 1\n")
        (spool / "fleet-vault").write_text("# not an agent's\n")
        said = self.apart()
        self.assertEqual((etc / "cron.deny").read_text(), "fleet-ada\nfleet-bob\n")
        self.assertEqual((etc / "at.deny").read_text(), "daemon\nnobody\nfleet-ada\nfleet-bob\n")
        self.assertEqual((etc / "at.deny").stat().st_mode & 0o777, 0o640)
        self.assertFalse((spool / "fleet-ada").exists())
        self.assertTrue((spool / "fleet-vault").exists())
        kept = self.root / hubsetup.APART_STATE.lstrip("/") / "jobs/crontabs/fleet-ada"
        self.assertEqual(kept.read_text(), "* * * * * sleep 1\n")
        self.assertIn("cron", said)
        stamps = {p: p.stat().st_mtime_ns for p in (etc / "cron.deny", etc / "at.deny")}
        self.apart()
        self.assertEqual({p: p.stat().st_mtime_ns for p in stamps}, stamps)

    # ---- Tess's findings on PR #260 at 9758b0ea9 (T-12989)

    def test_t12989_3_a_run_that_stops_after_a_drop_in_leaves_the_reload_due(self):
        """Bug: the reload mark is written only after every drop-in and after the jobs step, so a run that stops in
        between (a full disk, a kill, an OSError of apart_jobs) leaves new drop-ins and no mark: the next run finds
        nothing to change, never reloads, and says that it keeps the agents apart. The same for a removed file."""
        with patch.object(hubsetup, "apart_jobs", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                self.apart()
        self.ran.clear()
        said = self.apart()
        self.assertEqual(self.changes(), ["systemctl daemon-reload"])
        self.assertIn("the memory limit holds now", said)
        for folder in ("user-4242.slice.d", "user@4242.service.d"):         # a removed user's files
            (self.root / "etc/systemd/system" / folder).mkdir()
            self.unit(folder).write_text("old")
        with patch.object(hubsetup, "apart_jobs", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                self.apart()
        self.ran.clear()
        self.apart()
        self.assertEqual(self.changes(), ["systemctl daemon-reload"])

    def test_t12989_5_a_kept_job_is_never_overwritten_and_moves_across_file_systems(self):
        """Bug: a second crontab of the same user replaces the first in APART_JOBS ("never deleted" is then untrue);
        and os.replace fails where /var/spool and /var/lib are two file systems, so the run stops half-way."""
        import errno
        spool = self.root / "var/spool/cron/crontabs"
        spool.mkdir(parents=True)
        kept = self.root / hubsetup.APART_JOBS.lstrip("/") / "crontabs"
        (spool / "fleet-ada").write_text("* * * * * first\n")
        self.apart()
        (spool / "fleet-ada").write_text("* * * * * second\n")
        self.apart()
        self.assertFalse((spool / "fleet-ada").exists())
        self.assertEqual(sorted(p.read_text() for p in kept.iterdir()), ["* * * * * first\n", "* * * * * second\n"])
        # two file systems: no rename and no link reaches APART_JOBS from the spool
        (spool / "fleet-bob").write_text("* * * * * third\n")
        real_replace, real_link = os.replace, os.link
        def cross(real):
            def call(src, dst, *a, **kw):
                if "/var/spool/" in str(src):
                    raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))
                return real(src, dst, *a, **kw)
            return call
        with patch.object(os, "replace", cross(real_replace)), patch.object(os, "link", cross(real_link)):
            self.apart()
        self.assertFalse((spool / "fleet-bob").exists())
        self.assertIn("* * * * * third\n", [p.read_text() for p in kept.iterdir()])
        self.assertEqual(len(list(kept.iterdir())), 3)

    def test_t13046_2_a_short_write_never_cuts_a_kept_job_short(self):
        """Tess T-13046 finding 2: across two file systems the copy ignored the count that os.write returns, so a
        short write (a file-size limit) kept 3000 bytes of a 5000-byte job and the job itself was removed."""
        import errno
        spool = self.root / "var/spool/cron/crontabs"
        spool.mkdir(parents=True)
        kept = self.root / hubsetup.APART_JOBS.lstrip("/") / "crontabs"
        job = "".join(f"* * * * * job {n:05d}\n" for n in range(5000 // 20)).encode()
        self.assertEqual(len(job), 5000)
        (spool / "fleet-ada").write_bytes(job)
        real_link, real_write = os.link, os.write
        def link(src, dst, *a, **kw):
            if "/var/spool/" in str(src):
                raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))
            return real_link(src, dst, *a, **kw)
        def write(fd, data):            # at most 3000 bytes for each call, as a size limit gives
            return real_write(fd, bytes(data[:3000]))
        with patch.object(os, "link", link), patch.object(os, "write", write):
            self.apart()
        self.assertFalse((spool / "fleet-ada").exists())
        self.assertEqual([p.read_bytes() for p in kept.iterdir()], [job])

    def test_t12989_7_no_at_deny_where_at_has_none(self):
        """at(1): where neither /etc/at.allow nor /etc/at.deny exists, only root may use at. Bug: the step makes
        /etc/at.deny, and at then lets every user that it does not list make jobs."""
        etc = self.root / "etc"
        self.apart()
        self.assertFalse((etc / "at.deny").exists())
        self.assertEqual((etc / "cron.deny").read_text(), "fleet-ada\nfleet-bob\n")     # cron: all may, without it
        (etc / "at.allow").write_text("someone\n")
        self.apart()
        self.assertFalse((etc / "at.deny").exists())

    def test_t12989_7_a_failed_systemctl_show_is_a_wait_and_never_a_success(self):
        """Bug: a `systemctl show` that failed reads as "no manager", so nothing is named as waiting; and after a
        restart it reads as a manager that has the drop-ins."""
        self.pids = {}
        self.manager(self.ada, 700, None)                   # idle and without them: it would be restarted
        def run(script, timeout=120):
            self.ran.append(script)
            if script.startswith("systemctl show -p MainPID "):
                return 1, "", "Failed to connect to bus: No such file or directory"
            return 0, "", ""
        said = hubsetup.agents_apart(False, run, str(self.root))
        self.assertEqual([r for r in self.ran if "try-restart" in r], [])
        self.assertIn("waits for its manager's restart: fleet-ada", said)
        self.assertIn("fleet-ada", (self.root / hubsetup.APART_WAITING.lstrip("/")).read_text())
        restarted = set()
        def after(script, timeout=120):                     # systemctl answers before the restart and not after
            if script.startswith("systemctl try-restart "):
                restarted.add(script)
            if script.startswith("systemctl show -p MainPID ") and restarted:
                self.ran.append(script)
                return 1, "", "Failed to connect to bus: No such file or directory"
            return self.run_managers(script, timeout)
        self.ran.clear()
        said = hubsetup.agents_apart(False, after, str(self.root))
        self.assertIn(f"systemctl try-restart user@{self.ada}.service", self.ran)
        self.assertNotIn("started the idle manager of fleet-ada", said)
        self.assertIn("fleet-ada", (self.root / hubsetup.APART_WAITING.lstrip("/")).read_text())

    def test_t12989_6_a_mark_in_a_manager_older_than_its_drop_in_is_no_mark(self):
        """Bug: the mark is a public hash in the manager's environment. The agent's own user.conf can set
        ManagerEnvironment= with it, and `systemctl --user daemon-reexec` keeps the same pid: a manager that started
        before the drop-ins then reads as one that has them, and is neither restarted nor named as waiting."""
        self.pids = {}
        self.apart()
        self.manager(self.ada, 700, self.mark(self.ada), after=False)      # the mark, forged, in an old manager
        self.manager(self.bob, 800, self.mark(self.bob))                   # started with the drop-in
        self.ran.clear()
        hubsetup.agents_apart(False, self.run_managers, str(self.root))
        self.assertIn(f"systemctl try-restart user@{self.ada}.service", self.ran)
        self.assertNotIn(f"systemctl try-restart user@{self.bob}.service", self.ran)

    def test_the_join_makes_new_users_apart_and_leaves_users_that_were_there(self):
        team = {"agents": {"vera": {"machine": "box"}, "ivy": {"machine": "box"}}}
        good = ("exists=yes\nlocked=L\nsudo=no\nlinger=yes\nmode=700\nowner=%s\ngroup=yes\nsubids=yes")
        state = {"fleet-vera": "exists=no", "fleet-ivy": good % "fleet-ivy"}
        def run(script):
            for user in state:
                if f"id -u {user} " in script.split("\n")[0]:
                    if "useradd --create-home" in script:
                        state[user] = good % user
                        return 0, "", ""
                    return 0, state[user], ""
            return 0, "", ""
        with patch.object(hubsetup, "agents_apart_new") as apart, patch.object(hubsetup, "say"):
            hubsetup.agent_users(team, "box", run=run)
        apart.assert_called_once_with(["fleet-vera"], run)
        with patch.object(hubsetup, "agents_apart_new") as apart, patch.object(hubsetup, "say"):
            hubsetup.agent_users(team, "box", run=run)
        apart.assert_not_called()

    def test_root_program_does_the_same_as_the_step(self):
        """Bug: the copy that root's user_script runs differs from the step that the tests read."""
        space = {}
        exec(compile(hubsetup._APART_PY.rsplit("print(", 1)[0], "apart", "exec"), space)
        said = space["agents_apart"](False, self.run_cmd, str(self.root))
        self.assertTrue(said.startswith("keeps fleet-ada, fleet-bob apart"), said)
        self.assertEqual(self.unit(f"user@{self.ada}.service.d").read_text(),
                         hubsetup.apart_texts("/home/fleet-ada")[1])

    def test_root_maintenance_takes_the_step_on_every_server(self):
        """Bug: only the join takes it, so an agent user made by the Add agent command of an older helper, or a
        server joined before this release, is never kept apart."""
        called = []
        names = ("harden_npm", "harden_tailscale", "harden_swap", "harden_memory", "harden_panic", "harden_watchdog",
                 "proc_hidden", "shared_job_lock", "renew_keys")
        with contextlib.ExitStack() as stack:
            for name in names:
                stack.enter_context(patch.object(hubsetup, name, return_value=name))
            stack.enter_context(patch.object(hubsetup, "agents_apart",
                                             side_effect=lambda *a: called.append(a) or "apart"))
            stack.enter_context(patch.object(hubsetup.shutil, "which", return_value=None))
            with contextlib.redirect_stdout(io.StringIO()):
                hubsetup.maintain_machine(hub=False)
        self.assertEqual(called, [(False, hubsetup._shell)])


class Upkeep(unittest.TestCase):
    """Root's maintenance of a server that its owner set up by hand (maintain_machine, own_ssh): the shared heavy-job
    lock before the settings of each agent's user, the file that switches the upkeep off, and the record that the
    server's own reading gives. The agents' step and the lock are the real ones, on AgentsApart's server under a folder
    of the test's own; each other part is a stand-in, but Tailscale's in its own test."""

    unit, mark, manager, started, environ = (AgentsApart.unit, AgentsApart.mark, AgentsApart.manager,
                                             AgentsApart.started, AgentsApart.environ)
    BOOT = AgentsApart.BOOT
    PARTS = ("harden_npm", "harden_tailscale", "harden_swap", "harden_memory", "proc_hidden", "harden_panic",
             "harden_watchdog")
    CHANGES = ("systemctl daemon-reload", "systemctl reset-failed", "systemctl start", "systemctl try-restart")

    def setUp(self):
        AgentsApart.setUp(self)
        (self.root / "var/lib").mkdir(parents=True)
        self.pids, self.steps, self.fails = {}, [], {}
        self.known, self.refuses = set(), set()     # uids: run_managers says what each does
        self.shared = self.root / "var/lib/fleet-shared"
        self.record = self.root / "var/lib/fleet-agent-apart/upkeep.json"
        self.off = self.root / "usr/local/lib/founderizer-hardening/off"
        self.tailscale, lock, apart = hubsetup.harden_tailscale, hubsetup.shared_job_lock, hubsetup.agents_apart

        def step(name, does=lambda *_: "done"):
            return lambda *a: self.steps.append(name) or does(*a)
        for name, does in (*((part, step(part)) for part in self.PARTS), ("agents_apart", step("agents_apart", apart)),
                           ("shared_job_lock", step("lock", lambda folder: lock(folder, os.getuid())))):
            patcher = patch.object(hubsetup, name, does)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = patch.object(hubsetup.shutil, "which", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_managers(self, script, timeout=120):
        for start, answer in self.fails.items():
            if script.startswith(start):
                self.ran.append(script)
                return answer
        if script == "systemctl daemon-reload":         # from now on systemd starts a manager with what is there now
            self.known = {int(uid) for uid in re.findall(r"user@([0-9]+)", " ".join(map(str, self.files())))}
        found = re.fullmatch(r"systemctl (try-restart|reset-failed \S+; systemctl start) user@([0-9]+)\.service", script)
        uid = int(found[2]) if found else 0
        if uid and (found[1] != "try-restart" or uid in self.refuses):
            self.ran.append(script)
            self.stop(uid)
            if uid in self.refuses and uid in self.known:       # it does not start with the settings
                return 1, "", f"Job for user@{uid}.service failed"
            self.again(uid, uid * 10, marked=uid in self.known, hidden=uid in self.known)
            return 0, "", ""
        return AgentsApart.run_managers(self, script, timeout)

    def stop(self, uid):
        "Nothing of `uid` runs from now on."
        for status in list((self.root / "proc").glob("[0-9]*/status")):
            if f"Uid:\t{uid}\t" in status.read_text():
                shutil.rmtree(status.parent)
        self.pids.pop(uid, None)

    def linger(self, *users):
        "systemd starts the manager of each of `users` with the server."
        folder = self.root / "var/lib/systemd/linger"
        folder.mkdir(parents=True, exist_ok=True)
        for user in users:
            (folder / user).touch()

    def begin(self, uid):
        "The command that starts the manager of `uid`."
        return f"systemctl reset-failed user@{uid}.service; systemctl start user@{uid}.service"

    def upkeep(self, **given):
        "One run of the maintenance: what it said. `steps` and `ran` hold that run's alone."
        self.steps.clear()
        self.ran.clear()
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            hubsetup.maintain_machine(**dict({"own_ssh": True, "run": self.run_managers, "root": str(self.root)}, **given))
        return said.getvalue()

    def changed(self):
        return [script for script in self.ran if script.startswith(self.CHANGES)]

    def mounts(self, pid, hidden=True):
        "The mounts of a manager as the kernel lists them: the server's /proc, then the unit's own over it."
        (self.root / "proc" / str(pid) / "mountinfo").write_text(
            "25 30 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw\n"
            + ("611 610 0:99 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw,hidepid=invisible\n" if hidden else ""))

    def again(self, uid, pid, *others, marked=True, hidden=True):
        "The manager of `uid` runs as `pid`: started after its settings were written (`marked`), or long before."
        self.stop(uid)
        self.manager(uid, pid, self.mark(uid) if marked else None, *others)
        self.mounts(pid, hidden)

    def agents(self):
        return json.loads(self.record.read_text())["agents"]

    def files(self):
        return {path: path.stat().st_mtime_ns for path in (self.root / "etc/systemd/system").rglob(hubsetup.AGENT_APART)}

    # ---- the shared heavy-job lock

    def test_the_shared_lock_is_in_place_before_any_agent_s_user_gets_its_settings(self):
        """Bug: from then on no agent sees another's heavy job, and a server with no lock lets two run at once (a server
        of the fleet had none in December 2026: only the host update's form made it). And a lock that is there is kept."""
        self.upkeep()
        self.assertLess(self.steps.index("lock"), self.steps.index("agents_apart"))
        lock = self.shared / hubsetup.HEAVY_JOB_LOCK
        self.assertEqual((self.shared.stat().st_mode & 0o777, lock.stat().st_mode & 0o777), (0o755, 0o644))
        self.assertEqual(len(self.files()), 4)
        inode = lock.stat().st_ino
        self.upkeep()
        self.assertEqual(lock.stat().st_ino, inode, "an agent that holds the lock keeps it")

    def test_a_lock_that_cannot_be_put_in_place_makes_a_new_server_wait(self):
        """Bug: the agents of a server lose sight of each other's jobs while nothing keeps two heavy ones apart."""
        self.shared.mkdir()
        self.shared.chmod(0o777)        # another user can write in it: shared_job_lock leaves it as it is
        said = self.upkeep()
        self.assertIn("agents apart waits for the shared heavy-job lock", said)
        self.assertNotIn("agents_apart", self.steps)
        self.assertEqual(self.files(), {})
        self.assertEqual(self.agents(), {"fleet-ada": "no_lock", "fleet-bob": "no_lock"})
        self.assertEqual(self.steps[-3:], ["proc_hidden", "harden_panic", "harden_watchdog"], "no other part waits")
        self.shared.chmod(0o755)
        self.upkeep()
        self.assertEqual(len(self.files()), 4, "the next run with the lock goes on")

    def test_a_lock_that_goes_missing_takes_nothing_away(self):
        """Bug: a server whose agents have their settings loses them, or stops looking after them, for a lock."""
        self.upkeep()
        self.again(self.ada, 700, (710, "python3"))
        before = self.files()
        self.shared.chmod(0o777)
        said = self.upkeep()
        self.assertIn("the shared heavy-job lock stays as it is", said)
        self.assertIn("agents_apart", self.steps)
        self.assertEqual(self.files(), before)
        self.assertEqual(self.agents()["fleet-ada"], "on")

    # ---- root's lists of release keys

    def lists(self, folder, *keys):
        "Root's two lists of release keys in `folder`, as an installer of before left them."
        place = self.root / folder.lstrip("/")
        place.mkdir(parents=True, exist_ok=True)
        place.chmod(0o755)
        for name, lines in (("release-key.pub", keys), ("early-key.pub", ())):
            (place / name).write_text("# of before\n" + "".join(f"{line}\n" for line in lines))
            (place / name).chmod(0o644)
        return lambda: {path.name: path.read_text() for path in place.glob("*.pub")}

    def test_the_vault_programs_release_keys_change_once_also_where_the_upkeep_is_switched_off(self):
        """Bug: a server with a vault keeps keys that sign no release any more, and takes none again; the lists change
        before the vault program took this release, which a key of before signed, and it then refuses it; the switch of the
        settings holds the change back; or a list that stays old is not said, or reads as new."""
        def kept():
            return json.loads(self.record.read_text())["lists"]
        before, vaults, parts = sorted(vault.KEY_LINES_BEFORE), hubsetup.VAULT_LIB, hubsetup.HOST_PARTS
        self.assertNotIn("release keys", self.upkeep())
        self.assertIsNone(kept(), "a server with no such list")
        central = self.lists(vaults, *before)
        program = self.root / vaults.lstrip("/") / "vault.py"
        program.write_text("# the program of the release before\n")
        said, old = self.upkeep(), central()
        self.assertIn(f"the release keys in {vaults} are those of before: they change after that program took", said)
        self.assertNotEqual(old, vault.KEY_LISTS)
        self.assertEqual(kept(), "old")
        self.off.parent.mkdir(parents=True)
        self.off.touch()
        shutil.copyfile(vault.__file__, program)
        self.assertIn(f"the release keys in {vaults}", self.upkeep())
        self.assertEqual((central(), kept()), (vault.KEY_LISTS, "new"))
        self.assertNotIn("the release keys in", self.upkeep())
        self.assertEqual(kept(), "new", "a later run finds nothing to change")
        host = self.lists(parts, *before[:2])
        said = self.upkeep()
        self.assertIn(f"the release keys in {parts} are those of before", said)
        self.assertNotEqual(host(), vault.KEY_LISTS, "its own ops-root changes them, after its check of this release")
        self.assertEqual(kept(), "old", "one list of the two is new")
        own = self.lists(vaults, before[0], "A" * 43 + "=")
        self.assertIn(f"{vaults}/release-key.pub holds a line that no release of before had", self.upkeep())
        self.assertNotEqual(own(), vault.KEY_LISTS)

    # ---- what an owner set by hand

    def test_a_choice_about_tailscale_s_own_updates_stays_on_a_server_set_up_by_hand(self):
        """Bug: every 15 minutes the upkeep turns on what the server's owner turned off; or a server where nobody chose
        goes without; or the node's settings, which `debug prefs` prints, come into the log."""
        for answer, words, sets in (('{"AutoUpdate": {"Check": true, "Apply": false}, "Config": "a node"}', "own setting", False),
                                    ('{"AutoUpdate": {"Apply": true}}', "updates itself already", False),
                                    ('{"AutoUpdate": {"Check": true, "Apply": null}}', "updates itself", True),
                                    ('{"AutoUpdate": null, "Config": "a node"}', "cannot be read", False),
                                    ('{"AutoUpdate": {"Apply": "a node"}}', "cannot be read", False),
                                    ("a node, no JSON", "cannot be read", False), ("", "cannot be read", False)):
            with self.subTest(answer):
                ran = []

                def run(script, timeout=120):
                    ran.append(script)
                    return 0, answer if script == "tailscale debug prefs" else "", ""
                said = self.tailscale(False, run, True)
                self.assertIn(words, said)
                self.assertNotIn("a node", said)
                self.assertEqual("tailscale set --auto-update" in ran, sets)
        ran = []
        self.assertEqual(self.tailscale(False, lambda script, timeout=120: ran.append(script) or (0, "", "")),
                         "Tailscale updates itself")
        self.assertEqual(ran, ["tailscale set --auto-update"], "a server that the fleet set up is as before")

    # ---- the switch

    def test_the_switch_takes_the_settings_back_and_leaves_every_agent_able_to_start(self):
        """Bug: the way back needs the owner's hand on each user; or it ends a running agent's sessions; or an agent whose
        manager does not run stays without one; or the next run, or a file of the server's own, does not outlive it."""
        self.upkeep()
        own = self.unit(f"user@{self.bob}.service.d").with_name("10-own.conf")
        own.write_text("[Service]\n")
        self.again(self.bob, 800, (810, "python3"))             # fleet-ada's manager does not run, and should
        linger = self.root / "var/lib/systemd/linger"
        linger.mkdir(parents=True)
        (linger / "fleet-ada").touch()
        self.off.parent.mkdir(parents=True)
        self.off.touch()
        said = self.upkeep()
        self.assertIn("switched off on this server", said)
        self.assertEqual(self.steps, [], "no part of the upkeep changes a setting")
        self.assertEqual(self.files(), {})
        self.assertEqual([path.name for path in (self.root / "etc/systemd/system").iterdir()], [f"user@{self.bob}.service.d"])
        self.assertTrue(own.exists())
        start = f"systemctl reset-failed user@{self.ada}.service; systemctl start user@{self.ada}.service"
        self.assertEqual(self.changed(), ["systemctl daemon-reload", start])
        kept = json.loads(self.record.read_text())
        self.assertIs(kept["off"], True)
        self.assertEqual(kept["agents"], {"fleet-ada": "switched_off", "fleet-bob": "switched_off_next"})
        self.upkeep()
        self.assertEqual(self.changed(), [], "a second run has nothing to do")
        self.off.unlink()
        self.upkeep()
        self.assertEqual(len(self.files()), 4, "without the file the upkeep is on again")
        self.assertIs(json.loads(self.record.read_text())["off"], False)

    def test_a_way_back_that_stopped_is_finished_by_the_next_run(self):
        """Bug: systemd does not answer once, or a manager does not start once, and no later run tries again."""
        self.upkeep()
        linger = self.root / "var/lib/systemd/linger"
        linger.mkdir(parents=True)
        (linger / "fleet-ada").touch()
        self.off.parent.mkdir(parents=True)
        self.off.touch()
        self.fails = {"systemctl daemon-reload": (1, "", "no answer")}
        self.assertIn("systemd has not read the change yet", self.upkeep())
        self.fails = {"systemctl reset-failed": (1, "", "failed")}
        self.assertIn("the manager of fleet-ada did not start yet", self.upkeep())
        self.fails = {}
        self.upkeep()
        self.assertEqual(len(self.changed()), 2, self.changed())
        self.upkeep()
        self.assertEqual(self.changed(), [])

    def test_the_switch_leaves_the_hubs_own_updates_running(self):
        """Bug: a hub whose settings are switched off keeps an old central vault and no one hears of it."""
        self.off.parent.mkdir(parents=True)
        self.off.touch()
        hubs = ("maintain_central_vault", "cloud_gate_from_clone", "cloud_reboot_release")
        with contextlib.ExitStack() as stack:
            called = [stack.enter_context(patch.object(hubsetup, name, return_value=None)) for name in hubs]
            self.upkeep(hub=True, own_ssh=False)
        self.assertEqual([part.call_count for part in called], [1, 1, 1])
        self.assertEqual(self.steps, [])

    # ---- a manager that does not run

    def test_a_manager_that_should_run_and_does_not_is_started_by_the_next_run(self):
        """Bug: a manager that went down (its start failed after a restart of the server, or after the step's own) is
        passed over as "no manager yet" at every run, so its agent stays away until somebody starts it by hand."""
        self.linger("fleet-ada")            # fleet-bob's does not start with the server: it is none of the step's
        said = self.upkeep()
        self.assertEqual(self.changed(), ["systemctl daemon-reload", self.begin(self.ada)])
        self.assertIn("fleet-ada, which did not run", said)
        self.assertEqual(self.agents(), {"fleet-ada": "on", "fleet-bob": "not_running"})
        self.again(self.bob, 800, (810, "python3"), marked=False, hidden=False)
        self.stop(self.ada)
        self.upkeep()
        self.assertEqual(self.changed(), [self.begin(self.ada)], "one that is at work is left alone")
        self.assertEqual(self.agents(), {"fleet-ada": "on", "fleet-bob": "waits"})
        self.upkeep()
        self.assertEqual(self.changed(), [])

    def test_a_manager_that_does_not_start_keeps_its_settings_and_is_tried_at_each_run(self):
        """Bug: the step's restart of an idle manager stops it, its start fails, and no later run tries again; or the
        settings go with that failure, so an agent that makes its own start fail gets out of them; or nobody is told."""
        self.linger("fleet-ada", "fleet-bob")
        self.again(self.ada, 700, marked=False, hidden=False)
        self.again(self.bob, 800, (810, "python3"), marked=False, hidden=False)
        self.refuses = {self.ada}               # with the settings it does not start, and without them it would
        said = self.upkeep()
        self.assertIn("its manager does not start: fleet-ada", said)
        files, record = self.files(), self.root / hubsetup.APART_WAITING.lstrip("/")
        self.assertEqual(len(files), 4)
        for _ in range(2):
            self.assertNotIn(self.ada, self.pids)
            self.assertEqual(self.agents(), {"fleet-ada": "not_running", "fleet-bob": "waits"})
            self.assertIn("its manager does not start: fleet-ada\n", record.read_text())
            self.upkeep()
            self.assertEqual((self.changed(), self.files()), ([self.begin(self.ada)], files))
        self.refuses = set()                    # the cause is gone: the next run brings it back
        self.assertIn("started the manager of fleet-ada, which did not run", self.upkeep())
        self.assertEqual((self.agents()["fleet-ada"], self.files()), ("on", files))
        self.stop(self.ada)
        self.refuses = {self.ada}
        self.upkeep()
        self.off.parent.mkdir(parents=True)     # or root takes the settings back by hand
        self.off.touch()
        self.upkeep()
        self.assertIn(self.ada, self.pids)
        self.assertEqual(self.files(), {})

    def test_a_manager_that_is_down_starts_with_the_switch_and_when_the_switch_goes(self):
        """Bug: with the switch on, only the run that takes the settings back starts a manager; and once its start
        failed there, the switch's file is deleted, and the ordinary run takes the mark of that away and starts
        nobody."""
        self.linger("fleet-ada")
        self.upkeep()
        self.off.parent.mkdir(parents=True)
        self.off.touch()
        self.upkeep()
        self.stop(self.ada)
        self.upkeep()
        self.assertEqual(self.changed(), [self.begin(self.ada)], "a later run, with nothing to take back")
        self.assertIn(self.ada, self.pids)
        self.stop(self.ada)
        self.fails = {"systemctl reset-failed": (1, "", "failed")}
        self.assertIn("the manager of fleet-ada did not start yet", self.upkeep())
        self.fails = {}
        self.off.unlink()
        self.upkeep()
        self.assertEqual(self.agents()["fleet-ada"], "on")

    def test_a_manager_that_is_down_starts_while_the_settings_wait_for_the_lock(self):
        self.linger("fleet-ada")
        self.shared.mkdir()
        self.shared.chmod(0o777)
        self.assertIn("waits for the shared heavy-job lock", self.upkeep())
        self.assertEqual(self.changed(), [self.begin(self.ada)])
        self.assertEqual((self.files(), self.agents()["fleet-ada"]), ({}, "no_lock"))

    def test_the_join_s_copy_of_the_step_starts_a_manager_and_never_passes_one_that_does_not_start(self):
        """Bug: the join's own copy of the step lacks a name that this needs, or a join ends well with an agent whose
        manager does not run."""
        self.linger("fleet-ada")
        space = {}
        exec(compile(hubsetup._APART_PY.rsplit("print(", 1)[0], "apart", "exec"), space)
        space["agents_apart"](False, self.run_managers, str(self.root), must=["fleet-ada"])
        self.assertEqual(self.pids[self.ada], self.ada * 10)
        self.stop(self.ada)
        self.refuses = {self.ada}
        with self.assertRaisesRegex(RuntimeError, "not kept apart: fleet-ada"):
            space["agents_apart"](False, self.run_managers, str(self.root), must=["fleet-ada"])

    # ---- what the server says of each agent's user

    def test_each_agent_s_word_is_what_its_running_manager_has_and_not_what_the_step_meant(self):
        """Bug: the reading says "on" of an agent whose manager started before its settings, or where they do not hold."""
        self.upkeep()
        self.assertEqual(self.agents(), {"fleet-ada": "not_running", "fleet-bob": "not_running"})
        self.again(self.ada, 700, (710, "python3"))
        self.again(self.bob, 800, (810, "python3"), marked=False, hidden=False)
        self.upkeep()
        self.assertEqual(self.agents(), {"fleet-ada": "on", "fleet-bob": "waits"})
        self.again(self.ada, 701, (711, "python3"), hidden=False)       # it has the settings, and sees every process
        self.again(self.bob, 801, marked=False, hidden=False)           # idle: the step restarts it, and it comes back without
        self.upkeep()
        self.assertEqual(self.agents(), {"fleet-ada": "not_held", "fleet-bob": "restart_failed"})
        (self.root / "proc/701/mountinfo").unlink()
        self.upkeep()
        self.assertEqual(self.agents()["fleet-ada"], "unread")
        self.fails = {"systemctl show": (1, "", "no answer")}
        self.upkeep()
        self.assertEqual(self.agents(), {"fleet-ada": "unread", "fleet-bob": "unread"})

    def test_a_step_that_stops_is_said_and_never_read_as_on(self):
        def stops(*_):
            raise OSError(28, "No space left on device")
        with patch.object(hubsetup, "agents_apart", stops):
            said = self.upkeep()
        self.assertIn("agents apart stays as it is: this part stopped", said)
        self.assertEqual(self.agents(), {"fleet-ada": "stopped", "fleet-bob": "stopped"})

    def test_the_record_says_when_it_ran_and_each_word_of_it_has_its_words(self):
        before = int(time.time())
        self.upkeep()
        kept = json.loads(self.record.read_text())
        self.assertTrue(before <= kept["ran_at"] <= time.time(), kept)
        self.assertEqual((kept["off"], kept["own_ssh"], self.record.stat().st_mode & 0o777), (False, True, 0o644))
        source = inspect.getsource(hubsetup.apart_state) + inspect.getsource(hubsetup.maintain_machine)
        for word in ("on", "waits", "switched_off", "switched_off_next", "no_lock", "stopped", "not_running",
                     "restart_failed", "not_held", "unread"):
            self.assertIn(f'"{word}"', source)
            self.assertIn(word, hubsetup.lifecycle.UPKEEP_STATES)
        self.assertEqual(len(hubsetup.lifecycle.UPKEEP_STATES), 10)


class ProcHidden(unittest.TestCase):
    """Tess T-12928 finding 2, Felix Q-2006: a process of an agent's uid that runs outside its manager (sudo -u, a
    login, a homes round) opens /proc/<pid>/root/proc of any process of its manager and reads the host's whole /proc.
    So a server that holds a reviewer agent (a user that the gate's policy of mode "allow", the hub's egress.allow,
    names) mounts the host's /proc with hidepid=invisible, and the readers that need all of it get its group. Every
    other server keeps /proc, logind and polkit exactly as they are. The server's files are under a folder of the
    test's own."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-proc-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        (self.root / "etc/systemd/system").mkdir(parents=True)
        (self.root / "etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/bash\n"
            "fleet-rex:x:5001:900:,,,:/home/fleet-rex:/bin/bash\n"
            "fleet-ada:x:5002:900:,,,:/home/fleet-ada:/bin/bash\n"
            "ops-agent:x:1500:1500::/home/ops-agent:/bin/bash\n")
        (self.root / "etc/group").write_text("root:x:0:\nfleet-agents:x:900:\nops-agent:x:1500:\n")
        self.fstab = "LABEL=cloudimg-rootfs\t/\text4\tdiscard,errors=remount-ro\t0 1\n"
        (self.root / "etc/fstab").write_text(self.fstab)
        os.chmod(self.root / "etc/fstab", 0o644)
        self.options, self.sessions, self.ran = "rw,nosuid,nodev,noexec,relatime", ["1 0 root"], []
        self.fails, self.loaded = {}, {}      # command: [answers, one for each call]; unit: its LoadState

    def policy(self, value):
        path = self.root / hubsetup.PROC_POLICY.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value))

    def reviewer(self, *users):
        self.policy({"version": 2, "mode": "allow", "users": list(users), "hosts": ["github.com"], "ports": [443]})

    def shell(self, script, timeout=120):
        self.ran.append(script)
        if self.fails.get(script):
            return self.fails[script].pop(0)
        if script.startswith("systemctl show -p LoadState --value "):
            return 0, self.loaded.get(script.rsplit(" ", 1)[1], "loaded") + "\n", ""
        if script == "groupadd --system fleet-proc":
            with open(self.root / "etc/group", "a") as f:
                f.write("fleet-proc:x:997:\n")
        elif script == "usermod -a -G fleet-proc ops-agent":
            group = self.root / "etc/group"
            group.write_text(group.read_text().replace("fleet-proc:x:997:\n", "fleet-proc:x:997:ops-agent\n"))
        elif script == "loginctl list-sessions --no-legend":
            return 0, "".join(s + "\n" for s in self.sessions), ""
        elif script == "findmnt -n -o OPTIONS /proc":
            return 0, self.options + "\n", ""
        elif script.startswith("mount -o remount,"):
            self.options = "rw,nosuid,nodev,noexec,relatime," + script.split(",", 1)[1].split(" ")[0]
        return 0, "", ""

    def hide(self, check=False):
        return hubsetup.proc_hidden(check, self.shell, str(self.root))

    def tree(self):
        return {str(p): (p.read_bytes() if p.is_file() else None, p.stat().st_mode) for p in self.root.rglob("*")}

    def dropin(self, unit):
        return self.root / "etc/systemd/system" / f"{unit}.d" / hubsetup.PROC_DROPIN

    def test_a_server_with_no_reviewer_keeps_proc_logind_and_polkit_as_they_are(self):
        """Felix (Q-2006): only a server that holds a listed reviewer user changes. Bug: every joined server gets the
        mount, the group and a restart of logind."""
        cases = {"no policy": None, "records": {"version": 1, "mode": "records"}, "unreadable": "{not json",
                 "a list of no user here": {"version": 2, "mode": "allow", "users": ["fleet-zed"], "hosts": [],
                                            "ports": []},
                 "empty": {"version": 2, "mode": "allow", "users": [], "hosts": [], "ports": []},
                 "no agent": {"version": 2, "mode": "allow", "users": ["ops-agent", "root"], "hosts": [],
                              "ports": []},
                 "another shape": {"version": 2, "mode": "allow", "users": "fleet-rex"}}
        for case, value in cases.items():
            with self.subTest(case):
                if value is not None:
                    self.policy(value)
                before = self.tree()
                said = self.hide()
                self.assertEqual(self.ran, [])
                self.assertEqual(self.tree(), before)
                self.assertIn("no reviewer", said)

    def test_an_unreadable_policy_file_is_no_change(self):
        self.reviewer("fleet-rex")
        os.chmod(self.root / hubsetup.PROC_POLICY.lstrip("/"), 0)
        if os.geteuid() == 0:
            self.skipTest("root reads a file of mode 0")
        self.hide()
        self.assertEqual(self.ran, [])

    def test_a_reviewer_server_gets_exactly_the_planned_host_change(self):
        """Bug: the mount hides /proc from logind, polkit or the vault (sessions, sudo and the takeover check stop),
        or it changes a host file that the PR's list of planned host state does not name (a drift finding)."""
        self.reviewer("fleet-rex")
        said = self.hide()
        self.assertEqual(self.ran, [
            "groupadd --system fleet-proc",
            "usermod -a -G fleet-proc ops-agent",
            "systemctl daemon-reload",
            "loginctl list-sessions --no-legend",
            "systemctl try-restart systemd-logind.service",
            "loginctl list-sessions --no-legend",
            "systemctl try-restart polkit.service",
            "systemctl try-restart fleet-vault.service",
            "findmnt -n -o OPTIONS /proc",
            "mount -o remount,nosuid,nodev,noexec,hidepid=invisible,gid=997 /proc",
            "findmnt -n -o OPTIONS /proc"])
        for unit in ("systemd-logind.service", "polkit.service", "fleet-vault.service"):
            text = self.dropin(unit).read_text()
            self.assertTrue(text.endswith("[Service]\nSupplementaryGroups=fleet-proc\n"), text)
            self.assertEqual(self.dropin(unit).stat().st_mode & 0o777, 0o644)
        self.assertEqual((self.root / "etc/fstab").read_text(),
                         self.fstab + "proc\t/proc\tproc\tdefaults,nosuid,nodev,noexec,hidepid=invisible,gid=997\t0 0\n")
        self.assertEqual((self.root / "etc/fstab").stat().st_mode & 0o777, 0o644)
        self.assertEqual(sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file()), sorted([
            "etc/passwd", "etc/group", "etc/fstab", hubsetup.PROC_POLICY.lstrip("/"),
            "etc/systemd/system/systemd-logind.service.d/" + hubsetup.PROC_DROPIN,
            "etc/systemd/system/polkit.service.d/" + hubsetup.PROC_DROPIN,
            "etc/systemd/system/fleet-vault.service.d/" + hubsetup.PROC_DROPIN]))
        self.assertIn("hides", said)

    def test_a_second_run_changes_nothing_and_restarts_nothing(self):
        """Felix (Q-2006): logind restarts only where the step is new on that server."""
        self.reviewer("fleet-rex")
        self.hide()
        before, self.ran = self.tree(), []
        self.hide()
        self.assertEqual(self.ran, ["findmnt -n -o OPTIONS /proc"])
        self.assertEqual(self.tree(), before)

    def test_a_session_that_logind_lost_in_its_restart_is_a_fault_and_proc_stays(self):
        """Bug: the step goes on when the restart of logind (systemd 255, Ubuntu 24.04, keeps its sessions) lost one."""
        self.reviewer("fleet-rex")
        self.sessions = ["1 0 root", "4 5001 fleet-rex"]
        real = self.shell
        def run(script, timeout=120):
            out = real(script, timeout)
            if script == "systemctl try-restart systemd-logind.service":
                self.sessions = ["1 0 root"]
            return out
        with self.assertRaisesRegex(RuntimeError, "logind"):
            hubsetup.proc_hidden(False, run, str(self.root))
        self.assertFalse(any(s.startswith("mount ") for s in self.ran))

    # ---- Tess's findings on PR #260 at 9758b0ea9 (T-12989)

    def restarts(self):
        return [s for s in self.ran if s.startswith(("systemctl daemon-reload", "systemctl try-restart "))]

    def mounted_after_restarts(self):
        "Whether /proc was remounted, and only after the last reload or restart of this run."
        mounts = [i for i, s in enumerate(self.ran) if s.startswith("mount ")]
        last = max((i for i, s in enumerate(self.ran) if s.startswith("systemctl ") and "show" not in s), default=-1)
        return bool(mounts) and mounts[0] > last

    def test_t12989_1_a_failed_reload_is_made_again_with_every_restart_before_proc_is_hidden(self):
        """Bug A1: daemon-reload fails once, so the run stops; the next run finds the drop-ins in place, skips the
        reload and the restarts, and hides /proc from logind, polkit and the vault, none of which has the group."""
        self.reviewer("fleet-rex")
        self.fails = {"systemctl daemon-reload": [(1, "", "Failed to reload daemon: Access denied")]}
        with self.assertRaisesRegex(RuntimeError, "systemd"):
            self.hide()
        self.assertFalse(any(s.startswith("mount ") for s in self.ran))
        self.ran = []
        self.hide()
        self.assertEqual(self.restarts(), ["systemctl daemon-reload", "systemctl try-restart systemd-logind.service",
                                           "systemctl try-restart polkit.service",
                                           "systemctl try-restart fleet-vault.service"])
        self.assertTrue(self.mounted_after_restarts(), self.ran)
        self.assertFalse((self.root / hubsetup.APART_STATE.lstrip("/") / "proc-readers").exists())

    def test_t12989_1_after_logind_lost_a_session_the_other_readers_still_restart(self):
        """Bug A2: logind's count falls by one (a normal logout does it), so the run stops before polkit and the
        vault restart; the next run hides /proc and they were never restarted."""
        self.reviewer("fleet-rex")
        self.sessions = ["1 0 root", "4 5001 fleet-rex"]
        real = self.shell
        def run(script, timeout=120):
            out = real(script, timeout)
            if script == "systemctl try-restart systemd-logind.service":
                self.sessions = ["1 0 root"]
            return out
        with self.assertRaisesRegex(RuntimeError, "logind"):
            hubsetup.proc_hidden(False, run, str(self.root))
        self.assertFalse(any(s.startswith("mount ") for s in self.ran))
        self.ran = []
        self.hide()
        self.assertEqual([s for s in self.restarts() if "try-restart" in s],
                         ["systemctl try-restart polkit.service", "systemctl try-restart fleet-vault.service"])
        self.assertTrue(self.mounted_after_restarts(), self.ran)

    def test_t12989_1_a_failed_restart_is_a_fault_and_is_made_again(self):
        """Bug A3: the exit codes of the restarts are ignored, so a polkit or a vault that did not restart loses
        the host's /proc in the same run, and the run reports success."""
        self.reviewer("fleet-rex")
        self.fails = {"systemctl try-restart polkit.service": [(1, "", "Job for polkit.service failed.")]}
        with self.assertRaisesRegex(RuntimeError, "polkit"):
            self.hide()
        self.assertFalse(any(s.startswith("mount ") for s in self.ran))
        self.ran = []
        self.hide()
        self.assertEqual([s for s in self.restarts() if "try-restart" in s],
                         ["systemctl try-restart polkit.service", "systemctl try-restart fleet-vault.service"])
        self.assertTrue(self.mounted_after_restarts(), self.ran)

    def test_t12989_1_a_reader_that_is_not_installed_needs_no_restart(self):
        """A server with no vault or no polkit: try-restart of a unit that is not there is no fault (control)."""
        self.reviewer("fleet-rex")
        self.fails = {"systemctl try-restart fleet-vault.service": [(5, "", "Unit fleet-vault.service not found.")]}
        self.loaded = {"fleet-vault.service": "not-found"}
        self.assertIn("hides", self.hide())
        self.assertFalse((self.root / hubsetup.APART_STATE.lstrip("/") / "proc-readers").exists())

    def test_t12989_2_the_proc_line_keeps_nosuid_nodev_and_noexec(self):
        """Bug: the fstab line is written before the remount, and util-linux takes a remount's flags from fstab, so
        the host's /proc loses nosuid, nodev and noexec (libmount 2.39.3), and so at each boot."""
        self.reviewer("fleet-rex")
        self.hide()
        line = (self.root / "etc/fstab").read_text().splitlines()[-1]
        self.assertTrue({"nosuid", "nodev", "noexec"} <= set(line.split()[3].split(",")), line)
        mount = next(s for s in self.ran if s.startswith("mount "))
        self.assertTrue({"nosuid", "nodev", "noexec"} <= set(mount.split()[2].split(",")), mount)

    def test_a_proc_line_of_the_servers_own_stays_and_nothing_is_mounted(self):
        self.reviewer("fleet-rex")
        (self.root / "etc/fstab").write_text(self.fstab + "proc /proc proc defaults 0 0\n")
        with self.assertRaisesRegex(RuntimeError, "/proc"):
            self.hide()
        self.assertEqual((self.root / "etc/fstab").read_text(), self.fstab + "proc /proc proc defaults 0 0\n")
        self.assertFalse(any(s.startswith("mount ") for s in self.ran))

    def test_a_check_changes_nothing(self):
        self.reviewer("fleet-rex")
        before = self.tree()
        said = self.hide(check=True)
        self.assertEqual(self.ran, [])
        self.assertEqual(self.tree(), before)
        self.assertIn("would hide", said)

    def test_root_maintenance_takes_the_step(self):
        called = []
        names = ("harden_npm", "harden_tailscale", "harden_swap", "harden_memory", "harden_panic", "harden_watchdog",
                 "agents_apart", "shared_job_lock", "renew_keys")
        with contextlib.ExitStack() as stack:
            for name in names:
                stack.enter_context(patch.object(hubsetup, name, return_value=name))
            stack.enter_context(patch.object(hubsetup, "proc_hidden", side_effect=lambda *a: called.append(a) or "p"))
            stack.enter_context(patch.object(hubsetup.shutil, "which", return_value=None))
            with contextlib.redirect_stdout(io.StringIO()):
                hubsetup.maintain_machine(hub=False)
        self.assertEqual(called, [(False, hubsetup._shell)])


class HardenRestart(unittest.TestCase):
    """The restart parts of hubsetup.py harden (the owner, 17 November 2026: "I dont want to be doing devops work on the
    fleet", after a server stopped and answered nothing until a restart at its provider): after a kernel panic the
    kernel restarts the server, and when systemd stops the kernel's software watchdog does. The kernel's files,
    systemd's and the server's own are under a folder of the test's own, and each command answers from a stand-in that
    does what the real one leaves behind."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-restart-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        for folder in ("proc/sys/kernel", "sys/class/watchdog", "run/systemd/system", "etc/sysctl.d", "etc/systemd"):
            (self.root / folder).mkdir(parents=True)
        self.panic, self.device = self.root / "proc/sys/kernel/panic", self.root / "sys/class/watchdog/watchdog0"
        self.panic.write_text("0\n")
        # Ubuntu's own file names the setting in a comment only.
        (self.root / "etc/systemd/system.conf").write_text("[Manager]\n#RuntimeWatchdogSec=off\n#RebootWatchdogSec=10min\n")
        self.ran, self.fails, self.loads, self.opens, self.lost = [], {}, True, True, False
        # The test's clock in seconds, which only `sleep` moves, and when systemd last tried to open the device.
        self.clock, self.tried = 0, None

    def run_cmd(self, script, timeout=120):
        """Each command as the real one leaves the server, as systemd 259 does it, which opens the device at fewer
        moments than systemd 255 (its watchdog_open, read on 19 November 2026 after a server of Ubuntu 26.04 opened it
        10 seconds late): sysctl takes the file's value; modprobe loads softdog, a device that nothing holds yet;
        enabling the unit makes its link, and reloads systemd unless it says --no-reload; and once the
        step's drop-in is there, systemd tries to open the device at each reload, at most once in five seconds of the
        test's clock. With `lost`, systemd does a reload and its answer is lost."""
        self.ran.append(script)
        if script in self.fails:
            return self.fails[script]
        unit = hubsetup.RESTART_UNIT_NAME
        if script == f"sysctl -q -p {hubsetup.RESTART_PANIC_FILE}":
            self.panic.write_text(f"{hubsetup.RESTART_PANIC}\n")
        if script == hubsetup.RESTART_LOAD:
            if not self.loads:
                return 1, "", "modprobe: FATAL: Module softdog not found in directory /lib/modules/6.8.0-149-generic\n"
            self.device.mkdir(exist_ok=True)
            if not (self.device / "state").exists():
                (self.device / "state").write_text("inactive\n")
        if script.startswith("sleep "):
            self.clock += int(script.split()[1])
        if script in (f"systemctl enable {unit}", f"systemctl enable --no-reload {unit}"):
            wants = self.root / hubsetup.RESTART_WANTS.lstrip("/")
            wants.parent.mkdir(parents=True, exist_ok=True)
            if not os.path.lexists(wants):
                os.symlink(hubsetup.RESTART_UNIT, wants)
        if script in ("systemctl daemon-reload", f"systemctl enable {unit}") and self.opens \
                and (self.root / hubsetup.RESTART_CONF.lstrip("/")).exists() \
                and (self.tried is None or self.clock - self.tried >= 5):
            self.tried = self.clock
            if self.device.exists():
                (self.device / "state").write_text("active\n")
        if script == "systemctl daemon-reload" and self.lost:
            return 1, "", "Failed to reload daemon: Connection timed out\n"
        return 0, "", ""

    def restart(self, check=False):
        return [hubsetup.harden_panic(check, self.run_cmd, str(self.root)),
                hubsetup.harden_watchdog(check, self.run_cmd, str(self.root))]

    def guard(self):
        return hubsetup.lifecycle.restart_guard(str(self.panic), str(self.root / "sys/class/watchdog"), str(self.root))

    def put(self, path, text):
        (self.root / path.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path.lstrip("/")).write_text(text)

    def written(self):
        return [path for path in (hubsetup.RESTART_PANIC_FILE, hubsetup.RESTART_UNIT, hubsetup.RESTART_CONF)
                if os.path.lexists(self.root / path.lstrip("/"))]

    def test_a_server_that_stops_restarts_by_itself_and_a_second_run_changes_nothing(self):
        self.assertIs(self.guard(), False)
        self.assertEqual(self.restart(), ["the server restarts 10 seconds after a kernel panic",
                                          "the watchdog restarts the server when systemd stops for 10 minutes"])
        # the link with no reload, then softdog, then the reload that reads the drop-in and opens the device then: no
        # wait on a new server
        self.assertEqual(self.ran, ["sysctl -q -p /etc/sysctl.d/60-fleet-restart.conf",
                                    "systemctl enable --no-reload fleet-watchdog.service", "modprobe softdog",
                                    "systemctl daemon-reload"])
        for path, text in ((hubsetup.RESTART_PANIC_FILE, hubsetup.RESTART_PANIC_TEXT),
                           (hubsetup.RESTART_UNIT, hubsetup.RESTART_UNIT_TEXT),
                           (hubsetup.RESTART_CONF, hubsetup.RESTART_CONF_TEXT)):
            written = self.root / path.lstrip("/")
            self.assertEqual((written.read_text(), written.stat().st_mode & 0o777), (text, 0o644), path)
        self.assertTrue(hubsetup.RESTART_PANIC_TEXT.endswith("\nkernel.panic = 10\n"))
        self.assertTrue(hubsetup.RESTART_CONF_TEXT.endswith("\n[Manager]\nRuntimeWatchdogSec=10min\n"))
        # a start of the unit that hangs holds the boot with no end of its own
        self.assertIn("\nTimeoutStartSec=30s\nExecStart=-/sbin/modprobe softdog\n", hubsetup.RESTART_UNIT_TEXT)
        self.assertIs(self.guard(), True)
        # A second run reads the kernel's files and its own, and changes nothing.
        del self.ran[:]
        self.assertEqual(self.restart(), ["the server restarts 10 seconds after a kernel panic already",
                                          "the watchdog restarts the server when systemd stops for 10 minutes already"])
        self.assertEqual(self.ran, [])
        # A unit that is not enabled loads no softdog at the next start, though systemd holds the device now.
        (self.root / hubsetup.RESTART_WANTS.lstrip("/")).unlink()
        self.assertEqual(self.restart()[1], "the watchdog restarts the server when systemd stops for 10 minutes")
        self.assertTrue(os.path.islink(self.root / hubsetup.RESTART_WANTS.lstrip("/")))

    def test_a_server_keeps_its_own_files(self):
        """A sysctl file that sets kernel.panic (in a vendor's folder, or /etc/sysctl.conf) and systemd's own file or
        a drop-in that sets RuntimeWatchdogSec, and a link at this step's file (a mask): each part writes and runs
        nothing. A comment is no setting, a key that only starts with kernel.panic is another key, and a vendor's file
        is not read where /etc has a file of its name."""
        self.put("/etc/sysctl.d/99-local.conf", "kernel.panic_on_oops = 1\n# kernel.panic = 0\n")
        self.put("/usr/lib/sysctl.d/50-kdump.conf", "kernel.panic = 0\n")
        self.put("/etc/sysctl.d/50-kdump.conf", "# masks the vendor's file\n")
        self.assertEqual(self.restart(check=True)[0], "would restart the server 10 seconds after a kernel panic")
        (self.root / "etc/sysctl.d/50-kdump.conf").unlink()
        self.put("/etc/systemd/system.conf.d/90-own.conf", "[Manager]\nRuntimeWatchdogSec=30s\n")
        self.assertEqual(self.restart(), [
            "a kernel panic keeps this server's own setting: /usr/lib/sysctl.d/50-kdump.conf sets kernel.panic",
            "the watchdog keeps this server's own setting: /etc/systemd/system.conf.d/90-own.conf sets "
            "RuntimeWatchdogSec"])
        (self.root / "usr/lib/sysctl.d/50-kdump.conf").unlink()
        (self.root / "etc/systemd/system.conf.d/90-own.conf").unlink()
        self.put("/etc/sysctl.conf", "kernel.panic=0\n")
        self.put("/etc/systemd/system.conf", "[Manager]\nRuntimeWatchdogSec=off\n")
        self.assertEqual(self.restart(), [
            "a kernel panic keeps this server's own setting: /etc/sysctl.conf sets kernel.panic",
            "the watchdog keeps this server's own setting: /etc/systemd/system.conf sets RuntimeWatchdogSec"])
        (self.root / "etc/sysctl.conf").unlink()
        self.put("/etc/systemd/system.conf", "[Manager]\n")
        for path in (hubsetup.RESTART_PANIC_FILE, hubsetup.RESTART_UNIT):
            (self.root / path.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
            os.symlink("/dev/null", self.root / path.lstrip("/"))
        self.assertEqual(self.restart(), [
            "a kernel panic keeps this server's own setting: /etc/sysctl.d/60-fleet-restart.conf is a link of this "
            "server's own",
            "the watchdog keeps this server's own setting: /etc/systemd/system/fleet-watchdog.service is a link of "
            "this server's own"])
        self.assertEqual((self.ran, self.written()), ([], [hubsetup.RESTART_PANIC_FILE, hubsetup.RESTART_UNIT]))
        self.assertTrue(all(os.path.islink(self.root / p.lstrip("/")) for p in self.written()), "the masks stay")

    def test_a_server_keeps_its_own_state(self):
        """A kernel that restarts after a panic with no file of this step's (a boot parameter), the watchdog program, a
        watchdog that is active with no file of this step's, and a container, which its host restarts: nothing is
        written and nothing runs. In a container the reading says nothing, because its kernel is its host's."""
        self.panic.write_text("30\n")
        # its file in /etc stays after an `apt remove`, so only the program itself counts
        (self.root / "etc/watchdog.conf").write_text("watchdog-device = /dev/watchdog\n")
        self.assertEqual(self.restart(check=True)[1],
                         "would have the watchdog restart the server when systemd stops for 10 minutes")
        self.put("/usr/sbin/watchdog", "#!/bin/sh\n")
        self.assertEqual(self.restart(), [
            "a kernel panic keeps this server's own setting: the kernel restarts it 30 seconds after one",
            "the watchdog keeps this server's own: the watchdog program is installed (/usr/sbin/watchdog)"])
        (self.root / "usr/sbin/watchdog").unlink()
        self.device.mkdir()
        (self.device / "state").write_text("active\n")
        self.assertEqual(self.restart()[1], "a watchdog of this server's own is active already")
        (self.root / "run/systemd/container").write_text("lxc\n")
        self.panic.write_text("0\n")
        self.assertEqual(self.restart(), [
            "a kernel panic stays as it is: this system is a container, and its host restarts it",
            "the watchdog stays as it is: this system is a container, and its host restarts it"])
        self.assertIsNone(self.guard())
        self.assertEqual((self.ran, self.written()), ([], []))

    def test_the_check_only_reads(self):
        self.assertEqual(self.restart(check=True), [
            "would restart the server 10 seconds after a kernel panic",
            "would have the watchdog restart the server when systemd stops for 10 minutes"])
        self.assertEqual((self.ran, self.written(), self.panic.read_text()), ([], [], "0\n"))

    def test_a_part_that_is_not_in_force_says_so_and_the_next_run_puts_it_in_force(self):
        """A command that fails stops its part, and the server's reading then says that it does not restart by itself,
        so that the next run comes: softdog that does not load, an enable that fails (before softdog loads, so that no
        device stays that no start would load again), a reload that fails, and a device that systemd does not open.
        What the kernel says decides, also where a reload's answer was lost after systemd did it. Where the drop-in was
        in force before softdog loaded, systemd may have tried the device in the five seconds before, and the run has
        systemd read its files once more six seconds later."""
        self.fails[f"sysctl -q -p {hubsetup.RESTART_PANIC_FILE}"] = (
            255, "", 'sysctl: permission denied on key "kernel.panic"\n')
        self.loads = False          # a kernel with no softdog
        self.assertEqual(self.restart(), [
            "the restart after a kernel panic is written and not in force yet: the kernel takes it at the next start "
            '(sysctl: permission denied on key "kernel.panic")',
            "the watchdog is written and not in force: softdog did not load, and the next run tries again "
            "(modprobe: FATAL: Module softdog not found in directory /lib/modules/6.8.0-149-generic)"])
        self.assertEqual(self.ran[-1], "modprobe softdog", "nothing of systemd's runs")
        self.loads = True
        enable = f"systemctl enable --no-reload {hubsetup.RESTART_UNIT_NAME}"
        self.fails = {enable: (1, "", "Failed to enable unit: Access denied\n")}
        (self.root / hubsetup.RESTART_WANTS.lstrip("/")).unlink(missing_ok=True)
        del self.ran[:]
        self.assertEqual(self.restart()[1], "the watchdog is written and not in force: a command of systemd failed, and "
                                            "the next run tries again (systemctl enable: Failed to enable unit: Access "
                                            "denied)")
        self.assertEqual((self.ran[-1], self.device.exists(), self.guard()), (enable, False, False),
                         "no softdog, so nothing for systemd to open, and the reading asks again")
        self.fails = {"systemctl daemon-reload": (1, "", "Failed to reload daemon: Access denied\n")}
        self.assertEqual(self.restart()[1], "the watchdog is written and not in force: a command of systemd failed, and "
                                            "the next run tries again (systemctl daemon-reload: Failed to reload daemon: "
                                            "Access denied)")
        self.assertIs(self.guard(), False)
        self.fails.clear()
        self.opens = False          # a systemd that does not take the drop-in at its reload
        self.assertEqual(self.restart()[1], "the watchdog is written and not in force yet: systemd opened no watchdog "
                                            "device, and the next run tries again")
        self.assertIs(self.guard(), False)
        self.opens, self.lost = True, True
        self.assertEqual(self.restart()[1], "the watchdog restarts the server when systemd stops for 10 minutes")
        self.assertIs(self.guard(), True)
        # A boot that loaded no softdog, and systemd tried the device a moment before this run.
        shutil.rmtree(self.device)
        self.lost, self.tried = False, self.clock
        del self.ran[:]
        self.assertEqual(self.restart(), ["the server restarts 10 seconds after a kernel panic already",
                                          "the watchdog restarts the server when systemd stops for 10 minutes"])
        self.assertEqual(self.ran, [enable, "modprobe softdog", "systemctl daemon-reload", "sleep 6",
                                    "systemctl daemon-reload"])


class HubTcp(unittest.TestCase):
    """hubsetup.py tcp, the hub installer's step before verify (the owner, 10 November 2026: "Yes, every hub"): a kept
    connection keeps its TCP window over an idle time, through one file in /etc/sysctl.d and the kernel's value at
    once. Its files, the kernel's value among them, are under a folder of the test's own, so what it leaves is read."""

    # The bytes that the owner's devops repository records for this file on the hub's server
    # (hosts/<the hub's server>/sysctl.d/60-fleet-hub-tcp.conf): a new text goes there too.
    TEXT_SHA256 = "d2d6220c46433bd37dfcda22ba9d82116152a4bac8b943a02c6131798c01e335"
    DONE = "a kept connection keeps its TCP window over an idle time (net.ipv4.tcp_slow_start_after_idle = 0)"
    ALREADY = "a kept connection keeps its TCP window over an idle time already"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="fleet-tcp-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.live = self.root / hubsetup.HUB_TCP_LIVE.lstrip("/")
        self.live.parent.mkdir(parents=True)
        self.live.write_text("1\n")                         # the kernel's default
        (self.root / "usr/lib/sysctl.d").mkdir(parents=True)
        (self.root / "usr/lib/sysctl.d/50-default.conf").write_text("net.ipv4.conf.default.rp_filter = 2\n")
        self.file = self.root / hubsetup.HUB_TCP.lstrip("/")

    def tcp(self, check=False):
        with contextlib.redirect_stdout(io.StringIO()) as said:
            line = hubsetup.hub_tcp(check=check, root=str(self.root))
        self.assertEqual(said.getvalue(), "Founderizer: " + line + "\n")
        return line

    def own(self, where, text):
        path = self.root / where
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def test_a_new_hub_gets_the_file_and_the_value_at_once(self):
        self.assertFalse((self.root / "etc/sysctl.d").exists(), "a system with no folder for it gets one")
        self.assertEqual(self.tcp(), self.DONE)
        self.assertEqual(self.file.read_text(), hubsetup.HUB_TCP_TEXT)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.live.read_text().strip(), "0")
        self.assertTrue(hubsetup.HUB_TCP_TEXT.endswith("\nnet.ipv4.tcp_slow_start_after_idle = 0\n"))
        self.assertEqual(hashlib.sha256(hubsetup.HUB_TCP_TEXT.encode()).hexdigest(), self.TEXT_SHA256)

    def test_the_command_takes_check_to_the_step(self):
        for argv, check in ((["tcp", "--check"], True), (["tcp"], False)):
            with patch.object(hubsetup, "hub_tcp") as step:        # the step itself would read this machine
                self.assertEqual(hubsetup.main(argv), 0)
            step.assert_called_once_with(check=check)

    def test_a_second_run_writes_nothing(self):
        self.tcp()
        os.utime(self.file, ns=(1, 1))
        os.utime(self.live, ns=(1, 1))
        self.assertEqual(self.tcp(), self.ALREADY)
        self.assertEqual(self.file.stat().st_mtime_ns, 1)
        self.assertEqual(self.live.stat().st_mtime_ns, 1, "a value that holds is not written again")

    def test_a_value_that_went_back_is_set_again_and_its_file_stays(self):
        self.tcp()
        os.utime(self.file, ns=(1, 1))
        self.live.write_text("1\n")
        self.assertEqual(self.tcp(), self.DONE)
        self.assertEqual(self.live.read_text().strip(), "0")
        self.assertEqual(self.file.stat().st_mtime_ns, 1)

    def test_an_older_text_of_its_own_is_written_again(self):
        self.own(hubsetup.HUB_TCP.lstrip("/"), "net.ipv4.tcp_slow_start_after_idle = 0\n")
        self.live.write_text("0\n")
        self.assertEqual(self.tcp(), self.DONE)
        self.assertEqual(self.file.read_text(), hubsetup.HUB_TCP_TEXT)

    def test_a_setting_of_the_servers_own_decides_and_nothing_is_written(self):
        for where, line in (("etc/sysctl.conf", "net.ipv4.tcp_slow_start_after_idle=1"),
                            ("etc/sysctl.d/99-own.conf", "  - net/ipv4/tcp_slow_start_after_idle = 1"),
                            ("run/sysctl.d/10-boot.conf", "net.ipv4.tcp_slow_start_after_idle\t= 1"),
                            ("usr/local/lib/sysctl.d/30-site.conf", "net.ipv4.tcp_slow_start_after_idle = 1"),
                            ("lib/sysctl.d/70-vendor.conf", "net.ipv4.tcp_slow_start_after_idle = 0")):
            with self.subTest(where=where):
                path = self.own(where, "# the owner's own\n" + line + "\n")
                self.assertEqual(self.tcp(), f"TCP keeps this server's own setting: /{where} sets "
                                             "net.ipv4.tcp_slow_start_after_idle")
                self.assertFalse(self.file.exists())
                self.assertEqual(self.live.read_text(), "1\n")
                self.assertEqual(self.tcp(check=True), self.tcp(), "the check says the same")
                path.unlink()
        self.assertEqual(self.tcp(), self.DONE)

    def test_a_glob_or_a_mark_at_the_start_of_a_file_is_a_setting_too(self):
        for text in ("net.ipv4.tcp_slow*=1\n", "net/ipv4/tcp_*_after_idle = 1\n",
                     "\ufeffnet.ipv4.tcp_slow_start_after_idle = 1\n"):
            with self.subTest(text=text):
                path = self.own("etc/sysctl.d/99-own.conf", text)
                self.assertEqual(self.tcp(), "TCP keeps this server's own setting: /etc/sysctl.d/99-own.conf sets "
                                             "net.ipv4.tcp_slow_start_after_idle")
                self.assertFalse(self.file.exists())
                path.unlink()

    def test_a_vendor_file_that_an_earlier_folder_hides_or_switches_off_is_no_setting(self):
        """systemd-sysctl reads one file of each name, from the first folder that has it: a file of /etc/sysctl.d
        hides the vendor's file of the same name, and a link to /dev/null switches it off."""
        self.own("usr/lib/sysctl.d/50-vendor.conf", "net.ipv4.tcp_slow_start_after_idle = 1\n")
        self.own("usr/lib/sysctl.d/51-vendor.conf", "net.ipv4.tcp_slow_start_after_idle = 1\n")
        self.own("etc/sysctl.d/50-vendor.conf", "net.ipv4.tcp_fin_timeout = 30\n")
        (self.root / "etc/sysctl.d/51-vendor.conf").symlink_to("/dev/null")
        self.assertEqual(self.tcp(), self.DONE)
        self.assertEqual(self.live.read_text().strip(), "0")
        (self.root / "etc/sysctl.d/51-vendor.conf").unlink()
        self.assertEqual(self.tcp(), "TCP keeps this server's own setting: /usr/lib/sysctl.d/51-vendor.conf sets "
                                     "net.ipv4.tcp_slow_start_after_idle, and so does "
                                     "/etc/sysctl.d/60-fleet-hub-tcp.conf of an earlier run; of the two, the file "
                                     "that a start reads last decides", "a vendor file that a start reads counts")
        self.assertEqual(self.file.read_text(), hubsetup.HUB_TCP_TEXT, "no file of its own goes")
        self.file.unlink()
        self.assertEqual(self.tcp(), "TCP keeps this server's own setting: /usr/lib/sysctl.d/51-vendor.conf sets "
                                     "net.ipv4.tcp_slow_start_after_idle")
        self.assertFalse(self.file.exists())

    def test_a_comment_or_another_key_is_no_setting_of_its_own(self):
        self.own("etc/sysctl.d/99-own.conf", "# net.ipv4.tcp_slow_start_after_idle = 1\n"
                                             "; net.ipv4.tcp_slow_start_after_idle = 1\n"
                                             "net.ipv4.tcp_slow_start_after_idle_x = 1\n"
                                             "net.ipv4.tcp_notsent_lowat = 16384\n")
        self.own("etc/sysctl.d/README.sysctl", "net.ipv4.tcp_slow_start_after_idle = 1\n")
        self.assertEqual(self.tcp(), self.DONE, "a file that systemd-sysctl does not read is no setting either")
        self.assertEqual(self.live.read_text().strip(), "0")

    def test_a_server_that_does_not_take_the_value_now_keeps_the_file_for_its_next_start(self):
        self.live.unlink()
        self.live.mkdir()                                   # it cannot be written, as a read-only /proc/sys
        line = self.tcp()
        self.assertEqual(self.file.read_text(), hubsetup.HUB_TCP_TEXT)
        self.assertTrue(line.startswith("this server did not take net.ipv4.tcp_slow_start_after_idle = 0 now ("), line)
        self.assertTrue(line.endswith("): /etc/sysctl.d/60-fleet-hub-tcp.conf sets it at a start where /proc/sys can "
                                      "be written"), line)

    def test_a_value_that_does_not_read_back_as_0_is_said(self):
        self.live.unlink()
        self.live.symlink_to("/dev/null")                   # it takes the write, and reads back nothing
        self.assertEqual(self.tcp(), "this server still reads net.ipv4.tcp_slow_start_after_idle = nothing after the "
                                     "write: /etc/sysctl.d/60-fleet-hub-tcp.conf sets 0 at a start where /proc/sys can "
                                     "be written")
        self.assertEqual(self.file.read_text(), hubsetup.HUB_TCP_TEXT)

    def test_a_folder_that_cannot_be_written_leaves_the_server_as_it_was(self):
        (self.root / "etc").mkdir()
        (self.root / "etc/sysctl.d").write_text("not a folder\n")
        line = self.tcp()
        self.assertTrue(line.startswith("TCP keeps its setting: /etc/sysctl.d/60-fleet-hub-tcp.conf could not be "
                                        "written ("), line)
        self.assertEqual(self.live.read_text(), "1\n")

    def test_the_check_says_what_it_would_do_and_changes_nothing(self):
        self.assertEqual(self.tcp(check=True), "would keep the TCP window of a kept connection over an idle time "
                                               "(net.ipv4.tcp_slow_start_after_idle = 0 in "
                                               "/etc/sysctl.d/60-fleet-hub-tcp.conf)")
        self.assertFalse((self.root / "etc").exists())
        self.assertEqual(self.live.read_text(), "1\n")
        self.tcp()
        self.assertEqual(self.tcp(check=True), self.ALREADY)

    def test_the_hub_installer_takes_it_before_verify_and_goes_on_when_it_fails(self):
        main = shell_function(SCRIPT, "main")
        steps = [line.strip() for line in main.splitlines() if re.fullmatch(r" {4}[a-z_]+", line)]
        self.assertEqual(steps[-3:], ["tcp_window", "verify_step", "done_text"])
        body = shell_function(SCRIPT, "tcp_window")
        self.assertIn('python3 "$tree/hubsetup.py" tcp </dev/null', body, "root runs the copy it runs from")
        self.assertNotIn("$kit", body, "the hub user's checkout is not root's to run")
        code, out = run_shell(body + "\ntcp_window\nsay went on\n",
                              extra='tree=/tree\npython3() { echo "the stand-in failed"; return 1; }\n')
        self.assertEqual(code, 0, out)
        self.assertIn("Founderizer:   the TCP setting of this hub did not finish: the line above says why", out)
        self.assertIn("Founderizer: went on", out)
        code, out = run_shell(body + "\ntcp_window\n", extra='tree=/tree\npython3() { echo "ran $*"; }\n')
        self.assertEqual((code, out.split("\n")[-2]), (0, "ran /tree/hubsetup.py tcp"))
        for script in (SCRIPT, KIT / "join.sh"):
            self.assertNotRegex(script.read_text(), r"sysctl -w|/proc/sys/|> */etc/sysctl",
                                f"{script.name} sets the value itself")


class NetworkStep(unittest.TestCase):
    """**hub.sh's network step waits for apt's lock before each try of Tailscale's installer, and tries it three times
    at most**, as INSTALL-PROMPT.md A2 and the Mac app's install do. Tailscale's installer runs apt-get with no wait for
    the lock, which the first updates of a new server hold. Until 11 November 2026 the step did not wait: the apt-gets
    of the steps before it wait only when a package is missing, so on a new server the installer stopped at once, and
    so did the install. The step runs as root on a StandInServer that is on the private network already, so it reads
    no key."""

    def network(self, stops, misses=0):
        """The network step on a server with no Tailscale, whose first updates hold the lock of dpkg for 540 seconds
        and stop the next `stops` tries of `apt-get update`, and whose next `misses` tries of curl get no script: the
        server, and how the step ended."""
        server = StandInServer()
        self.addCleanup(server.remove)
        (server.state / "backend").write_text("Running\n")
        server.hold_apt_lock(540)
        server.hold_lists_lock(stops)
        server.fail_curl(misses)
        [wait] = re.findall(r"(?m)^APT_LOCK_WAIT=.*$", SCRIPT.read_text())
        body = ("set -eu\nsay() { printf 'Founderizer: %s\\n' \"$*\"; }\n"
                "stop() { printf 'Founderizer install stopped: %s\\n' \"$*\" >&2; exit 1; }\n"
                "heading() { :; }\nplan() { :; }\ncheck=no\nhostname=\n" + wait + "\n"
                + shell_function(SCRIPT, "network") + "network\n")
        with server.opened():
            return server, server.execute(["/bin/sh", "-c", body], server.env(PATH=f"{server.system}:{server.tools}"))

    def test_it_waits_for_the_lock_of_dpkg_before_it_runs_tailscales_installer(self):
        server, ran = self.network(0)
        self.assertEqual((ran.status, server.has("tailscale"), server.apt_waits(), server.slept()),
                         (0, True, [540], []), ran.out + ran.err)
        self.assertIn("this hub's address is 100.101.102.103", ran.out)

    def test_a_try_that_the_updates_stopped_is_made_again_after_20_seconds(self):
        server, ran = self.network(1)
        self.assertEqual((ran.status, server.has("tailscale"), server.apt_waits(), server.slept()),
                         (0, True, [540], [20]), ran.out + ran.err)

    def test_a_try_that_got_no_script_from_curl_is_made_again(self):
        """`sh` ends with 0 when curl gives it nothing: the try counts only when `tailscale` is there after it."""
        server, ran = self.network(0, misses=1)
        self.assertEqual((ran.status, server.has("tailscale"), server.apt_waits(), server.slept()),
                         (0, True, [540], [20]), ran.out + ran.err)

    def test_when_three_tries_stop_the_install_stops_with_its_words(self):
        server, ran = self.network(3)
        self.assertEqual((ran.status, server.has("tailscale"), server.slept()), (1, False, [20, 20]), ran.out + ran.err)
        self.assertIn("Founderizer install stopped: Could not install Tailscale.", ran.err)

    def keyed(self, approval=False):
        """The network step with the owner's key on standard input, on a server that has Tailscale and is not on the
        private network: the hub's join line ran there before with no key, and its `tailscale up` waited for a
        sign-in that nobody gave. With `approval`, the tailnet holds each new machine until an admin approves it.
        /root/ stands for the server's folder. The server, and how the step ended."""
        server = StandInServer()
        self.addCleanup(server.remove)
        server.give("tailscale")
        tags = "--advertise-tags=tag:fleet,tag:server"
        self.assertIn(tags, server.earlier_up(tags, "--accept-dns=false"))
        if approval:
            server.approve_by_hand()
        waits = "\n".join(re.findall(r"(?m)^(?:APT_LOCK_WAIT|TAILSCALE_UP_WAIT)=.*$", SCRIPT.read_text()))
        body = ("set -eu\nsay() { printf 'Founderizer: %s\\n' \"$*\"; }\n"
                "stop() { printf 'Founderizer install stopped: %s\\n' \"$*\" >&2; exit 1; }\n"
                "heading() { :; }\nplan() { :; }\ncheck=no\nhostname=\n" + waits + "\n"
                + shell_function(SCRIPT, "network").replace("/root/", f"{server.root}/") + "network\n")
        with server.opened():
            ran = server.execute(["/bin/sh", "-c", body], server.env(PATH=f"{server.system}:{server.tools}"),
                                 stdin=server.keyfile)
            left = sorted(path.name for path in server.root.iterdir())
        return server, ran, left

    def test_a_server_that_an_earlier_tailscale_up_left_waiting_joins_with_the_key(self):
        """**`tailscale up` has `--reset`.** The join line's `tailscale up` with no key keeps its settings, its tags
        too, while it waits, and also after it was stopped. Tailscale then refuses a `tailscale up` that does not name
        each of them again, unless it has `--reset`: until 11 November 2026 each new run of the line stopped there, with
        "requires mentioning all non-default flags" (Tailscale 1.104.6 in a Debian 12 container)."""
        server, ran, left = self.keyed()
        self.assertEqual((ran.status, server.given_key(), left), (0, server.KEY, []), ran.out + ran.err)
        self.assertIn("this machine joined the private network", ran.out)
        self.assertIn("this hub's address is 100.101.102.103", ran.out)

    def test_tailscale_up_waits_five_minutes_at_most_for_an_admin_who_must_approve_the_machine(self):
        """**`tailscale up` waits 300 seconds at most.** With no `--timeout` it waits for ever on a tailnet that holds
        each new machine until an admin approves it, and the install waits with it, with no word. Now the step stops
        after 5 minutes with Tailscale's own words, removes the key, and says what to do."""
        server, ran, left = self.keyed(approval=True)
        self.assertEqual((ran.status, server.up_waits(), left), (1, ["300s"], []), ran.out + ran.err)
        self.assertIn("To approve your machine, visit (as admin):", ran.err)
        self.assertIn("timeout waiting for Tailscale service to enter a Running state", ran.err)
        self.assertNotIn("waits here for ever", ran.err)
        self.assertIn("Founderizer install stopped: Tailscale did not join with that auth key. If Tailscale asked you "
                      "to approve this machine, approve it in the fleet's Tailscale admin console.", ran.err)


class PackageStops(unittest.TestCase):
    """**A package step that fails stops with our own sentence** (the plan install-auto-repair of 16 November 2026,
    part 1): the app reads it as the cause `packages` and tries the install again by itself, where the step ended
    before with apt's own status and no sentence of ours. hub.sh's `packages` runs whole with stand-ins; join.sh's two
    statements run as the script writes them. Under sh, and under dash where this machine has it, as Ubuntu runs the
    installers. apt-get and dpkg-query are stand-in programs: a shell function cannot have a hyphen in its name."""

    LISTS = "The package lists could not be updated: apt-get update did not finish."
    PACKAGES = "The packages of this system could not be installed: apt-get install did not finish."
    AGAIN = "A package mirror can fail for a moment: run the line again."

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="package-stops-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def tool(self, name, status):
        path = self.tmp / name
        path.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> {shlex.quote(str(self.tmp / (name + ".log")))}\n'
                        f"exit {status}\n")
        path.chmod(0o755)

    def run_in(self, shell, text, install):
        """`text` in `shell`, with apt-get ending as `install` says and dpkg-query finding no package."""
        self.tool("apt-get", install)
        self.tool("dpkg-query", 1)
        return subprocess.run([shell, "-c", text], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PATH=f"{self.tmp}:/usr/bin:/bin"))

    @staticmethod
    def shells():
        return [shell for shell in ("/bin/sh", "/bin/dash") if os.path.exists(shell)]

    def test_hub_sh_packages_stops_with_each_sentence(self):
        function = shell_function(SCRIPT, "packages")
        stubs = ('PACKAGES="git tmux"; APT_LOCK_WAIT=1200; check=no\n'
                 "heading() { :; }; say() { :; }; plan() { :; }\n"
                 "stop() { printf 'Founderizer install stopped: %s\\n' \"$*\" >&2; exit 1; }\n")
        for shell in self.shells():
            for update, install, sentence in ((100, 0, self.LISTS), (0, 100, self.PACKAGES)):
                ran = self.run_in(shell, stubs + f"apt_update() {{ return {update}; }}\n" + function + "packages\n",
                                  install)
                self.assertEqual(ran.returncode, 1, (shell, ran.stderr))
                self.assertIn(f"Founderizer install stopped: {sentence} {self.AGAIN}", ran.stderr, shell)
            ran = self.run_in(shell, stubs + "apt_update() { return 0; }\n" + function + "packages\n", 0)
            self.assertEqual((ran.returncode, ran.stderr), (0, ""), shell)

    def test_hub_sh_preflight_git_stops_with_each_sentence(self):
        """The preflight's own install of git, which a minimal server lacks, stops with the same two sentences. It
        brings ca-certificates too, which git's HTTPS needs and which is only a recommended package of git: without it
        the check of the releases (ReleasesReach) stops a server that can reach them."""
        text = SCRIPT.read_text()
        start = text.index('say "  installing git"')
        block = text[start:text.index("\n        fi\n", start)]
        self.assertIn("apt_update || stop", block)
        stubs = ("APT_LOCK_WAIT=1200\n"
                 "say() { :; }\n"
                 "stop() { printf 'Founderizer install stopped: %s\\n' \"$*\" >&2; exit 1; }\n")
        for shell in self.shells():
            for update, install, sentence in ((100, 0, self.LISTS), (0, 100, self.PACKAGES)):
                ran = self.run_in(shell, stubs + f"apt_update() {{ return {update}; }}\n" + block + "\n", install)
                self.assertEqual(ran.returncode, 1, (shell, ran.stderr))
                self.assertIn(f"Founderizer install stopped: {sentence} {self.AGAIN}", ran.stderr, shell)
            (self.tmp / "apt-get.log").unlink(missing_ok=True)
            ran = self.run_in(shell, stubs + "apt_update() { return 0; }\n" + block + "\n", 0)
            self.assertEqual((ran.returncode, ran.stderr), (0, ""), shell)
            installed = (self.tmp / "apt-get.log").read_text().split()
            self.assertEqual(installed[installed.index("--no-install-recommends") + 1:], ["git", "ca-certificates"],
                             shell)

    def test_join_sh_stops_with_each_sentence(self):
        text = (KIT / "join.sh").read_text()
        quoted = r'"(?:[^"\\]|\\.)*"'
        [update] = re.findall(r"apt_update \|\| stop " + quoted, text, re.S)
        [install] = re.findall(r'apt-get -o "DPkg::Lock::Timeout=\$APT_LOCK_WAIT" install [^\n]*\\\n\s*\|\| stop '
                               + quoted, text, re.S)
        stubs = ("APT_LOCK_WAIT=1200; missing=' tmux'\n"
                 "stop() { printf 'Founderizer join stopped: %s\\n' \"$*\" >&2; exit 1; }\n")
        for shell in self.shells():
            ran = self.run_in(shell, stubs + "apt_update() { return 100; }\n" + update + "\n", 0)
            self.assertEqual(ran.returncode, 1, (shell, ran.stderr))
            self.assertIn(f"Founderizer join stopped: {self.LISTS} {self.AGAIN}", ran.stderr, shell)
            ran = self.run_in(shell, stubs + install + "\n", 100)
            self.assertEqual(ran.returncode, 1, (shell, ran.stderr))
            self.assertIn(f"Founderizer join stopped: {self.PACKAGES} {self.AGAIN}", ran.stderr, shell)
            ran = self.run_in(shell, stubs + "apt_update() { return 0; }\n" + update + "\n" + install + "\n", 0)
            self.assertEqual((ran.returncode, ran.stderr), (0, ""), shell)


class ReleasesReach(unittest.TestCase):
    """**A hub install stops on a server that can never take a release, and repairs one that lost its route** (the
    case of 21 November 2026: the owner's test hub had an IPv4 address at its provider and lost it on the machine,
    because systemd-networkd failed a DHCPv4 renewal, marked eth0 failed and never asked again; each release then
    stopped at its fetch with "Failed to connect to github.com port 443", because github.com answers over IPv4 only,
    and `networkctl reconfigure eth0` brought the route back). hub.sh's `releases_reach` runs with a stand-in git,
    `networkctl` and `sleep`, and a folder that stands in for /proc: a link that networkd marks failed is set up again
    and the route is read until 60 seconds before the stop, the stop says the cause that the person can fix and never
    sends a person to buy an address that the server has, git's own line stays above it, and the address that it
    reaches is the one that the hub takes its releases from (releases.DEFAULT_UPSTREAM), with no settings of root's
    own, no password prompt and a time limit (a stand-in `timeout`, which each Linux server has). A hub that is there
    already goes on. Under sh, and under dash where this machine has it, as Ubuntu runs the installers."""

    FAILED = ("fatal: unable to access 'https://github.com/founderizer/founderizer.git/': Failed to connect to "
              "github.com port 443 after 1 ms: Couldn't connect to server")
    # /proc/net/route: its heading, a default IPv4 route, and a route of the server's own network only
    HEAD = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
    DEFAULT = "eth0\t00000000\t0101FEA9\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    LOCAL = "eth0\t0000FEA9\t00000000\t0001\t0\t0\t100\t0000FFFF\t0\t0\t0\n"
    # `networkctl list --no-legend --no-pager`, as systemd 255 prints it: links that work, and a server whose eth0
    # networkd marks failed beside a working eth1 and a name that no link can have
    WORKING = ("  1 lo         loopback carrier  unmanaged\n  2 eth0       ether    routable configured\n"
               "  3 tailscale0 none     routable unmanaged\n")
    ETH0_FAILED = ("  1 lo         loopback carrier  unmanaged\n  2 eth0       ether    routable failed\n"
                   "  3 eth1       ether    routable configured\n  4 -x*       ether    off      failed\n"
                   "  5 tailscale0 none     routable unmanaged\n")
    LOST = ("This server lost its IPv4 route, which GitHub needs: its network service failed on {links}, and this "
            "line could not bring the route back. Restart the server, then run the line again. If it still has no IPv4 "
            "route, make sure that your provider gives it a public IPv4 address.")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="releases-reach-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "bin").mkdir()
        (self.tmp / "proc" / "net").mkdir(parents=True)
        import releases
        self.address = releases.DEFAULT_UPSTREAM
        self.host = urllib.parse.urlsplit(self.address).hostname

    def run_reach(self, shell, git_status, route, present=False, words=True, tree=KIT, links=WORKING, back_at=None,
                  follows=False, refuses=None):
        """`releases_reach` of a real run (not --check), on a new hub or on one that is `present`: (exit status,
        output, what `timeout`, git, networkctl and sleep got). `links`: what networkctl lists; `back_at`: the read of
        the route (1, 2 or 3, at 10, 30 and 60 seconds) at which the default route comes back; `follows`: git answers
        once the server has a default route; `refuses`: a `case` pattern of the links whose `networkctl reconfigure`
        fails."""
        log = self.tmp / "git.log"
        route_file = self.tmp / "proc" / "net" / "route"
        git = self.tmp / "bin" / "git"
        git.write_text('#!/bin/sh\nprintf "GIT_TERMINAL_PROMPT=%s GIT_CONFIG_GLOBAL=%s %s\\n" "$GIT_TERMINAL_PROMPT" '
                       f'"$GIT_CONFIG_GLOBAL" "$*" >> {shlex.quote(str(log))}\n'
                       + (f"awk 'NR > 1 && $2 == \"00000000\" {{f = 1}} END {{exit !f}}' "
                          f"{shlex.quote(str(route_file))} && exit 0\n" if follows else "")
                       + (f"echo {shlex.quote(self.FAILED)} >&2\n" if git_status and words else "")
                       + f"exit {git_status}\n")
        git.chmod(0o755)
        limit = self.tmp / "bin" / "timeout"
        limit.write_text(f'#!/bin/sh\nprintf "timeout %s\\n" "$1" >> {shlex.quote(str(log))}\nshift\nexec "$@"\n')
        limit.chmod(0o755)
        networkctl = self.tmp / "bin" / "networkctl"
        networkctl.write_text(f'#!/bin/sh\nprintf "networkctl %s\\n" "$*" >> {shlex.quote(str(log))}\n'
                              f'[ "$1" = list ] && printf %s {shlex.quote(links)}\n'
                              + (f'[ "$1" != reconfigure ] || case "$2" in ({refuses}) echo "Failed to reconfigure '
                                 'network interface $2: Access denied" >&2; exit 1;; esac\n' if refuses else "")
                              + "exit 0\n")
        networkctl.chmod(0o755)
        count = self.tmp / "sleeps"
        count.unlink(missing_ok=True)
        sleep = self.tmp / "bin" / "sleep"
        sleep.write_text(f'#!/bin/sh\nprintf "sleep %s\\n" "$1" >> {shlex.quote(str(log))}\n'
                         f'n=$(($(cat {shlex.quote(str(count))} 2>/dev/null || echo 0) + 1))\n'
                         f'echo "$n" > {shlex.quote(str(count))}\n'
                         + (f'[ "$n" != {back_at} ] || printf %s {shlex.quote(self.DEFAULT)} >> '
                            f'{shlex.quote(str(route_file))}\n' if back_at else "")
                         + "exit 0\n")
        sleep.chmod(0o755)
        bare = self.tmp / "fleet.git"
        if present:
            bare.mkdir(exist_ok=True)
        elif bare.exists():
            bare.rmdir()
        route_file.write_text(self.HEAD + route)
        text = ("set -eu\n"
                "say() { printf 'Founderizer: %s\\n' \"$*\"; }\n"
                "stop() { printf 'Founderizer install stopped: %s\\n' \"$*\" >&2; exit 1; }\n"
                "plan() { [ \"$check\" = yes ] && printf 'Founderizer:   would %s\\n' \"$*\" || true; }\n"
                f"check=no\nroot={shlex.quote(str(self.tmp))}\ntree={shlex.quote(str(tree))}\n"
                f"bare={shlex.quote(str(bare))}\n"
                + "".join(shell_function(SCRIPT, name) for name in ("releases_reach", "releases_answer", "ipv4_route",
                                                                    "failed_links", "relink"))
                + "releases_reach\n")
        log.unlink(missing_ok=True)
        done = subprocess.run([shell, "-c", text], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, PATH=f"{self.tmp / 'bin'}:/usr/bin:/bin"))
        return done.returncode, done.stdout + done.stderr, log.read_text() if log.exists() else ""

    def test_a_server_that_cannot_reach_the_releases_stops_with_the_cause_that_it_can_fix(self):
        """With no failed link, the stop for a server with no IPv4 route asks for a restart first, because a provider
        can give a server an address that the server lost (the case of 21 November 2026). It asks for a new address
        only for a provider that gives none."""
        for shell in PackageStops.shells():
            status, out, asked = self.run_reach(shell, 128, self.LOCAL)
            self.assertEqual(status, 1, (shell, out))
            self.assertIn("Founderizer install stopped: This server has no IPv4 route, and GitHub, where the hub "
                          "takes its releases, answers over IPv4 only. If your provider gives this server an IPv4 "
                          "address, restart the server. If it gives none, add a public IPv4 address at your provider. "
                          "Then run the line again.", out, shell)
            self.assertIn(f"Founderizer:   git: {self.FAILED}", out, shell)
            # networkd marks no link failed: no link is set up again, and nothing waits.
            self.assertIn("networkctl list --no-legend --no-pager\n", asked, shell)
            self.assertNotIn("reconfigure", asked, shell)
            self.assertNotIn("sleep", asked, shell)
            elsewhere = (f"Founderizer install stopped: This server could not use {self.host} over HTTPS, where the "
                         f"hub takes its releases: the line above says why. If it cannot connect to {self.host}, let "
                         f"it make outgoing HTTPS connections to {self.host}. Then run the line again.")
            status, out, asked = self.run_reach(shell, 128, self.DEFAULT, links=self.ETH0_FAILED)
            self.assertEqual(status, 1, (shell, out))
            self.assertIn(f"Founderizer:   git: {self.FAILED}\n", out, shell)
            self.assertIn(elsewhere, out, shell)
            self.assertNotIn("IPv4", out, shell)
            # A server that has its route is not set up again, whatever networkd says.
            self.assertNotIn("networkctl", asked, shell)
            # `timeout` ends a git that got no answer with 124, and git said nothing: the line above says so.
            status, out, _ = self.run_reach(shell, 124, self.DEFAULT, words=False)
            self.assertEqual((status, out), (1, f"Founderizer:   git: no answer within 60 seconds\n{elsewhere}\n"),
                             shell)
            # IPv4 is GitHub's need: a hub whose upstream is another host gets the HTTPS sentence with that host.
            other = self.tmp / "other-copy"
            other.mkdir(exist_ok=True)
            (other / "releases.py").write_text('DEFAULT_UPSTREAM = "https://code.example.com/fleet.git"\n')
            status, out, _ = self.run_reach(shell, 128, self.LOCAL, tree=other)
            self.assertEqual(status, 1, (shell, out))
            self.assertIn("Founderizer install stopped: This server could not use code.example.com over HTTPS", out,
                          shell)
            self.assertNotIn("IPv4", out, shell)

    def test_a_link_that_networkd_marks_failed_is_set_up_again_and_the_install_goes_on(self):
        """The repair of 21 November 2026, by the line itself: only the failed link is set up again, the route is read
        again at 10 and 30 seconds (the lease came after a read at 20 seconds that day), and git is asked again."""
        for shell in PackageStops.shells():
            for present in (False, True):
                status, out, asked = self.run_reach(shell, 128, self.LOCAL, present=present, links=self.ETH0_FAILED,
                                                    back_at=2, follows=True)
                self.assertEqual((status, out), (0, f"Founderizer:   git: {self.FAILED}\n"
                                                    "Founderizer:   systemd-networkd's setup of eth0 failed, so this "
                                                    "line sets it up again (networkctl reconfigure eth0)\n"
                                                    "Founderizer:   the IPv4 route is back, 30 seconds after the new "
                                                    "setup\n"
                                                    f"Founderizer:   this server reaches {self.host} now, where the hub "
                                                    "takes its releases\n"), (shell, present))
                self.assertEqual(asked.splitlines()[2:], ["networkctl list --no-legend --no-pager",
                                                          "networkctl reconfigure eth0", "sleep 10", "sleep 20",
                                                          "timeout 60", "GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null "
                                                          f"ls-remote -q {self.address} HEAD"], (shell, present))
            # The route is back and git still fails: the cause is no longer IPv4, so the HTTPS sentence stands.
            status, out, _ = self.run_reach(shell, 128, self.LOCAL, links=self.ETH0_FAILED, back_at=1)
            self.assertEqual(status, 1, (shell, out))
            self.assertEqual(out.count(f"Founderizer:   git: {self.FAILED}\n"), 2, (shell, out))
            self.assertIn(f"Founderizer install stopped: This server could not use {self.host} over HTTPS", out, shell)
            self.assertNotIn("IPv4 address", out, shell)

    def test_a_route_that_a_new_setup_does_not_bring_back_stops_with_a_restart(self):
        """A server that lost its route is sent to restart, not to buy an address: the stop names the failed links,
        after reads at 10, 30 and 60 seconds, and names the address only for a route that a restart did not bring
        back. When networkd refuses each new setup, nothing waits. A hub that is there already goes on with the same
        cause, and the restart comes after the line, because a --reclaim waits for its claim."""
        two = self.ETH0_FAILED.replace("eth1       ether    routable configured", "eth1       ether    off      failed")
        for shell in PackageStops.shells():
            status, out, asked = self.run_reach(shell, 128, self.LOCAL, links=self.ETH0_FAILED)
            self.assertEqual(status, 1, (shell, out))
            self.assertTrue(out.endswith("Founderizer:   still no IPv4 route 60 seconds after the new setup\n"
                                         "Founderizer install stopped: " + self.LOST.format(links="eth0") + "\n"),
                            (shell, out))
            self.assertEqual([line for line in asked.splitlines() if line.startswith(("sleep", "networkctl recon"))],
                             ["networkctl reconfigure eth0", "sleep 10", "sleep 20", "sleep 30"], shell)
            status, out, asked = self.run_reach(shell, 128, self.LOCAL, links=two)
            self.assertIn(self.LOST.format(links="eth0, eth1"), out, shell)
            self.assertEqual([line for line in asked.splitlines() if "reconfigure" in line],
                             ["networkctl reconfigure eth0", "networkctl reconfigure eth1"], shell)
            # networkd refuses the new setup: its own line stays, and nothing waits for a route that cannot come.
            status, out, asked = self.run_reach(shell, 128, self.LOCAL, links=self.ETH0_FAILED, refuses="*")
            self.assertEqual(status, 1, (shell, out))
            self.assertIn("Founderizer:   networkctl reconfigure eth0 failed: Failed to reconfigure network interface "
                          "eth0: Access denied\nFounderizer install stopped: " + self.LOST.format(links="eth0"), out,
                          shell)
            self.assertNotIn("sleep", asked, shell)
            # One new setup of two is refused: the other one is still waited for.
            status, out, asked = self.run_reach(shell, 128, self.LOCAL, links=two, refuses="eth1")
            self.assertIn("Founderizer:   networkctl reconfigure eth1 failed: Failed to reconfigure network interface "
                          "eth1: Access denied\n", out, shell)
            self.assertTrue(out.endswith("Founderizer install stopped: " + self.LOST.format(links="eth0, eth1") + "\n"),
                            (shell, out))
            self.assertEqual([line for line in asked.splitlines() if line.startswith("sleep")],
                             ["sleep 10", "sleep 20", "sleep 30"], shell)
            status, out, _ = self.run_reach(shell, 128, self.LOCAL, present=True, links=self.ETH0_FAILED)
            self.assertEqual(status, 0, (shell, out))
            self.assertTrue(out.endswith("Founderizer:   this server lost its IPv4 route, which GitHub needs: its "
                                         "network service failed on eth0, and this line could not bring the route "
                                         "back; when this line has ended, restart the server; if it still has no IPv4 "
                                         "route then, make sure that your provider gives it a public IPv4 address\n"
                                         "Founderizer:   the hub is there already, so the install goes on; the hub "
                                         f"takes no release until git on this server can use {self.host}\n"),
                            (shell, out))

    def test_a_server_that_reaches_the_releases_goes_on_and_asks_the_hubs_own_address(self):
        for shell in PackageStops.shells():
            # networkd marks eth0 failed, but git answers: nothing is set up again, and nothing waits.
            status, out, asked = self.run_reach(shell, 0, self.LOCAL, links=self.ETH0_FAILED)
            self.assertEqual((status, out), (0, f"Founderizer:   this server reaches {self.host}, where the hub takes "
                                                "its releases\n"), shell)
            self.assertEqual(asked, f"timeout 60\nGIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null ls-remote -q "
                                    f"{self.address} HEAD\n", shell)

    def test_a_hub_that_is_there_already_goes_on_and_says_why_it_takes_no_release(self):
        """A second run and --reclaim (the owner's way back after a lost Mac) need no GitHub: a stop there keeps
        nothing from happening."""
        for shell in PackageStops.shells():
            status, out, _ = self.run_reach(shell, 128, self.LOCAL, present=True)
            self.assertEqual(status, 0, (shell, out))
            self.assertEqual(out, f"Founderizer:   git: {self.FAILED}\nFounderizer:   this server has no IPv4 route, "
                                  "and GitHub answers over IPv4 only: when this line has ended, restart the server if "
                                  "your provider gives it an IPv4 address; if your provider gives none, add a public "
                                  "IPv4 address there\n"
                                  "Founderizer:   the hub is there already, so the install goes on; the hub takes "
                                  f"no release until git on this server can use {self.host}\n", shell)


class AptUpdate(unittest.TestCase):
    """**Each `apt-get update` of the installers is tried again while the lock of the package lists is held.** apt
    reads DPkg::Lock::Timeout only for the lock of dpkg (apt-pkg/deb/debsystem.cc), and `update` takes the lock of the
    lists with one try (apt-pkg/acquire.cc): so it stops at once while the first updates of a new server read their
    lists. hub.sh and join.sh have one function for it, the same in both, which shows the words of its last try only;
    hubsetup.py's age install has one loop. Until 11 November 2026 none of them tried again. Each runs as root on a
    StandInServer, whose apt-get plays that lock (`hold_lists_lock`)."""

    def run_on(self, text, stops):
        """`text` as root on a new StandInServer whose next `stops` tries of `apt-get update` find the lock of the
        lists held: the server, and how `text` ended."""
        server = StandInServer()
        self.addCleanup(server.remove)
        server.hold_lists_lock(stops)
        with server.opened():
            ran = server.execute(["/bin/sh", "-c", text], server.env(PATH=f"{server.system}:{server.tools}",
                                                                     DEBIAN_FRONTEND="noninteractive"))
        return server, ran

    @staticmethod
    def function(script):
        """The function of `script`, with the script's own APT_LOCK_WAIT, then a call of it."""
        [wait] = re.findall(r"(?m)^APT_LOCK_WAIT=.*$", script.read_text())
        return wait + "\n" + shell_function(script, "apt_update") + "apt_update\n"

    def test_hub_sh_and_join_sh_have_one_function_and_use_it_for_each_update(self):
        function = shell_function(SCRIPT, "apt_update")
        self.assertEqual(function, shell_function(KIT / "join.sh", "apt_update"))
        self.assertEqual(re.findall(r"apt-get (.*?) update", function), ['-o "DPkg::Lock::Timeout=$APT_LOCK_WAIT"'] * 2)
        for script, name in ((SCRIPT, "preflight"), (SCRIPT, "packages"), (KIT / "join.sh", "linux")):
            body = shell_function(script, name)
            # A call of its own on its line, or with the step's own stop sentence after it (the plan of 16 November
            # 2026: a package step that fails stops with our sentence, which the app tries again by itself).
            self.assertRegex(body, r"(?m)^\s*apt_update( \|\| stop \"|$)", name)
            self.assertNotRegex(body, r"(?m)^\s*apt-get[^\n]*\bupdate\b", name)

    def test_the_function_tries_again_and_says_only_its_last_words(self):
        for script in (SCRIPT, KIT / "join.sh"):
            server, ran = self.run_on(self.function(script), 2)
            self.assertEqual((ran.status, ran.err, server.slept()), (0, "", [15, 15]), script.name)
            server, ran = self.run_on(self.function(script), 10)
            self.assertEqual((ran.status, server.slept()), (100, [15] * 9), script.name)
            self.assertEqual(ran.err.count("Could not get lock /var/lib/apt/lists/lock"), 1, ran.err)

    def test_the_age_install_tries_again(self):
        server, ran = self.run_on(hubsetup.APT_UPDATE + "\n", 9)
        self.assertEqual((ran.status, server.slept()), (0, [15] * 9), ran.err)
        server, ran = self.run_on(hubsetup.APT_UPDATE + "\n", 10)
        self.assertEqual((ran.status, server.slept()), (100, [15] * 9), ran.err)
        self.assertIn("Could not get lock /var/lib/apt/lists/lock", ran.err.splitlines()[-2])
        self.assertIn(hubsetup.APT_UPDATE, hubsetup.AGE_INSTALL)
        loose = [line for line in Path(hubsetup.__file__).read_text().splitlines()
                 if "update -q" in line and "_UPDATE_ONCE =" not in line]
        self.assertEqual(loose, [])


class Prompt(unittest.TestCase):
    """INSTALL-PROMPT.md: the text a customer pastes into the agent they already run. It is read by a model, so what
    it must never do is in it in writing, and every command it gives is one the installers really take."""

    def setUp(self):
        self.text = PROMPT.read_text()
        cut = self.text.split("---8<---")
        self.assertEqual(len(cut), 5, "the prompt is not between the two cut markers")
        self.prompt = cut[2]

    def test_it_refuses_every_provider_credential_in_writing(self):
        for refusal in ("claude setup-token", "claude login", "codex login", "~/.claude.json", "ANTHROPIC_API_KEY",
                        "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "XAI_API_KEY"):
            self.assertIn(refusal, self.prompt, f"the prompt does not refuse {refusal}")
        self.assertIn("You never touch a model provider credential", self.prompt)
        self.assertIn("Never invent", self.prompt)

    def test_it_runs_its_commands_outside_the_agents_sandbox(self):
        """Codex runs each command in a sandbox with no network, where `ssh` and `curl` say "Could not resolve host":
        an agent told an owner that their DNS had a fault (3 December 2026). The prompt says, before its first job,
        to run each command outside the sandbox, and that only a failure there is a failed step."""
        flat = " ".join(self.prompt.split())
        self.assertIn("Run each command with network access, outside your sandbox if your client has one", flat)
        self.assertIn("Only a failure outside the sandbox is a failed step.", flat)
        self.assertLess(flat.index("outside your sandbox"), flat.index("## Job A"))

    def test_it_never_signs_a_provider_in_itself(self):
        """Every command of the prompt, measured against the words that would mean a sign-in."""
        for line in self.prompt.splitlines():
            if not line.startswith("    ") or line.strip().startswith("#"):
                continue
            low = line.lower()
            for forbidden in ("setup-token", "auth login", "claude login", "codex login", "api_key", "oauth"):
                self.assertNotIn(forbidden, low, f"a command of the prompt would touch a credential: {line.strip()}")

    def test_the_auth_key_goes_on_standard_input_and_never_into_an_argument(self):
        self.assertIn("'/bin/sh -c \"umask 077; cat > /root/fleet-authkey\"' < \"$KEYFILE\"", self.prompt)
        self.assertIn("--auth-key=file:/root/fleet-authkey", self.prompt)
        self.assertIn("rm -f /root/fleet-authkey", self.prompt)
        for line in self.prompt.splitlines():
            self.assertNotRegex(line, r"--auth-key[= ]ts[a-z]*-", "an auth key would stand in an argument")

    def test_both_jobs_end_with_verify_and_report_its_lines(self):
        self.assertIn("READY", self.prompt)
        self.assertIn("NOT READY", self.prompt)
        self.assertIn("every line `verify` printed", self.prompt)
        hub_job = self.prompt.split("## Job A")[1].split("## Job B")[0]
        self.assertIn("verify", hub_job.split("### A8")[1])
        self.assertIn("verify", self.prompt.split("### B4")[1])

    def test_every_installer_command_it_names_is_one_the_installers_have(self):
        self.assertIn("sh /root/fleet-kit/hub.sh --check", self.prompt)
        self.assertIn("sh /root/fleet-kit/hub.sh < /dev/null", self.prompt)
        self.assertIn("FLEET_CLAIM=", self.prompt)                  # the claim line the installer prints
        self.assertIn("/claim", self.prompt)
        self.assertIn("--reclaim", self.prompt)                     # and that it is the owner's own word
        for option in re.findall(r"hub\.sh ([-]{2}[a-z-]+)", self.prompt):
            self.assertIn(option, SCRIPT.read_text(), f"the prompt names {option}, which hub.sh does not take")

    def test_both_jobs_reach_the_server_on_its_private_address_after_the_network_step(self):
        """The installers let SSH in over the private network only (hubsetup.py firewall), so a command after the
        network step that still went to the public address would not arrive."""
        for job, network, after in (("## Job A", "### A2", "### A3"), ("## Job B", "### B2", "### B3")):
            step = self.prompt.split(job)[1].split(network)[1].split(after)[0]
            self.assertIn("tailscale ip -4", step)
            self.assertIn("HOST=<the address the last command printed>", step)
        hub_job = self.prompt.split("## Job A")[1].split("## Job B")[0]
        self.assertLess(hub_job.index("private network"), hub_job.index("hub.sh --check"))
        self.assertNotIn("hub.sh < /root/fleet-authkey", self.prompt, "the hub's installer asks for no key now")

    def test_it_says_the_owner_signs_in_and_the_model_does_not(self):
        self.assertIn("The owner signs each server in to their own account", self.prompt)
        self.assertIn("Sign in", self.prompt)

    def test_it_takes_no_step_on_a_fleet_that_already_runs(self):
        self.assertIn("Touch no fleet that is already running", self.prompt)
        for word in ("systemctl --user restart fleet-hub", "git push", "deploy"):
            run_as_step = [line for line in self.prompt.splitlines()
                           if line.startswith("    ") and word in line and "fix:" not in line]
            self.assertEqual(run_as_step, [], f"the prompt would run {word}")


class StandInServer:
    """A server of PromptThroughSudo, in a folder of this machine. `root` is its /root, which only the stand-in for
    `sudo` opens (mode 000 outside it); `system` holds the programs that an install adds, which only that stand-in lets
    a program change (mode 555 outside it); `user` is the PATH of the user who is not root, with `sudo` alone in it;
    `tools` is the rest of root's PATH; `files` is what Tailscale's host, the repository and the hub give. Each stand-in
    writes what reached it to `log`."""

    KEY = "tskey-auth-kStandIn0000-0123456789abcdef\n"          # what the owner's key file holds: it is not a key
    SOURCE = "https://example.com/owner/founderizer-fleet.git"  # the repository address of A3
    PUBLIC = "203.0.113.9"                                      # the address that the owner gave, where A1 reads it
    ADDRESS = "100.101.102.103"                                 # the server's address on the private network
    # The public key of the server's SSH, which it gives at each of its addresses (SSH).
    HOSTKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEZvdW5kZXJpemVyU3RhbmRJbkhvc3RLZXkwMTIzNDU2Nzg5"
    COMMIT = "1a2b3c4"                                          # what `git rev-parse --short HEAD` prints
    CODE = "ABCD-EFGH-JKLM"                                     # the one-time code of the join line
    VERIFY = "Founderizer step 17: verify: is this machine of the fleet healthy?\nFounderizer:   ok  the hub answers\nREADY\n"
    INSTALL_LOG = ("Founderizer step 1: this server and this copy of Founderizer\n"
                   f'FLEET_CLAIM={CODE} sh -c "$(curl -fsS http://{ADDRESS}:8765/claim)"\n' + VERIFY)
    # The start of /etc/os-release on Ubuntu 24.04, which A1 reads (`readable`).
    OS_RELEASE = 'PRETTY_NAME="Ubuntu 24.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\n'

    # sudo, as far as the prompt uses it. With -i, root's login shell gets the words joined with spaces, with a
    # backslash before each byte that is not a letter, a digit, "_", "-" or "$" (`man sudo`, -i), and an environment of
    # its own; without -i, root runs the words themselves. Root's folders are open while root's programs run, also those
    # that it leaves in the background: they hold fd 9, and sudo waits until no program holds it. `record` stands
    # first, so that the log says what root's login shell made of the words.
    SUDO = r'''#!/bin/sh
LC_ALL=C; export LC_ALL
login=no
while [ "$#" -gt 0 ]; do
    case $1 in
    --) shift; break ;;
    --login) login=yes; shift ;;
    --*) shift ;;
    -*i*) login=yes; shift ;;
    -*) shift ;;
    *) break ;;
    esac
done
{ printf 'sudo gets'; printf ' [%s]' "$@"; echo; } >> "$LOG"
line=
add() {
    rest=$1
    [ -z "$line" ] || line="$line "
    while [ -n "$rest" ]; do
        after=${rest#?}; c=${rest%"$after"}; rest=$after
        case $c in [A-Za-z0-9_-] | \$) line=$line$c ;; *) line=$line\\$c ;; esac
    done
}
add "$RECORD"
for word in "$@"; do add "$word"; done
/bin/chmod 700 "$ROOTHOME" && /bin/chmod 755 "$SYSTEM" || exit 1
ended=$STATE/sudo.$$
exec 3>&1
if [ "$login" = yes ]; then
    { /usr/bin/env -i PATH="$SYSTEM:$TOOLS" LC_ALL=C LOG="$LOG" STATE="$STATE" FILES="$FILES" ROOTHOME="$ROOTHOME" \
          SYSTEM="$SYSTEM" PROGRAM_SH="$PROGRAM_SH" "$ROOT_SH" -c "$line" 9>&1 1>&3 3>&-
      echo $? > "$ended"; } | /bin/cat > /dev/null
else
    { /usr/bin/env -i PATH="$SYSTEM:$TOOLS" LC_ALL=C LOG="$LOG" STATE="$STATE" FILES="$FILES" ROOTHOME="$ROOTHOME" \
          SYSTEM="$SYSTEM" PROGRAM_SH="$PROGRAM_SH" "$RECORD" "$@" 9>&1 1>&3 3>&-
      echo $? > "$ended"; } | /bin/cat > /dev/null
fi
exec 3>&-
status=$(/bin/cat "$ended"); /bin/rm -f "$ended"
/bin/chmod 000 "$ROOTHOME"; /bin/chmod 555 "$SYSTEM"
echo 'sudo ends' >> "$LOG"
exit "$status"
'''

    # What root's login shell made of the words, word by word. Then it runs them as one simple command of bash, so that
    # a builtin runs too, and a program for /bin/sh with the shell of the test.
    RECORD = r'''#!/bin/sh
{ printf 'root runs'; printf ' [%s]' "$@"; echo; } >> "$LOG"
if [ "$1" = /bin/sh ]; then shift; exec "$PROGRAM_SH" "$@"; fi
exec /bin/bash -c '"$@"' bash "$@"
'''

    # The agent's ssh: it takes its options and the host off, and the rest is the remote command, its words joined with
    # spaces, which the login shell of the user reads in the environment of a new session. Before that, it checks the
    # key that the server gives (HOSTKEY) against the agent's known_hosts (KNOWN, one "<host> <type> <key>" a line), as
    # OpenSSH does (sshconnect.c, check_host_key) with the first value of StrictHostKeyChecking that it gets. A key
    # that it keeps for the host goes on. Another key for the host stops it, unless the value is "no" or "off". It
    # keeps the key of a host that it does not know with "accept-new", "no" or "off", and stops with "yes". With "ask",
    # the value when nothing gives one (this Mac's `ssh -G`), SSH asks on a terminal, and it stops in BatchMode and
    # when there is no terminal, as in the shell of an agent. When it stops, the server gets nothing.
    SSH = r'''ssh() {
    _strict=
    while [ "$#" -gt 0 ]; do
        case $1 in
        -o) _option=$2; shift 2 ;;
        -o?*) _option=${1#-o}; shift ;;
        -*) shift; continue ;;
        *) break ;;
        esac
        case $(printf '%s' "${_option%%[= ]*}" | /usr/bin/tr '[:upper:]' '[:lower:]') in
        stricthostkeychecking)
            [ -n "$_strict" ] || _strict=$(printf '%s' "${_option#*[= ]}" | /usr/bin/tr '[:upper:]' '[:lower:]') ;;
        esac
    done
    _host=${1#*@}
    shift
    _known=new
    while read -r _name _kind _key _rest; do
        [ "$_name" = "$_host" ] || continue
        if [ "$_kind $_key" = "$HOSTKEY" ]; then _known=yes; break; fi
        _known=changed
    done < "$KNOWN"
    case $_known/${_strict:-ask} in
    yes/* | changed/no | changed/off) ;;
    changed/*)
        printf '%s\n' '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@' \
            '@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @' \
            '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@' \
            'IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!' "Offending ED25519 key in $KNOWN" \
            "Host key for $_host has changed and you have requested strict checking." \
            'Host key verification failed.' >&2
        return 255 ;;
    new/accept-new | new/no | new/off)
        printf '%s %s\n' "$_host" "$HOSTKEY" >> "$KNOWN"
        printf "Warning: Permanently added '%s' (ED25519) to the list of known hosts.\n" "$_host" >&2 ;;
    new/yes)
        printf 'No ED25519 host key is known for %s and you have requested strict checking.\n' "$_host" >&2
        echo 'Host key verification failed.' >&2
        return 255 ;;
    *) echo 'Host key verification failed.' >&2; return 255 ;;
    esac
    printf 'ssh sends [%s]\n' "$*" >> "$LOG"
    /usr/bin/env -i PATH="$SERVER_PATH" LC_ALL=C LOG="$LOG" STATE="$STATE" FILES="$FILES" ROOTHOME="$ROOTHOME" \
        SYSTEM="$SYSTEM" TOOLS="$TOOLS" RECORD="$RECORD" PROGRAM_SH="$PROGRAM_SH" ROOT_SH="$ROOT_SH" \
        "$LOGIN_SH" -c "$*"
}
'''

    # Tailscale's command, as far as the steps use it, as Tailscale 1.104.6 did it in a Debian 12 container on 11
    # November 2026 (cmd/tailscale/cli/up.go). `up` takes the key from the file that it names. It keeps the settings
    # that it was given (STATE/settings, one flag a line) before it waits, also when it never comes up. Without
    # `--reset`, an `up` that does not name each kept setting again is refused with Tailscale's words
    # (checkForAccidentalSettingReverts). Without a key it waits for a sign-in; on a tailnet that approves each new
    # machine by hand (`approve_by_hand`) it waits with a key too: the machine then has its address, which `ip` gives,
    # but `status` ends with 1 until an admin approves it (NeedsMachineAuth). It waits up to its `--timeout`
    # (STATE/up-waits), and then ends with Tailscale's words; the real one with no `--timeout` waits for ever, which
    # this one says, and ends at once with 125, so that no test waits.
    TAILSCALE = r'''#!/bin/sh
case $1 in
version) echo 1.90.6 ;;
status) case $(/bin/cat "$STATE/backend" 2>/dev/null) in
        Running) echo "100.101.102.103  server  linux  -" ;;
        NeedsMachineAuth) echo "Machine is not yet approved by tailnet admin." >&2; exit 1 ;;
        *) echo "Logged out." >&2; exit 1 ;;
        esac ;;
up) key= reset= wait= missing=
    for word in "$@"; do
        case $word in
        --auth-key=file:*) key=${word#--auth-key=file:} ;;
        --reset) reset=yes ;;
        --timeout=*) wait=${word#--timeout=} ;;
        esac
    done
    if [ -z "$reset" ] && [ -s "$STATE/settings" ]; then
        while IFS= read -r kept; do
            case " $* " in *" ${kept%%=*} "* | *" ${kept%%=*}="*) ;; *) missing="$missing $kept" ;; esac
        done < "$STATE/settings"
    fi
    if [ -n "$missing" ]; then
        printf "Error: changing settings via 'tailscale up' requires mentioning all\nnon-default flags. To proceed, \
either re-run your command with --reset or\nuse the command below to explicitly mention the current value of\nall \
non-default settings:\n\n\ttailscale %s%s\n\n" "$*" "$missing" >&2
        exit 1
    fi
    : > "$STATE/settings"
    for word in "$@"; do
        case $word in up | --auth-key=* | --reset | --timeout=*) ;; *) echo "$word" >> "$STATE/settings" ;; esac
    done
    [ -z "$wait" ] || echo "$wait" >> "$STATE/up-waits"
    if [ -n "$key" ]; then /bin/cat "$key" > "$STATE/key" || exit 1; fi
    if [ -n "$key" ] && [ ! -e "$STATE/approval" ]; then echo Running > "$STATE/backend"; exit 0; fi
    if [ -n "$key" ]; then
        echo NeedsMachineAuth > "$STATE/backend"
        printf '\nTo approve your machine, visit (as admin):\n\n\thttps://login.tailscale.com/admin/machines\n\n' >&2
    else
        printf '\nTo authenticate, visit:\n\n\thttps://login.tailscale.com/a/0123456789abc\n\n' >&2
    fi
    [ -n "$wait" ] || { echo "tailscale (a stand-in): with no --timeout, it waits here for ever" >&2; exit 125; }
    echo 'timeout waiting for Tailscale service to enter a Running state; check health with "tailscale status"' >&2
    exit 1 ;;
ip) case $(/bin/cat "$STATE/backend" 2>/dev/null) in
    Running | NeedsMachineAuth) echo 100.101.102.103 ;;
    *) echo "no current Tailscale IPs; state: NeedsLogin" >&2; exit 1 ;;
    esac ;;
*) exit 2 ;;
esac
'''

    # git, as far as A3 uses it: a clone keeps the address it was given, and its copy holds hub.sh.
    GIT = r'''#!/bin/sh
{ printf 'git'; printf ' [%s]' "$@"; echo; } >> "$STATE/git"
case $1 in
clone) shift
       while [ "$#" -gt 2 ]; do shift; done
       /bin/mkdir -p "$2/.git" && printf '%s\n' "$1" > "$2/.git/source" && /bin/cp "$FILES/hub.sh" "$2/hub.sh" ;;
-C) [ -d "$2/.git" ] || { echo "fatal: not a git repository: $2" >&2; exit 128; }
    case $3 in pull) ;; rev-parse) echo 1a2b3c4 ;; *) exit 2 ;; esac ;;
*) exit 2 ;;
esac
'''

    # The hub's installer: its plan, or its log.
    HUB = r'''#!/bin/sh
[ "${1:-}" = --check ] && { echo "Founderizer: check only: nothing on this machine changes"; exit 0; }
exec /bin/cat "$FILES/install.log"
'''

    # curl gives Tailscale's install script, whose apt-get puts `tailscale` among the system's programs, and the hub's
    # join script. While STATE/curl-fails has a number of tries that are more than 0 (`fail_curl`), it gets no script
    # from Tailscale's host, as when the network of a new server is not ready yet.
    CURL = r'''#!/bin/sh
for word in "$@"; do url=$word; done
case $url in
https://tailscale.com/install.sh)
    fails=0
    [ -s "$STATE/curl-fails" ] && fails=$(/bin/cat "$STATE/curl-fails")
    if [ "$fails" -gt 0 ]; then
        echo "$((fails - 1))" > "$STATE/curl-fails"
        echo "curl: (6) Could not resolve host: tailscale.com" >&2
        exit 6
    fi
    exec /bin/cat "$FILES/tailscale-install.sh" ;;
http://*/join) exec /bin/cat "$FILES/join.sh" ;;
esac
echo "curl: (6) Could not resolve host: $url" >&2
exit 6
'''

    # Tailscale's install script (https://tailscale.com/install.sh), as far as it uses apt on Ubuntu and Debian: it
    # stops at the first command that fails (`set -eu`), and it runs `apt-get update` and then `apt-get install -y
    # tailscale tailscale-archive-keyring` with no wait for apt's lock.
    TAILSCALE_INSTALL = r'''set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y tailscale tailscale-archive-keyring
'''

    # apt-get puts git and tailscale among the system's programs, and asks nothing only when it is told so. While the
    # first updates of a new server hold the lock of dpkg (`hold_apt_lock`: STATE/apt-lock has the seconds that they
    # still hold it), each apt-get except `update` needs that lock, as apt's own does (apt-pkg/deb/debsystem.cc): when
    # `-o DPkg::Lock::Timeout=` does not let it wait that long, it stops at once with apt's words; else it waits until
    # the updates end, takes the lock, and writes the seconds that it waited to STATE/apt-waited. `update` takes only
    # the lock of the package lists, with one try (apt-pkg/acquire.cc): while the updates read the lists
    # (`hold_lists_lock`: STATE/lists-lock has the number of tries that still find that lock held), it stops at once
    # with apt's words, whatever wait it was told.
    APT_GET = r'''#!/bin/sh
[ "${DEBIAN_FRONTEND:-}" = noninteractive ] || { echo "apt-get: it would ask" >&2; exit 1; }
wait=0 next=
for word in "$@"; do
    if [ -n "$next" ]; then
        next= item=$word
    else
        case $word in -o | --option) next=yes; continue ;; -o?*) item=${word#-o} ;; *) continue ;; esac
    fi
    case $item in [Dd][Pp][Kk][Gg]::[Ll][Oo][Cc][Kk]::[Tt][Ii][Mm][Ee][Oo][Uu][Tt]=*) wait=${item#*=} ;; esac
done
case $wait in -[0-9]*) wait=999999999 ;; '' | *[!0-9]*) wait=0 ;; esac
case " $* " in
*" update "*)
    tries=0
    [ -s "$STATE/lists-lock" ] && tries=$(/bin/cat "$STATE/lists-lock")
    if [ "$tries" -gt 0 ]; then
        echo "$((tries - 1))" > "$STATE/lists-lock"
        echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 1234 (apt-get)" >&2
        echo "E: Unable to lock directory /var/lib/apt/lists/" >&2
        exit 100
    fi
    exit 0 ;;
esac
held=0
[ -s "$STATE/apt-lock" ] && held=$(/bin/cat "$STATE/apt-lock")
if [ "$held" -gt 0 ]; then
    if [ "$wait" -lt "$held" ]; then
        echo "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234 (unattended-upgr)" >&2
        echo "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?" >&2
        exit 100
    fi
    echo "$held" >> "$STATE/apt-waited" && /bin/rm -f "$STATE/apt-lock"
fi
case " $* " in
*" install "*)
    for word in "$@"; do
        case $word in
        git | tailscale) /bin/cp "$FILES/$word" "$SYSTEM/$word" && /bin/chmod 755 "$SYSTEM/$word" || exit 1 ;;
        esac
    done ;;
esac
'''

    # sleep: it writes the seconds that it got to STATE/slept, and ends at once.
    SLEEP = '#!/bin/sh\necho "$1" >> "$STATE/slept"\n'

    # The hub's join script, which `sh` reads from curl: it keeps the code in root's folder.
    JOIN = r'''[ -n "${FLEET_JOIN:-}" ] || { echo "Founderizer: the join line gave no code" >&2; exit 1; }
printf '%s\n' "$FLEET_JOIN" > "$ROOTHOME/fleet-joined" || exit 1
echo "Founderizer: this machine is the server vps-1"
echo "Founderizer: the server service runs"
echo READY
'''

    class Ran:
        """One line, to its end: its exit status, what it printed on each output, and what the stand-ins logged."""

        def __init__(self, status, out, err, log):
            self.status, self.out, self.err, self.log = status, out, err, log

        def logged(self, label):
            """What the log says after `label`, one entry for each of its lines that starts with it."""
            return [line[len(label):] for line in self.log.splitlines() if line.startswith(label)]

        def errors(self):
            """What it printed on its error output, without the line in which SSH says that it kept the key of a host
            that it did not know (SSH). That line is SSH's own, and it is no error."""
            return re.sub(r"(?m)^Warning: Permanently added '[^'\n]*' \([A-Z0-9-]+\) to the list of known hosts\.\n",
                          "", self.err)

    def __init__(self):
        self.folder = Path(tempfile.mkdtemp(prefix="fleet-prompt-sudo-")).resolve()
        names = ("root", "system", "user", "tools", "files", "state", "local")
        self.root, self.system, self.user, self.tools, self.files, self.state, self.local = (self.folder / name
                                                                                            for name in names)
        for name in names:
            (self.folder / name).mkdir()
        self.log, self.record, self.keyfile = self.folder / "log", self.folder / "record", self.folder / "owner-authkey"
        for path, text in ((self.user / "sudo", self.SUDO), (self.record, self.RECORD), (self.tools / "curl", self.CURL),
                           (self.tools / "apt-get", self.APT_GET), (self.tools / "id", '#!/bin/sh\n[ "$1" = -u ] && echo 0\n'),
                           (self.tools / "setsid", '#!/bin/sh\nexec "$@"\n'), (self.tools / "sleep", self.SLEEP),
                           (self.files / "tailscale", self.TAILSCALE), (self.files / "git", self.GIT),
                           (self.files / "hub.sh", self.HUB)):
            path.write_text(text)
            path.chmod(0o755)
        (self.files / "tailscale-install.sh").write_text(self.TAILSCALE_INSTALL)
        (self.files / "join.sh").write_text(self.JOIN)
        (self.files / "install.log").write_text(self.INSTALL_LOG)
        for tool in ("cat", "rm", "ls", "tail", "head", "sed", "sh", "chmod", "cp", "mkdir", "mktemp"):
            (self.tools / tool).symlink_to(next(path for path in (Path("/bin") / tool, Path("/usr/bin") / tool)
                                                if os.access(path, os.X_OK)))
        (self.local / "sh").symlink_to("/bin/sh")      # on the server itself, the agent's own `sh -c`
        self.keyfile.write_text(self.KEY)
        self.keyfile.chmod(0o600)
        # The agent's known_hosts (SSH): it knows the server at the address that the owner gave, because A1 keeps the
        # key that the server gives there.
        self.known = self.folder / "known_hosts"
        self.known.write_text(f"{self.PUBLIC} {self.HOSTKEY}\n")
        self.root.chmod(0)
        self.system.chmod(0o555)

    @contextlib.contextmanager
    def opened(self):
        """Root's two folders open, as `sudo` opens them for the programs that it runs; then as they were."""
        modes = [os.stat(folder).st_mode & 0o777 for folder in (self.root, self.system)]
        self.root.chmod(0o700)
        self.system.chmod(0o755)
        try:
            yield
        finally:
            self.root.chmod(modes[0])
            self.system.chmod(modes[1])

    def remove(self):
        self.root.chmod(0o700)
        self.system.chmod(0o755)
        shutil.rmtree(self.folder, ignore_errors=True)

    def has(self, program):
        return os.access(self.system / program, os.X_OK)

    def give(self, program):
        """`program` among the system's programs, as its install should have put it there."""
        with self.opened():
            if not self.has(program):
                shutil.copy(self.files / program, self.system / program)

    def read(self, name):
        """A file of the server's /root, or None."""
        with self.opened():
            path = self.root / name
            return path.read_text() if path.exists() else None

    def key_file(self):
        """The key file of the network step, with its mode, if it is there."""
        with self.opened():
            path = self.root / "fleet-authkey"
            return (path.read_text(), os.stat(path).st_mode & 0o777) if path.exists() else None

    def put_key(self):
        """The key file as the network step's second line should have written it."""
        with self.opened():
            (self.root / "fleet-authkey").write_text(self.KEY)
            (self.root / "fleet-authkey").chmod(0o600)

    def given_key(self):
        """The key that `tailscale up` read, or None."""
        path = self.state / "key"
        return path.read_text() if path.exists() else None

    def come_up(self):
        """The server on the private network and the key file gone, as the network step's third line should have left
        them."""
        (self.state / "key").write_text(self.KEY)
        (self.state / "backend").write_text("Running\n")
        with self.opened():
            (self.root / "fleet-authkey").unlink(missing_ok=True)

    def clone(self):
        """The code on the server, as A3's second line should have put it there."""
        with self.opened():
            (self.root / "fleet-kit" / ".git").mkdir(parents=True, exist_ok=True)
            (self.root / "fleet-kit" / ".git" / "source").write_text(self.SOURCE + "\n")
            shutil.copy(self.files / "hub.sh", self.root / "fleet-kit" / "hub.sh")

    def git_calls(self):
        path = self.state / "git"
        return path.read_text().splitlines() if path.exists() else []

    def hold_apt_lock(self, seconds):
        """The first updates of a new server, which hold the lock of dpkg for `seconds` more (APT_GET)."""
        (self.state / "apt-lock").write_text(f"{seconds}\n")

    def apt_waits(self):
        """The seconds that each apt-get waited for the lock of dpkg, in order."""
        path = self.state / "apt-waited"
        return [int(word) for word in path.read_text().split()] if path.exists() else []

    def hold_lists_lock(self, tries):
        """The first updates of a new server read the package lists while the next `tries` runs of `apt-get update`
        try the lock of the lists, which apt-get tries once (APT_GET)."""
        (self.state / "lists-lock").write_text(f"{tries}\n")

    def fail_curl(self, times):
        """curl gets no script from Tailscale's host the next `times` times (CURL)."""
        (self.state / "curl-fails").write_text(f"{times}\n")

    def earlier_up(self, *words):
        """A `tailscale up` with `words` and no key ran on this server before, and it waited for a sign-in that nobody
        gave: Tailscale keeps its settings, and it does not run (TAILSCALE). The settings, one flag a line."""
        ran = subprocess.run([str(self.files / "tailscale"), "up", *words], capture_output=True, text=True,
                             timeout=60, stdin=subprocess.DEVNULL, env=self.env())
        if ran.returncode not in (1, 125) or "To authenticate, visit:" not in ran.stderr:
            raise AssertionError(f"the earlier tailscale up did not wait for a sign-in: {ran.stderr}")
        return (self.state / "settings").read_text()

    def approve_by_hand(self):
        """The owner's tailnet holds each new machine until an admin approves it (TAILSCALE)."""
        (self.state / "approval").write_text("yes\n")

    def up_waits(self):
        """The `--timeout` of each `tailscale up`, in order; a `tailscale up` with none has no entry."""
        path = self.state / "up-waits"
        return path.read_text().split() if path.exists() else []

    def slept(self):
        """The seconds of each `sleep`, in order."""
        path = self.state / "slept"
        return [int(word) for word in path.read_text().split()] if path.exists() else []

    def readable(self):
        """The server as A1 reads it: `id -un` gives root, its /etc/os-release names Ubuntu 24.04 (OS_RELEASE, in
        `files`), and systemd's `systemctl` is among root's programs."""
        programs = {"id": "#!/bin/sh\ncase $1 in -u) echo 0 ;; -un) echo root ;; *) exit 2 ;; esac\n",
                    "systemctl": "#!/bin/sh\nexit 0\n"}
        for name, text in programs.items():
            (self.tools / name).write_text(text)
            (self.tools / name).chmod(0o755)
        (self.files / "os-release").write_text(self.OS_RELEASE)

    def write_install_log(self):
        """The install's log, as the install that A5 starts should have written it."""
        with self.opened():
            (self.root / "fleet-install.log").write_text(self.INSTALL_LOG)

    def known_keys(self):
        """The lines of the agent's known_hosts (SSH), in order."""
        return self.known.read_text().splitlines()

    def know(self, host, key=None):
        """The agent's SSH keeps `key` for `host`, the server's own key when None, as SSH keeps it after the first
        connection that takes it (SSH)."""
        line = f"{host} {key or self.HOSTKEY}"
        if line not in self.known_keys():
            with open(self.known, "a") as kept:
                kept.write(line + "\n")

    def env(self, **more):
        """The environment of the stand-ins, and `more`."""
        return {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LOG": str(self.log), "STATE": str(self.state),
                "FILES": str(self.files), "ROOTHOME": str(self.root), "SYSTEM": str(self.system),
                "TOOLS": str(self.tools), "RECORD": str(self.record), "PROGRAM_SH": "/bin/sh", "ROOT_SH": "/bin/bash",
                **more}

    def execute(self, argv, env, stdin=None):
        """`argv`, to its end and to the end of every program that it started: each holds the write end of a pipe,
        whose read end ends when the last of them is gone. So a `sudo` that the user's shell put in the background has
        ended too, and root's folders are closed again."""
        self.log.write_text("")
        done, held = os.pipe()
        try:
            with open(stdin or os.devnull, "rb") as given:
                child = subprocess.Popen(argv, env=env, stdin=given, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         text=True, pass_fds=(held,))
            os.close(held)
            held = None
            try:
                out, err = child.communicate(timeout=120)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
            deadline = time.monotonic() + 60
            while select.select([done], [], [], max(0.0, deadline - time.monotonic()))[0] and os.read(done, 4096):
                pass
        finally:
            os.close(done)
            if held is not None:
                os.close(held)
        return self.Ran(child.returncode, out, err, self.log.read_text())

    def run(self, line, prefix=None, local=None, program_sh="/bin/sh", login_sh="/bin/bash", host=None):
        """One line of the prompt, as the agent runs it in its own shell, with HOST, SSHUSER, KEYFILE and SOURCE set:
        with `prefix` inside the quotes of its remote command (None: the user is root) and, on the server itself, with
        `local` in place of `ssh`, its options and "$SSHUSER@$HOST". Over ssh, the user's login shell is `login_sh`.
        HOST is `host`, or the address that the owner gave when None, and the agent's SSH checks the server's key there
        against `known` (SSH). /root/ stands for this server's folder, and /etc/os-release for its file in `files`."""
        text = line.replace("/root/", f"{self.root}/").replace("/etc/os-release", f"{self.files}/os-release")
        if prefix is not None:
            text, count = re.subn(r'("\$SSHUSER@\$HOST" )([\'"])', lambda found: found[1] + found[2] + prefix, text)
            if count != 1:
                raise AssertionError(f"no one remote command in quotes: {line}")
        if local is not None:
            text, count = re.subn(r'ssh (?:-o \S+ )*"\$SSHUSER@\$HOST"', lambda _found: local, text)
            if count != 1:
                raise AssertionError(f"no one ssh: {line}")
        server = f"{self.system}:{self.tools}" if prefix is None else str(self.user)
        agent = "/usr/bin:/bin" if local is None else server if prefix is None else f"{self.user}:{self.local}"
        env = self.env(PATH=agent, HOST=host or self.PUBLIC, SSHUSER="root" if prefix is None else "deploy",
                       KEYFILE=str(self.keyfile), SOURCE=self.SOURCE, SERVER_PATH=server, LOGIN_SH=login_sh,
                       PROGRAM_SH=program_sh, KNOWN=str(self.known), HOSTKEY=self.HOSTKEY)
        return self.execute(["/bin/sh", "-c", text if local is not None else self.SSH + text], env)

    def remote(self, command, stdin=None):
        """A remote command, as the login shell (bash) of the user who is not root runs it."""
        return self.execute(["/bin/bash", "-c", command], self.env(PATH=str(self.user)), stdin)


@unittest.skipIf(os.geteuid() == 0, "the stand-in server closes root's folders with file modes, which root ignores")
class PromptThroughSudo(unittest.TestCase):
    """**Each later step of INSTALL-PROMPT.md runs whole as root, also on a server that the agent reaches as a user who
    is not root.** A1 says what the agent puts in front of the remote command of each later step for such a user; this
    test reads it there and does what it says. Until 11 November 2026 that was `sudo -i -- ` in front of commands of
    more than one part: the user's own shell split them at ";", "&&", "||" and "|" before `sudo` ran, so only the first
    part ran as root. Tailscale's install ran as the user, the key file was not written and not removed, the `if` of A3
    was a syntax error, and the join line of B3 ran as the user after its first part.

    The way to the server is played with the shells of this machine, as the app's NetworkPromptRootTests plays it: the
    agent's shell runs the line of the prompt with a stand-in for `ssh`, which gives the user's login shell the remote
    command as `ssh` joins it; a stand-in for `sudo` gives root's login shell (bash) the words with sudo's own
    backslashes (`man sudo`, `-i`); and `/bin/sh` runs the program: this machine's, and dash, which is `/bin/sh` on
    Debian and Ubuntu. The server is a folder (StandInServer): the user has nothing on its PATH but `sudo`, its /root is
    closed to the user, and only root may change the system's programs. So a part of a step that runs outside `sudo`
    finds no program, cannot reach the key file and cannot install. A part that the user's shell runs by itself, such
    as `echo`, needs no program, so `faults` also checks the shape of the words, as the app's test does since
    50a7e432."""

    @classmethod
    def setUpClass(cls):
        cls.prompt = PROMPT.read_text().split("---8<---")[2]
        with patch.object(hub, "hub_address", lambda: (HUB_IP, 8765)):
            cls.join_line = hub.join_line(StandInServer.CODE, "linux", ["tag:fleet", "tag:server"])

    def lines(self, prompt=None):
        """The `ssh` lines of the code blocks of the prompt (or of `prompt`), by step: {"A1": [...], "A2": [...]}."""
        found, step = {}, None
        for line in (prompt or self.prompt).splitlines():
            if line.startswith("#"):
                heading = re.match(r"### ([AB]\d+)\. ", line)
                step = heading[1] if heading else None
            elif step and line.startswith("    ssh "):
                found.setdefault(step, []).append(line[4:])
        return found

    def words(self, start, end, prompt=None):
        """The words of the prompt (or of `prompt`) from `start` to `end`, with its lines joined."""
        return " ".join((prompt or self.prompt).partition(start)[2].partition(end)[0].split())

    def prefix(self, prompt=None):
        """What A1 tells the agent to put in front of the remote command of each later step, for a user who is not
        root, or None."""
        words = self.words("### A1.", "### A2.", prompt)
        end = words.find("` in front of the remote command")
        start = words.rfind("put `", 0, max(end, 0))
        return words[start + len("put `"):end] if end > 0 and start >= 0 else None

    def in_place_of_ssh(self):
        """What the prompt runs in place of `ssh`, its options and "$SSHUSER@$HOST" on the server itself, or None."""
        found = re.search(r"put `([^`]+)` in place of `ssh`", self.words("## What you must have", "## Job A"))
        return found[1] if found else None

    def remote_commands(self, prompt=None):
        """The remote command of each `ssh` line of a step after A1, as the server gets it: the agent's shell reads the
        line with SOURCE and KEYFILE set, and a stand-in for `ssh` prints the words that `ssh` sends. B3's join line is
        the hub's own."""
        lines = [(step, line.replace("<the whole join line from the app>", self.join_line))
                 for step, found in self.lines(prompt).items() if step != "A1" for line in found]
        script = ('ssh() { while [ "$#" -gt 0 ]; do case $1 in -o) shift 2 ;; -*) shift ;; *) break ;; esac; done\n'
                  "    shift; printf '%s\\036' \"$*\"; }\n" + "\n".join(line for _step, line in lines) + "\n")
        done = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "HOST": "203.0.113.9",
                                                             "SSHUSER": "deploy", "SOURCE": StandInServer.SOURCE,
                                                             "KEYFILE": os.devnull})
        sent = done.stdout.split("\036")[:-1]
        self.assertEqual(len(sent), len(lines), done.stderr)
        return [(step, command) for (step, _line), command in zip(lines, sent)]

    def faults(self, prompt=None):
        """What, in the words of the prompt (or of `prompt`), keeps a later step from running whole as root for a user
        who is not root, and what the walk cannot see: the walk puts the prefix inside the quotes by itself, its `sudo`
        takes any option, and a part of a step outside `sudo` that the user's shell runs by itself, such as `echo`,
        needs no program. So A1 must say to put exactly `sudo -n -i -- ` in front, and show it inside the quotes of a
        remote command. Each later remote command, as the server gets it, must be one `/bin/sh -c "…"` with no `"`, `$`,
        backtick, backslash or new line in its program, or one command with no character that ends, joins or redirects
        a command, and with a `$` only before a space, as in A8. Empty when there is nothing."""
        faults, prefix = [], self.prefix(prompt)
        if prefix != "sudo -n -i -- ":
            faults.append(f"A1 puts {prefix!r} in front of the later remote commands")
        if "'sudo -n -i -- /bin/sh -c \"" not in self.words("### A1.", "### A2.", prompt):
            faults.append("A1 does not show `sudo -n -i -- ` inside the quotes of a remote command")
        for step, command in self.remote_commands(prompt):
            whole = re.fullmatch(r'/bin/sh -c "[^"$`\\\n]*"', command)
            plain = not re.search(r"[;&|<>()`\\\n{}]|\$(?! )", command)
            if not whole and not plain:
                faults.append(f"{step}: `{command}` is more than one command")
        return faults

    def walk(self, job, prefix, local=None, program_sh="/bin/sh", login_sh="/bin/bash"):
        """Every `ssh` line of one job after its first step, on a new server, as the agent runs it: with `prefix` inside
        the quotes of each remote command (None for root), over the stand-in for `ssh` or, with `local` in its place, on
        the server itself. The first updates of the server hold apt's lock (`hold_apt_lock`), so the network step,
        which is the first that installs a package, must wait for it. HOST is the address that the owner gave, and from
        the check of the network step on, the server's new address on the private network, where the agent's SSH does
        not know the server's key before that check. Each step starts where the step before it should have left the
        server and the agent's SSH, so that each one is judged on its own. The issues, in words."""
        server = StandInServer()
        self.addCleanup(server.remove)
        server.hold_apt_lock(540)
        lines, issues, where = self.lines(), [], server.PUBLIC
        who = ("root" if prefix is None else "a user who is not root") + (
            " on the server itself" if local else f" over ssh, with {login_sh} and {program_sh}")

        def run(step, line):
            ran = server.run(line, prefix, local, program_sh, login_sh, host=where)
            if ran.status or ran.errors():
                issues.append(f"{who}: {step} ended with {ran.status}: {ran.err.strip()}")
            if local is None and len(ran.logged("ssh sends")) != 1:
                issues.append(f"{who}: {step} called ssh {len(ran.logged('ssh sends'))} times")
            gets, runs = ran.logged("sudo gets"), ran.logged("root runs")
            if prefix is not None and (len(gets) != 1 or runs != gets):
                issues.append(f"{who}: {step}: sudo got {gets}, and root's login shell ran {runs}")
            return ran

        def network(step):
            nonlocal where
            install, key, up, check = lines[step]
            run(f"{step}, line 1", install)
            if not server.has("tailscale"):
                issues.append(f"{who}: {step} did not install Tailscale")
            if server.apt_waits() != [540]:
                issues.append(f"{who}: {step}'s first line waited {server.apt_waits()} seconds for apt's lock, not 540")
            server.give("tailscale")
            run(f"{step}, line 2", key)
            if server.key_file() != (server.KEY, 0o600):
                issues.append(f"{who}: {step} did not write the key file for root alone: {server.key_file()}")
            server.put_key()
            ran = run(f"{step}, line 3", up)
            if ran.out.splitlines()[-1:] != [server.ADDRESS]:
                issues.append(f"{who}: {step} printed no address: {ran.out!r}")
            if server.given_key() != server.KEY:
                issues.append(f"{who}: {step} gave Tailscale no key")
            if server.key_file() is not None:
                issues.append(f"{who}: {step} left the key file on the server")
            server.come_up()
            where = server.ADDRESS
            if run(f"{step}, the check on the new address", check).out != "0\n":
                issues.append(f"{who}: {step}'s check did not run as root")
            server.know(server.ADDRESS)

        with server.opened() if prefix is None else contextlib.nullcontext():
            if job == "A":
                network("A2")
                git, code, revision = lines["A3"]
                run("A3, line 1", git)
                if not server.has("git"):
                    issues.append(f"{who}: A3 did not install git")
                server.give("git")
                run("A3, line 2", code)
                if server.read("fleet-kit/.git/source") != server.SOURCE + "\n":
                    issues.append(f"{who}: A3 cloned {server.read('fleet-kit/.git/source')!r}, not {server.SOURCE}")
                server.clone()
                run("A3, line 2 on a server that has the code", code)
                if server.git_calls()[-1:] != [f"git [-C] [{server.root}/fleet-kit] [pull] [-q] [--ff-only]"]:
                    issues.append(f"{who}: A3 did not pull the code that the server has: {server.git_calls()[-1:]}")
                ran = run("A3, line 3", revision)
                if ran.out != f"{server.COMMIT}\n{server.root}/fleet-kit/hub.sh\n":
                    issues.append(f"{who}: A3 printed {ran.out!r}")
                [plan] = lines["A4"]
                if "check only" not in run("A4", plan).out:
                    issues.append(f"{who}: A4 printed no plan")
                start, read = lines["A5"]
                run("A5, line 1", start)
                if server.read("fleet-install.log") != server.INSTALL_LOG:
                    issues.append(f"{who}: A5 did not start the install as root")
                server.write_install_log()
                if "FLEET_CLAIM=" not in run("A5, line 2", read).out:
                    issues.append(f"{who}: A5 read no claim line")
                [report] = lines["A8"]
                ran = run("A8", report)
                if ran.out != server.VERIFY:
                    issues.append(f"{who}: A8 printed {ran.out!r}, not the lines of verify")
            else:
                network("B2")
                [join] = lines["B3"]
                ran = run("B3", join.replace("<the whole join line from the app>", self.join_line))
                if "this machine is the server" not in ran.out or server.read("fleet-joined") != server.CODE + "\n":
                    issues.append(f"{who}: B3 did not join the server as root: {ran.out!r}")
        return issues

    def assertNoIssues(self, issues):
        if issues:
            self.fail(f"{len(issues)} issues:\n" + "\n".join(issues))

    def test_every_later_step_runs_whole_as_root_for_a_user_who_is_not_root(self):
        prefix = self.prefix()
        self.assertIsNotNone(prefix, "A1 says nothing to put in front of the remote command")
        self.assertTrue(prefix.startswith("sudo "), prefix)
        issues = []
        for job in ("A", "B"):
            for login_sh, program_sh in (("/bin/bash", "/bin/sh"), ("/bin/dash", "/bin/dash")):
                if os.access(login_sh, os.X_OK):
                    issues += self.walk(job, prefix, program_sh=program_sh, login_sh=login_sh)
        self.assertNoIssues(issues)

    def test_the_same_steps_run_as_they_stand_for_root(self):
        self.assertNoIssues(self.walk("A", None) + self.walk("B", None))

    def test_on_the_server_itself_the_steps_run_the_same_way(self):
        local, prefix = self.in_place_of_ssh(), self.prefix()
        self.assertIsNotNone(local, "the prompt does not say what takes the place of ssh on the server itself")
        self.assertIsNotNone(prefix, "A1 says nothing to put in front of the remote command")
        issues = []
        for job in ("A", "B"):
            issues += self.walk(job, prefix, local=local) + self.walk(job, None, local=local)
        self.assertNoIssues(issues)

    def test_job_b_gives_a_user_who_is_not_root_the_same_prefix(self):
        self.assertIsNotNone(self.prefix(), "A1 says nothing to put in front of the remote command")
        self.assertIn(f"put `{self.prefix()}` in front of the remote command", self.words("### B1.", "### B2."))

    def test_the_words_have_the_shape_that_the_walk_cannot_see(self):
        self.assertEqual(self.faults(), [])

    def test_the_shape_check_finds_a_wrong_prompt(self):
        """`faults` finds each wrong shape of the words that the walk lets pass."""
        wrong = [
            # With no -n, `sudo` can ask for a password, which the agent does not have.
            ("put `sudo -n -i -- ` in front", "put `sudo -i -- ` in front"),
            # With no -i, what A1 says about root's login shell is not true.
            ("put `sudo -n -i -- ` in front", "put `sudo -n -- ` in front"),
            # In front of `ssh`, `sudo` runs on the agent's own machine.
            ("`ssh \"$SSHUSER@$HOST\" 'sudo -n -i -- /bin/sh -c \"…\"'`",
             "`sudo -n -i -- ssh \"$SSHUSER@$HOST\" '/bin/sh -c \"…\"'`"),
            # The user's shell runs `echo` outside `sudo`, and it prints the same.
            ("tailscale ip -4\"'", "tailscale ip -4\" || echo none'"),
            # Root's login shell expands a "$" after `sudo -i`.
            ("cat > /root/fleet-authkey\"'", "cat > $HOME/fleet-authkey\"'"),
            # And a "$" before a letter in a command of one part.
            (",$ p\"", ",$p\""),
        ]
        for old, new in wrong:
            text = self.prompt.replace(old, new)
            self.assertNotEqual(text, self.prompt, f"{old} is not in the prompt")
            self.assertTrue(self.faults(text), f"the check finds nothing wrong with {new}")

    def test_a3_waits_for_apts_lock_while_a_new_server_installs_its_first_updates(self):
        """**A3's first line waits for apt's lock**, as each apt-get of hub.sh and join.sh does: a new server installs
        its first updates for about 9 minutes after its first start, and they hold the lock (hubsetup.py
        APT_LOCK_WAIT). Until 11 November 2026 the line did not wait, so on such a server apt-get stopped at once and
        the agent stopped the install there. The stand-in's apt-get plays the lock of dpkg as apt does, and the line
        runs each way that the walk runs it. `apt-get update` takes the lock of the package lists with one try, so
        the line gives it up to 10 tries, 15 seconds apart, and installs git only after an update that worked: here 1
        or 9 tries find that lock held and a later one does not, or all 10 find it held. The words of A3 say how long
        the line can wait."""
        line, issues = self.lines()["A3"][0], []
        waits = re.findall(r"DPkg::Lock::Timeout=(\d+)", line)
        if waits != [str(hubsetup.APT_LOCK_WAIT)] * line.count("apt-get "):
            issues.append(f"the apt-gets of A3's first line wait {waits} seconds, not {hubsetup.APT_LOCK_WAIT} each")
        if f"apt-get waits up to {hubsetup.APT_LOCK_WAIT // 60} minutes" not in self.words("### A3.", "### A4."):
            issues.append("the words of A3 do not say how long apt-get waits for the lock")
        if "gives `apt-get update` up to 10 tries, 15 seconds apart" not in self.words("### A3.", "### A4."):
            issues.append("the words of A3 do not say that the line tries apt-get update again")
        prefix, local = self.prefix(), self.in_place_of_ssh()
        ways = [("root over ssh", None, None, "/bin/sh", "/bin/bash")] + [
            (f"a user who is not root over ssh, with {login_sh} and {program_sh}", prefix, None, program_sh, login_sh)
            for login_sh, program_sh in (("/bin/bash", "/bin/sh"), ("/bin/dash", "/bin/dash"))
            if os.access(login_sh, os.X_OK)] + [
            ("root on the server itself", None, local, "/bin/sh", "/bin/bash"),
            ("a user who is not root on the server itself", prefix, local, "/bin/sh", "/bin/bash")]
        for (who, given, place, program_sh, login_sh), stops in itertools.product(ways, (0, 1, 9, 10)):
            server = StandInServer()
            self.addCleanup(server.remove)
            server.hold_apt_lock(540)
            server.hold_lists_lock(stops)
            with server.opened() if given is None else contextlib.nullcontext():
                ran = server.run(line, given, place, program_sh, login_sh)
            installs = stops < 10
            if (ran.status != (0 if installs else 100) or (ran.err and not stops) or server.has("git") != installs
                    or server.apt_waits() != ([540] if installs else []) or server.slept() != [15] * min(stops, 9)):
                issues.append(f"{who}: A3's first line, with {stops} tries of `apt-get update` that stop, ended "
                              f"with {ran.status} ({ran.err.strip()}), git is "
                              f"{'there' if server.has('git') else 'not there'}, apt-get waited "
                              f"{server.apt_waits()} seconds and the line slept {server.slept()}")
        self.assertNoIssues(issues)

    def test_a2_and_b2_wait_for_apts_lock_and_try_tailscales_installer_again(self):
        """**The first line of A2 and of B2 waits for apt's lock before each try of Tailscale's installer, and tries it
        three times at most**, in the words of hub.py's join line (TAILSCALE_INSTALL), as the Mac app's install does.
        Tailscale's installer runs apt-get with no wait for apt's lock, and the network step is the first step that
        installs a package: until 11 November 2026 the installer stopped at once on a new server whose first updates
        held the lock, and the agent stopped the install at A2. The walk holds the lock of dpkg. Here the updates also
        read the package lists, and `apt-get update` tries their lock once: so the first try stops, and the second
        one installs Tailscale after 20 seconds. So does a first try that got no script from curl, after which `sh`
        ends with 0: a try counts only when `tailscale` is there after it. When each try stops, the line ends with a
        failure. Each line runs each way that the walk runs it. The words of A2 say how long the line can wait, and B2
        sends the agent to them."""
        lines, issues = self.lines(), []
        if f"DPkg::Lock::Timeout={hubsetup.APT_LOCK_WAIT} " not in hub.TAILSCALE_INSTALL:
            issues.append(f"hub.TAILSCALE_INSTALL does not wait {hubsetup.APT_LOCK_WAIT} seconds for apt's lock")
        if f"the line waits up to {hubsetup.APT_LOCK_WAIT // 60} minutes" not in self.words("### A2.", "### A3."):
            issues.append("the words of A2 do not say how long the line waits for apt's lock")
        if "can take some minutes, as in A2" not in self.words("### B2.", "### B3."):
            issues.append("the words of B2 do not send the agent to the wait of A2")
        prefix, local = self.prefix(), self.in_place_of_ssh()
        ways = [("root over ssh", None, None, "/bin/sh", "/bin/bash")] + [
            (f"a user who is not root over ssh, with {login_sh} and {program_sh}", prefix, None, program_sh, login_sh)
            for login_sh, program_sh in (("/bin/bash", "/bin/sh"), ("/bin/dash", "/bin/dash"))
            if os.access(login_sh, os.X_OK)] + [
            ("root on the server itself", None, local, "/bin/sh", "/bin/bash"),
            ("a user who is not root on the server itself", prefix, local, "/bin/sh", "/bin/bash")]
        for step in ("A2", "B2"):
            line = lines[step][0]
            if hub.TAILSCALE_INSTALL not in line:
                issues.append(f"{step}'s first line does not install Tailscale in the words of hub.TAILSCALE_INSTALL")
            for who, given, place, program_sh, login_sh in ways:
                for stops, misses, installs in ((1, 0, True), (0, 1, True), (3, 0, False)):
                    server = StandInServer()
                    self.addCleanup(server.remove)
                    server.hold_apt_lock(540)
                    server.hold_lists_lock(stops)
                    server.fail_curl(misses)
                    with server.opened() if given is None else contextlib.nullcontext():
                        ran = server.run(line, given, place, program_sh, login_sh)
                    done = (ran.status == 0, server.has("tailscale"), ran.out.splitlines()[-1:] == ["1.90.6"])
                    if (done != (installs,) * 3 or server.apt_waits() != [540]
                            or server.slept() != [20] * (stops + misses)):
                        issues.append(f"{who}: {step}'s first line, with {stops} tries of `apt-get update` and "
                                      f"{misses} of curl that stop, ended with {ran.status} "
                                      f"({ran.err.strip()[-160:]}), printed {ran.out.splitlines()[-1:]}, Tailscale "
                                      f"is {'there' if server.has('tailscale') else 'not there'}, apt-get waited "
                                      f"{server.apt_waits()} seconds and the line slept {server.slept()}")
        self.assertNoIssues(issues)

    def test_a2_and_b2_bring_up_a_server_that_an_earlier_tailscale_up_left_and_wait_five_minutes_at_most(self):
        """**The last line of A2 and of B2 has `--reset`, and waits 300 seconds at most.** The hub's join line runs
        `tailscale up` with its tags and no key when Tailscale does not run, and that `tailscale up` waits for a
        sign-in. Tailscale keeps its settings, its tags too, also after it was stopped. Then it refuses a `tailscale up`
        that does not name each of them again, unless it has `--reset` (Tailscale 1.104.6 in a Debian 12 container, 11
        November 2026): until then the agent that ran B2 after such a join line stopped there, and each new key
        failed in the same way. With no `--timeout`, `tailscale up` waits for ever on a tailnet that holds each new
        machine until an admin approves it: now the line ends after 5 minutes with Tailscale's words, and the key
        file is removed. Such a machine has its address already, but nothing reaches it there until an admin approves
        it, so the line prints no address then, and ends with a failure. The words of A2 and B2 say what the agent
        does then. Each line runs each way that the walk runs it."""
        lines, issues = self.lines(), []
        for step, start, end in (("A2", "### A2.", "### A3."), ("B2", "### B2.", "### B3.")):
            words = self.words(start, end)
            for wanted in ("The last line can wait up to 5 minutes", "`--reset` removes the settings",
                           "ends with `timeout waiting for Tailscale service to enter a Running state`",
                           "approve this server in their Tailscale admin console",
                           "When they say that they approved it, run the last line again"):
                if wanted not in words:
                    issues.append(f"the words of {step} do not say: {wanted}")
        earlier = re.search(r"tailscale up ([^;|&'\"]*)", self.join_line)[1].split()
        prefix, local = self.prefix(), self.in_place_of_ssh()
        ways = [("root over ssh", None, None, "/bin/sh", "/bin/bash")] + [
            (f"a user who is not root over ssh, with {login_sh} and {program_sh}", prefix, None, program_sh, login_sh)
            for login_sh, program_sh in (("/bin/bash", "/bin/sh"), ("/bin/dash", "/bin/dash"))
            if os.access(login_sh, os.X_OK)] + [
            ("root on the server itself", None, local, "/bin/sh", "/bin/bash"),
            ("a user who is not root on the server itself", prefix, local, "/bin/sh", "/bin/bash")]
        for step in ("A2", "B2"):
            up = lines[step][2]
            for (who, given, place, program_sh, login_sh), approval in itertools.product(ways, (False, True)):
                server = StandInServer()
                self.addCleanup(server.remove)
                server.give("tailscale")
                if "--advertise-tags=tag:fleet,tag:server" not in server.earlier_up(*earlier):
                    issues.append(f"the join line's tailscale up left no tags: {earlier}")
                if approval:
                    server.approve_by_hand()
                server.put_key()
                with server.opened() if given is None else contextlib.nullcontext():
                    ran = server.run(up, given, place, program_sh, login_sh)
                case = f"{who}: {step}'s last line" + (" on a tailnet that approves each machine by hand" if approval
                                                       else "")
                if server.key_file() is not None or server.given_key() != server.KEY:
                    issues.append(f"{case} left the key file ({server.key_file()}), or gave Tailscale no key "
                                  f"({server.given_key()!r}): {ran.err.strip()[-200:]}")
                if server.up_waits() != ["300s"]:
                    issues.append(f"{case}: tailscale up waited {server.up_waits()}, not 300s at most")
                if approval:
                    late = "timeout waiting for Tailscale service to enter a Running state"
                    if (ran.status == 0 or late not in ran.err or "waits here for ever" in ran.err
                            or server.ADDRESS in ran.out):
                        issues.append(f"{case} ended with {ran.status}, printed {ran.out!r} and "
                                      f"{ran.err.strip()[-200:]!r}")
                elif ran.status != 0 or ran.out.splitlines()[-1:] != [server.ADDRESS]:
                    issues.append(f"{case} ended with {ran.status}, printed {ran.out.splitlines()[-1:]} and "
                                  f"{ran.err.strip()[-300:]!r}")
        self.assertNoIssues(issues)

    def test_a2_and_b2_check_the_new_address_with_ssh_in_batchmode_and_keep_the_servers_key(self):
        """**The check of A2 and of B2 at the server's new address works for SSH in BatchMode, and after it the next
        step works for SSH that cannot ask on a terminal.** The agent's SSH knows the server's key at the address that
        the owner gave, because A1 reads the server there in BatchMode. It does not know the key at the server's new
        address on the private network. SSH in BatchMode refuses a server whose key it does not know, and so does SSH
        that cannot ask on a terminal, as in the shell of an agent: "Host key verification failed.", with status 255
        (`StrictHostKeyChecking ask`, which this Mac's `ssh -G` gives when nothing sets a value). Until 11 November 2026
        the check was `ssh -o BatchMode=yes "$SSHUSER@$HOST" 'id -u'`. So it failed on each server, its words gave the
        Tailscale access rules as the cause, and the steps after it failed in the same way. Now the check keeps the key
        that the server gives at its new address (`StrictHostKeyChecking=accept-new`), as the Mac app's install does: on
        the private network, only the server that has that address answers there. A key that is not the key that the
        agent's SSH keeps for that address still stops the check with SSH's words, and the agent's known_hosts stays
        as it was. The words of A2 and of B2 give both causes, and no line of the prompt stops SSH's check of the
        server's key. Each line runs each way over ssh that the walk runs it."""
        lines, issues = self.lines(), []
        for step, start, end in (("A2", "### A2.", "### A3."), ("B2", "### B2.", "### B3.")):
            words = self.words(start, end)
            for wanted in ("REMOTE HOST IDENTIFICATION HAS CHANGED", "Do not remove it yourself",
                           "Tailscale access rules must let this machine reach the server's port 22"):
                if wanted not in words:
                    issues.append(f"the words of {step} do not say: {wanted}")
        for line in self.prompt.splitlines():
            if re.search(r"StrictHostKeyChecking[= ](?:no|off)\b|UserKnownHostsFile[= ]/dev/null", line, re.I):
                issues.append(f"a line of the prompt stops SSH's check of the server's key: {line.strip()}")
        prefix = self.prefix()
        ways = [("root", None, "/bin/sh", "/bin/bash")] + [
            (f"a user who is not root, with {login_sh} and {program_sh}", prefix, program_sh, login_sh)
            for login_sh, program_sh in (("/bin/bash", "/bin/sh"), ("/bin/dash", "/bin/dash"))
            if os.access(login_sh, os.X_OK)]
        earlier = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEFuRWFybGllck1hY2hpbmVBdFRoaXNBZGRyZXNzMDE"
        for (step, after), (who, given, program_sh, login_sh), stale in itertools.product(
                (("A2", "A3"), ("B2", "B3")), ways, (False, True)):
            server = StandInServer()
            self.addCleanup(server.remove)
            server.come_up()
            if stale:
                server.know(server.ADDRESS, earlier)
            kept = server.known_keys()
            check, then = lines[step][3], lines[after][0].replace("<the whole join line from the app>", self.join_line)
            with server.opened() if given is None else contextlib.nullcontext():
                ran = server.run(check, given, program_sh=program_sh, login_sh=login_sh, host=server.ADDRESS)
                went = None if stale else server.run(then, given, program_sh=program_sh, login_sh=login_sh,
                                                     host=server.ADDRESS)
            case = f"{who}: {step}'s check on the new address"
            if stale:
                if (ran.status != 255 or "REMOTE HOST IDENTIFICATION HAS CHANGED" not in ran.err
                        or ran.logged("ssh sends") or server.known_keys() != kept):
                    issues.append(f"{case}, where the agent's SSH keeps the key of an earlier machine, ended with "
                                  f"{ran.status}, sent {ran.logged('ssh sends')}, and SSH keeps {server.known_keys()}: "
                                  f"{ran.err.strip()[-200:]!r}")
                continue
            if (ran.status or ran.errors() or ran.out != "0\n"
                    or server.known_keys() != kept + [f"{server.ADDRESS} {server.HOSTKEY}"]):
                issues.append(f"{case} ended with {ran.status}, printed {ran.out!r} and {ran.err.strip()[-200:]!r}, "
                              f"and SSH keeps {server.known_keys()}")
            if went.status or went.errors() or len(went.logged("ssh sends")) != 1:
                issues.append(f"{who}: the first line of {after} on the new address, after {step}'s check, ended "
                              f"with {went.status}: {went.err.strip()[-200:]!r}")
        self.assertNoIssues(issues)

    def test_a1_reads_a_new_server_whose_key_the_agents_ssh_has_never_seen(self):
        """**A1 reads a new server with SSH in BatchMode, also when the agent's SSH has never seen the server's key at
        the address that the owner gave, and after it the steps at that address work for SSH that cannot ask on a
        terminal.** A new server has a key of its own, which the agent's SSH does not know yet. SSH in BatchMode
        refuses a server whose key it does not know, and so does SSH that cannot ask on a terminal, as in the shell of
        an agent: "Host key verification failed.", with status 255 (OpenSSH 10.3p1 on this Mac). Until 12 November
        2026 A1 was `ssh -o BatchMode=yes "$SSHUSER@$HOST" '…'`, and its words said only to give the owner SSH's
        error. So the install stopped at its first command on each new server, and the owner got no words about what
        to do.
        Now A1 keeps the key that the server gives at the first connection (`StrictHostKeyChecking=accept-new`), as the
        Mac app's install does on each SSH (`InstallPlan.arguments`), and the agent's known_hosts keeps it once. A key
        that is not the key that the agent's SSH keeps for that address still stops A1 with SSH's words, the agent's
        known_hosts stays as it was, and the words of A1 say what the owner does then. B1 runs the command of A1. A1
        runs over ssh with each login shell of the walk, and so does the first line of A2 and of B2 after it."""
        lines, issues = self.lines(), []
        [read] = lines["A1"]
        words = self.words("### A1.", "### A2.")
        for wanted in ("REMOTE HOST IDENTIFICATION HAS CHANGED", "`ssh-keygen -R <the address>`",
                       "Do not remove it yourself"):
            if wanted not in words:
                issues.append(f"the words of A1 do not say: {wanted}")
        if "The command of A1, with the same checks and the same stops" not in self.words("### B1.", "### B2."):
            issues.append("B1 does not run the command of A1 with its checks and its stops")
        earlier = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEFuRWFybGllck1hY2hpbmVBdFRoaXNBZGRyZXNzMDE"
        shells = [login_sh for login_sh in ("/bin/bash", "/bin/dash") if os.access(login_sh, os.X_OK)]
        for login_sh, kept in itertools.product(shells, ("no key", "the key of an earlier machine", "its key")):
            server = StandInServer()
            self.addCleanup(server.remove)
            server.readable()
            server.known.write_text({"no key": "", "its key": f"{server.PUBLIC} {server.HOSTKEY}\n",
                                     "the key of an earlier machine": f"{server.PUBLIC} {earlier}\n"}[kept])
            before = server.known_keys()
            case = f"A1 over ssh with {login_sh}, where the agent's SSH keeps {kept} for the owner's address"
            with server.opened():
                ran = server.run(read, login_sh=login_sh)
                if kept == "the key of an earlier machine":
                    if (ran.status != 255 or "REMOTE HOST IDENTIFICATION HAS CHANGED" not in ran.err
                            or ran.logged("ssh sends") or server.known_keys() != before):
                        issues.append(f"{case}, ended with {ran.status}, sent {ran.logged('ssh sends')}, and SSH keeps "
                                      f"{server.known_keys()}: {ran.err.strip()[-200:]!r}")
                    continue
                reading = f"root\n0\n{''.join(server.OS_RELEASE.splitlines(True)[:2])}{server.tools}/systemctl\n"
                if (ran.status or ran.errors() or ran.out != reading or len(ran.logged("ssh sends")) != 1
                        or server.known_keys() != [f"{server.PUBLIC} {server.HOSTKEY}"]):
                    issues.append(f"{case}, ended with {ran.status}, printed {ran.out!r} and "
                                  f"{ran.err.strip()[-200:]!r}, and SSH keeps {server.known_keys()}")
                for step in ("A2", "B2"):
                    went = server.run(lines[step][0], login_sh=login_sh)
                    if went.status or went.errors() or len(went.logged("ssh sends")) != 1:
                        issues.append(f"{case}: the first line of {step} after it ended with {went.status}: "
                                      f"{went.err.strip()[-200:]!r}")
        self.assertNoIssues(issues)

    def test_the_walk_knows_every_ssh_line_of_the_prompt(self):
        """A new `ssh` line in a step after the first one is walked too: the walk takes each one by its place."""
        self.assertEqual({step: len(lines) for step, lines in self.lines().items()},
                         {"A1": 1, "A2": 4, "A3": 3, "A4": 1, "A5": 2, "A8": 1, "B2": 4, "B3": 1})

    def test_the_stand_in_loses_what_sudo_loses(self):
        """The stand-in for `sudo -i` is true where it matters: a "$" before a name reaches root's login shell, which
        expands it; a "$" before a space stays a "$", as in A8; a new line reaches it after a backslash, which joins
        the two lines; and a part after ";" runs as the user, who cannot write in root's folder."""
        server = StandInServer()
        self.addCleanup(server.remove)
        self.assertEqual(server.remote("""sudo -n -i -- /bin/sh -c 'x=kept; echo "[$x]"'""").out, "[]\n")
        self.assertEqual(server.remote("""sudo -n -i -- /bin/sh -c 'printf "%s\\n" one two | sed -n "2,$ p"'""").out,
                         "two\n")
        self.assertEqual(server.remote("sudo -n -i -- /bin/sh -c 'echo one\necho two'").out, "oneecho two\n")
        key = f"{server.root}/fleet-authkey"
        split = server.remote(f"sudo -n -i -- umask 077; cat > {key}", stdin=server.keyfile)
        self.assertNotEqual(split.status, 0)
        self.assertIn("Permission denied", split.err)
        self.assertIsNone(server.key_file())
        whole = server.remote(f"sudo -n -i -- /bin/sh -c 'umask 077; cat > {key}'", stdin=server.keyfile)
        self.assertEqual((whole.status, whole.err, server.key_file()), (0, "", (server.KEY, 0o600)))


class CheckMode(unittest.TestCase):
    """hub.sh --check: the plan it would carry out, read on any machine, against a folder that stands in for /. It
    runs no command that changes anything, as config-ref.sh --check does."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-check-"))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        (self.tmp / "etc").mkdir()
        (self.tmp / "etc" / "os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n')

    def run_check(self, *args, tree=None, root=None, expect=0, more_env=None):
        env = dict(os.environ, FLEET_CHECK_ROOT=str(root if root is not None else self.tmp))
        env.pop("FLEET_MANAGER_SERVER", None)           # the app's words, only where a test gives them
        env.pop("FLEET_VERIFY", None)
        env.update(more_env or {})
        done = subprocess.run(["sh", str(tree or SCRIPT), "--check", *args], capture_output=True, text=True, env=env,
                              timeout=120, stdin=subprocess.DEVNULL)
        self.assertEqual(done.returncode, expect, done.stdout + done.stderr)
        return done.stdout + done.stderr

    def test_the_plan_gives_the_manager_no_server_only_on_the_apps_word(self):
        out = self.run_check()
        self.assertIn("one manager agent on it with runtime claude", out)
        self.assertNotIn("no server yet", out)
        self.assertNotIn("find none on a new hub", out)
        out = self.run_check(more_env={"FLEET_MANAGER_SERVER": "later"})
        self.assertIn("one manager with no server yet", out)
        self.assertIn("find none on a new hub", out)

    def test_the_plan_checks_that_the_server_reaches_the_releases_and_asks_nothing(self):
        """The first step plans the check of the address that the hub takes its releases from (ReleasesReach), and a
        plan asks that address nothing: --check runs on any machine and changes nothing."""
        import releases
        host = urllib.parse.urlsplit(releases.DEFAULT_UPSTREAM).hostname
        folder = Path(tempfile.mkdtemp(prefix="fleet-hub-check-git-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        log = folder / "asked"
        (folder / "git").write_text(f'#!/bin/sh\ncase " $* " in *" ls-remote "*) echo "$*" >> {shlex.quote(str(log))} '
                                    f'; exit 0 ;; esac\nexec {shlex.quote(shutil.which("git"))} "$@"\n')
        (folder / "git").chmod(0o755)
        out = self.run_check(more_env={"PATH": f"{folder}:{os.environ['PATH']}"})
        relink = ("Founderizer:   would set each link that systemd-networkd marks failed up again (networkctl "
                  "reconfigure), if this server cannot reach the releases and has no IPv4 route\n")
        self.assertIn(f"Founderizer:   would check that this server reaches {host} over HTTPS, where the hub takes "
                      "its releases\n" + relink, out)
        # With --source the plan has no clone yet, so no releases.py to read: it names the check all the same.
        out = self.run_check("--source", "git://example.invalid/fleet.git",
                             more_env={"PATH": f"{folder}:{os.environ['PATH']}"})
        self.assertIn("Founderizer:   would check that this server reaches the address that the hub takes its releases "
                      "from, over HTTPS\n" + relink, out)
        self.assertFalse(log.exists(), log.read_text() if log.exists() else "")

    def test_the_plan_names_the_manager_only_when_a_name_is_given(self):
        """`--manager-name`: the plan says the name and where the profile goes. Without it the plan has no word of
        it, as before. A name that the manager cannot have stops the script before its first step."""
        plain = self.run_check()
        self.assertNotIn("name the manager", plain)
        out = self.run_check("--manager-name", "juno")
        self.assertIn("would name the manager juno: its entry in team.json, and its profile", out)
        self.assertNotIn("name the manager", self.run_check("--manager-name", "juno", "--reclaim"))   # it names none
        self.assertIn("/home/fleet/founderizer/profiles/juno.md", out)
        self.assertEqual([line for line in out.splitlines() if "juno" not in line],
                         [line for line in plain.splitlines() if "juno" not in line])
        for bad in ("Juno", "j", "owner", "hub", "ju no", "9lives", "a" * 27, "jüno", "juno;id",
                    *hubsetup.FLEET_OWN_NAMES, "vault-central", "login-scout"):
            refused = self.run_check("--manager-name", bad, expect=1)
            self.assertIn("--manager-name must be a name of 2 to 26 characters a-z 0-9 -", refused, bad)
            self.assertNotIn("Founderizer step 1", refused, bad)
        for good in ("vaults", "logins", "git-2", "a" * 26, "x1", "a-"):   # only the whole name or start counts
            self.run_check("--manager-name", good)
            self.assertEqual(hubsetup.manager_name(good), good)

    def test_the_plan_has_the_server_service_step_only_on_the_word_for_one_server(self):
        """FLEET_HUB_SERVER=shared: the plan writes the word into the first team.json and has two more steps: this
        server's own vault, before its first agent starts, and the server service of this server, after the hub's
        records are there. Without the word the plan has none of them, as before. The word does not go with the word
        for a manager with no server yet."""
        plain = self.run_check()
        words = plain.replace(str(KIT), "<copy>")         # the plan names the copy's folder, which has any name
        self.assertNotIn("shared", words)
        self.assertNotIn("fleet-server", words)
        self.assertNotIn("hubsetup.py vault", words)
        self.assertIn("     on its own server.", plain)
        out = self.run_check(more_env={"FLEET_HUB_SERVER": "shared"})
        self.assertIn('would write "hub": {"shared": true} and this server\'s own entry in "servers" there', out)
        steps = [line.partition(": ")[2] for line in out.splitlines() if line.startswith("Founderizer step ")]
        before = [line.partition(": ")[2] for line in plain.splitlines() if line.startswith("Founderizer step ")]
        new = "the server service of this server: it installs the agents that you add here"
        vault = "this server's vault, kept by its own user: the agents that you add here use it"
        self.assertEqual([step for step in steps if step not in (new, vault)], before)
        self.assertEqual(steps[steps.index(new) - 1], "this fleet's own id")
        self.assertEqual((steps[steps.index(vault) - 1], steps[steps.index(vault) + 1]),
                         ("one OS user for each agent of this machine",
                          "the services fleet-hub, fleet-git and fleet-channels"))
        # as root, from the copy that the installer runs, never from the hub user's checkout
        self.assertIn(f"run: python3 {KIT}/hubsetup.py vault --hub http://100.64.0.1:8765 --kit {KIT}\n", out)
        self.assertNotIn("/home/fleet/founderizer/hubsetup.py vault", out)
        self.assertIn("/home/fleet/fleet-server/hubsetup.py hub-server --team", out)
        self.assertIn("would run no join with a join code: the hub refuses a join from its own address", out)
        self.assertIn("     on this server or on a server of its own.", out)
        refused = self.run_check(more_env={"FLEET_HUB_SERVER": "shared", "FLEET_MANAGER_SERVER": "later"}, expect=1)
        self.assertIn("FLEET_HUB_SERVER=shared puts the manager on this server, so it does not go with "
                      "FLEET_MANAGER_SERVER=later", refused)
        self.assertNotIn("Founderizer step 1", refused)
        self.assertEqual(self.run_check(more_env={"FLEET_HUB_SERVER": "yes"}), plain)       # only the one word counts

    def test_the_installer_takes_the_step_of_the_fleets_servers(self):
        """FLEET_SHAPE_STEP=one, two or each: the step that the owner chose on the slider, which the first team.json
        keeps. The step one is one server for all, so each of the two words gives the other, and a pair that does not
        agree stops the install before its first step. Without the word the plan is the plan of before."""
        plain = self.run_check()
        self.assertNotIn('"shape"', plain)
        for step in ("two", "each"):
            out = self.run_check(more_env={"FLEET_SHAPE_STEP": step})
            self.assertIn(f'would write "shape": {{"step": "{step}"}} there: the step of the fleet\'s servers that the '
                          f'owner chose', out)
            self.assertEqual([line for line in out.splitlines() if '"shape"' not in line], plain.splitlines())
        shared = self.run_check(more_env={"FLEET_HUB_SERVER": "shared"})
        self.assertIn('would write "shape": {"step": "one"} there', shared)
        self.assertEqual(self.run_check(more_env={"FLEET_SHAPE_STEP": "one"}), shared)
        self.assertEqual(self.run_check(more_env={"FLEET_SHAPE_STEP": "one", "FLEET_HUB_SERVER": "shared"}), shared)
        for env, words in (({"FLEET_SHAPE_STEP": "three"}, 'FLEET_SHAPE_STEP is "three"'),
                           ({"FLEET_SHAPE_STEP": "each", "FLEET_HUB_SERVER": "shared"},
                            "so it does not go with FLEET_SHAPE_STEP=each"),
                           ({"FLEET_SHAPE_STEP": "one", "FLEET_MANAGER_SERVER": "later"},
                            "so it does not go with FLEET_MANAGER_SERVER=later")):
            refused = self.run_check(more_env=env, expect=1)
            self.assertIn(words, refused)
            self.assertNotIn("Founderizer step 1", refused)
        # the claim gets the step from the hub's own copy of hubsetup.py, when that copy knows the option
        body = shell_function(SCRIPT, "first_team") + "first_team\n"
        stubs = ("as_user() { case \"$*\" in *'claim --help'*) printf '%s\\n' \"$KNOWS\" ;; "
                 "*) printf 'RAN: %s\\n' \"$*\" ;; esac; }\n"
                 "sshd_folder() { :; }\nsshd() { echo 'port 22'; }\n"
                 "kit=/kit\naddress=100.80.1.2\nport=8765\nruntime=claude\nclaim_wait=1800\ntimezone=\n"
                 "reclaim=no\nmanager_later=yes\nmanager_name=\nhub_shared=no\n")
        code, out = run_shell(body, extra=stubs + "shape_step=two\nKNOWS='[--shared] [--shape-step {one,two,each}]'\n")
        self.assertEqual(code, 0, out)
        self.assertTrue(out.strip().endswith("--wait 1800 --commit --manager-later --shape-step two"), out)
        code, out = run_shell(body, extra=stubs + "shape_step=two\nKNOWS='[--shared]'\n")
        self.assertEqual(code, 0, out)
        self.assertIn("is from before the kept step of the fleet's servers, so this hub keeps none", out)
        self.assertNotIn("--shape-step", [line for line in out.splitlines() if line.startswith("RAN: ")][-1])

    def test_the_server_service_step_clones_its_own_checkout_and_runs_only_on_the_word(self):
        """The step itself: with the word it clones the service's own checkout as the hub's user, from the hub's own
        repository on this machine and never over git:// (which gives only the code from the hub's last step of the
        keyed configuration ref), beside its folder and moved there only as a tree of the fleet, and runs
        hubsetup.py's hub-server from that clone, with the hub's team.json and the fleet's repository address.
        Without the word it runs nothing and prints no step."""
        body = (shell_function(SCRIPT, "hub_word") + shell_function(SCRIPT, "fleet_tree")
                + shell_function(SCRIPT, "fleet_clone") + shell_function(SCRIPT, "hub_server") + "hub_server\n")
        tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-server-step-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        team = tmp / "team.json"
        # as_user: the read of the hub's own word runs for real, on this test's team.json; each other command is named
        # FAIL_TREE: the clone gives no tree of the fleet (git:// of route 2, or a damaged repository)
        stubs = ("as_user() { case \"$1 $2\" in 'python3 -c') \"$@\" ;; *) printf 'RAN: %s\\n' \"$*\"\n"
                 "    case \"$*\" in *cat-file*) [ -z \"${FAIL_TREE:-}\" ] || return 1 ;; esac ;; esac; }\n"
                 f"home=/home/fleet\naddress=100.80.1.2\nrepo_name=fleet-pilot\nbare=/home/fleet/fleet-pilot.git\n"
                 f"kit={tmp}\n")
        team.write_text(json.dumps(hubsetup.template(HUB_IP, owner="100.90.3.4", shared=True)))
        code, out = run_shell(body, extra=stubs + "hub_shared=yes\n")
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith(("RAN: git clone", "RAN: mv", "RAN: rm",
                                                                                 "RAN: python3", "RAN: git -C"))],
                         ["RAN: rm -rf -- /home/fleet/fleet-server.hub-clone",      # a clone that a stopped run left
                          "RAN: rmdir -- /home/fleet/fleet-server",                 # an empty folder of that name
                          "RAN: git clone -q -o origin -b config -- /home/fleet/fleet-pilot.git "
                          "/home/fleet/fleet-server.hub-clone",
                          "RAN: git -C /home/fleet/fleet-server.hub-clone cat-file -e HEAD:lifecycle.py",
                          "RAN: git -C /home/fleet/fleet-server.hub-clone cat-file -e HEAD:team.json",
                          "RAN: mv -- /home/fleet/fleet-server.hub-clone /home/fleet/fleet-server",
                          "RAN: git -C /home/fleet/fleet-server remote set-url origin git://100.80.1.2/fleet-pilot.git",
                          f"RAN: python3 /home/fleet/fleet-server/hubsetup.py hub-server --team {team} --repo "
                          "git://100.80.1.2/fleet-pilot.git"])
        self.assertIn("Founderizer step 1: the server service of this server", out)
        # a clone that is no tree of the fleet is never moved into place, and the step stops with its words
        code, out = run_shell(body, extra=stubs + "hub_shared=yes\nFAIL_TREE=yes\n")
        self.assertEqual(code, 1, out)
        self.assertIn("could not be cloned from /home/fleet/fleet-pilot.git as a tree of the fleet", out)
        self.assertFalse([line for line in out.splitlines() if line.startswith(("RAN: mv", "RAN: python3"))], out)
        # A second run of the line, which does not give the word again (unfinished-setup.md U1): the hub's own
        # team.json has it, so the step runs as in the first run, and the last words name this server too. It was left
        # out, and a server service that the first run did not finish was never made.
        code, out = run_shell(body + 'echo "hub_shared=$hub_shared"\n', extra=stubs + "hub_shared=no\n")
        self.assertEqual(code, 0, out)
        self.assertIn("Founderizer step 1: the server service of this server", out)
        self.assertIn(f"RAN: python3 /home/fleet/fleet-server/hubsetup.py hub-server --team {team} --repo "
                      "git://100.80.1.2/fleet-pilot.git", out)
        self.assertTrue(out.strip().endswith("hub_shared=yes"), out)
        # A hub that is there and was installed without the word keeps its rule: the step says so, prints no step
        # and makes no clone and no service, and the install goes on. The last words then name each agent's own
        # server, as for every hub without the word. A run without the word says nothing of it.
        team.write_text(json.dumps(hubsetup.template(HUB_IP, owner="100.90.3.4")))
        code, out = run_shell(body, extra=stubs + "hub_shared=no\n")
        self.assertEqual((code, out), (0, ""))
        code, out = run_shell(body + 'echo "hub_shared=$hub_shared"\n', extra=stubs + "hub_shared=yes\n")
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith("RAN: ")], [])
        self.assertIn("this hub was installed without the word FLEET_HUB_SERVER=shared, so no new agent goes onto its "
                      "own server, and it gets no server service", out)
        self.assertNotIn("Founderizer step", out)
        self.assertTrue(out.strip().endswith("hub_shared=no"), out)
        self.assertIn('[ "$hub_shared" = no ] || agent_place="on this server or on a server of its own."',
                      shell_function(SCRIPT, "done_text"))
        main = shell_function(SCRIPT, "main")
        self.assertLess(main.index("    fleet_identity\n"), main.index("    hub_server\n"))
        self.assertLess(main.index("    hub_server\n"), main.index("    verify_step\n"))

    def test_the_vault_step_gives_the_hubs_server_its_broker_and_runs_only_on_the_word(self):
        """A joined server gets its vault broker from its join (join.sh). The hub's own server joins nothing, so
        until 15 November 2026 an agent that the owner added there had no vault: the hub gives an agent its vault
        only when its server's broker reports (hub.py vault_grant, no_vault_store). With the word, the step runs
        hubsetup.py's vault as root from the copy that the installer runs, never from the hub user's checkout (a
        program or a vault.py there is that user's to change), with the hub's own address and port, before the
        services and the first agent start, then the key swap and the outgoing gate: either one that stops says why,
        and the install goes on. A second run without the word runs it too where the hub's team.json has the word.
        Without the word, and on a hub that was installed without it, it runs nothing."""
        body = shell_function(SCRIPT, "hub_word") + shell_function(SCRIPT, "vault_broker") + "vault_broker\n"
        tmp = Path(tempfile.mkdtemp(prefix="fleet-hub-vault-step-"))
        self.addCleanup(shutil.rmtree, str(tmp), True)
        team = tmp / "team.json"
        stubs = ("as_user() { case \"$1 $2\" in 'python3 -c') \"$@\" ;; *) printf 'RAN: %s\\n' \"$*\" ;; esac; }\n"
                 "python3() { printf 'ROOT: python3 %s\\n' \"$*\"; }\n"
                 f"address=100.80.1.2\nport=8765\nkit={tmp}\ntree=/root/fleet-kit\n")
        team.write_text(json.dumps(hubsetup.template(HUB_IP, owner="100.90.3.4", shared=True)))
        # the read of the hub's own word needs the real python3, so the stub of root's python3 comes after it
        real = stubs.replace("'python3 -c') \"$@\"", f"'python3 -c') shift; {sys.executable} \"$@\"")
        code, out = run_shell(body, extra=real + "hub_shared=yes\n")
        self.assertEqual(code, 0, out)
        # root runs the installer's own copy, never the hub user's checkout ({tmp} here), whose vault.py root would
        # install and whose programs root would run
        steps = ["ROOT: python3 /root/fleet-kit/hubsetup.py vault --hub http://100.80.1.2:8765 --kit /root/fleet-kit",
                 "ROOT: python3 /root/fleet-kit/hubsetup.py vault-source --source local",  # the vault program's source
                 "ROOT: python3 /root/fleet-kit/hubsetup.py key-swap",     # Part B of the key swap: on at the install
                 "ROOT: python3 /root/fleet-kit/hubsetup.py egress"]       # the outgoing gate: on, records only
        self.assertEqual([line for line in out.splitlines() if line.startswith(("RAN: ", "ROOT: "))], steps)
        self.assertIn("Founderizer step 1: this server's vault, kept by its own user", out)
        # a key swap or a gate that stops does not stop the install: the line says why, and the other step still runs
        for step, words in (("--source local", "this server's vault program keeps the source that it has"),
                            ("key-swap", "this server gives each API key to a session as a value"),
                            ("egress", "the agents of this server connect with no record of their hosts")):
            stopped = real.replace("python3() { printf 'ROOT: python3 %s\\n' \"$*\"; }",
                                   "python3() { case \"$*\" in *' " + step + "') return 1 ;; *) "
                                   "printf 'ROOT: python3 %s\\n' \"$*\" ;; esac; }")
            self.assertNotEqual(stopped, real)
            code, out = run_shell(body, extra=stopped + "hub_shared=yes\n")
            self.assertEqual(code, 0, out)
            self.assertIn(f"the install goes on, and {words}", out)
            self.assertEqual([line for line in out.splitlines() if line.startswith("ROOT: ")],
                             [line for line in steps if not line.endswith(" " + step)])
        # a second run of the line without the word: the hub's own team.json has it (unfinished-setup.md U1)
        code, out = run_shell(body, extra=real + "hub_shared=no\n")
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith(("RAN: ", "ROOT: "))], steps)
        team.write_text(json.dumps(hubsetup.template(HUB_IP, owner="100.90.3.4")))
        code, out = run_shell(body, extra=real + "hub_shared=no\n")
        self.assertEqual((code, out), (0, ""))
        code, out = run_shell(body + 'echo "hub_shared=$hub_shared"\n', extra=real + "hub_shared=yes\n")
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith(("RAN: ", "ROOT: "))], [])
        self.assertNotIn("Founderizer step", out)
        self.assertIn("this hub was installed without the word FLEET_HUB_SERVER=shared", out)
        self.assertTrue(out.strip().endswith("hub_shared=no"), out)
        # a vault that could not be set up stops the install with its reason: an agent here would have no vault
        failing = real.replace("printf 'ROOT: python3 %s\\n' \"$*\"", "return 1")
        team.write_text(json.dumps(hubsetup.template(HUB_IP, owner="100.90.3.4", shared=True)))
        code, out = run_shell(body, extra=failing + "hub_shared=yes\n")
        self.assertEqual(code, 1, out)
        self.assertIn("The vault of this server could not be set up", out)
        main = shell_function(SCRIPT, "main")
        self.assertLess(main.index("    agent_users\n"), main.index("    vault_broker\n"))
        self.assertLess(main.index("    vault_broker\n"), main.index("    services\n"))
        self.assertLess(main.index("    vault_broker\n"), main.index("    agents\n"))

    def test_the_claim_gets_the_name_and_an_install_with_none_gets_no_option(self):
        """The step that writes the first team.json gives hubsetup.py's claim the option, and only when the script
        was given a name: an install with none runs the command line that it ran before."""
        body = shell_function(SCRIPT, "sshd_folder") + shell_function(SCRIPT, "first_team") + "first_team\n"
        stubs = ("sshd() { echo 'port 22'; }\n"
                 # the hub's own copy of hubsetup.py: its help names the options that it knows ($KNOWS)
                 "as_user() { case \"$*\" in *' claim --help') printf 'usage: claim %s\\n' \"$KNOWS\" ;; "
                 "*) printf 'RAN: %s\\n' \"$*\" ;; esac; }\n"
                 "SSHD_RUN=/nonexistent/run/sshd\naddress=100.80.1.2\nport=8765\nruntime=claude\nclaim_wait=1800\n"
                 "timezone=\nreclaim=no\nmanager_later=no\nKNOWS='[--manager-later] [--manager-name NAME]'\n")
        code, out = run_shell(body, extra=stubs + "manager_name=juno\n")
        self.assertEqual(code, 0, out)
        ran = [line for line in out.splitlines() if line.startswith("RAN: ")]
        self.assertEqual(len(ran), 1, out)
        self.assertTrue(ran[0].endswith("--wait 1800 --commit --manager-name juno"), ran[0])
        # A checkout that an earlier release left here has a copy from before the option. The step stops with the
        # reason before any claim, and it never goes on without the name: a manager gets its name once.
        code, out = run_shell(body, extra=stubs + "manager_name=juno\nKNOWS='[--manager-later]'\n")
        self.assertEqual(code, 1, out)
        self.assertIn("is from before the option --manager-name, so this run cannot give the manager that name", out)
        self.assertIn("A hub that has its owner keeps the name of its manager: run the line again without "
                      "--manager-name.", " ".join(out.split()))
        self.assertIn('names the manager "manager" for good: use a new server if you want another name',
                      " ".join(out.split()))
        self.assertEqual([line for line in out.splitlines() if line.startswith("RAN: ")], [])
        # a copy that does not answer at all is said as that, with its own words, and not as an old copy
        broken = stubs.replace("printf 'usage: claim %s\\n' \"$KNOWS\" ;;",
                               "echo 'ModuleNotFoundError: hub'; return 1 ;;")
        self.assertNotEqual(broken, stubs)
        code, out = run_shell(body, extra=broken + "manager_name=juno\n")
        self.assertEqual(code, 1, out)
        self.assertIn("did not answer, so the owner claim cannot start. It said: ModuleNotFoundError: hub",
                      " ".join(out.split()))
        self.assertNotIn("is from before", out)
        code, out = run_shell(body, extra=stubs + "manager_name=\nKNOWS='[--manager-later]'\n")    # no name: as before
        self.assertEqual((code, len([line for line in out.splitlines() if line.startswith("RAN: ")])), (0, 1), out)
        # the word for one server goes to the claim the same way, when the hub's own copy knows it
        code, out = run_shell(body, extra=stubs + "manager_name=juno\nhub_shared=yes\n"
                                                  "KNOWS='[--manager-later] [--manager-name NAME] [--shared]'\n")
        self.assertEqual(code, 0, out)
        self.assertTrue(out.strip().endswith("--wait 1800 --commit --manager-name juno --shared"), out)
        # A copy from before the word: a hub that is there keeps its rule, so the claim runs without the word, the
        # step says so, and the step of the server service then finds nothing to do.
        code, out = run_shell(body + 'echo "hub_shared=$hub_shared"\n',
                              extra=stubs + "manager_name=\nhub_shared=yes\nKNOWS='[--manager-later]'\n")
        self.assertEqual(code, 0, out)
        ran = [line for line in out.splitlines() if line.startswith("RAN: ")]
        self.assertEqual((len(ran), "--shared" in ran[0]), (1, False), out)
        self.assertIn("is from before one server for all, so this hub keeps its rule", out)
        self.assertTrue(out.strip().endswith("hub_shared=no"), out)
        code, out = run_shell(body, extra=stubs + "manager_name=\n")
        self.assertEqual(code, 0, out)
        ran = [line for line in out.splitlines() if line.startswith("RAN: ")]
        self.assertTrue(ran[0].endswith("--wait 1800 --commit"), ran[0])
        self.assertNotIn("manager-name", ran[0])

    def test_the_plan_leaves_verify_to_the_app_only_on_the_apps_word(self):
        out = self.run_check()
        self.assertIn("fleet.py verify, and print the line of every check it answers", out)
        self.assertNotIn("leave verify to the app", out)
        self.assertIn("--no-selftest (GET /health;", out)
        out = self.run_check(more_env={"FLEET_VERIFY": "caller"})
        self.assertIn("leave verify to the app that started this install", out)
        self.assertNotIn("and print the line of every check it answers", out)

    def test_the_script_is_valid_shell(self):
        subprocess.run(["sh", "-n", str(SCRIPT)], check=True, capture_output=True)

    def test_every_apt_get_of_both_installers_waits_out_the_first_updates_of_a_new_server(self):
        """A new Ubuntu server runs its first updates for about 9 minutes after its first boot, and they hold the
        package lock (the proof run of 5 November 2026, where a wait of 5 minutes stopped a join): each apt-get of
        both installers waits for it as long as hubsetup.py's own, with the words the shell gives apt-get."""
        bin_ = self.tmp / "bin"
        bin_.mkdir()
        (bin_ / "apt-get").write_text('#!/bin/sh\nprintf "[%s]" "$@" >> "$CALLS"\necho >> "$CALLS"\n')
        (bin_ / "apt-get").chmod(0o755)
        for script in (SCRIPT, KIT / "join.sh"):
            text = script.read_text()
            [wait] = re.findall(r"(?m)^APT_LOCK_WAIT=.*$", text)
            # An apt-get line may go on with its step's own stop sentence on the next line (`\`, then `|| stop "..."`):
            # the call alone is what this test runs.
            lines = [line.strip().removesuffix("\\").rstrip() for line in text.splitlines()
                     if line.lstrip().startswith("apt-get ")]
            self.assertTrue(lines, script.name)
            calls = self.tmp / f"{script.name}.calls"
            done = subprocess.run(["sh", "-c", "\n".join([wait, "missing=' tmux'", *lines])], capture_output=True,
                                  text=True, stdin=subprocess.DEVNULL, timeout=60,
                                  env=dict(os.environ, PATH=f"{bin_}:/usr/bin:/bin", CALLS=str(calls)))
            self.assertEqual(done.returncode, 0, done.stderr)
            said = calls.read_text().splitlines()
            self.assertEqual(len(said), len(lines), script.name)
            for line, words in zip(lines, said):
                self.assertTrue(words.startswith(f"[-o][DPkg::Lock::Timeout={hubsetup.APT_LOCK_WAIT}]["), line)
        self.assertGreaterEqual(hubsetup.APT_LOCK_WAIT, 1200)

    def test_it_names_every_step_in_the_order_it_takes_them(self):
        out = self.run_check()
        for step in STEPS:
            self.assertIn(step, out)
        at = [out.index(step) for step in STEPS]
        self.assertEqual(at, sorted(at), "the steps are not in the installer's own order")

    def test_the_plan_says_what_it_would_change_and_changes_nothing(self):
        before = sorted(p.relative_to(self.tmp).as_posix() for p in self.tmp.rglob("*"))
        out = self.run_check()
        self.assertIn("check only: nothing on this machine changes", out)
        self.assertIn("check only: nothing on this machine changed", out)
        for wanted in ("would run", "founderizer.git", "config", "vault\": \"none\"",
                       "tailscale up --reset --auth-key=file:", "--accept-dns=false --timeout=300s",
                       "systemctl --user enable --now fleet-hub fleet-git", "hubsetup.py check",
                       "sign in to nothing", "paste in Founderizer"):
            self.assertIn(wanted, out, f"the plan does not mention {wanted}")
        self.assertEqual(sorted(p.relative_to(self.tmp).as_posix() for p in self.tmp.rglob("*")), before)

    def test_the_repository_step_makes_roots_own_clone_and_never_stops_the_install_for_it(self):
        """The root steps of the owner's app run from root's own clone (hubsetup.ROOT_KIT). Until 15 November 2026
        nothing made the first one, and each of those steps stopped on a new hub. So the installer runs `kit-clone`
        from its own tree in its step of the repository: under no heading of its own, because the app shows a
        heading's place in the install, and with its stop words taken out, because the app reads the installer's stop
        mark as a stopped install and the hub works without the clone."""
        text = SCRIPT.read_text()
        self.assertEqual(re.search(r"^ROOT_KIT=(\S+)$", text, re.M).group(1), hubsetup.ROOT_KIT)
        step = shell_function(SCRIPT, "repository")
        self.assertEqual(step.count("heading "), 1)
        self.assertNotIn('"$kit/hubsetup.py" kit-clone', text)          # never from the hub user's checkout
        out = self.run_check()
        self.assertIn(f"hubsetup.py kit-clone, which keeps root's own clone of the code in {hubsetup.ROOT_KIT}", out)
        self.assertEqual(len(re.findall(r"^Founderizer step \d+: ", out, re.M)), len(STEPS))

    def test_a_second_run_of_the_line_stops_while_one_installs(self):
        """Two runs of hub.sh at once on one server took apt's lock, the same clones, team.json, the services and the
        firewall each in turn (unfinished-setup.md U4). A run holds the lock of INSTALL_LOCK, a file of root's alone in
        /run, from before its first step to its end; a second run stops at once with words that say so, and runs no
        step. A command as the hub's user or as an agent's user gets no descriptor of it, so nothing that it leaves
        running keeps the lock. A plan, and a run that is not root (preflight stops it), take none. The stand-in of
        flock is flock(2) itself, on the descriptor that the script opened."""
        self.assertEqual(re.findall(r"(?m)^INSTALL_LOCK=(.*)$", SCRIPT.read_text()),
                         ["/run/founderizer-hub-install.lock"])
        self.assertLess(shell_function(SCRIPT, "main").index("    install_lock\n"),
                        shell_function(SCRIPT, "main").index("    preflight\n"))
        lock = self.tmp / "install.lock"
        body = (shell_function(SCRIPT, "install_lock") + shell_function(SCRIPT, "as_user")
                + shell_function(SCRIPT, "as_agent") + "install_lock\necho 'the first step'\n"
                + "as_user true\nas_agent fleet-scout true\n")
        stubs = (f"INSTALL_LOCK={lock}\nhome=/home/fleet\nid() {{ echo \"${{ID:-0}}\"; }}\n"
                 f"flock() {{ {sys.executable} -c 'import fcntl, sys; fcntl.flock(int(sys.argv[-1]), "
                 "fcntl.LOCK_EX | fcntl.LOCK_NB)' \"$@\"; }\n"
                 "runuser() { if ( : >&8 ) 2>/dev/null; then echo 'AS: fd 8 open'; else echo 'AS: fd 8 closed'; fi; }\n")
        code, out = run_shell(body, extra=stubs)
        self.assertEqual(code, 0, out)
        self.assertEqual([line for line in out.splitlines() if line.startswith(("the first", "AS: "))],
                         ["the first step", "AS: fd 8 closed", "AS: fd 8 closed"])
        self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
        with open(lock, "a") as held:                   # another run holds it now; the first run's lock went with it
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code, out = run_shell(body, extra=stubs)
            self.assertEqual(code, 1, out)
            self.assertIn("another install or another second claim runs on this server now: let it end", out)
            self.assertNotIn("the first step", out)
            fcntl.flock(held, fcntl.LOCK_UN)
        code, out = run_shell(body, extra=stubs)
        self.assertEqual(code, 0, out)
        lock.unlink()
        for more in ("check=yes\n", "ID=1000\n"):          # a plan, and a run that is not root
            code, out = run_shell(body, extra=stubs + more)
            self.assertEqual((code, lock.exists()), (0, False), out)

    def test_no_root_step_of_either_installer_runs_a_file_of_the_service_users_checkout(self):
        """Root runs hubsetup.py only from a copy that root alone can change: hub.sh from the copy that it runs from
        ($tree, as its firewall step), join.sh from a clone of root's own in a folder of root's alone (root_kit). The
        hub's checkout and a joined server's service checkout are the service user's: a hubsetup.py there that root ran
        gave that user root at the next run of the line, and so did a vault.py, a release check or a release key there
        that root copied into its own folder. Bugs: a root step of hub.sh (the agents' list and users, the root
        helpers, the vault broker, its source, the key swap, the outgoing gate) that runs "$kit/hubsetup.py", and a
        root step of join.sh that gets the service's checkout as its $1. A command as that user (as_user, as_agent,
        as_worker, or join.sh's runner "$2") runs its own checkout, as before."""
        for script, tree in ((SCRIPT, "$tree"), (KIT / "join.sh", "$1")):
            function, root_steps = None, set()
            for line in script.read_text().splitlines():
                starts = re.match(r"^([a-z_]+)\(\) *\{", line)
                function = starts.group(1) if starts else function
                for found in re.finditer(r'python3 "([^"]*)/hubsetup\.py" ([a-z-]+)', line):
                    before = line[:found.start()]
                    if any(word in before for word in ("as_user", "as_agent", "as_worker", '"$2"')):
                        continue
                    self.assertEqual(found.group(1), tree, f"{script.name} {function}: {line.strip()}")
                    root_steps.add(function)
            if script == SCRIPT:
                self.assertLessEqual({"agents", "agent_helper", "agent_users", "vault_broker", "firewall", "harden",
                                      "cloud_prepare", "cloud_finish"}, root_steps)
                continue
            self.assertEqual(root_steps, {"firewall", "harden", "cloud_ssh_off", "agent_helper", "agent_users",
                                          "vault_broker", "vault_source", "key_swap", "egress"})
            linux = shell_function(script, "linux")
            for step in root_steps:
                self.assertEqual(re.findall(rf"^ +{step} (.*)$", linux, re.M), ['"$ROOT_KIT"'], step)
            self.assertLess(linux.index("    root_kit\n"), linux.index('    firewall "$ROOT_KIT"\n'))
            self.assertLess(linux.index("server.py\" join"), linux.index("    root_kit\n"))    # its team.json has us
            root_kit = shell_function(script, "root_kit")
            self.assertIn('clone "$ROOT_KIT" as_self "$REPO"', root_kit)       # cloned as root, from the hub
            self.assertNotIn("fleet-server/", root_kit.replace('ROOT_KIT="$root_folder/fleet-server"', ""))

    def repository_step(self, before="", clone="exit 0", mark=True):
        """The step `repository` of hub.sh, run for real with stand-ins for python3 and chown: (exit status, what it
        printed, each call of hubsetup.py, whether the mark of a new hub is there after it). `mark`: the step of the
        hub's user made that user in this install, and left its mark. `before` makes what else is there before the
        step; `clone` is what the stand-in of kit-clone does."""
        home = Path(tempfile.mkdtemp(dir=self.tmp))                     # each run starts with no hub there
        calls, made = home / "calls.txt", home / "new-hub-mark"
        if mark:
            made.write_text("")
        extra = (f'tree=/root/fleet-kit\nbare="{home}/fleet-pilot.git"\nkit="{home}/fleet-pilot"\n'
                 f'ROOT_KIT={hubsetup.ROOT_KIT}\nNEW_HUB_MARK="{made}"\n: > "{calls}"\n'
                 'chown() { :; }\n'
                 'python3() {\n'
                 f'    shift; echo "$*" >> "{calls}"\n'
                 '    case "$1" in\n'
                 '        repository) mkdir -p "$bare" "$kit" ;;\n'
                 f'        kit-clone) {clone} ;;\n'
                 '    esac\n'
                 '}\n' + before)
        code, out = run_shell(shell_function(SCRIPT, "repository") + "\nrepository\necho after-the-step\n", extra)
        return code, out, calls.read_text().splitlines(), made.exists()

    def test_the_installer_gives_its_word_for_the_first_clone_only_for_a_hub_that_it_makes(self):
        """`kit-clone --first` lets root's clone come from the installer's tree with no signed release. That is safe
        only while nothing has run as the hub's user, and only root may say so. So the step of the user leaves a mark
        in root's own folder when it makes that user itself, and the step of the repository gives the word only with
        that mark and with neither the hub's repository nor its checkout there. It takes the mark away in each case,
        before the installer starts anything as that user. The two folders alone say nothing: they are the hub
        user's, which can move them away before a second run of the installer."""
        text = SCRIPT.read_text()
        self.assertRegex(text, r"(?m)^NEW_HUB_MARK=/root/\.[a-z-]+$")           # a folder that only root can write
        self.assertEqual(text.count(': > "$NEW_HUB_MARK"'), 1)
        self.assertIn('        act useradd --create-home --shell /bin/bash --user-group "$HUB_USER"\n'
                      '        [ "$check" = yes ] || [ "$left" = yes ] || : > "$NEW_HUB_MARK"\n    fi\n',
                      shell_function(SCRIPT, "hub_user"))
        code, out, calls, mark = self.repository_step()
        self.assertEqual((code, calls[0].split()[0], calls[1], mark),
                         (0, "repository", "kit-clone --hub-user fleet --first", False), out)
        for there in ('mkdir -p "$kit"\n', 'mkdir -p "$bare"\n', 'mkdir -p "$bare" "$kit"\n'):
            code, out, calls, mark = self.repository_step(before=there)
            self.assertEqual((code, calls[1], mark), (0, "kit-clone --hub-user fleet", False), there)
        # A hub that is there, whose user moved both folders away: no mark, so no word
        code, out, calls, mark = self.repository_step(mark=False)
        self.assertEqual((code, calls[1], mark), (0, "kit-clone --hub-user fleet", False), out)

    def user_step(self, user_there=False, home_left=False, check="no"):
        """The step `hub_user` of hub.sh, run for real with stand-ins for the system's commands: whether it left the
        mark of a new hub. The step goes on to wait for the user's services, which this machine does not have, so its
        own end is not read."""
        base = Path(tempfile.mkdtemp(dir=self.tmp))
        mark, made, home = base / "new-hub-mark", base / "user-made", base / "home" / "fleet"
        if user_there:
            made.write_text("")
        if home_left:
            home.mkdir(parents=True)
        extra = (f'home="{home}"\nNEW_HUB_MARK="{mark}"\ncheck={check}\n'
                 'act() { if [ "$check" = yes ]; then :; else "$@"; fi; }\n'
                 f'id() {{ [ -e "{made}" ] && echo 1002; }}\n'
                 f'useradd() {{ : > "{made}"; }}\n'
                 'passwd() { :; }\nchmod() { :; }\ngpasswd() { :; }\nloginctl() { :; }\nsleep() { :; }\n')
        run_shell(shell_function(SCRIPT, "hub_user") + "\nhub_user\n", extra)
        return mark.exists()

    def test_the_mark_of_a_new_hub_is_left_only_with_a_user_that_this_install_makes_from_nothing(self):
        self.assertTrue(self.user_step())
        self.assertFalse(self.user_step(user_there=True))               # a user from before has run its own code
        self.assertFalse(self.user_step(home_left=True))                # useradd keeps a home that an old user left
        self.assertFalse(self.user_step(check="yes"))                   # the plan writes nothing

    def test_a_clone_that_cannot_be_made_stops_no_install_and_prints_no_stop_mark(self):
        said = "echo 'Founderizer: root's own clone is at the installer's revision (0123456789ab)'"
        code, out, _, _ = self.repository_step(clone=said.replace("'s", "s"))
        self.assertEqual(code, 0, out)
        self.assertIn("Founderizer:   roots own clone is at the installers revision (0123456789ab)", out)
        self.assertIn("after-the-step", out)
        stopped = ("echo 'Founderizer: a line of progress'; echo 'Founderizer install stopped: the clone could not "
                   "be made: fatal: the first line of git' >&2; echo 'and its second line' >&2; return 1")
        code, out, calls, mark = self.repository_step(clone=stopped)
        self.assertEqual((code, calls[1], mark), (0, "kit-clone --hub-user fleet --first", False), out)
        self.assertIn("Founderizer:   root's own clone of the code was not made in this run: the clone could not be "
                      "made: fatal: the first line of git and its second line", out)
        self.assertNotIn("install stopped", out)
        self.assertNotIn("a line of progress", out)
        self.assertIn("after-the-step", out)                            # the install goes on
        # A run that broke with no stop mark gives its last line
        code, out, _, _ = self.repository_step(clone="echo Traceback; echo 'KeyError: 7' >&2; return 1")
        self.assertEqual(code, 0, out)
        self.assertIn("was not made in this run: KeyError: 7", out)
        self.assertIn("after-the-step", out)

    def test_roots_own_step_reads_the_hubs_checkout_under_its_real_name(self):
        """kit-clone, which root runs on the hub's machine with no folder named (the app's central vault and TCP
        steps), reads release.json in the hub's own checkout: founderizer on a new hub, fleet-pilot on a hub made
        before. A link of the new name to the folder of before, as step 4 of the rename makes it, is not followed:
        root reads the real folder."""
        home = self.tmp / "home" / "fleet"
        home.mkdir(parents=True)
        self.assertEqual(hubsetup.hub_checkout(str(home)), str(home / "founderizer"))     # nothing there yet
        (home / "fleet-pilot").mkdir()
        self.assertEqual(hubsetup.hub_checkout(str(home)), str(home / "fleet-pilot"))
        (home / "founderizer").symlink_to(home / "fleet-pilot")
        self.assertEqual(hubsetup.hub_checkout(str(home)), str(home / "fleet-pilot"))
        (home / "founderizer").unlink()
        (home / "founderizer").mkdir()
        self.assertEqual(hubsetup.hub_checkout(str(home)), str(home / "founderizer"))

    def test_a_new_hub_gets_the_name_founderizer_and_a_hub_of_before_keeps_its_own(self):
        """The one name of the hub's repository and checkout (hub.sh repo_name): founderizer on a new hub, in each
        place of the plan, and fleet-pilot on a hub made before that name, where a second run of the installer
        changes no name. hubsetup.HUB_CHECKOUTS, which root's own step reads, holds the same two in the same order."""
        out = self.run_check()
        home = self.tmp / "home" / "fleet"
        for wanted in (f"make the bare repository {home}/founderizer.git", f"clone it to {home}/founderizer,",
                       "clone git://", "founderizer.git on the configuration ref", f"python3 {home}/founderizer/fleet.py",
                       "agent-helper --user fleet --repo git://"):
            self.assertIn(wanted, out)
        self.assertNotIn("fleet-pilot", out)
        (home / "fleet-pilot.git").mkdir(parents=True)
        out = self.run_check()
        self.assertIn(f"make the bare repository {home}/fleet-pilot.git", out)
        self.assertIn("fleet-pilot.git on the configuration ref", out)
        self.assertNotIn("founderizer.git", out)
        (home / "founderizer.git").mkdir()             # a hub with both: the new name is its name
        self.assertNotIn("fleet-pilot.git", self.run_check())
        text = SCRIPT.read_text()
        self.assertIn(f"\nrepo_name={hubsetup.HUB_CHECKOUTS[0]}\n", text)
        self.assertIn(f'[ -d "$home/{hubsetup.HUB_CHECKOUTS[1]}.git" ]; then repo_name={hubsetup.HUB_CHECKOUTS[1]}; fi',
                      text)
        self.assertEqual(len(hubsetup.HUB_CHECKOUTS), 2)

    def test_the_plan_reads_the_system_it_is_given(self):
        self.assertIn("Ubuntu 24.04", self.run_check())
        for system, version in sorted(SYSTEMS):
            (self.tmp / "etc" / "os-release").write_text(
                f'ID={system}\nVERSION_ID="{version}"\nPRETTY_NAME="{system} {version} as its file says"\n')
            out = self.run_check()
            self.assertIn(f"{system} {version} as its file says", out)
            self.assertNotIn("the install needs", out)
        (self.tmp / "etc" / "os-release").write_text('ID=fedora\nVERSION_ID="40"\n')
        out = self.run_check()
        self.assertIn(f"the install needs {SYSTEMS_SAID}", out)

    def test_it_refuses_a_folder_that_is_not_a_copy_of_fleet(self):
        empty = self.tmp / "elsewhere"
        empty.mkdir()
        shutil.copy(SCRIPT, empty / "hub.sh")
        out = self.run_check(tree=empty / "hub.sh", expect=1)
        self.assertIn("is not a copy of the Founderizer repository", out)

    def test_it_refuses_a_copy_without_the_repositorys_history(self):
        """The hub's own repository is made from this copy, so a folder of loose files is not enough."""
        bare = self.tmp / "no-history"
        bare.mkdir()
        shutil.copy(SCRIPT, bare / "hub.sh")
        for name in re.search(r'^NEEDED="([^"]+)"', SCRIPT.read_text(), re.M).group(1).split():
            (bare / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(KIT / name, bare / name)
        out = self.run_check(tree=bare / "hub.sh", expect=1)
        self.assertIn("is not a git checkout with a commit", out)

    def test_it_refuses_what_it_cannot_do(self):
        for args, why in ((["--port", "no"], "--port must be a number"),
                          (["--runtime", "grok"], "--runtime must be claude or codex"),
                          (["--claim-wait", "soon"], "--claim-wait must be seconds"),
                          (["--nonsense"], "unknown option")):
            self.assertIn(why, self.run_check(*args, expect=1))

    def test_the_options_reach_the_plan(self):
        out = self.run_check("--port", "9100", "--runtime", "codex", "--source", "git://example.invalid/fleet.git")
        self.assertIn("9100", out)
        self.assertIn("runtime codex", out)
        self.assertIn("git://example.invalid/fleet.git", out)

    def test_the_plan_of_a_second_claim_says_that_the_hub_is_away_for_its_time(self):
        """--reclaim on a hub that runs stops fleet-hub for the time of the claim, so the plan says it, and the plan
        of an install says nothing of the kind. The claim does the stop itself (hubsetup.HubPause): hub.sh stops no
        service for it, so that an older copy of hub.sh, which runs the hub's own hubsetup.py, gets it too."""
        wanted = "would stop the service fleet-hub of a hub that runs for the time of that claim"
        self.assertNotIn(wanted, self.run_check())
        out = self.run_check("--reclaim")
        self.assertIn(wanted, out)
        self.assertIn("start it again when the claim ends, also when no Mac claims in time", out)
        claim = shell_function(SCRIPT, "first_team")
        self.assertNotRegex(claim, r"systemctl[^\n]*(stop|start|restart)")
        self.assertIn('"$kit/hubsetup.py" claim', claim)


class Systems(unittest.TestCase):
    """The systems a VPS may run. The hub's installer and the join take the same ones, so a server that one of them
    takes is never refused by the other, and every line that names them names all of them."""

    @staticmethod
    def taken(script):
        """The systems of the one `case "${ID:-} ${VERSION_ID:-}"` that the script reads /etc/os-release with."""
        lines = script.read_text().splitlines()
        at = next(i for i, line in enumerate(lines) if line.strip() == 'case "${ID:-} ${VERSION_ID:-}" in')
        patterns = lines[at + 1].strip().split(")")[0]
        return {tuple(p.strip('"').split(" ")) for p in patterns.split("|")}

    def test_both_installers_take_the_same_systems(self):
        self.assertEqual(self.taken(SCRIPT), SYSTEMS)
        self.assertEqual(self.taken(KIT / "join.sh"), SYSTEMS)

    def test_every_line_that_names_the_systems_names_all_of_them(self):
        for path in (SCRIPT, KIT / "join.sh", KIT / "owner_mcp.py", KIT / "HUB-INSTALL.md", KIT / "INSTALL-PROMPT.md"):
            text = re.sub(r"\\\n\s*", "", path.read_text())       # a shell line goes on after a backslash
            text = re.sub(r"\s*\n[#\s]*", " ", text)              # a comment or a paragraph on its next line
            named = re.findall(r"Ubuntu 22\.04(?:[^.]|\.(?=\d))*?Debian 12(?: or 13)?", text)
            self.assertTrue(named, f"{path.name} names no system")
            for words in named:
                self.assertIn("26.04", words, f"{path.name}: {words}")
                self.assertTrue(words.endswith("Debian 12 or 13"), f"{path.name}: {words}")


class PackageLists(unittest.TestCase):
    """Each installer's one package list names the system packages that the fleet's own programs need: tzdata for the
    hub's time zones (ZoneData), and the packages of the system libraries that the fleet's pinned tools load
    (fleet.PROGRAM_LIBRARIES): without libatomic1, which the image of Ubuntu 24.04 does not have, the pinned Node does
    not start, and no npm program of an MCP server installs. The owner's Mac installs the packages of those libraries
    on a server that joined before (ServerLibraries in the app), from a list of its own."""

    def test_each_package_list_names_tzdata_and_the_libraries_of_the_pinned_tools(self):
        for script in (SCRIPT, KIT / "join.sh"):
            lists = re.findall(r'^PACKAGES="([^"]*)"', script.read_text(), re.M)
            self.assertEqual(len(lists), 1, script.name)
            for package in ("tzdata", *fleet.PROGRAM_LIBRARIES.values()):
                self.assertIn(package, lists[0].split(), script.name)

    @unittest.skipUnless((KIT / "app").is_dir(), "the published repository has no app/")
    def test_the_owners_mac_installs_the_packages_of_the_pinned_tools_libraries(self):
        swift = (KIT / "app/Sources/FleetCore/ServerLibraries.swift").read_text()
        lists = re.findall(r"^    public static let packages = \[([^\]]*)\]$", swift, re.M)
        self.assertEqual(len(lists), 1)
        self.assertEqual(sorted(re.findall(r'"([^"]+)"', lists[0])), sorted(set(fleet.PROGRAM_LIBRARIES.values())))


class ZoneData(unittest.TestCase):
    """The hub reads time zones, UTC too (hub.goal_settings), and the container image of Ubuntu 22.04 has no zone data:
    there each sweep of the hub's tick stopped with "No time zone found with key UTC". So each installer installs the
    package tzdata (PackageLists), and a hub on a machine with no zone data still knows UTC."""

    def test_a_hub_with_no_zone_data_knows_utc(self):
        import zoneinfo
        found = []
        for ts in (0, 86400 * 365, 1794787200.5):
            with contextlib.suppress(zoneinfo.ZoneInfoNotFoundError):
                found.append(f"{datetime.datetime.fromtimestamp(ts, zoneinfo.ZoneInfo('UTC')):%Y-%m-%d %H:%M:%S %Z}")
        zoneinfo.ZoneInfo.clear_cache()
        self.addCleanup(zoneinfo.ZoneInfo.clear_cache)
        zoneinfo.reset_tzpath(to=[])
        self.addCleanup(zoneinfo.reset_tzpath)
        # nor the package of PyPI that zoneinfo reads next, also where an earlier test imported its parts
        blocked = {name: None for name in [*sys.modules, "tzdata", "tzdata.zoneinfo"]
                   if name == "tzdata" or name.startswith("tzdata.")}
        with patch.dict(sys.modules, blocked):
            with self.assertRaises(zoneinfo.ZoneInfoNotFoundError):
                zoneinfo.ZoneInfo("UTC")
            with patch.object(hub, "TEAM", {"goals": {"sweep_minutes": 30, "review_hour": 7, "timezone": "UTC"}}):
                self.assertEqual(hub.goal_settings(), (30.0, 7, hub.UTC_ALONE))
            with patch.object(hub, "TEAM", {"goals": {"sweep_minutes": 30, "timezone": "Europe/Madrid"}}):
                self.assertEqual(hub.goal_settings(), (15.0, 9, hub.UTC_ALONE), "an unknown zone, as before")
            with patch.object(hub, "TEAM", {}):
                zone = hub.goal_settings()[2]
            self.assertEqual(zone.key, "UTC")
            said = [datetime.datetime.fromtimestamp(ts, zone).strftime("%Y-%m-%d %H:%M:%S %Z")
                    for ts in (0, 86400 * 365, 1794787200.5)]
            self.assertEqual(said, ["1970-01-01 00:00:00 UTC", "1971-01-01 00:00:00 UTC", "2026-11-16 00:00:00 UTC"])
            self.assertEqual(datetime.datetime(2026, 11, 16, tzinfo=zone).timestamp(), 1794787200)
            self.assertEqual(datetime.datetime(2026, 11, 16, 1, tzinfo=datetime.timezone.utc).astimezone(zone).hour, 1)
            with self.assertRaises(zoneinfo.ZoneInfoNotFoundError):
                hub.zone_named("Europe/Madrid")
        if found:                   # where this machine has the data, ZoneInfo("UTC") says the same
            self.assertEqual(found, said)


class NoProviderCredential(unittest.TestCase):
    """The rule that makes this product lawful to sell: the installer never signs in to a model provider, never
    writes, copies or refreshes a provider credential, and makes no vault entry."""

    TEXT = (SCRIPT.read_text(), (KIT / "hubsetup.py").read_text())

    def test_the_installer_runs_no_provider_sign_in(self):
        for text in self.TEXT:
            lines = [line for line in text.splitlines()
                     if not line.lstrip().startswith("#") and re.search(r"\b(claude|codex|grok)\b", line)]
            for line in lines:
                self.assertNotRegex(line, r"\b(claude|codex|grok)\s+(login|auth|setup-token)",
                                    f"a provider sign-in in: {line.strip()}")

    def test_the_installer_names_no_provider_credential(self):
        for text in self.TEXT:
            code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
            for word in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "XAI_API_KEY",
                         "refresh_token", "access_token", ".credentials.json", "bws ", "save_key", "create_login"):
                self.assertNotIn(word, code, f"the installer names {word}")

    def test_the_installer_says_the_sign_in_is_the_owners_own_step(self):
        """It signs in to nothing: the owner does that from the app, on the manager's own server, and only they can."""
        text = SCRIPT.read_text()
        self.assertIn("never touches that login", text)
        self.assertIn("sign in to your own account of that provider", text)
        self.assertIn("signs you in again when the login expires", text)

    def test_the_claim_asks_for_a_manager_with_no_server_only_on_the_apps_word(self):
        """FLEET_MANAGER_SERVER=later in the installer's environment is the app's word (Founderizer 0.1.112 and
        later): only then does the claim write a manager with no server."""
        body = shell_function(SCRIPT, "first_team") + "first_team\n"
        stubs = ("sshd() { echo 'port 22'; }\nsshd_folder() { :; }\nas_user() { echo \"CLAIM $*\"; }\n"
                 "address=100.80.1.2\nport=8765\nruntime=claude\nclaim_wait=1800\ntimezone=\nreclaim=no\n")
        for later, asks in (("no", False), ("yes", True)):
            code, out = run_shell(body, extra=stubs + f"manager_later={later}\n")
            self.assertEqual(code, 0, out)
            claim = next(line for line in out.splitlines() if line.startswith("CLAIM "))
            self.assertEqual("--manager-later" in claim.split(), asks, claim)

    def test_a_new_hub_says_that_no_agent_runs_on_it(self):
        """The agents step of a new hub finds none: it says where the manager goes, and installs nothing."""
        body = shell_function(SCRIPT, "agents") + "agents\n"
        stubs = ("tree=/tree\n"
                 "python3() { :; }\n"          # agent-list prints no agent
                 "mktemp() { printf '%s\\n' \"$TMPDIR/agent-list\"; : > \"$TMPDIR/agent-list\"; }\n"
                 "as_agent() { echo 'it installed an agent'; }\nid() { echo 1000; }\n")
        with tempfile.TemporaryDirectory() as tmp:
            code, out = run_shell(body, extra=f"TMPDIR={tmp}\n" + stubs)
        self.assertEqual(code, 0, out)
        self.assertIn("no agent runs on this server: each agent gets a server of its own in Founderizer", out)
        self.assertNotIn("it installed an agent", out)

    def test_the_two_copies_of_the_reserved_names_stay_the_same(self):
        """fleet.py drops a reserved variable at the session start and hub.py refuses the name when the owner sets
        it. Two patterns that differ would let the owner set a name the session then silently drops."""
        self.assertEqual(hub.ENV_RESERVED.pattern, fleet.ENV_RESERVED.pattern)

    def test_a_provider_key_cannot_be_an_api_key_of_an_agent(self):
        for name in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CODEX_HOME", "XAI_API_KEY", "XAI_TOKEN",
                     "BWS_ACCESS_TOKEN", "FLEET_TASK"):
            self.assertFalse(hub.env_name(name), f"{name} is accepted as an API key name")
        for name in ("OPENAI_API_KEY", "STRIPE_SECRET_KEY", "SHOP_TOKEN", "GITHUB_PAT"):
            self.assertTrue(hub.env_name(name), f"{name} is refused as an API key name")
        # DevOps plan 0.2: only the name of a key, so no setting gives a session a model address or a proxy
        for name in ("HTTPS_PROXY", "ALL_PROXY", "OPENAI_BASE_URL", "GIT_SSH_COMMAND", "SSL_CERT_FILE", "X"):
            self.assertFalse(hub.env_name(name), f"{name} is accepted as an API key name")

    def test_the_session_drops_a_reserved_variable_it_is_given(self):
        kept = {k: v for k, v in {"XAI_API_KEY": "x", "ANTHROPIC_API_KEY": "y", "SHOP_TOKEN": "z"}.items()
                if fleet.ENV_NAME.fullmatch(k) and not fleet.ENV_RESERVED.fullmatch(k)}
        self.assertEqual(kept, {"SHOP_TOKEN": "z"})

    def test_the_three_programs_agree_on_what_a_provider_site_is(self):
        """The hub refuses the request, the vault refuses the login it reads or makes, and the helper refuses the
        sign-in it would type. Three places, because no one of them is on every path. A Mac's vault is the fourth:
        `VaultProviderSites` in the app's repository keeps the same list, and its own test pins it there."""
        self.assertEqual(hub.PROVIDER_SITES, ("claude.ai", "claude.com", "chatgpt.com", "auth.openai.com", "x.ai"))
        # api.x.ai: SpaceXAI's paid API, whose key an account of the AI providers build holds (spec 3.3)
        self.assertEqual(hub.PROVIDER_KEY_SITES, ("platform.claude.com", "api.x.ai"))
        for module in (hub, vault, fleet):
            self.assertEqual(module.PROVIDER_SITES, hub.PROVIDER_SITES)
            self.assertEqual(module.PROVIDER_KEY_SITES, hub.PROVIDER_KEY_SITES)
            for host in ("claude.ai", "CLAUDE.AI", "claude.ai.", "app.claude.ai", "claude.com", "www.claude.com",
                         "chatgpt.com", "auth.chatgpt.com", "auth.openai.com", "AUTH.OPENAI.COM.", "x.ai", "accounts.x.ai"):
                self.assertTrue(module.provider_site(host), f"{module.__name__} allows {host}")
            for host in ("console.anthropic.com", "platform.claude.com", "PLATFORM.CLAUDE.COM.", "platform.openai.com",
                         "api.openai.com", "openai.com", "notclaude.ai", "notclaude.com", "claude.ai.example.com",
                         "auth.openai.com.example.com", "example.com", "api.x.ai", "API.X.AI.", "eu.api.x.ai", "", None):
                self.assertFalse(module.provider_site(host), f"{module.__name__} refuses {host}")

    def test_the_vault_neither_reads_nor_makes_a_login_of_a_provider(self):
        for url in ("https://claude.ai/login", "https://claude.com/cai/oauth/authorize", "https://chatgpt.com/auth",
                    "https://x.ai/sign-in"):
            with self.assertRaises(vault.Refused) as refused:
                vault.check_login({"username": "u", "password": "p", "url": url})
            self.assertIn("model provider", str(refused.exception))
        vault.check_login({"username": "u", "password": "p", "url": "https://console.anthropic.com/settings/keys"})
        vault.check_login({"username": "", "password": "p", "url": "https://platform.claude.com/settings/keys"})

    def test_the_vault_refuses_to_make_one_for_a_hub_job(self):
        job = {"request_id": "0b0e7a52-6f0e-4d5e-9d53-1d3a3c1f0a01", "task": "T-1", "attempt": 1,
               "db": "test-generation", "label": "Claude", "username": "owner@example.com",
               "url": "https://claude.ai/account"}
        with self.assertRaises(vault.Refused) as refused:
            vault.creation(job, "seo")
        self.assertIn("model provider", str(refused.exception))
        vault.creation(dict(job, url="https://shop.example.com/keys"), "seo")       # another site is still made

    def test_sign_in_refuses_a_provider_before_it_touches_the_browser(self):
        login = {"label": "Claude", "username": "u", "password": "p", "url": "https://claude.ai/login"}
        with patch.object(fleet, "vault_mode", lambda _a: "file"), patch.object(fleet, "read_login", lambda *a, **k: login), \
                patch.object(fleet, "chrome_tab", lambda *a, **k: self.fail("it opened the browser")), \
                patch.object(sys, "platform", "darwin"):
            with self.assertRaises(fleet.Refused) as refused:
                fleet.do_signin("bws://x", "seo")
        self.assertIn("model provider", str(refused.exception))


class ProviderToolsRefuse(unittest.TestCase):
    """The hub's own tools create_login and save_key: a provider's site is refused in the call itself, before the
    task, the grants or the agent's vault are looked at, so no job is ever made and no vault is ever asked. The
    refusal sits in save_job, which is the body of both tools."""

    @classmethod
    def setUpClass(cls):
        """A records file of its own, so that the one call that gets past the refusal can go on to the next step."""
        cls.kept = hub.DB
        hub.DB = sqlite3.connect(":memory:", check_same_thread=False)
        hub.DB.row_factory = sqlite3.Row
        hub.DB.executescript(hub.SCHEMA)

    @classmethod
    def tearDownClass(cls):
        hub.DB.close()
        hub.DB = cls.kept

    ARGS = {"task_id": "T-1", "request_id": "0b0e7a52-6f0e-4d5e-9d53-1d3a3c1f0a01", "label": "Claude",
            "username": "owner@example.com", "url": "https://shop.example.com/signup"}
    KEY_ARGS = dict(ARGS, selector="#api-key", url="https://shop.example.com/settings/keys")

    def refused(self, tool, **changes):
        with self.assertRaises(hub.ToolError) as error:
            tool("seo", dict(self.KEY_ARGS if tool is hub.t_save_key else self.ARGS, **changes))
        return str(error.exception)

    def test_create_login_refuses_every_provider_site(self):
        for url in ("https://claude.ai/account", "http://CLAUDE.AI/x", "https://app.claude.ai/",
                    "https://claude.com/login", "https://chatgpt.com/#/signup", "https://x.ai/api",
                    "https://accounts.x.ai/sign-in"):
            self.assertIn("model provider", self.refused(hub.t_create_login, url=url), url)

    def test_save_key_refuses_a_provider_site_and_a_provider_page(self):
        self.assertIn("model provider", self.refused(hub.t_save_key, url="https://claude.ai/settings/keys"))
        self.assertIn("model provider", self.refused(hub.t_save_key, source_url="https://claude.ai/settings/keys"))

    def test_another_site_gets_past_this_refusal(self):
        """The positive control: an ordinary site is not stopped here. It stops later, at the task, which this test
        has none of — but not with the provider refusal."""
        for tool in (hub.t_create_login, hub.t_save_key):
            self.assertNotIn("model provider", self.refused(tool))

    def test_the_refusal_names_what_the_owner_must_do_themselves(self):
        text = self.refused(hub.t_create_login, url="https://claude.ai/account")
        for site in hub.PROVIDER_SITES:
            self.assertIn(site, text)
        self.assertIn("their own session", text)


if __name__ == "__main__":
    unittest.main()
