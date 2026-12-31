"""Servers (owner feature servers): join codes, POST /join, the server service's routes, an agent on a server, and the
removal of a server. A local hub with a temporary Fleet repository and a test source address for each machine. Also
the hub's own startup on a team.json that does not validate (PRODUCT.md 4.8), in a real hub process."""
import contextlib
import errno
import functools
import gzip
import hashlib
import http.client
import inspect
import io
import json
import os
import pwd
import re
import shutil
import shlex
import signal
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import sys
import tracemalloc
import unittest
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

import fleet
import hub
import hubsetup
import vault
from test_ui_api import OwnerAPI, parent_pipe
from leftovers import ROOT

OWNER, HUB, VPS, STUDIO, NEW, OTHER = "127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.5", "127.0.0.9", "127.0.0.10"
KEY = "server-key-of-mini"
TEAM = {
    "hub": {"machine": "hub", "port": 8765},
    "addresses": {"owner": OWNER, "hub": HUB, "vps": VPS, "mac-studio": STUDIO},
    "access": {"vps": {"ssh_user": "claude", "ssh_port": 22}},
    "agents": {
        "manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": ["shell", "web"]},
        "vps": {"role": "worker", "runtime": "codex", "machine": "vps", "can": ["shell", "web"],
                "start": "codex --no-daemon --sandbox danger-full-access --ask-for-approval never {prompt}",
                "runtime_policies": {"claude": {"start": "claude --permission-mode dontAsk {settings} {prompt}",
                                                "allow": ["Bash", "mcp__fleet__*"]}}},
        "studio": {"role": "worker", "runtime": "claude", "machine": "mac-studio", "can": ["shell", "web", "browser"],
                   "start": "claude --permission-mode dontAsk {chrome} {settings} {prompt}",
                   "allow": ["mcp__fleet__*", "mcp__claude-in-chrome__*"],
                   "runtime_policies": {"codex": {"start": "app-server"}}},
        "lead": {"role": "lead", "runtime": "codex", "machine": "vps", "can": ["shell", "web"]},
    },
}
PROFILE = ("# Profile: %s\n\nWritten by the owner. Agents cannot change it.\n\n**Character.** Careful.\n\n"
           "**Responsible for.** Its work.\n\n**May do without asking.** Read files.\n\n**Must ask first.** Spending.\n")


def git(*args, cwd=None):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(cls(name) for cls in (Servers, ServerService, TeamAtStartup, InstallRetries,
                                                    JoinLineStops, CodeOverHubPort, HomeReading, FollowThroughTheHub,
                                                    ServerMadeRecords, ServerMadeRoutes)
                              for name in cls.__dict__ if name.startswith("test_"))


def tailnet_status(names, self_ip=HUB, tags=None, tagged=None):
    """`tailscale status --json` of the hub machine with these {address: name} nodes, as hub.tailnet_status gives it,
    and the hub machine's own tags when it has some; tagged gives other machines theirs, {address: tags}."""
    node = lambda ip, name: dict({"DNSName": f"{name}.tail0000.ts.net.", "HostName": name, "TailscaleIPs": [ip]},
                                 **({"Tags": tagged[ip]} if ip in (tagged or {}) else {}))
    me = dict(node(self_ip, names.get(self_ip, "hub")), **({"Tags": tags} if tags else {}))
    return {"Self": me, "Peer": {f"nodekey:{ip}": node(ip, name) for ip, name in names.items() if ip != self_ip}}


def git_v2_session(repo):
    """An idle git:// session of protocol v2 as git daemon's child holds one: `git upload-pack` of `repo`, which has
    sent its capabilities and waits for its next command, and reads the refs at each command (git daemon's setting
    daemon.uploadpack reaches new connections only). (the Popen, ls_refs): ls_refs sends one ls-refs command and gives
    the names of the refs that it lists."""
    session = subprocess.Popen(["git", "upload-pack", str(repo)], env=dict(os.environ, GIT_PROTOCOL="version=2"),
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def packets():
        while True:
            size = session.stdout.read(4)
            if len(size) < 4 or size in (b"0000", b"0001", b"0002"):
                return
            yield session.stdout.read(int(size, 16) - 4)
    list(packets())                     # its capabilities, up to the flush

    def ls_refs():
        session.stdin.write(b"0014command=ls-refs\n0001" + b"0000")
        session.stdin.flush()
        return [line.decode().strip().split(" ", 1)[1] for line in packets()]
    return session, ls_refs


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TeamAtStartup(unittest.TestCase):
    """PRODUCT.md 4.8: the hub starts on a team.json that validate_team refuses, and says which rule it breaks.
    A real hub process, because the decision is about starting: the file is read by main and by nothing else."""

    def hub(self, team):
        """A hub started on this team.json: (its address, the output it printed, the path of its records)."""
        root = Path(tempfile.mkdtemp(prefix="fleet-startup-"))
        self.addCleanup(shutil.rmtree, str(root), ignore_errors=True)
        (root / "team.json").write_text(json.dumps(team, indent=2))
        port = free_port()
        out = open(root / "out.txt", "w+")
        self.addCleanup(out.close)
        pipe, fds = parent_pipe(root)
        started = subprocess.Popen([sys.executable, "-m", "hub",
                                    "--host", "127.0.0.1", "--port", str(port), "--db", str(root / "hub.db"),
                                    "--team", str(root / "team.json"), "--tick", "60", "--parent-pipe", str(pipe)],
                                   pass_fds=fds, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                   cwd=ROOT, env=dict(os.environ, HOME=str(root)))     # its timer sweeps ~/.fleet/attachments
        self.addCleanup(started.wait)
        self.addCleanup(started.terminate)
        url = f"http://127.0.0.1:{port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        # A hub with no compiled copy of hub.py (a fresh tree, or tests that run with python3 -B) compiles it first:
        # 6.5 seconds on the Mac, and more than the ten seconds of 100 tries on a busy Linux server of two cores. A
        # start in a sandbox of the test server took more than the 60 seconds of 600 refused connections (27 November
        # 2026, on main): a new hub's first migration commits each schema step alone, and one fsync on that disk took
        # 80 ms. So refused connections (no port yet) count for 120 seconds, and only 3 other faults (a port that takes
        # the connection and gives no answer in 5 seconds), so that a hub that hangs holds the test line for seconds,
        # not for minutes. A hub that ends ends the wait at once.
        deadline = time.monotonic() + 120
        refused = others = 0
        while True:
            self.assertIsNone(started.poll(), f"the hub did not start: {(root / 'out.txt').read_text()}")
            try:
                with opener.open(url + "/health", timeout=5) as answer:
                    self.assertEqual((answer.status, json.loads(answer.read())["ok"]), (200, True))
                break
            except OSError as e:
                if isinstance(getattr(e, "reason", e), ConnectionRefusedError):     # urllib's URLError holds it
                    refused += 1
                else:
                    others += 1
                if time.monotonic() > deadline or others >= 3:
                    self.fail(f"the hub never answered /health ({refused} refused, {others} other faults): "
                              f"{(root / 'out.txt').read_text()}")
                time.sleep(0.2)
        return url, (root / "out.txt").read_text(), root / "hub.db"

    def page(self, url, path="/board"):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url + path, timeout=10) as answer:
            return answer.read().decode()

    def logged(self, db):
        rows = sqlite3.connect(str(db)).execute("SELECT agent, what FROM log ORDER BY id").fetchall()
        return [what for who, what in rows if who == "hub"]

    def test_a_hub_whose_team_json_misses_a_machine_address_starts_and_says_the_rule(self):
        broken = json.loads(json.dumps(TEAM))
        del broken["addresses"]["mac-studio"]       # the rule an installer or a hand edit breaks
        rule = "team.json does not validate: Enter the address of the computer for agent studio."
        url, printed, db = self.hub(broken)
        self.assertIn(f"WARNING: {rule}", printed)
        self.assertNotIn(f"{rule}.", printed)              # the rule's own full stop ends its sentence: no second one
        self.assertIn("runs this file as it is", printed)
        self.assertEqual(self.logged(db), [rule])
        self.assertIn(rule, self.page(url))                 # the board, for as long as it holds
        self.assertNotIn(f"{rule}.", self.page(url))
        self.assertIn("The hub is running a file it would refuse", self.page(url))
        self.assertIn("studio", self.page(url, "/board.txt"))       # and it is a working hub, not a crippled one

    def test_a_hub_whose_team_json_validates_says_nothing_about_it(self):
        url, printed, db = self.hub(TEAM)
        self.assertNotIn("does not validate", printed)
        self.assertNotIn("WARNING", printed)
        self.assertEqual(self.logged(db), [])
        self.assertNotIn("would refuse", self.page(url))

    def test_the_rule_is_the_one_line_hub_team_problem_gives(self):
        """One reading for the hub's output, its log, the board and `fleet.py verify`: hub.team_problem."""
        self.assertIsNone(hub.team_problem(TEAM))
        two = json.loads(json.dumps(TEAM))
        two["agents"]["second"] = dict(two["agents"]["vps"], role="manager")
        self.assertEqual(hub.team_problem(two), "team.json does not validate: team.json needs exactly one manager")
        self.assertEqual(hub.team_problem({}), "team.json does not validate: team.json needs agents")
        # A file broken in a way no rule of validate_team reaches is named by its exception, and never ends the hub
        odd = json.loads(json.dumps(TEAM))
        bad_name = odd["agents"]["vps"]["reports_to"] = ["manager"]
        with self.assertRaises(TypeError) as error:    # Python 3.15 adds the dictionary operation to the message
            odd["agents"][bad_name]
        self.assertEqual(hub.team_problem(odd), f"team.json does not validate: TypeError: {error.exception}")


class Servers(OwnerAPI):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fleet-servers-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        seed = self.root / "seed"
        (seed / "profiles").mkdir(parents=True)
        team = json.loads(json.dumps(TEAM))
        team["agents"]["vps"]["machine"] = "vps"
        (seed / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        for name in TEAM["agents"]:
            (seed / "profiles" / f"{name}.md").write_text(PROFILE % name)
        shutil.copy(Path(hub.CODE_DIR) / "join.sh", seed / "join.sh")
        git("init", "-q", str(seed))
        git("add", "-A", cwd=seed)
        git("commit", "-q", "-m", "seed", cwd=seed)
        git("clone", "-q", "--bare", str(seed), str(self.root / "origin.git"))
        git("clone", "-q", str(self.root / "origin.git"), str(self.root / "kit"))
        self.kit = self.root / "kit"
        hub.CFG["team_path"] = str(self.kit / "team.json")
        self.addCleanup(hub.CFG.pop, "team_path", None)
        hub._revision_cache.update(at=0.0, value=None)
        hub.HUB_LOAD.update(at=None, load=None)         # the hub's own measurement of its machine, from another test
        hub.TEAM = team
        hub.CFG.update(offline_after=90)
        for agent, system, runtime in (("vps", "Ubuntu 24.04.1 LTS", "codex"), ("studio", "macOS 15.6", "claude")):
            hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?)", (agent, json.dumps(
                {"os": {"name": system}, "runtime": {"name": runtime, "version": "1.0.0", "signed_in": True}}), time.time()))
        # The private network as the hub's `tailscale status --json` gives it: each machine's name in Tailscale is
        # its name in Fleet, and a join takes the joining address's name from here
        self.tailnet = {HUB: "hub", VPS: "vps", STUDIO: "mac-studio", OWNER: "macbook"}
        self.next_name = None
        self.hub_tags = None            # the tags of the hub's own machine in Tailscale
        self.peer_tags = {}             # and of the other machines: {address: tags}
        patcher = patch.object(hub, "tailnet_status", lambda: tailnet_status(
            dict({NEW: self.next_name} if self.next_name else {}, **self.tailnet), tags=self.hub_tags,
            tagged=self.peer_tags))
        patcher.start()
        self.addCleanup(patcher.stop)

    # ---- helpers
    def owner(self, path, **body):
        return self.request(path, dict(dict(request_id=str(uuid.uuid4()), db="test-generation"), **body), source=OWNER)

    def code(self, name="mini", kind="mac"):
        """A join code for the next machine, which is called `name` in Tailscale."""
        status, answer = self.owner("/ui/servers/join", kind=kind)
        self.assertEqual(status, 200, answer)
        self.next_name = name
        return answer

    def join(self, code, source=NEW, key=KEY, kind="mac", user="dana", ssh_port=None):
        if self.next_name and source not in self.tailnet:
            self.tailnet[source] = self.next_name
        return self.request("/join", {"code": code, "key_sha256": sha(key), "kind": kind, "user": user,
                                      "ssh_port": ssh_port}, source=source)

    def service(self, path, body=None, key=KEY, source=NEW):
        headers = {"Content-Type": "application/json", "X-Fleet-Client": "server-test"}
        if key:
            headers["Authorization"] = "Bearer " + key
        return self.request(path, body, headers=headers, source=source)

    def reading(self, name="mini", key=KEY, source=NEW, os_name="macOS 15.6", features=None, revision=None):
        return self.service(f"/server/{name}/status", {"revision": revision or hub.kit_revision(fresh=True),
                                                     "os": {"name": os_name},
                                                     "runtimes": {"codex": {"version": None, "signed_in": None},
                                                                  "claude": {"version": "2.1.287", "signed_in": True}},
                                                     "access": {"user": "dana"},
                                                     **({"features": features} if features else {})},
                              key=key, source=source)

    def joined(self, name="mini", kind="mac", source=NEW, user="dana", ssh_port=None):
        answer = self.code(name, kind)
        status, result = self.join(answer["code"], source=source, kind=kind, user=user, ssh_port=ssh_port)
        self.assertEqual(status, 200, result)
        self.assertEqual(self.reading(name, source=source,
                                      os_name="macOS 15.6" if kind == "mac" else "Ubuntu 24.04.1 LTS")[0], 200)
        return result

    def servers(self):
        status, view = self.request("/ui/servers?db=test-generation", source=OWNER)
        self.assertEqual(status, 200, view)
        return view, {s["name"]: s for s in view["servers"]}

    def origin_team(self):
        return json.loads(git("--git-dir", str(self.root / "origin.git"), "show", "main:team.json"))

    def team_sha(self):
        return self.request("/ui/team?db=test-generation", source=OWNER)[1]["sha256"]

    def fresh_fleet(self, placed=True, manager=None, shared=False):
        """The fleet a customer has on their first day: the first team.json the hub installer writes, which holds one
        manager and no worker at all (hubsetup.template, through hub.sh). Everything else in this class starts from a
        fleet that has run for a while, so this is the one state that the first `Add agent` meets. `placed=False`: the
        app that installed it gives the manager a server of its own (hub.sh's FLEET_MANAGER_SERVER=later). `manager`:
        the manager's own name (hub.sh's --manager-name), with its profile under that name, as the claim makes it.
        `shared`: the owner chose one server for all, so the hub's own server takes agents (FLEET_HUB_SERVER=shared)."""
        team = hubsetup.template(HUB, owner=OWNER, placed=placed, manager=manager, shared=shared)
        (self.kit / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        with contextlib.redirect_stdout(io.StringIO()):
            profile = hubsetup.manager_profile(str(self.kit), team, manager)
        git("add", "-A", "--", "team.json", *profile, cwd=self.kit)
        git("commit", "-q", "-m", hubsetup.FIRST_COMMIT, cwd=self.kit)
        git("push", "-q", "origin", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = team
        return team

    def add_agent(self, server="mini", agent="scout", runtime="claude", role="worker", reports_to=None, base=None,
                  **extra):
        return self.owner(f"/ui/servers/{server}/agents", base_sha256=base or self.team_sha(), agent=agent,
                          runtime=runtime, role=role, reports_to=reports_to, **extra)

    @staticmethod
    def not_given(path):
        """A patch under which git gives no answer for one file of the configuration ref: git_blob gives None for it,
        as it does for a read that failed, and kit_batch no answer at all, so that kit_file raises KitUnread. KIT_PATHS
        starts empty, as on a commit that no batch answered yet, so that no blob of an earlier read stands in."""
        blob, batch = hub.git_blob, hub.kit_batch
        return patch.multiple(hub, git_blob=lambda rev, p: None if p == path else blob(rev, p),
                              kit_batch=lambda folder, rev, paths: {} if path in paths else batch(folder, rev, paths),
                              KIT_PATHS=hub.collections.OrderedDict())

    def helper_reports(self, agent="scout", seen=0.0):
        """That agent's own helper has reached the hub. On a real machine the service step started it one step before
        the sign-in, and it is the process that runs the provider's flow in that agent's own home."""
        hub.q("INSERT OR REPLACE INTO agents(name,last_seen) VALUES(?,?)", (agent, hub.now() - seen))

    def ask_signin(self, server="mini", agent="scout", runtime="claude", **kwargs):
        """The server service's own ask: POST /server/<name>/signin, with its address and its key."""
        return self.service(f"/server/{server}/signin", {"agent": agent, "runtime": runtime}, **kwargs)

    # ---- join codes
    def test_each_server_has_its_load_beside_its_reading(self):
        """The owner, 4 November 2026: CPU, memory and disk for each server on Servers. A server's own service measures
        it (lifecycle.machine_load) and the hub's own machine, where nothing else may run, is measured by the hub."""
        self.joined("mini")
        load = {"cpu_percent": 14.1, "memory_used": 12428394496, "memory_total": 38654705664,
                "disk_used": 273775087616, "disk_total": 494384795648}
        status, _ = self.service("/server/mini/status", {"revision": hub.kit_revision(fresh=True),
                                                         "os": {"name": "macOS 15.6"}, "load": load})
        self.assertEqual(status, 200)
        reported = hub.q1("SELECT reported FROM server_status WHERE server='mini'")["reported"]
        here = {"cpu_percent": 3.0, "memory_used": 1, "memory_total": 2, "disk_used": 3, "disk_total": 4}
        with patch.object(hub.lifecycle, "machine_load", lambda platform: dict(here)):
            _, servers = self.servers()
        self.assertEqual(servers["mini"]["load"], dict(load, at=reported))
        self.assertNotIn("load", servers["mini"]["reading"])
        self.assertEqual({k: v for k, v in servers["hub"]["load"].items() if k != "at"}, here)
        self.assertLess(abs(servers["hub"]["load"]["at"] - hub.now()), 5)
        self.assertIsNone(servers["vps"]["load"], "a reading of its agent's helper carries no load")

    def test_the_hub_keeps_its_own_measurement_ten_seconds(self):
        """A Mac hub runs sysctl and vm_stat for it, under LOCK, and the app reads the servers every 15 seconds."""
        measured = []

        def machine_load(platform):
            measured.append(platform)
            return {"cpu_percent": float(len(measured))}
        t0 = hub.now()
        with patch.object(hub.lifecycle, "machine_load", machine_load):
            loads = [hub.server_load("hub", None, t) for t in (t0, t0 + 5, t0 + 11)]
        self.assertEqual(measured, [sys.platform, sys.platform])
        self.assertEqual(loads, [{"cpu_percent": 1.0, "at": t0}, {"cpu_percent": 1.0, "at": t0},
                                 {"cpu_percent": 2.0, "at": t0 + 11}])

    def test_a_load_figure_of_another_shape_is_none_and_the_reading_stands(self):
        """A figure is an optional field of a newer service: a wrong one never refuses the reading (runtime_update)."""
        self.joined("mini")
        status, _ = self.service("/server/mini/status", {
            "revision": hub.kit_revision(fresh=True), "os": {"name": "macOS 15.6"},
            "load": {"cpu_percent": "high", "memory_used": -5, "memory_total": 4.0e9, "disk_used": True}})
        self.assertEqual(status, 200)
        self.assertEqual({k: v for k, v in self.servers()[1]["mini"]["load"].items() if k != "at"},
                         {"cpu_percent": None, "memory_used": None, "memory_total": 4000000000, "disk_used": None,
                          "disk_total": None})
        self.assertEqual(self.service("/server/mini/status", {"revision": hub.kit_revision(fresh=True),
                                                              "os": {"name": "macOS 15.6"}, "load": "busy"})[0], 200)
        self.assertIsNone(self.servers()[1]["mini"]["load"])
        # So are a Linux server's browser parts and the room for them (plan 04): a part of another shape drops the
        # parts whole, and a room figure of another shape is None.
        for parts in ("ready", {"state": "ready"}, {"state": "fine"}, dict(self.PARTS, ports=[{"user": "root"}]),
                      dict(self.PARTS, files={"ports": "a" * 64}), dict(self.PARTS, worker=-1),
                      dict(self.PARTS, missing=[["xvfb"]]), dict(self.PARTS, proof={"holds": 1, "open": 0}),
                      dict(self.PARTS, proof={"holds": True, "open": 0, "unread": 0}), dict(self.PARTS, proof="holds"),
                      dict(self.PARTS, proof_kept="yes")):
            self.assertEqual(self.service("/server/mini/status", {
                "revision": hub.kit_revision(fresh=True), "os": {"name": "macOS 15.6"}, "browser": parts,
                "room": {"oom": "many", "swap_fail": 3}})[0], 200, parts)
            self.assertIsNone(self.servers()[1]["mini"]["reading"]["browser"], parts)
            stored = json.loads(hub.q1("SELECT data FROM server_status WHERE server='mini'")["data"])
            self.assertNotIn("browser", stored)
            self.assertEqual((stored["room"]["oom"], stored["room"]["swap_fail"]), (None, 3))

    # One Linux server's browser parts as its service reads them (lifecycle.browser_reading, server.browser_proof).
    PARTS = {"state": "ready", "chrome": "157.0.8103.78-1", "missing": [], "unit": "active", "added": True,
             "broker": 1001, "worker": 1000, "proof": {"holds": 1, "open": 0, "unread": 0}, "proof_kept": True,
             "files": dict.fromkeys(("unit", "dropin", "default", "origin", "fixed", "policy", "ports", "table",
                                     "source", "key"), "c" * 64),
             "ports": [{"user": "fleet-vps", "devtools": 9300, "screen": 5910}]}

    def test_a_linux_server_s_browser_parts_and_its_agents_users_reach_the_owner_s_mac(self):
        """The owner's Mac puts a server's browser parts in place from its reading (the app's ServerBrowser, plan 04
        S1b): the parts and whom each agent there runs as are on the servers page, and the room for the browsers is
        kept for the hub's count of places and is not on that page. A reading of an agent's helper has none."""
        self.joined("box", "linux")
        room = dict.fromkeys(hub.lifecycle.ROOM_KEYS, 7)
        status, answer = self.service("/server/box/status", {
            "revision": hub.kit_revision(fresh=True), "os": {"name": "Ubuntu 24.04.1 LTS"}, "access": {"user": "fleet"},
            "agents": {"vps": {"user": "fleet-vps", "uid": 1002}, "gone": {"user": "fleet-gone", "uid": 1003}},
            "browser": dict(self.PARTS, missing=["xvfb", "xvfb"], step_ports={"fleet-vps": 9500}), "room": room})
        self.assertEqual(status, 200, answer)
        reading = self.servers()[1]["box"]["reading"]
        self.assertEqual(reading["browser"], dict(self.PARTS, missing=["xvfb"], step_ports={"fleet-vps": 9500}))
        self.assertEqual(reading["agents"], {"vps": {"user": "fleet-vps", "uid": 1002}})
        self.assertNotIn("room", reading)
        self.assertEqual(json.loads(hub.q1("SELECT data FROM server_status WHERE server='box'")["data"])["room"], room)
        # B5 piece 4: the step ports reach the Mac beside the rows; an older service's reading, and one of another
        # shape, give none, and the rest of the parts stands
        for steps in (None, {"fleet-vps": "9500"}, {"fleet-vps": 9600}, {"fleet-vault": 9500}, [9500],
                      {"fleet-vps": 9500, "fleet-web": 9500}):
            parts = dict(self.PARTS, **({} if steps is None else {"step_ports": steps}))
            self.service("/server/box/status", {"revision": hub.kit_revision(fresh=True),
                                                "os": {"name": "Ubuntu 24.04.1 LTS"}, "browser": parts})
            self.assertEqual(self.servers()[1]["box"]["reading"]["browser"], dict(self.PARTS, step_ports={}), steps)
        # and the step ports whose own verdict holds (`verified_steps`), only as one of `step_ports`: the hub refuses a
        # step at once where its helper would (step_parts_refusal); a reading with none gives none, never all
        for held, kept in (({"fleet-vps": 9500, "fleet-gone": 9501}, {"fleet-vps": 9500}), ({"fleet-vps": 9501}, {}),
                           ({"fleet-vps": "9500"}, {}), ({"fleet-vps": 9500.0}, {}), ([9500], {})):
            parts = dict(self.PARTS, step_ports={"fleet-vps": 9500}, verified_steps=held)
            self.service("/server/box/status", {"revision": hub.kit_revision(fresh=True),
                                                "os": {"name": "Ubuntu 24.04.1 LTS"}, "browser": parts})
            self.assertEqual(self.servers()[1]["box"]["reading"]["browser"],
                             dict(self.PARTS, step_ports={"fleet-vps": 9500}, verified_steps=kept), held)
        # A server outside version 1 says only that.
        self.service("/server/box/status", {"revision": hub.kit_revision(fresh=True), "os": {"name": "Debian 13"},
                                            "browser": dict(self.PARTS, state="unsupported")})
        self.assertEqual(self.servers()[1]["box"]["reading"]["browser"], {"state": "unsupported"})
        self.assertIsNone(self.servers()[1]["vps"]["reading"]["browser"], "a reading of its agent's helper has none")

    def test_a_reading_that_differs_only_in_its_load_wakes_no_app(self):
        """The load changes at every reading, and the apps read it on their own clock (live_changes): only `state`
        wakes a waiting app."""
        self.joined("mini")

        def report(cpu):
            self.assertEqual(self.service("/server/mini/status", {
                "revision": hub.kit_revision(fresh=True), "os": {"name": "macOS 15.6"},
                "runtimes": {"codex": {"version": None, "signed_in": None},
                             "claude": {"version": "2.1.287", "signed_in": True}}, "access": {"user": "dana"},
                "load": {"cpu_percent": cpu}, "room": {"swap_current": int(cpu * 1000), "full_us": int(cpu)}})[0], 200)
        report(1.0)
        before = hub.CHANGE["state"]
        report(2.0)
        self.assertEqual(hub.CHANGE["state"], before)
        self.assertEqual(self.servers()[1]["mini"]["load"]["cpu_percent"], 2.0)

    def test_feature_is_offered(self):
        features = self.request(source=OWNER)[1]["ui_features"]
        self.assertIn("servers", features)
        self.assertIn("server_prepare", features)          # POST /ui/servers/<server>/prepare

    def test_join_code_is_given_once_and_kept_only_as_its_sha256(self):
        body = dict(request_id=str(uuid.uuid4()), db="test-generation", kind="mac")
        status, answer = self.request("/ui/servers/join", body, source=OWNER)
        self.assertEqual(status, 200, answer)
        code = answer["code"]
        self.assertRegex(code, r"^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$")
        self.assertEqual(answer["line"], f"curl -fsS http://{HUB}:8765/join | FLEET_JOIN={code} sh")
        self.assertAlmostEqual(answer["expires_at"], time.time() + hub.MAC_JOIN_LIFE, delta=5)
        status, again = self.request("/ui/servers/join", body, source=OWNER)
        self.assertEqual((status, again["replayed"], again["code"], again["line"]), (200, True, None, None))
        row = hub.q1("SELECT * FROM join_codes")
        self.assertEqual(row["sha256"], sha(code.replace("-", "")))
        for table in ("join_codes", "ui_controls", "log"):
            self.assertNotIn(code.replace("-", ""), json.dumps([dict(r) for r in hub.q(f"SELECT * FROM {table}")]))
            self.assertNotIn(code, json.dumps([dict(r) for r in hub.q(f"SELECT * FROM {table}")]))
        view, _ = self.servers()
        self.assertEqual({k: view["join"][k] for k in ("name", "kind", "state", "server")},
                         {"name": "", "kind": "mac", "state": "open", "server": None})
        self.assertNotIn(code, json.dumps(view))

    def test_linux_line_joins_the_private_network_first_with_the_hubs_own_tags(self):
        """A new server joins with the tags of the hub's own machine in Tailscale, by which the owner's policy gives
        the fleet's machines their rights: the product names no tag of one owner's tailnet (the owner, 3 November
        2026: "this app needs to work for ANY user")."""
        self.hub_tags = ["tag:claude-code-dev", "tag:terminal-relay-worker"]
        answer = self.code("box", "linux")
        self.assertEqual(answer["line"], "command -v tailscale >/dev/null || for try in 1 2 3; do "
                         "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=1200 -q install </dev/null "
                         ">/dev/null 2>&1; curl -fsSL https://tailscale.com/install.sh | sh && "
                         "command -v tailscale >/dev/null && break; sleep 20; done; "
                         "tailscale status >/dev/null 2>&1 || tailscale up --advertise-tags="
                         "tag:claude-code-dev,tag:terminal-relay-worker --accept-dns=false; { curl -fsS "
                         f"http://{HUB}:8765/join || {{ echo Founderizer join stopped: This machine cannot reach the "
                         f"Founderizer hub at http://{HUB}:8765. Check that Tailscale is connected, and run the line "
                         f"again. >&2; echo; echo exit 1; }}; }} | FLEET_JOIN={answer['code']} sh")

    def test_the_hubs_own_tag_of_the_connected_apps_is_in_no_join_line(self):
        """Turn on of the connected apps puts tag:founderizer-hub on the hub's machine, which gives that machine alone
        the right to publish an address (Tailscale Funnel). It is a tag of one machine (hub.ONE_MACHINE_TAG): a new
        server takes the hub's other tags and never this one. With it, the server's join would fail at Tailscale,
        because its join key does not carry the tag, or the server would get the right to publish."""
        tagged = lambda answer: answer["line"].split("--advertise-tags=")[1].split(" ")[0]
        self.hub_tags = ["tag:founderizer", "tag:founderizer-hub"]
        self.assertEqual(tagged(self.code("box", "linux")), "tag:founderizer")
        self.hub_tags = ["tag:founderizer-hub", "tag:fleet-a", "tag:fleet-b"]
        self.assertEqual(tagged(self.code("box", "linux")), "tag:fleet-a,tag:fleet-b")
        self.assertEqual(hub.join_tags(), ["tag:fleet-a", "tag:fleet-b"])
        # a hub that carries only that tag is a hub with no tag of the fleet: the product tag where the tailnet has
        # it, and else none
        hub.TAILNET_NAMES.pop("tags", None)
        self.addCleanup(hub.TAILNET_NAMES.pop, "tags", None)
        self.hub_tags = ["tag:founderizer-hub"]
        self.assertNotIn("--advertise-tags", self.code("box", "linux")["line"])
        self.peer_tags = {VPS: ["tag:founderizer"]}
        self.assertEqual(tagged(self.code("box", "linux")), "tag:founderizer")
        # only that one name: a tag that begins or ends like it is a tag of the fleet as before
        self.assertIsNone(hub.ONE_MACHINE_TAG.fullmatch("tag:founderizer"))
        self.assertIsNone(hub.ONE_MACHINE_TAG.fullmatch("tag:founderizer-hub-2"))
        self.assertIsNotNone(hub.ONE_MACHINE_TAG.fullmatch("tag:founderizer-hub"))

    def test_a_hub_with_no_tag_asks_for_the_product_tag_only_where_the_tailnet_has_it(self):
        """A hub that the app put on the network carries tag:founderizer already. A hub with no tag asks for it only
        where another machine of the tailnet carries it, which proves that the tailnet's policy defines it, and else
        for no tag: Tailscale refuses a tag that the policy does not define, and a hub that hub.sh put on the network
        with the owner's own key carries none. A tag that the app would not read from the line is left out. A read
        that fails keeps what the last read gave, and with none asks for no tag."""
        hub.TAILNET_NAMES.pop("tags", None)
        self.addCleanup(hub.TAILNET_NAMES.pop, "tags", None)
        tagged = lambda answer: answer["line"].split("--advertise-tags=")[1].split(" ")[0]
        untagged = "tailscale status >/dev/null 2>&1 || tailscale up --accept-dns=false; "
        self.hub_tags = None
        self.assertIn(untagged, self.code("box", "linux")["line"])
        self.peer_tags = {VPS: ["tag:founderizer"]}
        self.assertEqual(tagged(self.code("box", "linux")), "tag:founderizer")
        self.hub_tags = ["tag:Bad Tag", "tag:fleet-a"]
        self.assertEqual(tagged(self.code("box", "linux")), "tag:fleet-a")
        with patch.object(hub, "tailnet_status", lambda: None):
            self.assertEqual(tagged(self.code("box", "linux")), "tag:fleet-a")
            hub.TAILNET_NAMES.pop("tags")
            self.assertIn(untagged, self.code("box", "linux")["line"])
        self.assertNotIn("--advertise-tags", self.code("mini", "mac")["line"])

    def test_code_needs_a_kind_and_takes_no_name(self):
        for kind, status in (("linux", 200), ("mac", 200), ("windows", 400), (None, 400)):
            self.assertEqual(self.owner("/ui/servers/join", kind=kind)[0], status, kind)
        # An older app still sends a name: the code is made, and the name is only its label (the join takes the name
        # in Tailscale, test_machine_names); a label that could be no server's name is none
        for name, label in (("mini", "mini"), ("Mini Typed", ""), ("vps", "vps")):
            status, answer = self.owner("/ui/servers/join", name=name, kind="mac")
            self.assertEqual((status, answer["name"]), (200, label), name)
        self.assertEqual(self.request("/ui/servers/join", dict(request_id=str(uuid.uuid4()), db="test-generation",
                                                               kind="mac"), source=VPS)[0], 403)

    def test_a_new_code_cancels_the_open_one(self):
        first, second = self.code("mini"), self.code("mini-2")
        status, answer = self.join(first["code"])
        self.assertEqual(status, 410, answer)
        self.assertIn("newer join code", answer["error"])
        self.assertEqual(self.join(second["code"])[0], 200)

    # ---- POST /join
    def test_join_records_the_server_at_the_address_of_the_call(self):
        answer = self.code()
        status, result = self.join(answer["code"].lower().replace("-", " "))
        self.assertEqual(status, 200, result)
        self.assertEqual({k: result[k] for k in ("server", "hub", "repo", "replayed")},
                         {"server": "mini", "hub": f"http://{HUB}:8765", "repo": f"git://{HUB}/fleet-pilot.git",
                          "replayed": False})
        team = self.origin_team()
        self.assertEqual(team["addresses"]["mini"], NEW)
        self.assertEqual(team["servers"], {"mini": {"kind": "mac", "user": "dana"}})
        self.assertNotIn("mini", team["access"])
        self.assertEqual(hub.TEAM["addresses"]["mini"], NEW)
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='mini'")["sha256"], sha(KEY))
        view, servers = self.servers()
        self.assertEqual(view["join"]["state"], "joined")
        self.assertEqual({k: servers["mini"][k] for k in ("kind", "address", "user", "joined", "agents", "available", "why")},
                         {"kind": "mac", "address": NEW, "user": "dana", "joined": True, "agents": [], "available": False,
                          "why": ["no_reading"]})
        self.assertNotIn(answer["code"], json.dumps([dict(r) for r in hub.q("SELECT * FROM log")]))

    def test_linux_join_records_root_ssh_access(self):
        answer = self.code("box", "linux")
        self.assertEqual(self.join(answer["code"], kind="linux", user="fleet", ssh_port=2222)[0], 200)
        team = self.origin_team()
        self.assertEqual(team["servers"]["box"], {"kind": "linux", "user": "fleet"})
        self.assertEqual(team["access"]["box"], {"ssh_user": "root", "ssh_port": 2222})

    def test_a_mac_that_joined_names_its_screen_sharing_to_the_apps(self):
        """The page of a new Mac had no Screen Sharing button. Its join writes no record of how to reach it, and none is
        needed: the first report of an agent there says it. It names no SSH user, so what needs the app's SSH tunnel, an
        agent's Take over, stays closed as before."""
        self.joined()
        self.assertEqual(self.add_agent()[0], 200)

        def access():
            status, listed = self.request("/ui/machines?db=test-generation", source=OWNER)
            self.assertEqual(status, 200, listed)
            return next(m["access"] for m in listed["machines"] if m["agent"] == "scout")
        self.assertEqual(access(), {"ssh": None, "screen_sharing": None})       # no report of the agent yet
        self.assertEqual(self.request("/helper/status/scout", {"os": {"name": "macOS 15.6"}, "access": {
            "user": "dana", "ssh": True, "screen_sharing": True}}, source=NEW)[0], 200)
        self.assertEqual(access(), {"ssh": None, "screen_sharing": {"available": True}})
        for team in (hub.TEAM, self.origin_team()):         # the report wrote no record, here or in team.json
            self.assertIn("mini", team["servers"])
            self.assertNotIn("mini", team.get("access") or {})
        self.assertFalse(hub.takeover_way("scout"))

    def test_each_row_says_how_the_fleet_reaches_that_server_by_its_own_record(self):
        """Owner API 1.173: `access` on each row of GET /ui/servers, out of team.json `access`. A server that joined and
        runs no agent is in no other page with it: GET /ui/machines names only a server that an agent runs on, and GET
        /ui/vault only the hub's own. The row's `user` is the OS user of the server's service, which is not the SSH user
        of the record and can differ from it."""
        answer = self.code("box", "linux")
        self.assertEqual(self.join(answer["code"], kind="linux", user="fleet", ssh_port=2222)[0], 200)
        _, before = self.servers()
        self.assertEqual((before["box"]["agents"], before["box"]["user"]), ([], "fleet"))
        self.assertEqual(before["box"]["access"], {"ssh": {"user": "root", "port": 2222}})
        status, listed = self.request("/ui/machines?db=test-generation", source=OWNER)
        self.assertEqual(status, 200, listed)
        machines = {m["machine"]: m["access"]["ssh"] for m in listed["machines"]}
        self.assertNotIn("box", machines, "the list of machines names no server without an agent")
        # A server that an agent runs on: the record that the list of machines gives for it.
        self.assertEqual(before["vps"]["access"], {"ssh": {"user": "claude", "port": 22}})
        self.assertEqual({k: machines["vps"][k] for k in ("user", "port")}, before["vps"]["access"]["ssh"])
        # No record: an object with null on every row, the hub's own too, and never a row without the key.
        self.assertEqual({n: before[n]["access"] for n in ("hub", "mac-studio")},
                         {"hub": {"ssh": None}, "mac-studio": {"ssh": None}})
        self.assertIsNone(machines["hub"])
        self.assertEqual({n for n, s in before.items() if "access" not in s}, set())
        # A record without a port is port 22, as in the two other pages; one with Screen Sharing alone is no SSH.
        hub.TEAM["access"]["hub"] = {"ssh_user": "root"}
        hub.TEAM["access"]["mac-studio"] = {"screen_sharing": True}
        _, servers = self.servers()
        self.assertEqual(servers["hub"]["access"], {"ssh": {"user": "root", "port": 22}})
        self.assertEqual(servers["mac-studio"]["access"], {"ssh": None})
        with hub.LOCK:
            own = hub.vault_view()["hub"]
        self.assertEqual((own["machine"], own["ssh"]), ("hub", servers["hub"]["access"]["ssh"]))
        # A change of the record changes no other key of a row.
        rest = lambda rows: {n: {k: v for k, v in s.items() if k not in ("access", "load")} for n, s in rows.items()}
        self.assertEqual(rest(servers), rest(before))
        # A machine from before servers that runs no agent, did not join and is not the hub's: its record too.
        hub.TEAM["addresses"]["spare"] = OTHER
        hub.TEAM["access"]["spare"] = {"ssh_user": "admin", "ssh_port": 2200, "screen_sharing": True}
        spare = self.servers()[1]["spare"]
        self.assertEqual((spare["joined"], spare["agents"], spare["hub"]), (False, [], False))
        self.assertEqual(spare["access"], {"ssh": {"user": "admin", "port": 2200}})
        # A fleet's file with no `access` map at all, as after the owner took the last record out: null on each row.
        del hub.TEAM["access"]
        status, view = self.request("/ui/servers?db=test-generation", source=OWNER)
        self.assertEqual(status, 200, view)
        self.assertEqual({s["name"]: s["access"] for s in view["servers"]},
                         dict.fromkeys(("hub", "vps", "mac-studio", "box", "spare"), {"ssh": None}))

    def test_the_same_server_can_run_the_line_again(self):
        answer = self.code()
        first = self.join(answer["code"])[1]
        status, again = self.join(answer["code"])
        self.assertEqual((status, again["server"], again["replayed"]), (200, "mini", True))
        self.assertEqual(self.origin_team()["addresses"]["mini"], NEW)
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main"), first["revision"])
        status, other = self.join(answer["code"], key="another key")
        self.assertEqual(status, 410, other)
        self.assertIn("already used", other["error"])
        self.assertEqual(self.join(answer["code"], source=OTHER)[0], 410)

    def test_the_same_server_joins_again_with_a_new_code(self):
        """A later step of join.sh can stop after the join itself (the vault step, in the proof run of 5 November
        2026), and the app's Try again or a new line brings a new code: the same server, with the key it joined with,
        joins again. Another key at that address, and a machine that joined with no key, stay refused."""
        first = self.join(self.code()["code"])[1]
        answer = self.code()
        status, again = self.join(answer["code"])
        self.assertEqual(status, 200, again)
        self.assertEqual((again["server"], again["replayed"]), ("mini", True))
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main"), first["revision"])
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='mini'")["sha256"], sha(KEY))
        self.assertEqual({k: self.servers()[0]["join"][k] for k in ("state", "server")},
                         {"state": "joined", "server": "mini"})
        self.assertEqual(self.join(answer["code"])[1]["replayed"], True)    # that code is a used one now
        for key, source, words in (("another key", NEW, "already, as mini"), (KEY, VPS, "already, as vps")):
            status, refused = self.join(self.code()["code"], source=source, key=key)
            self.assertEqual(status, 409, refused)
            self.assertIn(words, refused["error"])
            self.assertEqual(self.servers()[0]["join"]["state"], "open")

    # ---- the restart time of the fleet patch policy (join.sh)
    def reboot_times(self, times):
        status, answer = self.owner("/ui/settings", settings={"servers.reboot_times": times})
        self.assertEqual(status, 200, answer)

    def test_a_linux_server_gets_the_first_restart_time_that_no_server_has(self):
        """The operator gives the hub the times that no host it did not make has (servers.reboot_times); the hub keeps
        one for each server in team.json, and its join answer carries it to join.sh. A Mac takes none."""
        self.reboot_times(["00:04", "00:12"])
        for name, source, want in (("box", NEW, "00:04"), ("box-2", OTHER, "00:12"), ("box-3", "127.0.0.11", None)):
            status, result = self.join(self.code(name, "linux")["code"], source=source, kind="linux", user="fleet")
            self.assertEqual((status, result["server"], result["reboot_time"]), (200, name, want), result)
        servers = self.origin_team()["servers"]
        self.assertEqual(servers["box"], {"kind": "linux", "user": "fleet", "reboot_time": "00:04"})
        self.assertEqual(servers["box-2"]["reboot_time"], "00:12")
        self.assertNotIn("reboot_time", servers["box-3"])          # every time is taken: security updates only
        said = hub.q1("SELECT what FROM log WHERE what LIKE 'server box joined from%'")["what"]
        self.assertTrue(said.endswith(", with the restart time 00:04"), said)
        status, mac = self.join(self.code("mini", "mac")["code"], source="127.0.0.12")
        self.assertEqual((status, mac["reboot_time"]), (200, None))
        self.assertNotIn("reboot_time", self.origin_team()["servers"]["mini"])

    def test_without_the_setting_a_server_gets_no_restart_time(self):
        status, result = self.join(self.code("box", "linux")["code"], kind="linux", user="fleet")
        self.assertEqual((status, result["reboot_time"]), (200, None))
        self.assertEqual(self.origin_team()["servers"]["box"], {"kind": "linux", "user": "fleet"})

    def test_a_server_that_joins_again_keeps_its_restart_time(self):
        """The app's Try again brings a new code: the server is the same, and so is its time. A time that a server
        that left had is free again, because only team.json holds the times."""
        self.reboot_times(["00:04", "00:12"])
        first = self.join(self.code("box", "linux")["code"], kind="linux", user="fleet")[1]
        status, again = self.join(self.code("box", "linux")["code"], kind="linux", user="fleet")
        self.assertEqual((status, again["replayed"], again["reboot_time"]), (200, True, "00:04"))
        self.assertEqual(self.origin_team()["servers"]["box"]["reboot_time"], "00:04")
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main"), first["revision"])
        team = self.origin_team()
        del team["servers"]["box"], team["addresses"]["box"]
        self.write_team(team)
        status, other = self.join(self.code("crate", "linux")["code"], source=OTHER, kind="linux", user="fleet")
        self.assertEqual((status, other["reboot_time"]), (200, "00:04"))

    def test_the_setting_and_team_json_take_only_hh_mm_times(self):
        for bad in ("00:04", ["0:04"], ["24:00"], ["00:04", "00:04"], [4], ["00:04 "], ["00:60"]):
            status, answer = self.owner("/ui/settings", settings={"servers.reboot_times": bad})
            self.assertEqual(status, 400, (bad, answer))
        self.assertEqual(hub.reboot_times_check(["03:00", "00:04"]), ["03:00", "00:04"])
        self.assertEqual(hub.setting("servers.reboot_times"), [])
        team = json.loads(json.dumps(hub.TEAM))
        team["servers"] = {"vps": {"kind": "linux", "user": "fleet", "reboot_time": "01:34"}}
        hub.validate_team(team)
        for bad in ("1:34", "01:34:00", None, 134):
            team["servers"]["vps"]["reboot_time"] = bad
            with self.assertRaises(ValueError):
                hub.validate_team(team)

    def test_wrong_codes_make_the_address_wait(self):
        answer = self.code()
        for _ in range(5):
            status, refused = self.join("ABCD-EFGH-JKLM")
            self.assertEqual(status, 403, refused)
        status, refused = self.join(answer["code"])
        self.assertEqual(status, 429, refused)
        self.assertIn("Wait 10 minutes", refused["error"])
        self.assertEqual(self.join(answer["code"], source=OTHER)[0], 200)
        hub.q("UPDATE join_failures SET ts=ts-601")
        self.assertEqual(self.join("ABCD-EFGH-JKLM")[0], 403)

    def test_an_expired_code_is_refused(self):
        answer = self.code()
        hub.q("UPDATE join_codes SET expires=?", (time.time() - 1,))
        status, refused = self.join(answer["code"])
        self.assertEqual(status, 410, refused)
        self.assertIn("expired", refused["error"])
        self.assertEqual(self.servers()[0]["join"]["state"], "expired")

    def test_the_owner_the_hub_and_a_known_machine_cannot_join(self):
        answer = self.code()
        for source, status, words in ((OWNER, 403, "your own computer"), (HUB, 403, "the hub"),
                                      (VPS, 409, "already, as vps")):
            code, refused = self.join(answer["code"], source=source)
            self.assertEqual(code, status, refused)
            self.assertIn(words, refused["error"])
        self.assertEqual(self.join(answer["code"])[0], 200)

    def test_a_name_that_was_taken_after_the_code_is_refused(self):
        answer = self.code("mini")
        other = self.code("box", "linux")
        self.assertEqual(self.join(other["code"], source=OTHER, kind="linux", user="fleet")[0], 200)
        hub.q("UPDATE join_codes SET canceled=NULL, name='box' WHERE sha256=?", (sha(answer["code"].replace("-", "")),))
        status, refused = self.join(answer["code"])
        self.assertEqual(status, 409, refused)
        self.assertIn("named box", refused["error"])

    def test_a_hub_behind_its_repository_keeps_the_code_for_another_run(self):
        answer = self.code()
        work = self.root / "work"
        git("clone", "-q", str(self.root / "origin.git"), str(work))
        (work / "elsewhere.py").write_text("# code that the running hub does not serve\n")
        git("add", "elsewhere.py", cwd=work)
        git("commit", "-q", "-m", "a deployment that the hub has not taken", cwd=work)
        git("push", "-q", "origin", "HEAD:main", cwd=work)
        status, refused = self.join(answer["code"])
        self.assertEqual(status, 409, refused)
        self.assertIn("Run the line again in a few minutes", refused["error"])
        self.assertIsNone(hub.q1("SELECT used FROM join_codes")["used"])
        git("pull", "-q", "--ff-only", cwd=self.kit)            # the hub's reload
        hub._revision_cache.update(at=0.0, value=None)
        self.assertEqual(self.join(answer["code"])[0], 200)

    def test_join_checks_its_body(self):
        answer = self.code()
        for change in ({"key_sha256": "abc"}, {"kind": "windows"}, {"user": "bad user"}, {"ssh_port": 22},
                       {"code": 5}):
            body = dict({"code": answer["code"], "key_sha256": sha(KEY), "kind": "mac", "user": "dana", "ssh_port": None},
                        **change)
            self.assertEqual(self.request("/join", body, source=NEW)[0], 400, change)

    # ---- the server service's routes
    def test_server_routes_need_the_address_and_the_key(self):
        """And the answer of the service's reading names the hub's own tip as git has it at the answer (config_head,
        the design "Only the hub's own commits steer a machine", P1), never the reading of up to 30 seconds before:
        the service follows exactly that commit."""
        self.joined()
        status, answer = self.reading()
        self.assertEqual((status, answer["desired_revision"]), (200, hub.kit_revision(fresh=True)))
        head = git("rev-parse", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=hub.now(), value="0" * 40, folder=hub.kit_dir())     # a reading of before
        status, answer = self.reading(revision=head)
        self.assertEqual((status, answer.get("config_head")), (200, head), answer)
        for key, source in (("wrong", NEW), (None, NEW), (KEY, OTHER), (KEY, OWNER)):
            self.assertEqual(self.reading(key=key, source=source)[0], 403, (key, source))
            self.assertEqual(self.service("/server/mini/jobs", key=key, source=source)[0], 403)
            self.assertEqual(self.ask_signin(key=key, source=source)[0], 403, (key, source))
        self.assertEqual(self.reading("vps", key=KEY, source=VPS)[0], 403)
        self.assertNotIn(KEY, json.dumps([dict(r) for r in hub.q("SELECT * FROM log")]))
        self.assertEqual(self.count("signin_jobs"), 0)

    def test_a_server_that_slept_is_told_the_commit_that_it_takes_first_in_every_field(self):
        """A service from before config_head reads desired_revision alone, and one of today the two: with the hub's tip
        in either, a server that slept through a change of the release keys refuses it and stays (machine_commit;
        test_signed_code.SleptMachine runs the service's own update on it)."""
        self.joined()
        head, first, asked = git("rev-parse", "HEAD", cwd=self.kit), "a" * 40, []

        def named(tip, kind, name, *args, **kwargs):
            asked.append((tip, kind, name))
            return first
        with patch.object(hub, "machine_commit", named):
            status, answer = self.reading()
            jobs = self.service("/server/mini/jobs")
        self.assertEqual((status, answer["desired_revision"], answer["config_head"]), (200, first, first))
        self.assertEqual((jobs[0], jobs[1]["config_head"]), (200, first))
        self.assertEqual(set(asked), {(head, "server", "mini")})

    def test_server_jobs_answers_fresh_config_head_additively(self):
        """GET /server/<name>/jobs carries the hub's fresh config_head beside jobs, and omits it cleanly when none."""
        self.joined()
        head = git("rev-parse", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=hub.now(), value="0" * 40, folder=hub.kit_dir())
        status, answer = self.service("/server/mini/jobs")
        self.assertEqual((status, answer["jobs"], answer.get("config_head")), (200, [], head), answer)
        self.add_agent()
        new_head = git("rev-parse", "HEAD", cwd=self.kit)
        self.assertNotEqual(new_head, head)
        hub._revision_cache.update(at=hub.now(), value=head, folder=hub.kit_dir())
        status, answer = self.service("/server/mini/jobs")
        self.assertEqual(status, 200, answer)
        self.assertEqual(len(answer["jobs"]), 1)
        self.assertEqual(answer.get("config_head"), new_head, answer)
        with patch.object(hub, "config_head", return_value=None):
            status, answer = self.service("/server/mini/jobs")
        self.assertEqual(status, 200, answer)
        self.assertEqual(len(answer["jobs"]), 1)
        self.assertNotIn("config_head", answer)

    def test_server_job_done_skips_sign_in_side_effects_for_model_account_and_runs_for_ordinary_install(self):
        """POST /server/<name>/jobs/<id> skips signed_in_beside and sign_in_resumes for a model-account or
        at-the-Mac install, and runs them for an ordinary install (including one created after a 'done' mac_setups)."""
        self.joined()
        ordinary_job = self.add_agent()[1]["job"]
        # Model-account agent on the same server (Claude + key account -> sign_in='none')
        team = json.loads((self.kit / "team.json").read_text())
        team["accounts"] = {"gemkey": {"provider": "google", "kind": "key", "secret": "bws://k"}}
        team["agents"]["modelbot"] = {"role": "worker", "runtime": "claude", "machine": "mini", "can": [],
                                      "account": "gemkey"}
        (self.kit / "team.json").write_text(json.dumps(team))
        hub.apply_team(team)
        t0 = hub.now()
        model_job = hub.ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,created,updated) "
                            "VALUES('mini','install','modelbot','claude','running',?,?)", (t0, t0))
        with patch.object(hub, "signed_in_beside") as beside, patch.object(hub, "sign_in_resumes") as resumes:
            status, answer = self.service(f"/server/mini/jobs/{model_job}", {"state": "done", "step": "sign_in"})
        self.assertEqual((status, answer.get("state")), (200, "done"), answer)
        beside.assert_not_called()
        resumes.assert_not_called()
        with patch.object(hub, "signed_in_beside") as beside, patch.object(hub, "sign_in_resumes") as resumes:
            status, answer = self.service(f"/server/mini/jobs/{ordinary_job}", {"state": "done", "step": "sign_in"})
        self.assertEqual((status, answer.get("state")), (200, "done"), answer)
        beside.assert_called_once_with("scout")
        resumes.assert_called_once_with("scout", "claude")
        # Install created after a 'done' mac_setups row runs sign-in side effects; one created before does not.
        hub.q("INSERT INTO mac_setups(server,agent,runtime,state,created,updated) VALUES('mini','scout','claude',"
              "'done',?,?)", (t0 - 10, t0 - 5))
        sitting_job = hub.ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,created,updated) "
                              "VALUES('mini','install','scout','claude','running',?,?)", (t0 - 6, t0 - 6))
        after_done_job = hub.ins("INSERT INTO server_jobs(server,kind,agent,runtime,state,created,updated) "
                                 "VALUES('mini','install','scout','claude','running',?,?)", (t0 + 1, t0 + 1))
        with patch.object(hub, "signed_in_beside") as beside, patch.object(hub, "sign_in_resumes") as resumes:
            status, answer = self.service(f"/server/mini/jobs/{sitting_job}", {"state": "done", "step": "sign_in"})
        self.assertEqual((status, answer.get("state")), (200, "done"), answer)
        beside.assert_not_called()
        resumes.assert_not_called()
        with patch.object(hub, "signed_in_beside") as beside, patch.object(hub, "sign_in_resumes") as resumes:
            status, answer = self.service(f"/server/mini/jobs/{after_done_job}", {"state": "done", "step": "sign_in"})
        self.assertEqual((status, answer.get("state")), (200, "done"), answer)
        beside.assert_called_once_with("scout")
        resumes.assert_called_once_with("scout", "claude")

    def test_a_server_starts_the_sign_in_of_its_own_agents_only(self):
        """POST /server/<name>/signin is the one way the install and the prepare step reach a sign-in, and it reaches
        the sign-in of this server's own agents and of nothing else."""
        self.joined()
        self.add_agent()
        self.helper_reports()
        for agent, status in (("vps", 404), ("nobody", 404), (None, 404), ("scout", 200)):
            answer = self.ask_signin(agent=agent)
            self.assertEqual(answer[0], status, (agent, answer))
        self.assertEqual(self.ask_signin()[1]["changed"], False)        # the open one, never a second
        self.assertEqual(self.count("signin_jobs"), 1)
        row = hub.q1("SELECT * FROM signin_jobs WHERE agent='scout'")
        self.assertEqual((row["runtime"], row["state"]), ("claude", "starting"))
        # the sign-in the owner finishes is the one on that agent's Machines row, and the link lives only there
        code, state = self.request("/ui/machines?db=test-generation", source=OWNER)
        self.assertEqual(code, 200, state)
        seen = next(m for m in state["machines"] if m["agent"] == "scout")["login"]
        self.assertEqual((seen["id"], seen["state"], seen["runtime"]), (row["id"], "starting", "claude"))

    def test_a_sign_in_waits_for_the_agents_helper_and_refuses_grok(self):
        self.joined()
        self.add_agent()
        answer = self.ask_signin()                          # its helper has not reached the hub yet
        self.assertEqual(answer[0], 503, answer)
        self.assertIn("has not reached the hub yet", answer[1]["error"])
        self.helper_reports(seen=hub.MACHINE_STALE + 60)    # or stopped reaching it
        self.assertEqual(self.ask_signin()[0], 503)
        self.helper_reports()
        self.assertEqual(self.ask_signin(runtime="grok")[0], 409)
        self.assertEqual(self.ask_signin(runtime="gemini")[0], 400)
        self.assertEqual(self.ask_signin(runtime=None)[0], 400)
        self.assertEqual(self.count("signin_jobs"), 0)

    def test_a_sign_in_that_ended_failed_ends_the_job_that_waits_for_it(self):
        """The sign-in step of an install or a preparation waits for the hub's sign-in that its prompt names (server.py
        claude_sign_in). A sign-in that ended failed, by its helper's report (a code that the provider refused, a
        login that stopped) or by the hub's limit, left that job at needs_owner for a quarter of an hour, while the
        app had no sign-in to show. Now the job fails at once with the sign-in's own words, and its service's next word
        is refused (server.py then ends its wait). timed_out goes with a sign-in that only waited for the owner."""
        self.joined()
        job = self.add_agent()[1]["job"]
        self.helper_reports()
        for how in ("its helper", "the hub's limit"):
            with self.subTest(how=how):
                status, started = self.ask_signin()
                self.assertEqual(status, 200, started)
                lid, path = started["login"]["id"], f"/server/mini/jobs/{job}"
                prompt = {"kind": "signin", "purpose": "claude_login", "agent": "scout", "login": lid}
                self.assertEqual(self.service(path, {"state": "needs_owner", "step": "sign_in",
                                                     "detail": "Sign Scout in.", "prompt": prompt})[0], 200)
                if how == "its helper":
                    with hub.LOCK:
                        hub.login_report("scout", lid, hub.login_input({"state": "failed",
                                                                        "detail": "The code was not accepted."}))
                    words, timed_out = "The code was not accepted.", False
                else:                           # the owner did not finish it in time
                    hub.q("UPDATE signin_jobs SET state='needs_owner' WHERE id=?", (lid,))
                    with hub.LOCK:
                        hub.expire_logins(hub.now() + hub.LOGIN_LIFE + 1)
                    words = f"The sign-in was not finished in {hub.LOGIN_LIFE // 60} minutes. Start it again."
                    timed_out = True
                shown = self.servers()[1]["mini"]["job"]
                self.assertEqual((shown["id"], shown["state"], shown["step"], shown["detail"], shown["timed_out"]),
                                 (job, "failed", "sign_in", words, timed_out))
                self.assertEqual(self.service(path, {"state": "running", "step": "sign_in"})[0], 409)
                status, again = self.add_agent()            # Try again: the install's job again
                self.assertEqual(status, 200, again)
                job = again["job"]

    def test_a_sign_in_that_failed_before_its_job_named_it_ends_that_job_at_once(self):
        """The agent's helper ends a sign-in in seconds now (runtime_login: a window that stopped, a code
        that the provider refused), and that can be before the server's service posts the prompt that names it. No
        job named it then, sign_in_job_failed ended nothing, and the job waited at needs_owner for a quarter of an
        hour. The job's route ends it with the sign-in's own words and timed_out, at the step that the post names, and
        refuses the prompt, so the service's wait ends at once (server.py post: Gone). A sign-in that ended done is
        no failure: its prompt is taken."""
        self.joined()
        job = self.add_agent()[1]["job"]
        self.helper_reports()
        hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES(?,?,?)", ("scout", json.dumps(
            {"runtimes": {"claude": {"version": "2.1.287", "signed_in": False}}, "features": ["status_now"]}),
            hub.now()))
        for detail, timed_out in (("Claude Code did not accept that sign-in code. Try again.", False),
                                  ("The sign-in was not finished in 15 minutes. Start it again.", True),
                                  (None, False)):
            with self.subTest(detail=detail, timed_out=timed_out):
                status, started = self.ask_signin()
                self.assertEqual(status, 200, started)
                lid, path = started["login"]["id"], f"/server/mini/jobs/{job}"
                self.assertEqual(self.service(path, {"state": "running", "step": "service",
                                                     "detail": "Starting Scout."})[0], 200)
                with hub.LOCK:
                    hub.login_report("scout", lid, hub.login_input({"state": "failed", "detail": detail,
                                                                    "timed_out": timed_out}))
                self.assertEqual(hub.q1("SELECT state FROM server_jobs WHERE id=?", (job,))["state"], "running",
                                 "no job named that sign-in yet")
                hub.q("DELETE FROM events WHERE kind='status_now'")
                prompt = {"kind": "signin", "purpose": "claude_login", "agent": "scout", "login": lid}
                code, said = self.service(path, {"state": "needs_owner", "step": "sign_in", "detail": "Sign Scout in.",
                                                 "prompt": prompt})
                self.assertEqual((code, said.get("error")), (409, f"sign-in L-{lid} already failed"))
                row = hub.q1("SELECT * FROM server_jobs WHERE id=?", (job,))
                self.assertEqual((row["state"], row["step"], row["detail"], row["prompt"], row["timed_out"]),
                                 ("failed", "sign_in", detail or "The sign-in did not finish. Try again.", None,
                                  1 if timed_out else None))
                shown = self.servers()[1]["mini"]["job"]
                self.assertEqual((shown["id"], shown["state"], shown["step"], shown["timed_out"]),
                                 (job, "failed", "sign_in", timed_out))
                self.assertEqual([r["agent"] for r in hub.q("SELECT agent FROM events WHERE kind='status_now'")],
                                 ["scout"])
                self.assertEqual(self.service(path, {"state": "running", "step": "sign_in"})[0], 409)
                status, again = self.add_agent()            # Try again: the install's job again
                self.assertEqual(status, 200, again)
                job = again["job"]
        status, started = self.ask_signin()
        self.assertEqual(status, 200, started)
        lid = started["login"]["id"]
        with hub.LOCK:
            hub.login_report("scout", lid, hub.login_input({"state": "done",
                                                            "detail": "Claude Code is signed in on this machine."}))
        self.assertEqual(hub.q1("SELECT state FROM signin_jobs WHERE id=?", (lid,))["state"], "done")
        prompt = {"kind": "signin", "purpose": "claude_login", "agent": "scout", "login": lid}
        self.assertEqual(self.service(f"/server/mini/jobs/{job}", {"state": "needs_owner", "step": "sign_in",
                                                                    "detail": "Sign Scout in.", "prompt": prompt})[0],
                         200)
        self.assertEqual(hub.q1("SELECT state FROM server_jobs WHERE id=?", (job,))["state"], "needs_owner")

    def test_a_new_agent_on_a_linux_server_gets_no_name_too_long_for_its_os_user(self):
        """On Linux an agent runs as its own OS user, fleet-<name>, of at most 32 characters, so its name has at most
        26 (hub.AGENT_OS_USER, as a move and a manager's rename have it), while an agent's name may have 31
        (AGENT_NAME). Add agent took a longer name there: team.json was committed, the install job failed at its
        user, and that install that had stopped kept the agent from a rename. Now the name is refused before the
        commit, with no job, and a name of 26 characters is taken."""
        self.fresh_fleet()
        self.joined("spare", "linux", source=NEW, user="fleet")
        for name in ("a" * 27, "a" * 31):
            status, refused = self.add_agent(server="spare", agent=name, runtime="codex")
            self.assertEqual((status, refused.get("error")),
                             (409, f"The name {hub.shown_name(name)} is too long for a user account of its own on "
                                   f"spare: choose a name of at most 26 characters."), name)
        self.assertEqual(list(self.origin_team()["agents"]), ["manager"])
        self.assertEqual(hub.q("SELECT id FROM server_jobs"), [])
        status, receipt = self.add_agent(server="spare", agent="a" * 26, runtime="codex")
        self.assertEqual(status, 200, receipt)
        self.assertEqual(self.origin_team()["agents"]["a" * 26]["machine"], "spare")

    def test_a_sign_in_of_the_other_runtime_is_refused_and_not_handed_back(self):
        """The owner can have started a sign-in on the Machines page. One for the runtime this job wants is that
        job's sign-in; one for the other runtime is refused, because the job waits for its own runtime."""
        self.joined()
        self.add_agent()
        self.helper_reports()
        code, answer = self.request("/ui/machines/scout/signin",
                                    dict(request_id=str(uuid.uuid4()), db="test-generation", runtime="codex"),
                                    source=OWNER)
        self.assertEqual(code, 200, answer)
        refused = self.ask_signin(runtime="claude")
        self.assertEqual(refused[0], 409, refused)
        self.assertIn("open Codex sign-in", refused[1]["error"])
        self.assertEqual(self.ask_signin(runtime="codex")[1]["login"]["id"], answer["login"]["id"])
        self.assertEqual(self.count("signin_jobs"), 1)

    def test_a_current_reading_makes_a_free_server_available(self):
        self.joined()
        _, servers = self.servers()
        mini = servers["mini"]
        self.assertEqual((mini["available"], mini["why"], mini["reading"]["source"]), (True, [], "server"))
        self.assertTrue(mini["reading"]["current"])
        self.assertIsNone(servers["mac-studio"]["reading"]["current"])     # its agent's helper sent no revision
        self.assertEqual(mini["reading"]["runtimes"]["claude"], {"version": "2.1.287", "signed_in": True})
        self.assertEqual(servers["vps"]["why"], ["has_agent", "no_service"])
        self.assertEqual(servers["hub"]["why"], ["hub_machine", "has_agent", "no_service"])
        self.assertNotIn("owner", servers)
        hub.q("UPDATE server_status SET reported=reported-601")
        self.assertEqual(self.servers()[1]["mini"]["why"], ["offline"])

    def test_an_old_machine_shows_the_reading_of_its_agent(self):
        studio = self.servers()[1]["mac-studio"]
        self.assertEqual((studio["kind"], studio["agents"], studio["reading"]["source"]), ("mac", ["studio"], "agent"))
        self.assertEqual(studio["reading"]["runtimes"], {"claude": {"version": "1.0.0", "signed_in": True}})
        self.assertEqual(self.servers()[1]["vps"]["kind"], "linux")

    # ---- an agent on a server
    def test_add_agent_registers_it_with_its_profile_and_gives_the_server_a_job(self):
        self.joined()
        before = git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main")
        # The owner types the name with its capitals (owner feature agent_spelling, 25 November 2026): team.json keeps
        # it beside the name, and the receipt gives it. Bug: the route drops it, and the apps show "scout" again.
        status, receipt = self.add_agent(spelling="ScOut")
        self.assertEqual(status, 200, receipt)
        self.assertEqual(receipt["spelling"], "ScOut")
        team = self.origin_team()
        self.assertEqual(team["agents"]["scout"], {     # a Mac's agent holds its desktop (hub.with_desktop)
            "start": "claude --permission-mode dontAsk {chrome} {settings} {prompt}",
            "allow": ["mcp__fleet__*", "mcp__claude-in-chrome__*"], "role": "worker", "machine": "mini",
            "runtime": "claude", "can": ["shell", "web", "browser", "screen"], "screen_command": hub.MAC_SCREEN_COMMAND,
            "active": False, "vault": "none", "spelling": "ScOut"})
        files = git("--git-dir", str(self.root / "origin.git"), "diff", "--name-only", before, "main").split()
        self.assertEqual(sorted(files), ["profiles/scout.md", "team.json"])
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-list", "--count", f"{before}..main"), "1")
        profile = git("--git-dir", str(self.root / "origin.git"), "show", "main:profiles/scout.md")
        self.assertTrue(profile.startswith("# Profile: ScOut\n"), profile[:40])          # its title: the spelling
        self.assertIn("**Responsible for.** Research, writing, code and files on its server.", profile)
        self.assertNotIn("browser", profile)
        self.assertEqual(hub.agents()["scout"]["machine"], "mini")
        status, jobs = self.service("/server/mini/jobs")
        self.assertEqual(jobs["jobs"], [{"id": receipt["job"], "kind": "install", "agent": "scout", "runtime": "claude",
                                         "state": "queued"}])
        mini = self.servers()[1]["mini"]
        # A Mac runs one agent (one OS user for each agent): one_per_mac, with has_agent for an app of today
        self.assertEqual((mini["agents"], mini["available"], mini["why"]),
                         (["scout"], False, ["one_per_mac", "has_agent", "busy"]))
        self.assertEqual(mini["job"]["state"], "queued")

    def test_a_new_agent_takes_no_yes_of_an_earlier_agent_of_its_name(self):
        """D143: the owner's yes for a customer action is for the agent that they gave it to. A hand edit of team.json
        that removed an earlier scout, and that a hub start took in, left that agent's yes rows (forget_removed_agents
        runs only in apply_team). Bug: Add agent keeps them, so a new scout to which the manager gives the same action,
        field for field, is active with no yes of the owner's; or they go only after the commit, so a stop between
        the two keeps them; or the yes of an agent that runs goes too."""
        self.joined()
        with hub.transaction():
            for agent in ("scout", "vps"):
                hub.action_yes_set(agent, "order_status", "a" * 64, "owner")
        real, left = hub.commit_kit_file, []

        def commit(*args, **kwargs):
            left.append(hub.q1("SELECT COUNT(*) FROM action_yes WHERE agent='scout'")[0])
            return real(*args, **kwargs)
        with patch.object(hub, "commit_kit_file", commit):
            status, receipt = self.add_agent()
        self.assertEqual(status, 200, receipt)
        self.assertEqual(left, [0])
        self.assertEqual([r["agent"] for r in hub.q("SELECT agent FROM action_yes")], ["vps"])
        self.assertIsNone(hub.action_yes_hash("scout", "order_status"))

    def test_add_agent_keeps_the_owners_profile_and_waits_while_git_gives_no_answer_for_it(self):
        """The owner's words for a name stay: Add agent writes the server's default profile only where the
        configuration ref holds none. While git gives no answer for that profile, the add waits (503 profile_unread)
        and commits nothing: git_blob gives None for a read that failed as for no file, so the default profile went
        over the owner's (a finding of the area "Hub core", 20 November 2026)."""
        self.joined()
        words = "# Profile: scout\n\nThe owner's own words for scout."
        (self.kit / "profiles").mkdir(exist_ok=True)
        (self.kit / "profiles" / "scout.md").write_text(words + "\n")
        git("add", "profiles/scout.md", cwd=self.kit)
        git("commit", "-q", "-m", "the owner wrote scout's profile", cwd=self.kit)
        git("push", "-q", "origin", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        before = git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main")
        jobs = [r["id"] for r in hub.q("SELECT id FROM server_jobs")]
        with self.not_given("profiles/scout.md"):
            status, answer = self.add_agent()
        self.assertEqual((status, answer.get("code"), answer.get("names")),
                         (503, "profile_unread", {"agent": hub.shown_name("scout")}), answer)
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main"), before)
        self.assertEqual(("scout" in hub.agents(), [r["id"] for r in hub.q("SELECT id FROM server_jobs")]),
                         (False, jobs))
        status, receipt = self.add_agent()
        self.assertEqual(status, 200, receipt)
        files = git("--git-dir", str(self.root / "origin.git"), "diff", "--name-only", before, "main").split()
        self.assertEqual(files, ["team.json"])
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "show", "main:profiles/scout.md"), words)

    def test_the_start_settings_come_from_a_server_of_the_same_kind(self):
        """A fleet that has a worker keeps copying it, with its allow list, from a server of the same kind first (the
        Linux vps's policy, not the Mac studio's): the installer's own line is for the first worker only."""
        self.joined("box", "linux", source=OTHER, user="fleet")
        self.assertEqual(self.add_agent("box", "coder", "claude")[0], 200)
        entry = self.origin_team()["agents"]["coder"]
        self.assertEqual((entry["start"], entry["allow"]), ("claude --permission-mode dontAsk {settings} {prompt}",
                                                            ["Bash", "mcp__fleet__*"]))
        self.assertEqual((entry["can"], "screen_command" in entry), (["shell", "web"], False))     # Linux: no desktop

    def test_the_first_worker_of_a_fleet_is_added_although_there_is_none_to_copy(self):
        """The customer's first day: the hub installer's team.json holds one manager and nothing else, so there is no
        worker whose start settings a new agent can take. It must still be added, or no fleet could ever get its
        first agent."""
        self.fresh_fleet()
        self.joined("box", "linux", source=OTHER, user="fleet")
        status, receipt = self.add_agent("box", "coder", "claude")
        self.assertEqual(status, 200, receipt)
        self.assertEqual(self.origin_team()["agents"]["coder"], {
            "start": hubsetup.WORKER_STARTS["claude"], "allow": hub.FULL_ACCESS["claude"]["allow"], "role": "worker",
            "machine": "box", "runtime": "claude", "can": ["shell", "web"], "active": False, "vault": "none"})

    def test_the_first_worker_has_full_access_and_never_the_manager_s_line(self):
        """Plan C15 (the owner, 26 October 2026: workers act without asking): a fleet's first worker starts in Fleet's
        full-access worker form, as the workers a switch writes do, and never in the manager's own line, which
        bypasses permissions with no Fleet deny list."""
        self.fresh_fleet()
        for server, source, agent, runtime in (("box", OTHER, "coder", "claude"),
                                               ("box2", "127.0.0.11", "runner", "codex")):
            self.joined(server, "linux", source=source, user="fleet")
            self.assertEqual(self.add_agent(server, agent, runtime)[0], 200)
            entry = self.origin_team()["agents"][agent]
            self.assertEqual(entry["start"], hubsetup.WORKER_STARTS[runtime])
            self.assertNotIn("bypassPermissions", entry["start"])
            self.assertNotIn("dangerously-skip-permissions", entry["start"])
            self.assertTrue(hub.full_access(runtime, entry), entry)
        # The one that matters: the manager's Claude line bypasses permissions, and a first worker never takes it.
        self.assertNotEqual(hubsetup.WORKER_STARTS["claude"], hubsetup.STARTS["claude"])
        self.assertIn("bypassPermissions", hubsetup.STARTS["claude"])

    def test_a_codex_agent_never_takes_the_app_server_policy(self):
        self.joined()
        self.assertEqual(self.add_agent(agent="scout", runtime="codex", role="lead")[0], 200)
        entry = self.origin_team()["agents"]["scout"]
        self.assertEqual((entry["start"], entry["role"]),
                         ("codex --no-daemon --sandbox danger-full-access --ask-for-approval never {prompt}", "lead"))
        self.assertNotIn("allow", entry)

    def test_reports_to_a_lead_is_kept_and_to_the_manager_is_the_default(self):
        self.joined()
        self.assertEqual(self.add_agent(reports_to="lead")[0], 200)
        self.assertEqual(self.origin_team()["agents"]["scout"]["reports_to"], "lead")

    def test_add_agent_refusals(self):
        self.assertEqual(self.add_agent("vps")[0], 409)                     # no server service
        self.assertEqual(self.add_agent("nowhere")[0], 404)
        answer = self.code()
        self.assertEqual(self.join(answer["code"])[0], 200)
        status, refused = self.add_agent()
        self.assertEqual(status, 409, refused)                              # no reading yet
        self.assertIn("hasn't checked in", refused["error"])
        self.reading()
        self.assertEqual(self.add_agent(agent="studio")[0], 409)            # the name exists
        self.assertEqual(self.add_agent(reports_to="vps")[0], 400)          # a worker leads nobody
        self.assertEqual(self.add_agent(agent="owner")[0], 400)
        self.assertEqual(self.add_agent(agent="hub")[0], 400)               # the hub signs its own messages
        self.assertEqual(self.add_agent(agent="scout\n")[0], 400)           # `$` let a final newline through
        self.assertEqual(self.add_agent(runtime="grok")[0], 400)
        # A spelling is the name with other capitals, and nothing else (owner feature agent_spelling). Bug: the hub
        # keeps "Nova" for scout, and the apps and the hub's words name scout as another agent.
        for spelling in ("Nova", "Scout ", "Sc0ut", "Scout\n", "S", 5, ["Scout"]):
            status, refused = self.add_agent(spelling=spelling)
            self.assertEqual(status, 400, (spelling, refused))
        self.assertIn("spelling must be the name scout with the capitals that you want, such as Scout", refused["error"])
        status, conflict = self.add_agent(base="0" * 64)
        self.assertEqual((status, conflict["sha256"]), (409, self.team_sha()))
        self.assertIsNone(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "scout"))    # no refusal above began anything
        # The name in small letters is no spelling, and no fault either: an app may send its field's text as it is.
        # Bug: team.json keeps "scout", and the hub shows the name in small letters everywhere.
        self.assertEqual(self.add_agent(spelling="scout")[0], 200)
        self.assertNotIn("spelling", self.origin_team()["agents"]["scout"])
        self.assertEqual(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "scout"), "wait")     # it writes to the owner first, once
        self.assertEqual(self.add_agent(agent="second")[0], 409)            # busy, and it has an agent

    def job_ends(self, job, server="mini"):
        status, answer = self.service(f"/server/{server}/jobs/{job}", {"state": "done", "step": "sign_in",
                                                                       "detail": "It runs.", "prompt": None})
        self.assertEqual(status, 200, answer)

    def write_team(self, team):
        """team.json as an earlier owner write left it, committed and pushed as the hub's own would be."""
        (self.kit / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        git("add", "team.json", cwd=self.kit)
        git("commit", "-q", "-m", "earlier owner writes", cwd=self.kit)
        git("push", "-q", "origin", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = team

    def test_a_server_with_an_agent_takes_another_once_its_service_gives_a_new_agent_its_key(self):
        """The owner, 3 November 2026, of "No free server." under Add agent: "this is confusing, since we allow
        multiple agents per server... right?" A Linux server, where each agent has its own user: since 10 November
        2026 a Mac runs one agent (test_os_users)."""
        self.joined("mini", "linux", user="fleet")
        self.reading(os_name="Ubuntu 24.04.1 LTS")
        self.job_ends(self.add_agent()[1]["job"])
        mini = self.servers()[1]["mini"]
        # A service that cannot give a new agent its key: its helper could not register one beside scout
        self.assertEqual((mini["agents"], mini["available"], mini["why"]), (["scout"], False, ["has_agent"]))
        status, refused = self.add_agent(agent="second")
        self.assertEqual(status, 409, refused)
        self.assertIn("older Founderizer", refused["error"])
        self.reading(os_name="Ubuntu 24.04.1 LTS", features=[hub.INSTALL_KEY])
        # scout has no agent key of its own: beside a second agent its helper would be refused (review of the change)
        mini = self.servers()[1]["mini"]
        self.assertEqual((mini["available"], mini["why"]), (False, ["agent_not_ready"]))
        status, refused = self.add_agent(agent="second")
        self.assertEqual(status, 409, refused)
        self.assertIn("Scout on mini cannot share it yet", refused["error"])
        hub.ins("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,'owner')", ("scout", sha("scout"), hub.now()))
        mini = self.servers()[1]["mini"]
        self.assertEqual((mini["agents"], mini["available"], mini["why"]), (["scout"], True, []))
        status, receipt = self.add_agent(agent="second")
        self.assertEqual(status, 200, receipt)
        self.assertEqual({n for n, a in self.origin_team()["agents"].items() if a["machine"] == "mini"},
                         {"scout", "second"})
        self.assertEqual(self.service("/server/mini/jobs")[1]["jobs"],
                         [{"id": receipt["job"], "kind": "install", "agent": "second", "runtime": "claude",
                           "state": "queued"}])
        self.assertEqual(self.servers()[1]["mini"]["why"], ["busy"])

    def test_a_server_where_another_agent_holds_fix_takes_no_agent_and_says_why(self):
        self.joined()
        self.reading(features=[hub.INSTALL_KEY])
        team = self.origin_team()
        team["agents"]["vps"]["servers"] = {"mini": "fix"}      # root there through the door (DevOps plan C4)
        self.write_team(team)
        mini = self.servers()[1]["mini"]
        self.assertEqual((mini["available"], mini["why"]), (False, ["fix_holder"]))
        status, refused = self.add_agent()
        self.assertEqual(status, 409, refused)
        self.assertIn("vps holds Fix on mini", refused["error"])

    def test_an_install_job_gives_its_new_agent_its_first_key_and_no_other(self):
        """On a server with several agents a helper cannot register its own key (Handler.helper_key), so the service
        that installs it does, from the agent's own home, for that job's agent only."""
        self.joined()
        job = self.add_agent()[1]["job"]

        def key(digest, state="running"):
            return self.service(f"/server/mini/jobs/{job}", {"state": state, "step": "service", "detail": "Starting Scout.",
                                                             "prompt": None, "key_sha256": digest})
        self.assertEqual(key("A" * 64)[0], 400)                            # lowercase hex only
        self.assertEqual(key(sha("one"), state="done")[0], 400)             # with a running step only
        self.assertIsNone(hub.agent_key("scout"))
        self.assertEqual(key(sha("one"))[0], 200)
        self.assertEqual((hub.agent_key("scout")["sha256"],
                          hub.q1("SELECT source FROM agent_keys WHERE agent='scout'")["source"]), (sha("one"), "server"))
        self.assertEqual(key(sha("one"))[0], 200)                           # the same key again: a lost answer
        status, refused = key(sha("two"))
        self.assertEqual((status, refused["error"]), (409, "scout already has another key; only the owner replaces it"))
        self.assertEqual(hub.agent_key("scout")["sha256"], sha("one"))
        with self.assertRaises(hub.Refusal):                                # a prepare job gives no key
            hub.install_key({"kind": "prepare", "agent": "scout", "server": "mini", "id": job}, sha("one"))
        with self.assertRaises(hub.Refusal) as moved:                       # nor a server the agent left (review)
            hub.install_key({"kind": "install", "agent": "scout", "server": "elsewhere", "id": job}, sha("one"))
        self.assertEqual((moved.exception.status, str(moved.exception)), (409, "scout does not run on elsewhere any more"))
        self.job_ends(job)
        self.assertEqual(key(sha("one"))[0], 409)                           # an ended job gives nothing any more
        self.assertEqual(self.service(f"/server/mini/jobs/{job + 1}", {"state": "running", "step": "service",
                                      "detail": "x", "prompt": None, "key_sha256": sha("one")})[0], 404)

    def test_a_cloud_hub_takes_a_first_key_from_the_install_and_none_from_the_agents_address(self):
        """How a cloud worker gets its first agent key (the coverage review of T-13199): its server service, which
        joined the cloud hub with a cloud code, makes the key in the agent's own home at the install job's key step and
        sends its SHA-256 with that job (hub.install_key); cloud-init only runs the join. The refusal of a first key by
        address alone (cloud_key_required) must not stop that path: it gives the key, and the helper's own try, also
        before the server's first reading names install_key, gives none."""
        self.joined()
        job = self.add_agent()[1]["job"]
        with patch.dict(hub.CFG, cloud_mode=True):
            code, data = self.request("/helper/key/scout", {"sha256": sha("one")}, source=NEW,
                                      headers={"Content-Type": "application/json", "X-Fleet-Client": "server-test"})
            self.assertEqual((code, data.get("auth")), (403, "cloud_key_required"), data)
            self.assertIsNone(hub.agent_key("scout"))
            self.assertEqual(self.service(f"/server/mini/jobs/{job}", {"state": "running", "step": "service",
                                                                      "detail": "Starting Scout.", "prompt": None,
                                                                      "key_sha256": sha("one")})[0], 200)
        self.assertEqual((hub.agent_key("scout")["sha256"],
                          hub.q1("SELECT source FROM agent_keys WHERE agent='scout'")["source"]), (sha("one"), "server"))

    def test_a_job_reports_its_steps_and_the_sign_in(self):
        self.joined()
        job = self.add_agent()[1]["job"]
        path = f"/server/mini/jobs/{job}"
        self.assertEqual(self.service(path, {"state": "running", "step": "runtime", "detail": "Installing Claude Code."})[0],
                         200)
        self.helper_reports()
        lid = self.ask_signin()[1]["login"]["id"]
        prompt = {"kind": "signin", "purpose": "claude_login", "agent": "scout", "login": lid}
        self.assertEqual(self.service(path, {"state": "needs_owner", "step": "sign_in", "detail": None,
                                            "prompt": prompt})[0], 200)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"], shown["prompt"]), ("needs_owner", "sign_in", prompt))
        for bad in ({"kind": "open_url", "purpose": "codex_login", "url": "http://auth.openai.com/codex/device",
                     "code": "ABCD-1234"},
                    {"kind": "open_url", "purpose": "codex_login", "url": "https://evil.example/codex", "code": "ABCD-1234"},
                    {"kind": "terminal", "purpose": "claude_login", "command": "claude"},
                    {"kind": "signin", "purpose": "other", "agent": "scout", "login": lid},
                    {"kind": "signin", "purpose": "claude_login", "agent": "scout", "login": 0},
                    {"kind": "signin", "purpose": "claude_login", "agent": "scout", "login": lid, "url": "x"}):
            self.assertEqual(self.service(path, {"state": "needs_owner", "step": "sign_in", "prompt": bad})[0], 400, bad)
        # a well-formed prompt that names another agent, or a sign-in that is not this agent's, is refused
        for other in ({"kind": "signin", "purpose": "claude_login", "agent": "vps", "login": lid},
                      {"kind": "signin", "purpose": "claude_login", "agent": "scout", "login": lid + 1000}):
            self.assertEqual(self.service(path, {"state": "needs_owner", "step": "sign_in", "prompt": other})[0], 409, other)
        self.assertEqual(self.service(path, {"state": "running", "step": "sign_in", "prompt": prompt})[0], 400)
        codex = {"kind": "open_url", "purpose": "codex_login", "url": "https://auth.openai.com/codex/device",
                 "code": "ABCD-12345"}
        self.assertEqual(self.service(path, {"state": "needs_owner", "step": "sign_in", "prompt": codex})[0], 200)
        self.assertEqual(self.service(path, {"state": "done", "step": "sign_in", "detail": "scout runs on mini."})[0], 200)
        self.assertIsNone(self.servers()[1]["mini"]["job"]["prompt"])
        self.assertEqual(self.service(path, {"state": "running", "step": "runtime"})[0], 409)
        self.assertEqual(self.service("/server/mini/jobs")[1]["jobs"], [])
        self.assertEqual(self.service("/server/mini/jobs/999", {"state": "running"})[0], 404)

    def test_a_sign_in_step_that_only_waited_for_the_owner_says_so(self):
        """`timed_out` (UI-API.md 1.88) goes with `failed` only, and the app reads it from the job: a sign-in step
        that waited for the owner and got nothing is no fault, and his provider page shows no line for it."""
        self.joined()
        path = f"/server/mini/jobs/{self.add_agent()[1]['job']}"
        self.assertEqual(self.service(path, {"state": "running", "step": "sign_in", "timed_out": True})[0], 400)
        self.assertEqual(self.service(path, {"state": "failed", "step": "sign_in", "timed_out": 1})[0], 400)
        self.assertIs(self.servers()[1]["mini"]["job"]["timed_out"], False)
        self.assertEqual(self.service(path, {"state": "failed", "step": "sign_in", "timed_out": True,
                                             "detail": "Claude Code did not sign in within 15 minutes."})[0], 200)
        self.assertIs(self.servers()[1]["mini"]["job"]["timed_out"], True)

    def test_a_failed_install_can_go_again_without_a_new_commit(self):
        self.joined()
        first = self.add_agent()[1]
        self.service(f"/server/mini/jobs/{first['job']}", {"state": "failed", "step": "checkout", "detail": "No network."})
        status, again = self.add_agent()
        self.assertEqual(status, 200, again)
        self.assertEqual(again["revision"], first["revision"])
        self.assertNotEqual(again["job"], first["job"])
        self.assertEqual(self.add_agent(runtime="codex")[0], 409)          # another agent, not the same install again

    def test_a_silent_job_fails(self):
        self.joined()
        job = self.add_agent()[1]["job"]
        hub.q("UPDATE server_jobs SET updated=updated-1801 WHERE id=?", (job,))
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual(shown["state"], "failed")
        self.assertIn("stopped answering", shown["detail"])

    # ---- the other runtime of an agent on a server (owner feature runtime_switch)
    def prepare(self, server="mini", agent="scout", runtime="codex", request_id=None):
        return self.request(f"/ui/servers/{server}/prepare", {"request_id": request_id or str(uuid.uuid4()),
                                                              "db": "test-generation", "agent": agent,
                                                              "runtime": runtime}, source=OWNER)

    def installed(self, runtime="claude"):
        """mini with the agent scout, whose install ended."""
        self.joined()
        job = self.add_agent(runtime=runtime)[1]["job"]
        self.assertEqual(self.service(f"/server/mini/jobs/{job}", {"state": "done", "step": "sign_in"})[0], 200)

    def test_a_preparation_that_its_server_signed_in_resumes_the_task_paused_for_a_failed_session(self):
        """A server's own service signs Codex in for a preparation and reports `done` at the sign-in step, with no
        sign-in job of the hub: that end of a sign-in too resumes the screen task that the hub paused because its
        session ended with an error (the owner, 19 November 2026: a task stayed paused after the sign-in)."""
        self.installed()
        tid = hub.ins("INSERT INTO tasks(title,done_when,needs,owner,requester,state,created,started,last_activity) "
                      "VALUES('Read the page on the screen','read','screen','scout','manager','working',?,?,?)",
                      (hub.now(),) * 3)
        hub.request_hold(tid, "pause", "manager", hub.session_failed_note("screen"))
        hub.settle_hold(hub.active_hold(tid), True, "no session was running")
        job = self.prepare()[1]["job"]
        self.assertEqual(self.service(f"/server/mini/jobs/{job}", {"state": "failed", "step": "sign_in",
                                                                   "detail": "No sign-in."})[0], 200)
        self.assertEqual(hub.q1("SELECT state FROM holds WHERE task=?", (tid,))["state"], "stopped")    # no sign-in ended
        job = self.prepare()[1]["job"]
        self.assertEqual(self.service(f"/server/mini/jobs/{job}", {"state": "done", "step": "sign_in"})[0], 200)
        self.assertEqual(dict(hub.q1("SELECT state, released_by FROM holds WHERE task=?", (tid,))),
                         {"state": "released", "released_by": "hub"})

    def test_prepare_gives_the_server_a_job_and_changes_no_agent(self):
        self.installed()
        before = git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main")
        request_id = str(uuid.uuid4())
        status, receipt = self.prepare(request_id=request_id)
        self.assertEqual(status, 200, receipt)
        self.assertEqual({k: receipt[k] for k in ("agent", "server", "runtime", "replayed")},
                         {"agent": "scout", "server": "mini", "runtime": "codex", "replayed": False})
        status, again = self.prepare(request_id=request_id)           # a lost receipt: the same job
        self.assertEqual((status, again["job"], again["replayed"]), (200, receipt["job"], True))
        self.assertEqual(git("--git-dir", str(self.root / "origin.git"), "rev-parse", "main"), before)
        self.assertEqual(hub.agents()["scout"]["runtime"], "claude")
        self.assertEqual(self.service("/server/mini/jobs")[1]["jobs"], [
            {"id": receipt["job"], "kind": "prepare", "agent": "scout", "runtime": "codex", "state": "queued"}])
        mini = self.servers()[1]["mini"]
        self.assertEqual((mini["job"]["kind"], mini["job"]["state"], mini["why"]),
                         ("prepare", "queued", ["one_per_mac", "has_agent", "busy"]))     # a Mac runs one agent
        path = f"/server/mini/jobs/{receipt['job']}"
        self.assertEqual(self.service(path, {"state": "running", "step": "runtime", "detail": "Installing Codex 0.160.0."})[0],
                         200)
        codex = {"kind": "open_url", "purpose": "codex_login", "url": "https://auth.openai.com/codex/device",
                 "code": "ABCD-12345"}
        self.assertEqual(self.service(path, {"state": "needs_owner", "step": "sign_in", "prompt": codex})[0], 200)
        self.assertEqual(self.servers()[1]["mini"]["job"]["prompt"], codex)
        self.assertEqual(self.service(path, {"state": "done", "step": "sign_in", "detail": "Codex is ready."})[0], 200)
        self.assertEqual(self.service("/server/mini/jobs")[1]["jobs"], [])
        self.assertEqual(self.prepare()[0], 200)                       # again: the job checks each step again

    def test_prepare_refusals(self):
        self.assertEqual(self.prepare("nowhere")[0], 404)
        self.assertEqual(self.prepare("vps", agent="vps", runtime="claude")[0], 409)    # no server service
        self.installed()
        for server, agent, runtime, status, words in (("mini", "nobody", "codex", 404, "Couldn't find this agent."),
                                                      ("mini", "vps", "claude", 409, "Vps is not on mini."),
                                                      ("mini", "scout", "claude", 409, "Scout runs Claude Code already.")):
            code, refused = self.prepare(server, agent, runtime)
            self.assertEqual(code, status, refused)
            self.assertIn(words, refused["error"])
        self.assertEqual(self.prepare(runtime="grok")[0], 400)
        self.assertEqual(self.prepare(agent="owner")[0], 400)
        hub.TEAM["agents"]["scout"]["runtime"] = "unknown"
        self.assertIn("Scout cannot switch to Codex.", self.prepare()[1]["error"])
        hub.TEAM["agents"]["scout"]["runtime"] = "claude"
        with self.assertRaises(hub.Refusal) as direct_refused:
            hub.prepare_server_agent("mini", {"agent": "scout", "runtime": "grok"})
        self.assertIn("Scout cannot switch to Grok.", str(direct_refused.exception))
        hub.q("UPDATE server_status SET reported=reported-601")
        status, refused = self.prepare()
        self.assertEqual(status, 409, refused)
        self.assertIn("hasn't checked in", refused["error"])
        self.reading()
        self.assertEqual(self.prepare()[0], 200)
        for status, refused in (self.prepare(), self.add_agent(agent="second")):
            self.assertEqual(status, 409, refused)
            self.assertIn("mini prepares a provider for scout now", refused["error"])
        self.assertEqual(self.request("/ui/servers/mini/prepare", {"request_id": str(uuid.uuid4()), "db": "test-generation",
                                                                   "agent": "scout", "runtime": "codex"}, source=VPS)[0], 403)

    def test_prepare_allows_grok_and_opencode_agents_to_prepare_claude_and_codex(self):
        """Wave 21-B Point 1: prepare_server_agent uses runtime_switch_targets instead of the 2-way switch_target
        cap, so Grok and OpenCode (Gemini) agents can prepare Claude Code or Codex before switching."""
        self.joined("box", "linux", source=OTHER, user="fleet")
        self.assertEqual(self.reading("box", source=OTHER, os_name="Ubuntu 24.04.1 LTS",
                                      features=[hub.INSTALL_KEY, hub.SERVER_MODEL_ACCOUNTS])[0], 200)
        team = self.origin_team()
        team["logins"] = {
            "bws://11111111-1111-1111-1111-111111111111": {
                "kind": "api_key", "title": "xAI Key", "env": "MODEL_XAI_KEY", "site": "https://api.x.ai"},
            "bws://22222222-2222-2222-2222-222222222222": {
                "kind": "api_key", "title": "Google Key", "env": "MODEL_GOOGLE_KEY",
                "site": "https://generativelanguage.googleapis.com"},
        }
        team["accounts"] = {
            "grok-key": {"kind": "key", "provider": "xai", "title": "Grok",
                         "secret": "bws://11111111-1111-1111-1111-111111111111"},
            "gemini": {"kind": "key", "provider": "google", "title": "Gemini",
                       "secret": "bws://22222222-2222-2222-2222-222222222222"},
        }
        team["agents"]["grokbot"] = {"role": "worker", "runtime": "grok", "machine": "box", "can": ["shell", "web"],
                                     "start": "grok agent stdio", "account": "grok-key", "vault": "none"}
        team["agents"]["geminibot"] = {"role": "worker", "runtime": "opencode", "machine": "box",
                                       "can": ["shell", "web"], "start": "opencode acp", "account": "gemini",
                                       "vault": "none"}
        hub.TEAM = json.loads(json.dumps(team))
        for agent in ("grokbot", "geminibot"):
            for target_rt in ("claude", "codex"):
                with self.subTest(agent=agent, target=target_rt):
                    status, receipt = self.prepare("box", agent, target_rt)
                    self.assertEqual(status, 200, receipt)
                    self.assertEqual((receipt["agent"], receipt["server"], receipt["runtime"]),
                                     (agent, "box", target_rt))
                    shown_job = self.servers()[1]["box"]["job"]
                    self.assertEqual((shown_job["kind"], shown_job["runtime"]), ("prepare", target_rt))
                    self.assertNotEqual(shown_job.get("sign_in"), "none")
                    self.assertIsNone(shown_job.get("provider_label"))
                    self.assertEqual(self.service(f"/server/box/jobs/{receipt['job']}",
                                                  {"state": "done", "step": "sign_in"}, source=OTHER)[0], 200)
        for bad_target in ("opencode", "unknown"):
            with self.assertRaises(hub.Refusal):
                hub.prepare_server_agent("box", {"agent": "grokbot", "runtime": bad_target})

    def test_first_message_sweep_does_not_wait_for_sign_in_on_api_key_or_model_account_runtimes(self):
        """Wave 21-B Point 3: Grok (API-key / model-account runtime) sends its welcome once active without waiting
        for signed_in_now, while OAuth runtimes (Claude/Codex) still wait for signed_in_now is True."""
        self.joined("box", "linux", source=OTHER, user="fleet")
        team = self.origin_team()
        team["logins"] = {
            "bws://11111111-1111-1111-1111-111111111111": {
                "kind": "api_key", "title": "xAI Key", "env": "MODEL_XAI_KEY", "site": "https://api.x.ai"},
        }
        team["accounts"] = {
            "grok-key": {"kind": "key", "provider": "xai", "title": "Grok",
                         "secret": "bws://11111111-1111-1111-1111-111111111111"},
        }
        team["agents"]["grokbot"] = {"role": "worker", "runtime": "grok", "machine": "box", "can": ["shell", "web"],
                                     "start": "grok agent stdio", "account": "grok-key", "active": True,
                                     "vault": "none"}
        team["agents"]["oauthbot"] = {"role": "worker", "runtime": "claude", "machine": "box", "can": ["shell", "web"],
                                      "start": hub.FULL_ACCESS["claude"]["start"],
                                      "allow": list(hub.FULL_ACCESS["claude"]["allow"]),
                                      "active": True, "vault": "none"}
        hub.TEAM = json.loads(json.dumps(team))
        hub.kv_set(hub.AGENT_FIRST_MESSAGE + "grokbot", "wait")
        hub.kv_set(hub.AGENT_FIRST_MESSAGE + "oauthbot", "wait")
        with patch.object(hub, "signed_in_now", lambda agent, runtime, reads=None: None):
            with self.subTest("already_reported_landlock_skips_signed_in_now"):
                hub.TEAM["agents"]["grokready"] = dict(team["agents"]["grokbot"])
                hub.kv_set(hub.AGENT_FIRST_MESSAGE + "grokready", "wait")
                hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES('grokready',?,?)",
                      (json.dumps({"landlock": hub.CHAT_LANDLOCK_FLOOR}), hub.now()))
                with hub.LOCK:
                    hub.agent_first_message_sweep(hub.now())
                self.assertEqual(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "grokready"), "told")
                ready_asks = [e for e in hub.q("SELECT * FROM events WHERE agent='grokready' AND kind='chat'")
                              if json.loads(e["extra"]).get("first_message")]
                self.assertEqual(len(ready_asks), 1)
                self.assertIn("with Grok", ready_asks[0]["text"])
            with self.subTest("unreported_acp_waits_for_landlock_then_welcomes_without_sign_in"):
                # Before grokbot's helper has reported landlock, it stays "wait" instead of being cancelled to "none".
                self.assertEqual(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "grokbot"), "wait")
                self.assertEqual(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "oauthbot"), "wait")
                # Once grokbot's helper reports Landlock >= CHAT_LANDLOCK_FLOOR, its welcome fires with signed_in_now=None;
                # oauthbot still waits for signed_in_now is True.
                hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES('grokbot',?,?)",
                      (json.dumps({"landlock": hub.CHAT_LANDLOCK_FLOOR}), hub.now()))
                with hub.LOCK:
                    hub.agent_first_message_sweep(hub.now())
                self.assertEqual(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "grokbot"), "told")
                grok_asks = [e for e in hub.q("SELECT * FROM events WHERE agent='grokbot' AND kind='chat'")
                             if json.loads(e["extra"]).get("first_message")]
                self.assertEqual(len(grok_asks), 1)
                self.assertIn("with Grok", grok_asks[0]["text"])
                self.assertEqual(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "oauthbot"), "wait")
                self.assertEqual(hub.q("SELECT * FROM events WHERE agent='oauthbot' AND kind='chat'"), [])
            with self.subTest("insufficient_landlock_cancels_to_none"):
                hub.TEAM["agents"]["groknoland"] = dict(team["agents"]["grokbot"])
                hub.kv_set(hub.AGENT_FIRST_MESSAGE + "groknoland", "wait")
                hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES('groknoland',?,?)",
                      (json.dumps({"landlock": hub.CHAT_LANDLOCK_FLOOR - 1}), hub.now()))
                with hub.LOCK:
                    hub.agent_first_message_sweep(hub.now())
                self.assertEqual(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "groknoland"), "none")
        # OAuth worker still fires once signed_in_now becomes True.
        with patch.object(hub, "signed_in_now", lambda agent, runtime, reads=None: True):
            with hub.LOCK:
                hub.agent_first_message_sweep(hub.now())
        self.assertEqual(hub.kv_get(hub.AGENT_FIRST_MESSAGE + "oauthbot"), "told")

    def test_a_failed_preparation_never_installs_the_agent_again(self):
        self.installed()
        job = self.prepare()[1]["job"]
        self.service(f"/server/mini/jobs/{job}", {"state": "failed", "step": "sign_in", "detail": "No sign-in."})
        status, refused = self.add_agent()
        self.assertEqual(status, 409, refused)
        self.assertIn("An agent named Scout exists.", refused["error"])
        status, again = self.prepare()
        self.assertEqual(status, 200, again)
        self.assertNotEqual(again["job"], job)

    # ---- removal
    def test_a_server_without_agents_can_leave(self):
        self.joined("box", "linux", source=OTHER, user="fleet", ssh_port=22)
        status, receipt = self.owner("/ui/servers/box/remove", base_sha256=self.team_sha())
        self.assertEqual((status, receipt["removed"]), (200, True), receipt)
        team = self.origin_team()
        self.assertNotIn("box", team["addresses"])
        self.assertNotIn("box", team["access"])
        self.assertNotIn("servers", team)
        self.assertNotIn("box", self.servers()[1])
        self.assertEqual(self.reading("box", source=OTHER, os_name="Ubuntu 24.04.1 LTS")[0], 403)
        status, refused = self.owner("/ui/servers/vps/remove", base_sha256=self.team_sha())
        self.assertEqual((status, refused["agents"]), (409, ["vps", "lead"]))
        self.assertEqual(self.owner("/ui/servers/hub/remove", base_sha256=self.team_sha())[0], 409)
        self.assertEqual(self.owner("/ui/servers/owner/remove", base_sha256=self.team_sha())[0], 404)

    # ---- team.json and the join script
    def test_team_json_servers_entries(self):
        good = json.loads(json.dumps(hub.TEAM))
        good["addresses"]["mini"] = NEW
        good["servers"] = {"mini": {"kind": "mac", "user": "dana"}}
        hub.validate_team(good)
        for servers in ({"nowhere": {"kind": "mac", "user": "dana"}}, {"owner": {"kind": "mac", "user": "dana"}},
                        {"mini": {"kind": "bsd", "user": "dana"}}, {"mini": {"kind": "mac"}},
                        {"mini": {"kind": "mac", "user": "dana", "x": 1}}, []):
            bad = dict(good, servers=servers)
            with self.assertRaises(ValueError, msg=servers):
                hub.validate_team(bad)

    def test_the_join_script_names_this_hub_and_holds_no_code(self):
        hub.kv_set("fleet_id", "0123456789abcdef")
        status, text = self.text("/join")
        self.assertEqual(status, 200)
        self.assertIn(f'HUB="http://{HUB}:8765"', text)
        self.assertIn(f'REPO="git://{HUB}/fleet-pilot.git"', text)
        # where a Mac takes its signed vault (join.sh mac_vault)
        self.assertIn('FLEET="0123456789abcdef"', text)
        self.assertIn(f'CHANNEL="{hub.release_channel().rstrip("/")}"', text)
        self.assertIn('TRACK="approved"', text)
        self.assertNotIn("__FLEET_", text)

    def test_the_hub_names_the_repository_that_its_git_service_serves(self):
        """hub.sh names the repository of a new hub founderizer.git, and a hub made before that name has
        fleet-pilot.git. The join answer, the join script and GET /ui/state name the one that this hub serves: the
        origin of its checkout, under the home folder of its user (hub.served_repository). The new name as a link to
        the folder of before (step 4 of the rename) serves under the new name. An origin that is no such folder names
        the repository of a hub of before, which is what this fixture's origin gives the other tests."""
        with patch.dict(os.environ, {"HOME": str(self.root)}):
            for served in ("founderizer.git", "fleet-pilot.git"):
                git("clone", "-q", "--bare", str(self.root / "origin.git"), str(self.root / served))
                git("remote", "set-url", "origin", str(self.root / served), cwd=self.kit)
                self.assertEqual(hub.served_repository(), served)
                self.assertIn(f'REPO="git://{HUB}/{served}"', self.text("/join")[1])
                status, state = self.request(source=OWNER)
                self.assertEqual((status, state["repository"]), (200, f"git://{HUB}/{served}"))
            shutil.rmtree(self.root / "founderizer.git")
            (self.root / "founderizer.git").symlink_to(self.root / "fleet-pilot.git")
            git("remote", "set-url", "origin", str(self.root / "founderizer.git"), cwd=self.kit)
            status, result = self.join(self.code()["code"])
            self.assertEqual((status, result["repo"]), (200, f"git://{HUB}/founderizer.git"), result)
            deeper = self.root / "repos" / "founderizer.git"     # a folder of that home, but not one in it
            git("clone", "-q", "--bare", str(self.root / "origin.git"), str(deeper))
            for origin in (str(self.root.parent), "git://elsewhere.example/founderizer.git", "/nowhere/founderizer.git",
                           str(deeper), str(self.root / "kit")):
                git("remote", "set-url", "origin", origin, cwd=self.kit)
                self.assertEqual(hub.served_repository(), "fleet-pilot.git", origin)

    def test_the_join_script_of_an_early_fleet_names_the_early_track(self):
        """PRODUCT.md 4.3, "Two tracks": a Mac of a fleet whose setting releases.early is on takes its vault from the
        early track, as the hub takes its releases from it."""
        hub.TEAM["settings"] = {"releases.early": True}
        status, text = self.text("/join")
        self.assertEqual(status, 200)
        self.assertIn('TRACK="early"', text)
        self.assertNotIn("__FLEET_", text)

    def text(self, path):
        import urllib.request
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(self.base + path, timeout=5) as r:
            return r.status, r.read().decode()


if __name__ == "__main__":
    unittest.main()


class FakeLife:
    """The machine reading of the server service, with a sign-in that becomes true after `after` readings. A report
    of the service reads each runtime once (two readings), and so does the reading that a job gets first from a hub
    that names no commit in its jobs answer: a test whose sign-in must still be open at its step counts both."""
    def __init__(self, signed_in=True, after=0):
        self.signed_in, self.after, self.reads = signed_in, after, 0
        self.system = "Ubuntu 24.04.1 LTS"     # ServerService.service gives a Mac's service macOS

    def runtime(self, name):
        self.reads += 1
        return {"name": name, "version": "1.0.0", "signed_in": self.signed_in or self.reads > self.after}

    def os_info(self):
        return {"name": self.system, "kernel": "6.8.0"}

    def security(self):
        return {"unattended_upgrades": True, "pending_security": 0, "reboot_required": False, "firewall": "active",
                "tailscale": True}

    def private_network(self):
        return True

    def access(self):
        return {"ssh": True, "screen_sharing": None}


class ServerService(Servers):
    """server.py against this hub: the join, the reading, an install job and its sign-in, and the self-update."""

    def setUp(self):
        super().setUp()
        import server
        self.mod = server
        # The hub names no commit of its own here (config_head), so a new agent's checkout follows the ref's tip, as
        # before the hub named one: this hub runs from a test's copy, whose origin is no repository that its /code/
        # route serves, and the follow of the hub's commit through that route has tests of its own (test_signed_code)
        named = patch.object(hub, "config_head", lambda: None)
        named.start()
        self.addCleanup(named.stop)
        self.home = self.root / "home"
        self.home.mkdir()
        for name, value in (("HOME", str(self.home)), ("FLEET", str(self.home / ".fleet")),
                            ("KEY_FILE", str(self.home / ".fleet" / "server.key")),
                            ("CONF_FILE", str(self.home / ".fleet" / "server.json"))):
            patcher = patch.object(server, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.commands, self.restarts = [], []
        self.own = self.home / "fleet-server"              # the server service's own checkout
        git("clone", "-q", str(self.root / "origin.git"), str(self.own))
        # Each agent of a Linux machine has an OS user of its own, which the root helper of the installers makes
        # (hubsetup.agent_helper): its home holds that agent's checkout, runtime, credential and service, and this
        # service reaches it only as that user. Here the helper is answered, the homes are real folders of the test,
        # and the runtimes both machines already have are the two.
        self.homes = self.root / "homes"
        self.homes.mkdir()
        self.made, self.present, self.no_helper = {}, {"claude", "codex"}, False
        # Nothing of the machine that runs the test decides it: the service reads the browser parts in an empty folder
        # of the test (on an x86 Ubuntu host, lifecycle.browser_reading reads its /etc and runs dpkg-query and
        # systemctl through the runner), and its own user has the runtimes of `present`, not those on this PATH. As
        # the real lookup on a PATH that has the runtime, it gives the service's own whatever home it is asked about,
        # so a reading of an agent that this service makes without the agent's own lookup gets the wrong program
        # (test_an_agents_runtime_is_read_as_that_agent_and_never_as_this_service); runtimes() looks in each home.
        nothing = self.root / "no-system"
        nothing.mkdir()
        for name, value in (("browser_reading", functools.partial(server.lifecycle.browser_reading, root=str(nothing))),
                            ("exe", lambda name, home=None: self.exe_of(name, str(self.home)))):
            patcher = patch.object(server.lifecycle, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def agent_user_made(self, user):
        """What the root helper of the installers answers: that OS user, with a home of mode 700 of its own."""
        self.assertRegex(user, r"^fleet-[a-z][a-z0-9-]{1,25}$")
        home = self.homes / user
        home.mkdir(mode=0o700, exist_ok=True)
        self.made[user] = str(home)
        return 0, f"fleet-agent-user: {user} is the OS user of that agent\n", ""

    def accounts(self, user):
        """The password database of this machine: the agent users the helper has made, and nothing else."""
        return (4000 + sorted(self.made).index(user), self.made[user]) if user in self.made else None

    def agent_home(self, agent="scout"):
        return Path(self.made.get("fleet-" + agent) or self.home)

    def checkout_of(self, agent="scout"):
        return self.agent_home(agent) / ("fleet-" + agent)

    def exe_of(self, name, home):
        """lifecycle.exe for this test: a runtime that this machine has, or one whose installer has run here."""
        onboard = self.mod.onboard
        script = onboard.runtime_install(name, onboard.RUNTIME_PINS.get(name, ""))
        ran = any(argv[0].endswith("sh") and script in argv[-1] for argv, _cwd, _user in self.commands)
        return f"{home}/.local/bin/{name}" if name in self.present or ran else None

    def becomes(self, argv):
        """(the OS user this command is taken as, the folder it runs from, the command itself). The test unwraps
        what server.py wraps, so each step is proved and the way it becomes the agent is proved with it."""
        user, folder, rest = None, None, [str(a) for a in argv]
        if rest[:3] == ["sudo", "-n", "-u"]:
            self.assertEqual((rest[4], rest[5]), ("--", "env"), argv)
            user, rest = rest[3], rest[6:]
            home = self.made.get(user, "/home/" + user)
            self.assertEqual(rest[:3], [f"HOME={home}", f"XDG_RUNTIME_DIR=/run/user/{(self.accounts(user) or (0,))[0]}",
                                        f"PATH={self.mod.AGENT_PATH}"], argv)      # Tess T-12928 finding 3
            rest = rest[3:]
        if rest[:2] in (["sh", "-c"], ["/bin/sh", "-c"]) and rest[2].startswith('cd "$1" && shift'):
            folder, rest = rest[4], rest[5:]
        # the agent's own code, in its manager: from its folder (in_folder), else from its home (Tess T-13046 finding 1)
        wraps = self.mod.IN_MANAGER if folder else self.mod.in_manager(self.made.get(user, "/home/" + str(user)))
        if rest[:len(wraps)] == wraps:
            self.assertTrue(user, argv)
            rest = rest[len(wraps):]
        self.assertFalse(rest[:1] == ["/usr/bin/systemd-run"], f"a manager's run from another folder: {argv}")
        return user, folder, rest

    def hub_client(self, key=None, source=NEW):
        client = self.mod.Hub(self.base, key)
        client.headers = {"X-Test-Source": source}
        return client

    def runner(self, answers=None):
        """Git and the readings of a folder run for real; every other command is recorded with the user it is taken
        as and answered from `answers` (by its first words). A command taken as a user this machine does not have
        is refused, as sudo refuses it."""
        def run(argv, cwd=None, timeout=120, env=None):
            if [str(a) for a in argv[:3]] == ["sudo", "-n", self.mod.AGENT_HELPER]:
                if self.no_helper:      # a machine whose installer put no root helper in place
                    return 1, "", "sudo: a password is required"
                return self.agent_user_made(str(argv[3]))       # the one root command of the installers
            user, folder, inner = self.becomes(argv)
            if user and user not in self.made:
                return 1, "", f"sudo: a password is required for {user}"
            where = folder or cwd
            if inner[:2] in (["sh", "-c"], ["/bin/sh", "-c"]) and "command -v" in inner[2]:     # agent_exe's look
                path = self.exe_of(inner[-1], self.made.get(user) or self.home)
                return (0, path, "") if path else (1, "", "")
            if inner[0] == "git" or inner[0] in ("cat", "test") or inner[:3] == ["rm", "-rf", "--"] or \
                    inner[:2] == ["mv", "--"] or \
                    (inner[:2] in (["sh", "-c"], ["/bin/sh", "-c"]) and inner[2].startswith("printf")):
                return self.mod.Service.command(inner, cwd=where, timeout=timeout)
            self.commands.append((inner, where, user))
            for words, answer in (answers or {}).items():
                if " ".join(inner).startswith(words):
                    return answer
            if inner[1:3] == ["fleet.py", "key"]:
                # `fleet.py key <agent>` as that agent: its key in its own home, and only the SHA-256 on its output
                with patch.object(fleet, "HOME", os.path.join(self.made.get(user) or self.home, ".fleet")):
                    return 0, fleet.make_key(inner[3]) + "\n", ""
            return 0, "", ""
        return run

    def service(self, life=None, platform="linux", answers=None, report=True, **conf):
        conf = dict({"name": "mini", "repo": str(self.root / "origin.git")}, **conf)
        clock = [1000.0]
        life = life or FakeLife()
        if platform == "darwin" and isinstance(life, FakeLife):
            life.system = "macOS 15.6"      # a server whose reading names the other system takes no agent
        svc = self.mod.Service(conf, self.hub_client(self.mod.server_key()), kit=str(self.own), home=str(self.home),
                               run=self.runner(answers), clock=lambda: clock[0], platform=platform,
                               sleep=lambda s: clock.__setitem__(0, clock[0] + s), life=life,
                               users=self.accounts, lives=lambda user: svc.life)
        svc.restart = lambda: self.restarts.append(svc.desired)
        if report:
            self.assertEqual(svc.report(), 200)              # the loop's first step: a reading
        return svc

    def join_linux(self, name="mini"):
        """The join line of a Linux server, for a test whose service runs as a Linux server's (platform linux): a
        server whose own reading names the other system than the kind it joined as takes no agent (test_os_users)."""
        self.join_by_script(self.code(name, "linux")["code"], kind="linux")

    def join_by_script(self, code, kind="mac"):
        class Client(self.mod.Hub):
            def __init__(inner, url, key=None):
                super().__init__(url, key)
                inner.headers = {"X-Test-Source": NEW}
        args = type("Args", (), {"hub": self.base, "kind": kind, "ssh_port": None})()
        with patch.object(self.mod, "Hub", Client), patch.object(self.mod, "install_service", lambda: "unit"), \
                patch.object(self.mod, "own_kind", lambda: kind), patch("sys.stdin", io.StringIO(code + "\n")):
            self.mod.cmd_join(args)

    def test_the_join_keeps_the_address_that_join_sh_took_the_code_from(self):
        """FLEET_REPO_USED (join.sh; hub feature code_over_hub_port): the hub's git:// address, or the same repository
        over the hub's own port, goes into server.json, from which the service clones each agent's checkout. Any
        other value, or none, keeps the hub's answer, as before."""
        answer = {"hub": "http://100.64.0.1:8765", "repo": "git://100.64.0.1/founderizer.git"}
        http_repo = "http://100.64.0.1:8765/code/founderizer.git"
        for used, kept in ((http_repo, http_repo), (answer["repo"], answer["repo"]), ("", answer["repo"]),
                           ("http://198.51.100.9:8765/code/founderizer.git", answer["repo"]),
                           ("http://100.64.0.1:8765/code/other.git", answer["repo"]), (None, answer["repo"])):
            with patch.dict(os.environ, {"FLEET_REPO_USED": used or ""}):
                if used is None:
                    del os.environ["FLEET_REPO_USED"]
                self.assertEqual(self.mod.repo_used(answer), kept, used)
        self.assertEqual(self.mod.repo_used({"hub": answer["hub"], "repo": None}), None)
        given = hub.join_answer("mini")
        over_port = f"{given['hub']}/code/{given['repo'].rsplit('/', 1)[-1]}"
        with patch.dict(os.environ, {"FLEET_REPO_USED": over_port}):
            self.join_by_script(self.code("mini", "linux")["code"], kind="linux")
        self.assertEqual(json.loads((self.home / ".fleet" / "server.json").read_text())["repo"], over_port)
        # An agent's checkout clones from it: the service as server.py starts it, from that file.
        svc = self.service(repo=self.mod.load_conf()["repo"])
        real, clones = svc.run, []

        def run(argv, cwd=None, timeout=120, env=None):
            words = [str(a) for a in argv]
            if "clone" in words:
                clones.append(words)
                return 1, "", "this test answers no clone"
            return real(argv, cwd=cwd, timeout=timeout, env=env)
        svc.run = run
        self.add_agent()
        svc.loop(rounds=1)
        self.assertTrue(clones and over_port in clones[0], clones)

    def test_the_service_s_reading_carries_its_machine_s_load(self):
        self.join_by_script(self.code()["code"])
        load = {"cpu_percent": 10.5, "memory_used": 783446016, "memory_total": 3999657984, "disk_used": 3186442240,
                "disk_total": 40150417408}
        with patch.object(self.mod.lifecycle, "machine_load", lambda platform: dict(load)):
            self.service()
        reported = hub.q1("SELECT reported FROM server_status WHERE server='mini'")["reported"]
        self.assertEqual(self.servers()[1]["mini"]["load"], dict(load, at=reported))

    def test_the_service_s_reading_carries_its_last_start_check(self):
        """The release start check, part 2: at each reading the service reads the record of its user's last start
        check beside its floor (lifecycle.read_start_check); the hub keeps it of its shape, its time as `checked_at`,
        and the servers page shows it in the server's reading, with the hub's one decision from it (`release_refused`:
        it refused the release that the hub runs, and it runs other code). A record of another shape is dropped and
        never refuses the reading. The reading says too the revision that the service moves to while it is in the
        middle of an update (`updating`), and the hub's revision that it knew as it read (`heard`: the answer of its
        report before), which the approval of a release reads, each a whole commit id or nothing. The first reading of
        a new process, which knows no hub revision yet, names its own as `heard`."""
        life = self.mod.lifecycle
        self.join_by_script(self.code()["code"])
        svc = self.service(report=False)
        self.assertEqual(svc.report(), 200)
        self.assertEqual(self.servers()[1]["mini"]["reading"]["heard"], svc.loaded)
        self.assertIsNone(self.servers()[1]["mini"]["reading"]["start_check"])        # a service with no floor
        svc.floor = str(self.home / ".fleet" / life.FLOOR_FILE)
        life.keep_start_check(svc.floor, "server", "refused", "2026.11.677", "7" * 40, "2026.11.676",
                              "start-check: broken does not load: RuntimeError: no such setting here")
        svc.loaded = "a" * 40           # it keeps a revision that is not the hub's
        self.assertEqual(svc.report(), 200)
        reading = self.servers()[1]["mini"]["reading"]
        written = life.read_start_check(svc.floor, "server")
        self.assertEqual(reading["start_check"],
                         {"result": "refused", "release": "2026.11.677", "revision": "7" * 40, "keeps": "2026.11.676",
                          "reason": "start-check: broken does not load: RuntimeError: no such setting here",
                          "checked_at": written["at"]})
        self.assertIs(reading["release_refused"], False)            # the hub has applied no release
        with hub.LOCK:
            hub.q("INSERT INTO releases(seen, revision, version, state, finished) VALUES(?,?,?,?,?)",
                  (1.0, "7" * 40, "2026.11.677", "done", 2.0))
        self.assertIs(self.servers()[1]["mini"]["reading"]["release_refused"], True)
        Path(life.start_record_path(svc.floor, "server")).write_text(json.dumps(dict(written, result="maybe")))
        self.assertIsNone(reading["updating"])
        self.assertEqual(reading["heard"], hub.kit_revision(fresh=True))       # the answer of its first report
        svc.updating = "f" * 40
        self.assertEqual(svc.report(), 200)
        self.assertEqual([self.servers()[1]["mini"]["reading"][k]
                          for k in ("start_check", "release_refused", "updating")], [None, False, "f" * 40])
        svc.updating = svc.desired = "f" * 12               # not a whole commit id: dropped, and the reading stays
        self.assertEqual(svc.report(), 200)
        self.assertEqual([self.servers()[1]["mini"]["reading"][k] for k in ("updating", "heard")], [None, None])

    def test_the_reading_names_the_address_that_the_server_takes_its_code_from(self):
        """The server service's reading names its repository address (server.json's repo), from which the hub's last
        step of the keyed configuration ref knows whether this server still fetches over git:// (Hub core's route 2,
        which drops the vault wait only for such a server). A bug here leaves the field out, and every joined server
        keeps that wait; or it names another address than the one that the server fetches from."""
        self.join_by_script(self.code()["code"])
        svc = self.service()
        self.assertEqual(svc.reading()["repo"], str(self.root / "origin.git"))
        svc.repo = "https://someone:a-token@git.example.com/fleet.git"     # a user part never leaves the machine
        self.assertEqual(svc.reading()["repo"], "https://git.example.com/fleet.git")
        svc.repo = "https://someone:a-t@ken@git.example.com/fleet.git"     # an "@" inside the token goes too
        self.assertEqual(svc.reading()["repo"], "https://git.example.com/fleet.git")
        svc.repo = None
        self.assertNotIn("repo", svc.reading())

    def test_the_join_makes_a_key_saves_the_server_and_sends_only_the_sha256(self):
        answer = self.code()
        self.join_by_script(answer["code"])
        key = (self.home / ".fleet" / "server.key").read_text().strip()
        self.assertEqual(oct((self.home / ".fleet" / "server.key").stat().st_mode & 0o777), "0o600")
        self.assertEqual(oct((self.home / ".fleet").stat().st_mode & 0o777), "0o700")
        self.assertEqual(hub.q1("SELECT sha256 FROM server_keys WHERE server='mini'")["sha256"], sha(key))
        conf = json.loads((self.home / ".fleet" / "server.json").read_text())
        self.assertEqual(conf, {"name": "mini", "hub": f"http://{HUB}:8765", "repo": f"git://{HUB}/fleet-pilot.git"})
        self.assertNotIn(answer["code"], (self.home / ".fleet" / "server.json").read_text())
        self.join_by_script(answer["code"])                 # the line again: the same server, the same key
        self.assertEqual(key, (self.home / ".fleet" / "server.key").read_text().strip())
        with self.assertRaises(SystemExit):
            self.join_by_script("ABCD-EFGH-JKLM")

    def test_the_join_keeps_the_restart_time_that_the_hub_gave_for_join_sh(self):
        status, answer = self.owner("/ui/settings", settings={"servers.reboot_times": ["01:34"]})
        self.assertEqual(status, 200, answer)
        self.join_by_script(self.code(kind="linux")["code"], kind="linux")
        conf = json.loads((self.home / ".fleet" / "server.json").read_text())
        self.assertEqual(conf["reboot_time"], "01:34")
        self.assertEqual(self.origin_team()["servers"]["mini"]["reboot_time"], "01:34")

    def test_a_join_line_without_its_code_says_where_to_copy_it(self):
        """What he reads in his terminal names the product and today's place (review B, B10)."""
        said = io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(said):
            self.join_by_script("")
        self.assertEqual(said.getvalue().strip(), "Founderizer join stopped: No join code. Copy the whole line from "
                                                  "Founderizer: Settings, Servers, Add server.")

    def test_the_service_reports_and_installs_an_agent_that_is_signed_in(self):
        self.join_linux()
        svc = self.service()
        self.assertEqual(svc.desired, hub.kit_revision(fresh=True))
        mini = self.servers()[1]["mini"]
        self.assertEqual((mini["available"], mini["reading"]["runtimes"]["codex"]["signed_in"]), (True, True))
        job = self.add_agent(runtime="codex")[1]["job"]
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["state"], shown["step"]), (job, "done", "sign_in"), shown)
        folder = self.checkout_of()
        self.assertEqual(folder, self.homes / "fleet-scout" / "fleet-scout")
        self.assertEqual((folder / ".git" / "fleet-server").read_text(), "scout\n")
        self.assertIn("scout", json.loads((folder / "team.json").read_text())["agents"])
        ran = [" ".join(argv[1:] if argv[0] == sys.executable else argv) for argv, _cwd, _user in self.commands]
        self.assertEqual(ran, ["fleet.py key scout",
                               "-c import worker_install; print(worker_install.trust_codex_checkout())",
                               "fleet.py service scout", "systemctl --user enable --now fleet-scout.service"])
        # every step of the agent, and the folder each runs from, is taken as that agent's own OS user
        self.assertEqual({user for _argv, _cwd, user in self.commands}, {"fleet-scout"})
        self.assertTrue(all(cwd == str(folder) for _argv, cwd, _user in self.commands[:3]))
        # its key is in its own home before its helper first starts, and the hub has it from this server
        key = (self.homes / "fleet-scout" / ".fleet" / "agent-scout.key").read_text().strip()
        self.assertEqual(hub.agent_key("scout")["sha256"], sha(key))
        self.assertEqual(hub.q1("SELECT source FROM agent_keys WHERE agent='scout'")["source"], "server")
        svc.loop(rounds=1)                                  # nothing more to do
        self.assertEqual(len(self.commands), 4)

    def test_an_agents_runtime_is_read_as_that_agent_and_never_as_this_service(self):
        """The owner, 19 October 2026: he signed Codex in on the provider's own page, the credential was on the
        machine, its helper was reporting that the runtime was signed in — and the install still said "Sign in to
        Codex with this code" until it gave up fifteen minutes later.

        This service was finding the executable with `lifecycle.exe`, which looks on ITS OWN PATH and in a home it
        may not open. On one of his machines that found nothing and the reading said `signed_in: null`; on the
        other it found this service's own codex and ran it as the agent, which answered for neither of them. So
        every part of an agent's reading is taken as that agent, the look for the executable first of all."""
        self.join_linux()
        answers = {}
        svc = self.service(answers=answers)
        self.add_agent(runtime="codex")
        svc.loop(rounds=1)
        home = self.made["fleet-scout"]
        self.assertNotEqual(home, str(self.home), "the agent's home is its own, at mode 700")
        codex = f"{home}/.local/bin/codex"
        life = svc.agent_lifecycle("fleet-scout")       # the service's own, not the stand-in the other checks pass
        self.assertEqual(life.exe("codex"), codex, "the executable must be the agent's, found as the agent")
        answers[f"{codex} --version"] = (0, "codex-cli 0.160.0", "")
        answers[f"{codex} login status"] = (0, "Logged in", "")
        self.assertEqual(life.runtime("codex"),
                         {"name": "codex", "version": "codex-cli 0.160.0", "signed_in": True})
        taken = [user for argv, _cwd, user in self.commands if argv[:1] == [codex]]
        self.assertEqual(taken, ["fleet-scout", "fleet-scout"], "through that agent's own sudoers line")

    def agent_state(self, home, claude=("2.1.308 (Claude Code)", True), codex=("codex-cli 0.164.0", False)):
        """What the status commands of both runtimes answer in one home: (version, whether it is signed in)."""
        return {f"{home}/.local/bin/claude --version": (0, claude[0] + "\n", ""),
                f"{home}/.local/bin/claude auth status": (0, json.dumps({"loggedIn": claude[1]}) + "\n", ""),
                f"{home}/.local/bin/codex --version": (0, codex[0] + "\n", ""),
                f"{home}/.local/bin/codex login status": (0, "Logged in using ChatGPT\n", "") if codex[1] else
                (1, "", "Not logged in\n")}

    def test_a_linux_servers_reading_is_the_one_its_agents_helper_makes(self):
        """The owner, 27 October 2026: a server's page crossed out Codex and Claude Code while its agent was signed in
        to Claude Code. The server's reading was this service's own, and on Linux each agent has an OS user of its
        own, with its runtime and its credential in a home of mode 700. So the runtimes are read as that agent, in
        its home and on its PATH, with its helper's own status commands, and the reading is the one its helper
        makes. This service's own user speaks for the machine only while none of its agents has a user of its own."""
        self.join_by_script(self.code(kind="linux")["code"], kind="linux")
        self.runtimes("claude", "codex")
        answers = {}
        svc = self.service(answers=answers, life=FakeLife(signed_in=False, after=10 ** 6))
        svc.lives = svc.agent_lifecycle                 # the service's own reading of an agent, not the stand-in
        own = {"version": "1.0.0", "signed_in": False}  # this service's user: a runtime nobody signed in to
        self.assertEqual(self.servers()[1]["mini"]["reading"]["runtimes"], {"claude": own, "codex": own})
        self.add_agent(runtime="claude")                # the hub's record: scout on mini, in team.json
        git("pull", "-q", "--ff-only", cwd=self.own)    # which this checkout takes at its next update
        self.assertEqual(svc.report(), 200)             # an agent from before the move shares this service's user
        self.assertEqual(self.servers()[1]["mini"]["reading"]["runtimes"], {"claude": own, "codex": own})
        self.agent_user_made("fleet-scout")
        home = self.made["fleet-scout"]
        answers.update(self.agent_state(home))
        self.assertEqual(svc.report(), 200)
        said = self.servers()[1]["mini"]["reading"]["runtimes"]
        self.assertEqual(said, {"claude": {"version": "2.1.308 (Claude Code)", "signed_in": True},
                                "codex": {"version": "codex-cli 0.164.0", "signed_in": False}})
        self.assertEqual({user for argv, _cwd, user in self.commands if argv[0].startswith(home)}, {"fleet-scout"},
                         "each status command is taken as the agent, through its own sudoers line")
        # The agent's own helper runs as that user on the same machine: the runtimes it reports are the server's.
        helper = self.mod.lifecycle.Lifecycle(str(self.checkout_of()), "scout", {"runtime": "claude"}, None,
                                              lambda: False, platform_name="linux", home=home,
                                              run=self.runner(answers))
        self.assertEqual(helper.collect()["runtimes"], said)

    def test_a_reading_says_the_private_network_as_it_leaves(self):
        """A report goes over this network, so what its slow reading said of it a moment ago does not go with it."""
        self.join_by_script(self.code(kind="linux")["code"], kind="linux")

        class Life(FakeLife):
            network = True

            def security(self):
                return dict(super().security(), tailscale=False)

            def private_network(self):
                return self.network
        life = Life()
        svc = self.service(life=life)
        self.assertIs(self.servers()[1]["mini"]["reading"]["security"]["tailscale"], True)
        life.network = None
        self.assertEqual(svc.report(), 200)
        self.assertIsNone(self.servers()[1]["mini"]["reading"]["security"]["tailscale"])

    def test_a_mac_servers_reading_is_its_own_user_which_its_agents_share(self):
        """A Mac keeps one user for its agents (PRODUCT.md P2): this service's user is theirs, with the same home, the
        same PATH and the same login keychain. So with an agent on it the reading is still this service's own, it
        takes nothing as another user, and it is the one the agent's helper makes."""
        self.join_by_script(self.code()["code"])
        self.runtimes("claude", "codex")
        home = str(self.home)
        answers = self.agent_state(home, claude=("2.1.311 (Claude Code)", True), codex=("codex-cli 0.158.0", True))

        def life(agent=None):       # as this service makes its own reading, and as the agent's helper makes its
            return self.mod.lifecycle.Lifecycle(str(self.own), agent, {"runtime": "claude"} if agent else {}, None,
                                                lambda: False, platform_name="darwin", home=home,
                                                run=self.runner(answers))
        svc = self.service(answers=answers, platform="darwin", life=life())
        svc.lives = svc.agent_lifecycle
        self.add_agent(runtime="claude")
        git("pull", "-q", "--ff-only", cwd=self.own)
        self.assertEqual(svc.report(), 200)
        said = self.servers()[1]["mini"]["reading"]["runtimes"]
        self.assertEqual(said, {"claude": {"version": "2.1.311 (Claude Code)", "signed_in": True},
                                "codex": {"version": "codex-cli 0.158.0", "signed_in": True}})
        self.assertEqual(life("scout").collect()["runtimes"], said)
        self.assertEqual([argv for argv, _cwd, user in self.commands if user], [], "nothing as another user")

    def test_claude_sign_in_is_the_one_the_owner_finishes_in_the_app(self):
        """The console line is gone. The service asks the hub for this agent's own sign-in, which is machine_signin,
        the same one the Machines page starts; the prompt only says which agent and which sign-in to read, and the
        link, the code and the credential never come near this service."""
        self.join_linux()
        svc = self.service(life=FakeLife(signed_in=False, after=6))
        job = self.add_agent()[1]["job"]
        self.helper_reports()
        prompts = []
        real = svc.post
        def post(job_row, state, step, detail, prompt=None, quiet=False):
            if prompt:
                prompts.append((prompt, self.servers()[1]["mini"]["job"]["state"]))
            return real(job_row, state, step, detail, prompt, quiet)
        svc.post = post
        svc.loop(rounds=1)
        row = hub.q1("SELECT * FROM signin_jobs WHERE agent='scout'")
        self.assertEqual((row["runtime"], row["state"]), ("claude", "starting"))
        self.assertEqual(prompts[0][0], {"kind": "signin", "purpose": "claude_login", "agent": "scout",
                                         "login": row["id"]})
        extra = json.loads(hub.q1("SELECT * FROM events WHERE agent='scout' AND kind='login'")["extra"])
        self.assertIsInstance(extra.pop("sent_at"), int)      # and the server account of the sign-in (T-13014)
        self.assertEqual(extra, {"login": row["id"], "runtime": "claude", "replace": False, "another": False,
                                 "expect": {"email": None},
                                 "unit": {"server": "mini", "provider": "claude", "uid": None, "os_user": None}})
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["state"]), (job, "done"))
        # nothing of a terminal is left in what the service said or in what the owner reads
        said = json.dumps([p for p, _ in prompts]) + json.dumps(shown)
        for word in ("terminal", "su - ", "exec ", "/login"):
            self.assertNotIn(word, said)

    def test_the_service_measures_how_long_things_take_on_a_clock_that_cannot_step(self):
        """Its clock measures only elapsed time — the five-minute reading, and the two waits of a sign-in — and
        nothing of it is reported or written down, so it must be the monotonic clock. A wall clock steps: NTP
        corrects a drifted server and a VM's host sets it back. One step backwards measured on that clock would
        stop this service's reading for the whole of the step, while the hub went on showing the last one as the
        server's current state, and would stretch both sign-in waits by the same amount.
        """
        import inspect
        self.assertIs(inspect.signature(self.mod.Service.__init__).parameters["clock"].default, time.monotonic)

    def test_the_sign_in_waits_for_the_new_agents_own_helper(self):
        """The service step started that helper a moment earlier, so a hub that has not heard from it yet says 503
        and the service asks again. Every other refusal is the agent's or the runtime's and fails the step."""
        self.join_linux()
        svc = self.service(life=FakeLife(signed_in=False, after=6))
        self.add_agent()
        asked = []
        call = svc.hub.call
        def hub_call(method, path, body=None, timeout=30):
            if path.endswith("/signin"):
                asked.append(svc.clock())
                if len(asked) < 3:              # the helper has not reached the hub yet
                    return 503, {"error": "scout's helper has not reached the hub yet; ask again in a minute"}
                self.helper_reports()
            return call(method, path, body, timeout)
        svc.hub.call = hub_call
        svc.loop(rounds=1)
        self.assertEqual(len(asked), 3)
        self.assertEqual(asked[2] - asked[0], 20.0)         # two waits of ten seconds, and no more
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")

    def test_a_hub_that_refuses_the_sign_in_fails_the_step_with_its_own_words(self):
        self.join_linux()
        svc = self.service(life=FakeLife(signed_in=False, after=6))
        self.add_agent()                        # its helper never reports: the hub keeps saying 503
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"], shown["timed_out"]), ("failed", "sign_in", False))
        self.assertEqual(shown["detail"], "The sign-in did not start: Scout has not reached the hub yet. Try again "
                                          "in a minute.")
        self.assertEqual(self.count("signin_jobs"), 0)

    def test_a_sign_in_that_does_not_come_fails_the_job_and_can_go_again(self):
        self.join_by_script(self.code()["code"])
        svc = self.service(life=FakeLife(signed_in=False, after=10 ** 6), platform="darwin",
                           answers={"launchctl print": (1, "", "not loaded")})
        self.add_agent()
        self.helper_reports()
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"], shown["timed_out"]), ("failed", "sign_in", True))
        self.assertIn("did not sign in within 15 minutes", shown["detail"])
        self.assertIn(["launchctl", "bootstrap"], [argv[:2] for argv, _cwd, _user in self.commands])
        self.assertEqual(self.add_agent()[0], 200)
        svc.life = FakeLife()
        svc.loop(rounds=1)
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")

    def test_codex_sign_in_sends_the_link_and_the_code(self):
        self.join_linux()
        class Login:
            def __init__(inner, argv, stdout=None, **_):
                inner.argv = argv
                __import__("os").write(stdout, b"\x1b[94mhttps://auth.openai.com/codex/device\x1b[0m\nEnter ABCD-12345\n")
                inner.ended = False
            def poll(inner):
                return 0 if inner.ended else None
            def terminate(inner):
                inner.ended = True
        svc = self.service(life=FakeLife(signed_in=False, after=5))
        logins = []
        svc.popen = lambda argv, **kw: logins.append(Login(argv, **kw)) or logins[-1]
        seen = []
        real = svc.post
        svc.post = lambda job_row, state, step, detail, prompt=None, quiet=False: (
            seen.append(prompt) if prompt else None, real(job_row, state, step, detail, prompt, quiet))[1]
        self.add_agent(runtime="codex")
        svc.loop(rounds=1)
        self.assertEqual(seen, [{"kind": "open_url", "purpose": "codex_login", "url": "https://auth.openai.com/codex/device",
                                 "code": "ABCD-12345"}])
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.assertFalse((self.home / ".fleet" / "codex-login.log").exists())
        self.assertEqual(self.becomes(logins[0].argv)[0], "fleet-scout")

    def test_a_codex_login_that_this_service_may_not_signal_still_ends_and_leaves_no_log(self):
        """On Linux the login runs through sudo as the agent's own user, and this service may not signal it: its
        terminate() raises PermissionError. That error took the place of the job's own end, a sign-in that was made
        or its timeout, as "The server service failed", and the log with the link and the code stayed. Now the
        agent's own user ends the login, as at the start of the step, and the job ends as its sign-in did."""
        self.join_linux()

        class Login:
            def __init__(inner, argv, stdout=None, **_):
                inner.argv = argv
                __import__("os").write(stdout, b"https://auth.openai.com/codex/device\nEnter ABCD-12345\n")

            def poll(inner):
                return None             # sudo's child: it runs on as far as this service can tell

            def terminate(inner):
                raise PermissionError(1, "Operation not permitted")
        svc = self.service(life=FakeLife(signed_in=False, after=10 ** 6))
        svc.popen = lambda argv, **kw: Login(argv, **kw)
        stop = 'cd "$HOME" && ' + self.mod.onboard.STOP_CODEX_LOGIN
        real, signs_in = svc.post, []

        def post(job_row, state, step, detail, prompt=None, quiet=False, timed_out=False):
            if state == "needs_owner" and signs_in:
                svc.life.signed_in = True       # the owner signs in with the link and the code
            return real(job_row, state, step, detail, prompt=prompt, quiet=quiet, timed_out=timed_out)
        svc.post = post
        for signed, ends in ((False, ("failed", "sign_in", True)), (True, ("done", "sign_in", False))):
            self.commands.clear()
            signs_in[:] = [True] if signed else []
            self.assertEqual(self.add_agent(runtime="codex")[0], 200)       # the second time: Try again
            svc.loop(rounds=1)
            shown = self.servers()[1]["mini"]["job"]
            self.assertEqual((shown["state"], shown["step"], shown["timed_out"]), ends, shown)
            self.assertNotIn("server service failed", shown["detail"] or "")
            self.assertFalse((self.home / ".fleet" / "codex-login.log").exists())
            self.assertEqual([user for argv, _cwd, user in self.commands if argv[-1:] == [stop]],
                             ["fleet-scout", "fleet-scout"])       # at the start of the step, and at its end

    def test_a_sign_in_that_failed_ends_the_services_wait_at_once(self):
        """The service waits at the sign-in step for the owner's sign-in, at most 15 minutes, and takes no other job
        of its server meanwhile. A sign-in of the hub that ended failed held it there all that time: the wait read
        only the machine's reading. Now it also looks every SIGN_IN_JOB_LOOK seconds at whether the hub still has its
        job open; the hub ended it with the sign-in's words (hub.sign_in_job_failed), so the wait ends at the next
        look, and the job keeps the hub's words."""
        self.join_linux()
        svc = self.service(life=FakeLife(signed_in=False, after=10 ** 6))
        job = self.add_agent()[1]["job"]
        self.helper_reports()
        real, ended = svc.sleep, []

        def sleep(seconds):         # the agent's helper reports that the sign-in failed, while the service waits
            row = hub.q1("SELECT id FROM signin_jobs WHERE agent='scout'")
            if row and not ended and hub.q1("SELECT state FROM server_jobs WHERE id=?", (job,))["state"] == "needs_owner":
                ended.append(svc.clock())
                with hub.LOCK:
                    hub.login_report("scout", row["id"], hub.login_input({"state": "failed",
                                                                          "detail": "The code was not accepted."}))
            real(seconds)
        svc.sleep = sleep
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["state"], shown["step"], shown["detail"], shown["timed_out"]),
                         (job, "failed", "sign_in", "The code was not accepted.", False))
        self.assertTrue(ended)
        self.assertLess(svc.clock() - ended[0], self.mod.SIGN_IN_JOB_LOOK + self.mod.POLL + 5)

    def test_a_sign_in_that_failed_before_the_job_named_it_ends_the_job_with_no_wait(self):
        """The race of the machine's fast end: the agent's helper ends the sign-in in seconds, before this service
        posts the prompt that names it. The hub ends the job with the sign-in's own words and refuses the prompt, the
        service's post meets that 409 (Gone), and the service never waits at the sign-in step, nor writes words of
        its own over the hub's."""
        self.join_linux()
        svc = self.service(life=FakeLife(signed_in=False, after=10 ** 6))
        job = self.add_agent()[1]["job"]
        self.helper_reports()
        words = "Claude Code did not accept that sign-in code. Try again."
        call, real_post, real_wait = svc.hub.call, svc.post, svc.wait_signed_in
        posted, waited = [], []

        def hub_call(method, path, body=None, timeout=30):
            status, answer = call(method, path, body, timeout)
            if method == "POST" and path.endswith("/signin") and status == 200:     # the machine ends it at once
                with hub.LOCK:
                    hub.login_report("scout", answer["login"]["id"],
                                     hub.login_input({"state": "failed", "detail": words}))
            return status, answer

        def post(job_row, state, step, detail, prompt=None, quiet=False, timed_out=False):
            try:
                status = real_post(job_row, state, step, detail, prompt=prompt, quiet=quiet, timed_out=timed_out)
            except self.mod.Gone:
                posted.append((state, step, "gone"))
                raise
            posted.append((state, step, status))
            return status

        def wait(*args, **kwargs):
            waited.append(args)
            return real_wait(*args, **kwargs)
        svc.hub.call, svc.post, svc.wait_signed_in = hub_call, post, wait
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["state"], shown["step"], shown["detail"], shown["timed_out"]),
                         (job, "failed", "sign_in", words, False))
        self.assertEqual(posted[-1], ("needs_owner", "sign_in", "gone"), posted)
        self.assertEqual(waited, [])

    def test_a_job_this_server_does_not_know_asks_for_an_update_in_his_words(self):
        """A job's kind is the hub's own id ("archive" here, which no server knows), never his word: a server too old
        for it says to update (the review of 30 October 2026)."""
        self.join_by_script(self.code()["code"])
        svc = self.service()
        posted = []
        with patch.object(svc, "post", lambda job, state, step, detail, **_: posted.append((state, step, detail))):
            svc.work({"id": 7, "kind": "archive", "agent": "scout"})
        self.assertEqual(posted, [("failed", None, "mini runs an older Founderizer that cannot do this. Update "
                                                    "Founderizer, then try again.")])
        # a provider that a newer hub knows and this server does not, in each job that names one
        for kind in ("install", "prepare", "rename"):
            posted.clear()
            with patch.object(svc, "post", lambda job, state, step, detail, **_: posted.append((state, step, detail))):
                svc.work({"id": 8, "kind": kind, "agent": "scout", "was": "echo", "runtime": "gemini"})
            self.assertEqual(posted, [("failed", None, "mini runs an older Founderizer that cannot do this. Update "
                                                        "Founderizer, then try again.")], kind)

    def test_a_folder_that_fleet_did_not_make_stops_the_job(self):
        self.join_linux()
        self.agent_user_made("fleet-scout")                 # the user is there, with a folder of that name in it
        self.checkout_of().mkdir()
        svc = self.service()
        self.add_agent()
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"]), ("failed", "checkout"))
        self.assertEqual(shown["detail"], "Scout's folder on mini was not made by Founderizer, and Founderizer leaves "
                                          "it as it is. Move it aside, then try again.")
        self.assertEqual(self.commands, [])

    def test_a_clone_that_its_timeout_cut_off_is_made_again_at_the_next_try(self):
        """The clone has five minutes. One that its timeout or a stop cut off left a folder with no mark in its
        place, and every later try said that Founderizer had not made it. It is cloned beside the folder and moved
        into place only once it is marked and at this server's own revision, so the next try makes it again."""
        self.join_linux()
        svc = self.service()
        real, cut, moved = svc.run, [], []

        def run(argv, cwd=None, timeout=120, env=None):
            words = [str(a) for a in argv]
            if "clone" in words and not cut:            # the first clone ends at its timeout, half made
                (Path(words[-1]) / ".git").mkdir(parents=True)
                cut.append(words[-1])
                return 1, "", "the command did not end in 300 seconds"
            if "mv" in words:                           # the folder never stands in its place without its mark
                partial = Path(words[words.index("mv") + 2])
                moved.append((partial / ".git" / "fleet-server").read_text())
            return real(argv, cwd=cwd, timeout=timeout, env=env)
        svc.run = run
        self.add_agent()
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"]), ("failed", "checkout"), shown)
        self.assertEqual(self.add_agent()[0], 200)
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"]), ("done", "sign_in"), shown)
        folder = self.checkout_of()
        self.assertEqual((folder / ".git" / "fleet-server").read_text(), "scout\n")
        self.assertIn("scout", json.loads((folder / "team.json").read_text())["agents"])
        self.assertFalse(Path(cut[0]).exists())
        self.assertEqual(moved, ["scout\n"])

    def test_an_agent_without_the_root_helper_of_the_installers_stops_the_job(self):
        """This service has no root of its own, so without the helper no agent is installed and nothing is tried."""
        self.join_linux()
        self.no_helper = True
        svc = self.service()
        self.add_agent()
        with patch("sys.stderr", new_callable=io.StringIO) as log:
            svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"]), ("failed", "user"))
        self.assertIn("Scout's account on mini", shown["detail"])
        self.assertIn("run the join line again", shown["detail"].lower())
        self.assertNotIn("fleet-scout", shown["detail"])       # the OS user is the log's, never his screen's
        self.assertEqual((self.commands, list(self.homes.iterdir())), ([], []))
        # His words only: sudo's own refusal goes to the service's log, never to his screen (UX fix round 3).
        self.assertNotIn("sudo", shown["detail"])
        self.assertIn("sudo: a password is required", log.getvalue())

    # ---- prepare the other runtime (owner feature runtime_switch)
    def runtimes(self, *present):
        """The runtimes this machine has: in a user's ~/.local/bin, and so is one after its installer ran there."""
        self.present = set(present)
        patcher = patch.object(self.mod.lifecycle, "exe",
                               lambda name, home=None: self.exe_of(name, home or self.home))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_second_agent_installs_beside_the_first_with_a_key_of_its_own(self):
        self.join_linux()
        svc = self.service()
        self.installed_agent(svc, "claude")
        svc.report()                                        # the service says it gives a new agent its key
        self.assertEqual(self.servers()[1]["mini"]["why"], [])
        status, receipt = self.add_agent(agent="second")
        self.assertEqual(status, 200, receipt)
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["state"]), (receipt["job"], "done"), shown)
        # its own user, checkout and service; nothing of scout's is touched
        self.assertEqual({user for _argv, _cwd, user in self.commands}, {"fleet-second"})
        self.assertTrue((self.checkout_of("second") / ".git").exists())
        keys = {name: (self.homes / f"fleet-{name}" / ".fleet" / f"agent-{name}.key").read_text().strip()
                for name in ("scout", "second")}
        self.assertNotEqual(keys["scout"], keys["second"])
        self.assertEqual({name: hub.agent_key(name)["sha256"] for name in keys}, {n: sha(k) for n, k in keys.items()})
        self.assertTrue(hub.shared_machine("second"))

    def installed_agent(self, svc, runtime):
        """The install of scout on mini, through the service. Its commands are not part of what a test checks."""
        self.add_agent(runtime=runtime)
        svc.loop(rounds=1)
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.commands.clear()
        return git("rev-parse", "HEAD", cwd=self.checkout_of())

    def test_prepare_installs_codex_trusts_the_checkout_and_signs_in(self):
        self.join_linux()
        self.runtimes("claude")
        svc = self.service()
        head = self.installed_agent(svc, "claude")
        team = self.origin_team()

        class Login:
            def __init__(inner, argv, stdout=None, **_):
                inner.argv = argv
                __import__("os").write(stdout, b"Open https://auth.openai.com/codex/device\nEnter ABCD-12345\n")
                inner.ended = False
            def poll(inner):
                return 0 if inner.ended else None
            def terminate(inner):
                inner.ended = True
        logins = []
        svc.popen = lambda argv, **kw: logins.append(Login(argv, **kw)) or logins[-1]
        svc.life = FakeLife(signed_in=False, after=3)
        seen = []
        real = svc.post
        svc.post = lambda job_row, state, step, detail, prompt=None, quiet=False: (
            seen.append((state, step, detail, prompt)), real(job_row, state, step, detail, prompt, quiet))[1]
        status, receipt = self.prepare()
        self.assertEqual(status, 200, receipt)
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["kind"], shown["state"], shown["step"]),
                         (receipt["job"], "prepare", "done", "sign_in"), shown)
        self.assertEqual(shown["detail"], "Codex is installed and signed in on mini. Now switch Scout to it.")
        self.assertIn(("needs_owner", "sign_in", "Sign in to Codex with this code.",
                       {"kind": "open_url", "purpose": "codex_login", "url": "https://auth.openai.com/codex/device",
                        "code": "ABCD-12345"}), seen)
        self.assertIn(("running", "runtime", "Installing Codex.", None), seen)
        folder, home = str(self.checkout_of()), self.agent_home()
        ran = [(" ".join(argv[1:] if argv[0] == sys.executable else argv), cwd, user)
               for argv, cwd, user in self.commands]
        self.assertEqual(ran, [
            ("/bin/sh -c cd \"$HOME\" && mkdir -p \"$HOME/.local/bin\" && "
             + self.mod.onboard.runtime_install("codex", "0.160.0"), None, "fleet-scout"),
            ("-c import worker_install; print(worker_install.trust_codex_checkout())", folder, "fleet-scout"),
            ("/bin/sh -c cd \"$HOME\" && " + self.mod.onboard.STOP_CODEX_LOGIN, None, "fleet-scout")])
        self.assertEqual(self.becomes(logins[0].argv)[2], [f"{home}/.local/bin/codex", "login", "--device-auth"])
        self.assertFalse((self.home / ".fleet" / "codex-login.log").exists())
        # No agent, checkout or service changed: the switch stays the owner's command.
        self.assertEqual((self.origin_team(), hub.agents()["scout"]["runtime"]), (team, "claude"))
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.checkout_of()), head)
        svc.loop(rounds=1)                                  # nothing more to do
        self.assertEqual(len(self.commands), 3)

    def test_prepare_of_claude_signs_the_agent_in_through_the_app(self):
        """The runtime switch takes the same one sign-in as the install does: the agent's own helper, which already
        runs here, and the owner in the app. No console on this path either."""
        self.join_by_script(self.code()["code"])
        self.runtimes("codex", "claude")
        svc = self.service(platform="darwin", answers={"launchctl print": (1, "", "not loaded")})
        self.installed_agent(svc, "codex")
        svc.life = FakeLife(signed_in=False, after=4)
        self.helper_reports()
        prompts = []
        real = svc.post
        svc.post = lambda job_row, state, step, detail, prompt=None, quiet=False: (
            prompts.append(prompt) if prompt else None, real(job_row, state, step, detail, prompt, quiet))[1]
        self.prepare(runtime="claude")
        svc.loop(rounds=1)
        row = hub.q1("SELECT * FROM signin_jobs WHERE agent='scout'")
        self.assertEqual((row["runtime"], row["state"]), ("claude", "starting"))
        self.assertEqual(prompts, [{"kind": "signin", "purpose": "claude_login", "agent": "scout", "login": row["id"]}])
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.assertEqual(self.commands, [])                 # found: no installer, no trust, no service

    def test_prepare_needs_the_agents_checkout(self):
        self.join_linux()
        self.runtimes()
        svc = self.service()
        job = self.add_agent()[1]["job"]
        self.request(f"/server/mini/jobs/{job}", {"state": "failed", "step": "checkout", "detail": "No network."},
                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.mod.server_key()},
                     source=NEW)
        self.prepare()
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["kind"], shown["state"], shown["step"]), ("prepare", "failed", None))
        self.assertEqual(shown["detail"], "Scout has no copy of Founderizer on mini. Report a problem from the Help "
                                          "menu.")
        self.assertEqual(self.commands, [])

    def lets_every_move_through(self):
        """These tests measure what the service does with a move, with commits that carry no signed release: the one
        check of every move (lifecycle.may_take, DevOps plan 0.1) refuses those, and the release's own start check,
        which runs as a process of its own (lifecycle.start_command), refuses a tree with no lifecycle.py.
        test_signed_code.ServerUpdate runs both on this mover with real releases."""
        for name, stand_in in (("may_take", lambda *args, **kwargs: None),
                               ("start_command", lambda argv, wait, cwd: (0, "start-check: it starts here", ""))):
            patcher = patch.object(self.mod.lifecycle, name, stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_an_update_restarts_only_for_code(self):
        self.lets_every_move_through()
        self.join_by_script(self.code()["code"])
        svc = self.service()
        work = self.root / "work"
        git("clone", "-q", str(self.root / "origin.git"), str(work))

        def push(path, text):
            (work / path).parent.mkdir(parents=True, exist_ok=True)
            (work / path).write_text(text)
            git("add", path, cwd=work)
            git("commit", "-q", "-m", path, cwd=work)
            git("push", "-q", "origin", "HEAD:main", cwd=work)
            return git("rev-parse", "HEAD", cwd=work)
        git("pull", "-q", "--ff-only", cwd=self.own)
        svc.loaded = git("rev-parse", "HEAD", cwd=self.own)
        svc.desired = push("README.md", "docs\n")
        svc.update()
        self.assertEqual((self.restarts, svc.loaded, git("rev-parse", "HEAD", cwd=self.own)), ([], svc.desired, svc.desired))
        svc.desired = push("outputs/T-124/check.py", "print('a task output')\n")     # 4 November 2026: no code
        svc.update()
        self.assertEqual((self.restarts, svc.loaded), ([], svc.desired))
        svc.desired = push("skills/vps/deploy/check.py", "print('a skill')\n")      # nor an agent's skill
        svc.update()
        self.assertEqual((self.restarts, svc.loaded), ([], svc.desired))
        svc.desired = push("server.py", "# new code\n")
        svc.update()
        self.assertEqual(self.restarts, [svc.desired])
        (self.own / "local.txt").write_text("x")
        git("add", "local.txt", cwd=self.own)
        git("commit", "-q", "-m", "local", cwd=self.own)
        svc.desired = push("other.py", "# more\n")
        svc.update()                                        # diverged: no fast-forward, no second try
        self.assertEqual((len(self.restarts), svc.stuck), (1, svc.desired))

    # ---- the configuration ref (2026-10-17): the fleet runs `config`, the developers push `main`
    def split(self):
        """The repository in the shape the fleet runs after the split: origin carries the code branch and the
        configuration ref, and the hub checkout stands on the ref, so it writes the owner's changes there."""
        branch = self.mod.lifecycle.CONFIG_BRANCH
        git("push", "-q", "origin", "main:" + branch, cwd=self.kit)
        git("fetch", "-q", "origin", cwd=self.kit)
        git("checkout", "-q", "-b", branch, "--track", "origin/" + branch, cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        return branch

    def pushed(self, branch, path, text):
        """One commit on a branch of the test origin by somebody who is not this server: a developer on the code
        branch, the hub or a deployment on the configuration ref."""
        work = self.root / "pushes"
        if not work.exists():
            git("clone", "-q", str(self.root / "origin.git"), str(work))
        git("fetch", "-q", "origin", cwd=work)
        git("checkout", "-q", "-B", branch, "origin/" + branch, cwd=work)
        (work / path).parent.mkdir(parents=True, exist_ok=True)
        (work / path).write_text(text)
        git("add", path, cwd=work)
        git("commit", "-q", "-m", path, cwd=work)
        git("push", "-q", "origin", "HEAD:" + branch, cwd=work)
        return git("rev-parse", "HEAD", cwd=work)

    def test_an_update_follows_the_configuration_ref(self):
        """The hub's revision is a commit of the ref, so the service's own checkout moves onto that branch instead of
        fast-forwarding the code branch onto a configuration commit. A commit that only the code branch carries
        reaches this server with a deployment, never with an update."""
        self.lets_every_move_through()
        self.join_by_script(self.code()["code"])
        branch = self.split()
        svc = self.service()
        git("pull", "-q", "--ff-only", cwd=self.own)             # the clone stands on main, as the join line leaves it
        code_tip = git("rev-parse", "HEAD", cwd=self.own)
        self.assertEqual(self.mod.lifecycle.checkout_branch(str(self.own)), "main")
        svc.loaded = code_tip
        svc.desired = self.pushed(branch, "knowledge/owner/brand.md", "# Brand\n\nBlue.\n")
        svc.update()
        self.assertEqual(self.mod.lifecycle.checkout_branch(str(self.own)), branch)
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.own), svc.desired)
        self.assertEqual(git("rev-parse", "main", cwd=self.own), code_tip)      # the code branch did not move
        self.assertEqual((svc.loaded, self.restarts), (svc.desired, []))
        svc.desired = self.pushed(branch, "server.py", "# new code\n")         # a deployment onto the ref
        svc.update()
        self.assertEqual((self.restarts, git("rev-parse", "HEAD", cwd=self.own)), ([svc.desired], svc.desired))
        self.assertEqual(self.mod.lifecycle.checkout_branch(str(self.own)), branch)
        ref_tip = svc.desired
        svc.desired = self.pushed("main", "fleet.py", "# a developer\n")       # not on the ref: no fast-forward
        svc.update()
        self.assertEqual((svc.stuck, len(self.restarts)), (svc.desired, 1))
        self.assertEqual(git("rev-parse", "HEAD", cwd=self.own), ref_tip)

    def test_a_new_agent_checkout_starts_on_the_configuration_ref(self):
        """The hub writes the owner's team.json to the ref, so a clone on the code branch does not list the new agent
        yet. The service puts the folder on the ref, and the agent's first session reads the current team.json."""
        self.join_linux()
        branch = self.split()
        self.runtimes("claude")
        svc = self.service()
        job = self.add_agent()[1]["job"]
        self.assertNotIn("scout", self.origin_team()["agents"])                 # the code branch lists it nowhere
        self.assertIn("scout", json.loads(git("--git-dir", str(self.root / "origin.git"), "show",
                                              f"{branch}:team.json"))["agents"])
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["state"], shown["step"]), (job, "done", "sign_in"), shown)
        folder = self.checkout_of()
        self.assertEqual(self.mod.lifecycle.checkout_branch(str(folder)), branch)
        self.assertIn("scout", json.loads((folder / "team.json").read_text())["agents"])

    def test_an_agent_checkout_on_the_code_branch_moves_onto_the_configuration_ref(self):
        """A folder that an earlier install left on the code branch: the install again brings it onto the ref, in the
        place of its own pull."""
        self.join_linux()
        branch = self.split()
        self.runtimes("claude")
        svc = self.service()
        self.agent_user_made("fleet-scout")                 # an earlier install of this agent made its OS user
        folder = self.checkout_of()
        git("clone", "-q", str(self.root / "origin.git"), str(folder))
        (folder / ".git" / "fleet-server").write_text("scout\n")
        job = self.add_agent()[1]["job"]
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["id"], shown["state"], shown["step"]), (job, "done", "sign_in"), shown)
        self.assertEqual(self.mod.lifecycle.checkout_branch(str(folder)), branch)
        self.assertIn("scout", json.loads((folder / "team.json").read_text())["agents"])

    def test_an_agent_checkout_that_cannot_follow_the_ref_fails_the_step(self):
        """A folder with its own changes is never moved: the step says so and the install stops there."""
        self.join_linux()
        self.split()
        self.runtimes("claude")
        svc = self.service()
        self.agent_user_made("fleet-scout")                 # an earlier install of this agent made its OS user
        folder = self.checkout_of()
        git("clone", "-q", str(self.root / "origin.git"), str(folder))
        (folder / ".git" / "fleet-server").write_text("scout\n")
        (folder / "team.json").write_text("{}\n")
        self.add_agent()
        svc.loop(rounds=1)
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"]), ("failed", "checkout"))
        self.assertEqual(shown["detail"], "Scout's copy of Founderizer has changes of its own, and Founderizer "
                                          "leaves it as it is. Put those changes away, then try again.")
        self.assertEqual(self.commands, [])

    # ---- this machine's vault broker onto a release (hubsetup.vault_program_script)

    def broker(self, installed="# the vault, installed\n", checkout="# the vault, released\n"):
        """The broker's installed program and the vault.py of this service's own checkout. The installed copy is
        root-owned and world-readable, as the installer leaves it, so the service reads it with no root at all."""
        one = self.root / "vault-installed.py"
        one.write_text(installed)
        patcher = patch.object(self.mod, "VAULT_PROGRAM", str(one))
        patcher.start()
        self.addCleanup(patcher.stop)
        if checkout is not None:
            (self.own / "vault.py").write_text(checkout)
        return one

    def asked(self):
        """Every time the service asked root to bring the broker up to date, with the whole command."""
        return [inner for inner, _where, _user in self.commands
                if inner[:2] == ["sudo", "-n"] and inner[2:3] == [self.mod.VAULT_HELPER]]

    def test_the_broker_is_asked_to_catch_up_only_when_it_runs_another_vault_py(self):
        """A release reaches every checkout on this machine and never the broker, which runs a root-owned copy
        outside all of them. So the service reads both and asks for nothing while they agree: the whole gate is a
        reading, and it needs no root."""
        self.join_by_script(self.code()["code"])
        svc = self.service()
        self.broker(installed="# the same\n", checkout="# the same\n")
        svc.vault_program()
        self.assertEqual(self.asked(), [])
        self.broker()                                       # the release changed vault.py; the broker has not
        svc.vault_program()
        # The whole command, with no argument: root fetches the program itself, so a wrong reading here can cost
        # root one fetch that finds nothing to do, and nothing else.
        self.assertEqual(self.asked(), [["sudo", "-n", self.mod.VAULT_HELPER]])

    def test_a_program_of_the_keyed_source_runs_every_few_days_also_with_the_same_vault_py(self):
        """A machine whose vault program fetches with its key (vault.py configure --source keyed), or from the hub's
        own repository (local), runs it at VAULT_READ_EVERY even while its vault.py is the release's: the hub's last
        step of the keyed configuration ref waits for each server's read from that source within 7 days (the
        coordinator's validator, VS-S2), and a hub machine tries a failed first run again (the Vault area's nit a). A
        program of the git:// source still runs only when vault.py changed. A bug here makes that last step wait for
        weeks."""
        self.join_by_script(self.code()["code"])
        svc = self.service()
        self.broker(installed="# the same\n", checkout="# the same\n")
        program = self.root / "fleet-vault-program"
        program.write_text("#!/bin/sh\n# Founderizer\n" + vault.PROGRAM_SOURCE_MARK + "git)\n")
        with patch.object(self.mod, "VAULT_HELPER", str(program)):
            svc.vault_program()
            self.assertEqual(self.asked(), [])                      # another source: as before
            program.write_text("#!/bin/sh\n# Founderizer\n" + self.mod.VAULT_KEYED_MARK + ": the hub's code\n")
            svc.vault_program()
            svc.vault_program()
            self.assertEqual(len(self.asked()), 1)                  # once, then not again within the days
            start = svc.clock()
            svc.clock = lambda: start + self.mod.VAULT_READ_EVERY
            svc.vault_program()
            self.assertEqual(len(self.asked()), 2)
        self.assertEqual(self.mod.VAULT_READ_MARKS, (vault.PROGRAM_SOURCE_MARK + "keyed)",
                                                     vault.PROGRAM_SOURCE_MARK + "local)"))
        local = self.service()
        program.write_text("#!/bin/sh\n# Founderizer\n" + self.mod.VAULT_READ_MARKS[1] + ": the hub's own repository\n")
        with patch.object(self.mod, "VAULT_HELPER", str(program)):
            local.vault_program()
            self.assertEqual(len(self.asked()), 3)              # asked() reads VAULT_HELPER: inside the patch

    def test_a_machine_with_no_broker_and_a_mac_are_never_asked(self):
        """A Mac's vault is the signed app, which Founderizer updates itself, and a server the owner gave no broker
        has nothing to bring up to date."""
        self.join_by_script(self.code()["code"])
        svc = self.service()
        self.broker().unlink()                              # no installed program: this machine has no broker
        svc.vault_program()
        self.assertEqual(self.asked(), [])
        mac = self.service(platform="darwin", report=False)
        self.broker()
        mac.vault_program()
        self.assertEqual(self.asked(), [])

    def test_a_try_that_did_not_settle_it_waits_before_it_is_made_again(self):
        """No network, or a broker that did not come up and kept the program that was serving: the machine tries
        again, and not once a round. A broker that stays behind is what `/ui/health` raises `vault_behind` for."""
        self.join_by_script(self.code()["code"])
        refused = "fleet-vault-program: the broker did not come up on the new vault.py"
        svc = self.service(answers={"sudo -n " + self.mod.VAULT_HELPER: (5, "", refused)})
        self.broker()
        with contextlib.redirect_stderr(io.StringIO()) as said:
            svc.vault_program()
            svc.vault_program()
        self.assertEqual(len(self.asked()), 1)
        # What the command itself said, and not the installer line: that one is for sudo refusing the command.
        self.assertIn(refused, said.getvalue())
        self.assertNotIn("run the join line again", said.getvalue())
        svc.clock = lambda: 1000.0 + self.mod.VAULT_EVERY + 1
        with contextlib.redirect_stderr(io.StringIO()):
            svc.vault_program()
        self.assertEqual(len(self.asked()), 2)

    def test_a_machine_whose_installer_put_that_command_nowhere_is_told_to_join_again(self):
        """sudo refusing the command is not the command refusing the work: a machine whose installers are older
        than it needs its join line run again, which is what `/ui/health` says too."""
        self.join_by_script(self.code()["code"])
        svc = self.service(answers={"sudo -n " + self.mod.VAULT_HELPER:
                                    (1, "", "sudo: a password is required")})
        self.broker()
        with contextlib.redirect_stderr(io.StringIO()) as said:
            svc.vault_program()
        self.assertIn("run the join line again on mini", said.getvalue())

    def test_the_loop_asks_when_this_machine_has_no_job(self):
        """It rides the same idle round as the checkout's own update, so a machine that is working is never held up
        by it."""
        self.join_by_script(self.code()["code"])
        svc = self.service()
        self.broker()
        svc.loop(rounds=1)
        self.assertEqual(len(self.asked()), 1)

    def test_a_server_that_left_waits(self):
        self.join_by_script(self.code()["code"])
        self.owner("/ui/servers/mini/remove", base_sha256=self.team_sha())
        slept = []
        svc = self.service(report=False)
        svc.sleep = slept.append
        svc.loop(rounds=1)
        self.assertEqual(slept, [600])

    # ---- a program that the fleet downloads at its pin: Grok Build, OpenCode (the AI providers build, lane C)
    def pinned_job(self, svc, runtime="opencode", sign_in="none"):
        """The job of an agent whose program the fleet downloads at its pin. Today's hub gives none (lane B2 of the
        AI providers build makes it), so the job of a Claude agent stands in for it, with the runtime and the sign_in
        field that such a job has."""
        job = self.add_agent()[1]["job"]
        hub.q("UPDATE server_jobs SET runtime=? WHERE id=?", (runtime, job))
        status, answer = svc.hub.call("GET", "/server/mini/jobs")
        self.assertEqual((status, [j["id"] for j in answer.get("jobs") or []]), (200, [job]), answer)
        return dict(answer["jobs"][0], **({"sign_in": sign_in} if sign_in else {}))

    def pinned_machine(self, svc, to_hub=True):
        """The machine of a pinned program: `fleet.py install-pinned`, as the agent in its checkout, takes the next
        answer of self.downloads, (code, out, err), and with none left it puts a program at the pin's path in the
        agent's real home of this test, mode 755, and prints that path. The look for that program runs for real.
        Returns each post of the job, (state, step, detail), in its order; they reach the hub only with to_hub."""
        self.downloads, run, posted, post = [], svc.run, [], svc.post

        def machine(argv, cwd=None, timeout=120, env=None):
            user, folder, inner = self.becomes(argv)
            if inner[:3] == ["/bin/sh", "-c", '[ -f "$1" ] && [ -x "$1" ]'] or inner[:4] == ["mkdir", "-p", "-m", "700"]:
                return self.mod.Service.command(inner, timeout=timeout)
            if inner[1:3] == ["fleet.py", "install-pinned"]:
                self.commands.append((inner, folder or cwd, user))
                self.assertEqual(timeout, 900)
                if self.downloads:
                    return self.downloads.pop(0)
                program = Path(self.mod.lifecycle.pinned_path(inner[3], self.made[user]))
                program.parent.mkdir(parents=True, exist_ok=True)
                program.write_text("#!/bin/sh\n")
                program.chmod(0o755)
                return 0, f"{program}\n", ""
            return run(argv, cwd=cwd, timeout=timeout, env=env)

        def record(job, state, step, detail, **kwargs):
            posted.append((state, step, detail))
            return post(job, state, step, detail, **kwargs) if to_hub else 200
        svc.run, svc.post = machine, record
        return posted

    def test_a_pinned_program_comes_from_the_agents_own_checkout_and_needs_no_sign_in(self):
        self.join_linux()
        svc = self.service()
        posted = self.pinned_machine(svc)
        job = self.pinned_job(svc)
        svc.work(job)
        shown = self.servers()[1]["mini"]["job"]
        # no sign-in ran, so the job ends at its service and not at a sign-in (T-13011: the hub reads that as one)
        self.assertEqual((shown["state"], shown["step"], shown["detail"]),
                         ("done", "service", "Scout runs on mini. Open it to finish its setup."))
        # the checkout comes before the runtime, because fleet.py of that checkout downloads it; no sign-in step
        self.assertEqual([step for _state, step, _detail in posted],
                         ["user", "checkout", "runtime", "runtime", "service", "service"])
        self.assertEqual([detail for _state, step, detail in posted if step == "runtime"],
                         ["Looking for OpenCode.", "Installing OpenCode."])
        folder, program = str(self.checkout_of()), self.mod.lifecycle.pinned_path("opencode", self.made["fleet-scout"])
        self.assertEqual(program, f"{self.homes}/fleet-scout/.fleet/runtimes/opencode-"
                                  f"{self.mod.onboard.PINNED['opencode']['version']}/opencode")
        ran = [(argv[1:] if argv[0] == sys.executable else argv, cwd, user) for argv, cwd, user in self.commands]
        self.assertEqual(ran, [(["fleet.py", "install-pinned", "opencode"], folder, "fleet-scout"),
                               (["fleet.py", "key", "scout"], folder, "fleet-scout"),
                               (["fleet.py", "service", "scout"], folder, "fleet-scout"),
                               (["systemctl", "--user", "enable", "--now", "fleet-scout.service"], None, "fleet-scout"),
                               (["-c", self.mod.PINNED_ANSWERS, "opencode", program], folder, "fleet-scout")])
        self.assertEqual(oct(os.stat(program).st_mode & 0o777), "0o755")
        self.assertEqual(oct(os.stat(Path(self.made["fleet-scout"]) / ".fleet").st_mode & 0o777), "0o700")
        # the same job again with no sign_in field: the program that is there is taken with no download, and a
        # runtime with no sign-in of its own has no such step either
        self.commands.clear()
        posted.clear()
        hub.q("UPDATE server_jobs SET state='running' WHERE id=?", (job["id"],))
        svc.work({k: v for k, v in job.items() if k != "sign_in"})
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.assertEqual([step for _state, step, _detail in posted], ["user", "checkout", "runtime", "service", "service"])
        self.assertEqual([argv[1:3] for argv, _cwd, _user in self.commands if argv[0] == sys.executable],
                         [["fleet.py", "key"], ["fleet.py", "service"], ["-c", self.mod.PINNED_ANSWERS]])

    def test_a_program_of_that_name_on_a_path_is_never_taken(self):
        self.join_linux()
        self.present = {"claude", "codex", "grok", "opencode"}      # each one answers `command -v`, in ~/.local/bin
        svc = self.service()
        self.pinned_machine(svc)
        self.agent_user_made("fleet-scout")
        home = self.made["fleet-scout"]
        self.assertIsNone(svc.agent_exe("opencode", "fleet-scout"))
        self.assertIsNone(svc.agent_exe("grok", "fleet-scout"))
        self.assertEqual(svc.agent_exe("codex", "fleet-scout"), f"{home}/.local/bin/codex")       # as before
        program = Path(self.mod.lifecycle.pinned_path("grok", home))
        program.parent.mkdir(parents=True)
        program.write_text("#!/bin/sh\n")
        program.chmod(0o644)
        self.assertIsNone(svc.agent_exe("grok", "fleet-scout"))             # there, but it cannot run
        program.chmod(0o755)
        self.assertEqual(svc.agent_exe("grok", "fleet-scout"), str(program))
        # this service's own user (an agent from before the move): its own ~/.local/bin is no pin either
        (self.home / ".local" / "bin").mkdir(parents=True)
        (self.home / ".local" / "bin" / "opencode").write_text("#!/bin/sh\n")
        (self.home / ".local" / "bin" / "opencode").chmod(0o755)
        self.assertIsNone(svc.agent_exe("opencode"))
        # and the install downloads the pinned program although the agent's PATH has one of that name
        svc.work(self.pinned_job(svc))
        self.assertEqual(self.servers()[1]["mini"]["job"]["state"], "done")
        self.assertEqual([argv[1:] for argv, _cwd, _user in self.commands if argv[1:3] == ["fleet.py", "install-pinned"]],
                         [["fleet.py", "install-pinned", "opencode"]])

    def test_t12989_4_the_agents_own_runtime_comes_first_and_every_runtime_runs_in_its_manager(self):
        """Tess T-12989 finding 4. Bug: the look finds a system-wide /usr/bin/claude before the agent's own
        ~/.local/bin/claude (worker-1 has both), so the server reads another copy than the agent runs; and a runtime
        outside the agent's home runs as sudo's child, outside its manager, though it reads settings that the agent
        writes and that can name commands."""
        self.join_linux()
        svc = self.service()
        self.agent_user_made("fleet-scout")
        raw = []
        def run(argv, cwd=None, timeout=120, env=None):
            raw.append([str(a) for a in argv])
            inner = self.becomes(argv)[2]
            look = inner[:2] == ["/bin/sh", "-c"] and "command -v" in inner[2]
            return (0, "/usr/bin/claude", "") if look else (0, "", "")
        svc.run = run
        self.assertEqual(svc.agent_exe("claude", "fleet-scout"), "/usr/bin/claude")
        look = self.becomes(raw[-1])[2]
        # the look itself, by the real shell: the agent's own copy first, then the machine's PATH
        home, system = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, str(home), True)
        self.addCleanup(shutil.rmtree, str(system), True)
        for folder in (home / ".local" / "bin", system):
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "claude").write_text("#!/bin/sh\n")
            (folder / "claude").chmod(0o755)
        def found():
            out = subprocess.run(look, env={"HOME": str(home), "PATH": str(system)}, capture_output=True, text=True,
                                 timeout=30)
            return out.stdout.strip()
        self.assertEqual(found(), f"{home}/.local/bin/claude")
        (home / ".local" / "bin" / "claude").chmod(0o644)       # there, but it cannot run
        self.assertEqual(found(), f"{system}/claude")
        (home / ".local" / "bin" / "claude").unlink()
        self.assertEqual(found(), f"{system}/claude")
        # a runtime that the look found runs in the agent's manager, wherever it lies; other commands as before
        def in_manager(argv):           # from the agent's home (Tess T-13046 finding 1)
            wraps = self.mod.in_manager(self.made.get("fleet-scout", "/home/fleet-scout"))
            return any(argv[i:i + len(wraps)] == wraps for i in range(len(argv)))
        raw.clear()
        svc.agent_run("fleet-scout")(["/usr/bin/claude", "auth", "status"])
        self.assertTrue(in_manager(raw[-1]), raw[-1])
        svc.agent_run("fleet-scout")(["cat", "/etc/hostname"])
        self.assertFalse(in_manager(raw[-1]), raw[-1])
        # Codex's sign-in, with a program outside the agent's home
        class Login:
            def __init__(inner, argv, stdout=None, **_):
                raw.append([str(a) for a in argv])
                os.write(stdout, b"Open https://auth.openai.com/codex/device\nEnter ABCD-12345\n")
            def poll(inner):
                return 0
        svc.popen = Login
        svc.post = lambda *a, **kw: None
        svc.wait_signed_in = lambda *a, **kw: None
        svc.agent_sh = lambda *a, **kw: (0, "", "")
        raw.clear()
        svc.codex_sign_in({"id": 1}, "/usr/bin/codex", "fleet-scout")
        self.assertEqual(self.becomes(raw[-1])[2], ["/usr/bin/codex", "login", "--device-auth"])
        self.assertTrue(in_manager(raw[-1]), raw[-1])

    def test_a_download_that_could_not_reach_the_internet_is_tried_again_and_no_other_failure_is(self):
        self.join_by_script(self.code()["code"])
        svc = self.service()
        posted = self.pinned_machine(svc, to_hub=False)
        self.agent_user_made("fleet-scout")
        offline = (1, "", "fleet: OpenCode 2.2.5 could not be downloaded (registry.npmjs.org: URLError)\n")
        job = {"id": 7, "kind": "install", "agent": "scout", "runtime": "opencode", "sign_in": "none"}
        again = "OpenCode did not install. Try again."
        for downloads, tries, words in (
                ([offline], 2, None),
                ([offline] * 4, 4, "OpenCode did not install: mini could not reach the internet. Try again when it can."),
                ([(1, "", "fleet: OpenCode 2.2.5 could not be downloaded (registry.npmjs.org: HTTPError; "
                          "registry.npmjs.org: TimeoutError)\n")] * 4, 4,
                 "OpenCode did not install: mini could not reach the internet. Try again when it can."),
                ([(1, "", "fleet: the download of OpenCode 2.2.5 does not match the digest of its pin\n")], 1, again),
                ([(1, "", "fleet: OpenCode 2.2.5 could not be downloaded (registry.npmjs.org: HTTPError)\n")], 1, again),
                ([(1, "", "fleet: OpenCode was not installed: OSError\n")], 1, again),
                ([(0, "/usr/local/bin/opencode\n", "")], 1, again)):        # a path that is not the pin's
            shutil.rmtree(Path(self.made["fleet-scout"]) / ".fleet", ignore_errors=True)
            self.commands.clear()
            posted.clear()
            self.downloads[:] = downloads
            with contextlib.redirect_stdout(io.StringIO()) as log:
                try:
                    said, exe = None, svc.runtime_step(job, "opencode", "fleet-scout")
                except self.mod.StepFailed as e:
                    said, exe = (e.step, str(e)), None
            self.assertEqual(len(self.commands), tries, downloads)
            self.assertEqual(said, words and ("runtime", words), downloads)
            self.assertEqual(exe, None if words else self.mod.lifecycle.pinned_path("opencode", self.made["fleet-scout"]))
            self.assertEqual(posted, [("running", "runtime", "Looking for OpenCode.")] +
                             [("running", "runtime", "Installing OpenCode.")] * tries)
            # the program's own words are in this service's log, once for each try, and never in the job's line
            self.assertEqual(log.getvalue().count("job 7: OpenCode 2.2.5 did not install (try "), len(downloads[:tries]))
            self.assertIn(downloads[0][2].strip() or downloads[0][1].strip(), log.getvalue())

    def test_a_program_that_does_not_answer_initialize_fails_the_job_at_its_runtime_step(self):
        self.join_linux()
        svc = self.service(answers={" ".join([sys.executable, "-c", self.mod.PINNED_ANSWERS]):
                                    (1, "", "the program gave no model list: TimeoutError\n")})
        posted = self.pinned_machine(svc)
        with contextlib.redirect_stderr(io.StringIO()) as log:
            svc.work(self.pinned_job(svc, "grok"))
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"], shown["detail"]),
                         ("failed", "runtime", "Grok did not install. Try again."))
        program = self.mod.lifecycle.pinned_path("grok", self.made["fleet-scout"])
        self.assertIn(f"runtime: Grok at {program} did not answer initialize: the program gave no model list: "
                      f"TimeoutError", log.getvalue())
        self.assertEqual([step for _state, step, _detail in posted],
                         ["user", "checkout", "runtime", "runtime", "service", "runtime"])

    def test_a_mac_makes_nothing_for_a_pinned_program(self):
        """The pins are Linux programs: the hub gives such a job to a Linux server only, and a Mac fails it before
        any step."""
        self.join_by_script(self.code()["code"])
        svc = self.service(platform="darwin")
        posted = self.pinned_machine(svc)
        with contextlib.redirect_stderr(io.StringIO()):
            svc.work(self.pinned_job(svc))
        self.assertEqual(posted, [("failed", "runtime", "OpenCode did not install. Try again.")])
        self.assertEqual((self.commands, self.made), ([], {}))
        self.assertFalse((self.home / "fleet-scout").exists())

    def test_the_reading_says_that_this_service_installs_an_agent_of_a_model_account(self):
        """The hub refuses an agent of a model account on a server whose reading lacks the word (spec 3.10): its
        service would run that agent's sign-in, and it knows no pinned program."""
        self.join_by_script(self.code()["code"])
        self.service()
        reported = json.loads(hub.q1("SELECT data FROM server_status WHERE server='mini'")["data"])
        self.assertIn("model_accounts", reported["features"])
        self.assertIn(self.mod.MODEL_ACCOUNTS, self.mod.lifecycle.FEATURES)      # the helper's word is the same

    def test_the_install_lines_name_the_provider_that_the_owner_picked_and_never_the_program(self):
        """His answer 12 to the AI providers' pictures (14 November 2026): the AI of such an agent is the provider
        he picked, "Gemini" or "Model server", never "OpenCode". The hub writes it into the job (`provider_label`);
        a label of another program's provider, or of none, keeps the runtime's own word."""
        self.join_linux()
        svc = self.service(answers={" ".join([sys.executable, "-c", self.mod.PINNED_ANSWERS]):
                                    (1, "", "the program gave no model list: TimeoutError\n")})
        posted = self.pinned_machine(svc)
        job = self.pinned_job(svc)
        self.agent_user_made("fleet-scout")
        refused = (1, "", "fleet: the download of OpenCode 2.2.5 does not match the digest of its pin\n")
        for runtime, named, label in (("opencode", "Gemini", "Gemini"), ("opencode", "OpenRouter", "OpenRouter"),
                                      ("opencode", "Model server", "Model server"),
                                      ("opencode", "Grok", "OpenCode"),         # the provider of another program
                                      ("opencode", "Claude Code", "OpenCode"), ("opencode", 7, "OpenCode"),
                                      ("opencode", None, "OpenCode"), ("grok", "Grok", "Grok"),
                                      ("grok", "Gemini", "Grok")):
            posted.clear()
            self.downloads[:] = [refused]
            one = dict(job, runtime=runtime, **({"provider_label": named} if named is not None else {}))
            with contextlib.redirect_stdout(io.StringIO()) as log, self.assertRaises(self.mod.StepFailed) as said:
                svc.runtime_step(one, runtime, "fleet-scout")
            self.assertEqual([detail for _state, _step, detail in posted],
                             [f"Looking for {label}.", f"Installing {label}."], named)
            self.assertEqual(str(said.exception), f"{label} did not install. Try again.", named)
            self.assertIn(f"job {job['id']}: {self.mod.LABELS[runtime]} ", log.getvalue())    # its log: the program
        # the whole job, to a program that does not answer: the line on the hub names the provider too
        posted.clear()
        with contextlib.redirect_stderr(io.StringIO()):
            svc.work(dict(job, provider_label="Gemini"))
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"], shown["detail"]),
                         ("failed", "runtime", "Gemini did not install. Try again."))
        self.assertEqual([detail for _state, step, detail in posted if step == "runtime"],
                         ["Looking for Gemini.", "Installing Gemini.", "Gemini did not install. Try again."])

    def test_a_job_with_no_sign_in_runs_no_sign_in_step_for_a_runtime_that_has_one(self):
        """`"sign_in": "none"` alone keeps an agent of a key from the sign-in step of a runtime that has one: Claude
        Code here, and Grok Build once it has its own sign-in (step 4)."""
        self.join_linux()
        svc = self.service(life=FakeLife(signed_in=False, after=10 ** 6))      # a sign-in would be needed
        posted = self.pinned_machine(svc)
        self.assertTrue(self.mod.lifecycle.runtime_fact("claude", "sign_in"))
        svc.work(self.pinned_job(svc, "claude"))
        shown = self.servers()[1]["mini"]["job"]
        self.assertEqual((shown["state"], shown["step"], shown["detail"]),
                         ("done", "service", "Scout runs on mini. Open it to finish its setup."))
        self.assertEqual([step for _state, step, _detail in posted], ["user", "runtime", "checkout", "service", "service"])
        self.assertIsNone(hub.q1("SELECT id FROM signin_jobs WHERE agent='scout'"))


class InstallRetries(unittest.TestCase):
    """T-35: an install that could not reach the internet. The owner saw "Codex did not install: npm could not reach
    the registry (ETIMEDOUT)." with nothing tried again, and an installer's own text as the line. The runtime step now
    runs the vendor installer again by itself, three times, and the job's line says what failed in plain words; the
    installer's own words go to the service's log."""

    OFFLINE = "curl: (6) Could not resolve host: chatgpt.com"

    def service(self, answers):
        """A Linux server service with the hub, the agent's user and the installer stood in for. `answers` are what
        each run of the installer gives, the last one again for every later run."""
        import server
        self.posts, self.sleeps, self.tries = [], [], []

        class Hub:
            def call(inner, method, path, body=None, timeout=30):
                self.posts.append(body)
                return 200, {}

        def run(argv, cwd=None, timeout=120, env=None):
            words = " ".join(map(str, argv))
            if list(argv[:3]) == ["sudo", "-n", server.AGENT_HELPER]:
                return 0, "", ""            # the root helper of the installers: the agent's own user is there
            if "command -v" in words:       # the agent's runtime: there once an installer run ended well
                return (0, "/home/fleet-echo/.local/bin/codex", "") if 0 in self.tries else (1, "", "")
            if "install.sh" in words:
                code, out, err = answers[min(len(self.tries), len(answers) - 1)]
                self.tries.append(code)
                return code, out, err
            return 1, "", ""
        return server.Service({"name": "vps-2"}, Hub(), kit=str(Path(tempfile.gettempdir()) / "no-kit"),
                              home=tempfile.gettempdir(), run=run, sleep=self.sleeps.append, platform="linux",
                              life=FakeLife(), users=lambda user: (4000, "/home/" + user))

    def install(self, answers):
        """One install job's runtime step, through Service.work as the loop runs it: (its log, the job's last post)."""
        svc, log = self.service(answers), io.StringIO()
        with patch.object(svc, "checkout_step", side_effect=AssertionError("the job went on")), \
                contextlib.redirect_stdout(log):
            svc.work({"id": 7, "kind": "install", "agent": "echo", "runtime": "codex"})
        return log.getvalue(), self.posts[-1]

    def test_a_network_error_is_tried_again_until_the_installer_gets_through(self):
        import server
        svc = self.service([(1, "", self.OFFLINE), (1, "", "npm ERR! code ETIMEDOUT"), (0, "installed", "")])
        with contextlib.redirect_stdout(io.StringIO()):
            exe = svc.runtime_step({"id": 7}, "codex", "fleet-echo")
        self.assertEqual(exe, "/home/fleet-echo/.local/bin/codex")
        self.assertEqual(self.tries, [1, 1, 0])
        self.assertEqual(self.sleeps, [server.onboard.NETWORK_WAIT] * 2)
        # one line for every try, without the version: the tries are the log's (T-35)
        self.assertEqual([p["detail"] for p in self.posts], ["Looking for Codex."] + ["Installing Codex."] * 3)
        self.assertEqual({p["state"] for p in self.posts}, {"running"})        # the page stays on its moving words

    def test_three_network_errors_more_and_the_job_says_so_in_plain_words(self):
        import server
        log, last = self.install([(1, "", "npm ERR! code ETIMEDOUT\nnpm ERR! network request failed")])
        self.assertEqual(self.tries, [1, 1, 1, 1])
        self.assertEqual(len(self.sleeps), 3)
        self.assertEqual((last["state"], last["step"], last["detail"]),
                         ("failed", "runtime", "Codex did not install: vps-2 could not reach the internet. Try again when it can."))
        # the installer's own words are in the service's log, once for each try, and never in the job's line
        self.assertEqual([line.split(":")[0] for line in log.splitlines()], ["job 7"] * 4)
        self.assertIn(f"Codex {server.onboard.RUNTIME_PINS['codex']} did not install (try 4 of 4, a network error): "
                      "npm ERR! code ETIMEDOUT", log)

    def test_sub_uids_that_hold_a_host_uid_stop_the_account_step_in_its_own_words_and_the_detail_goes_to_the_log(self):
        """R06: an agent user whose /etc/subuid range holds a UID of the server stops its install at the account step,
        in the words of an account that could not be made, which the app shows already; the sub-uid detail goes to the
        service's log only, so no new sentence reaches the owner's screen."""
        import server
        svc, err = self.service([(0, "installed", "")]), io.StringIO()
        fault = "EgressSubuidOverlap: fleet-echo subuid 1000-1099 overlaps /etc/passwd UID 1050"
        with patch.object(server, "check_agent_subuid", lambda user: fault), contextlib.redirect_stderr(err), \
                patch.object(svc, "checkout_step", side_effect=AssertionError("the job went on")):
            svc.work({"id": 7, "kind": "install", "agent": "echo", "runtime": "codex"})
        last = self.posts[-1]
        self.assertEqual((last["state"], last["step"]), ("failed", "user"))
        self.assertEqual(last["detail"], f"{server.shown_name('echo')}'s account on vps-2 could not be made. Run the "
                                         f"join line again on vps-2.")
        self.assertIn(fault, err.getvalue())

    def test_a_browser_user_whose_sub_uids_hold_another_uid_is_not_ready(self):
        """R05 with R06: the browser user that the helper made (ports.browser_account, `fbr-<agent>` past 32 bytes)
        has its sub-uids checked as an agent user's are, by its own name, and a range that holds a UID of the server or
        another user's stops its step with that detail, which the reading tries again later. Believable bugs: no check
        after the helper, or a check of the agent's user, and a browser user shares host UIDs with no word of it."""
        import server
        svc, asked = self.service([(0, "", "")]), []
        fault = "EgressSubuidOverlap: fleet-browser-echo subuid 165536-231071 overlaps fleet-bo (150000-215535)"
        long = "fleet-" + "a" * 26
        with patch.object(server, "check_agent_subuid", lambda user: asked.append(user) or fault):
            for agent in ("fleet-echo", long):
                with self.assertRaises(server.StepFailed) as said:
                    svc.prepare_browser_user(agent)
                self.assertIn(fault, str(said.exception))
        self.assertEqual(asked, ["fleet-browser-echo", "fbr-" + "a" * 26])
        with patch.object(server, "check_agent_subuid", lambda user: None):
            svc.prepare_browser_user("fleet-echo")

    def test_any_other_failure_is_not_tried_again(self):
        log, last = self.install([(1, "", "error: this system is not supported: linux armv6l")])
        self.assertEqual((self.tries, self.sleeps), ([1], []))
        self.assertEqual((last["state"], last["detail"]), ("failed", "Codex did not install. Try again."))
        self.assertIn("try 1 of 4): error: this system is not supported", log)

    def test_what_reads_as_a_network_error(self):
        import onboard
        for text in (self.OFFLINE, "npm ERR! code EAI_AGAIN", "Error: connect ECONNREFUSED 104.18.0.1:443",
                     "curl: (28) Failed to connect to github.com port 443 after 300000 ms: Couldn't connect to server",
                     "curl: (56) Recv failure: Connection reset by peer",
                     "wget: unable to resolve host address 'downloads.claude.ai'",
                     "ssh: Temporary failure in name resolution"):
            self.assertTrue(onboard.network_failure(text), text)
        for text in ("", None, "error: this system is not supported: linux armv6l", "No space left on device",
                     "curl: (22) The requested URL returned error: 404"):
            self.assertFalse(onboard.network_failure(text), text)


class JoinLineStops(unittest.TestCase):
    """**A VPS's join line stops when its join script does not come** (the plan install-auto-repair, part 1, and its
    live check of 17 November 2026): `curl ... | sh` ends with the status of `sh`, and an `sh` that reads no script
    ends with 0, so a hub that did not answer at that moment made a join step that passed. The line runs here under
    this machine's `/bin/sh` and under dash, which is `/bin/sh` on Ubuntu and Debian, with stand-ins for `tailscale`
    and `curl` first on its PATH."""

    CODE = "ABCD-EFGH-JKLM"
    ADDRESS = "100.64.0.9"
    APP = Path(hub.CODE_DIR) / "app"                # the apps' folder, which the published repository never has
    NO_APP = "the apps' folder app/ is not in this tree (the published repository has none)"

    def line(self, kind="linux", tags=("tag:fleet",)):
        with patch.object(hub, "hub_address", lambda: (self.ADDRESS, 8765)):
            return hub.join_line(self.CODE, kind, list(tags) if tags else None)

    def run_line(self, curl):
        """The line under each shell, with a `tailscale` that is signed in and a `curl` whose program is `curl`:
        {shell: (status, output, errors)}."""
        folder = Path(tempfile.mkdtemp(prefix="join-line-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        for name, text in (("tailscale", '#!/bin/sh\n[ "$1" = status ] && exit 0\nexit 9\n'), ("curl", curl)):
            (folder / name).write_text(text)
            (folder / name).chmod(0o700)
        ran = {}
        for shell in ("/bin/sh", "/bin/dash"):
            if os.path.exists(shell):
                done = subprocess.run([shell, "-c", self.line()], capture_output=True, text=True, timeout=60,
                                      stdin=subprocess.DEVNULL, env={"PATH": f"{folder}:/usr/bin:/bin", "LC_ALL": "C"})
                ran[shell] = (done.returncode, done.stdout, done.stderr)
        self.assertIn("/bin/sh", ran)
        return ran

    def unreached(self):
        return (f"Founderizer join stopped: This machine cannot reach the Founderizer hub at http://{self.ADDRESS}:8765. "
                "Check that Tailscale is connected, and run the line again.")

    def test_a_join_script_that_does_not_come_stops_the_line_with_the_sentence_of_join_sh(self):
        failed = ("#!/bin/sh\necho \"curl: (7) Failed to connect to 100.64.0.9 port 8765 after 2 ms: Couldn't "
                  "connect to server\" >&2\nexit 7\n")
        for shell, (status, out, err) in self.run_line(failed).items():
            self.assertEqual(status, 1, shell)
            self.assertEqual(out, "", shell)                            # no script ran
            self.assertEqual(err.splitlines(), ["curl: (7) Failed to connect to 100.64.0.9 port 8765 after 2 ms: "
                                                "Couldn't connect to server", self.unreached()], shell)

    def test_a_join_script_that_a_curl_cuts_in_the_middle_of_a_line_still_ends_the_line_with_a_failure(self):
        """The part that came runs, as with the line before; then `exit 1` on a line of its own (a review of
        17 November 2026: without the empty line before it, "echo par" and "exit 1" ran as "echo parexit 1")."""
        cut = "#!/bin/sh\nprintf 'echo first\\necho par'\necho 'curl: (18) transfer closed' >&2\nexit 18\n"
        for shell, (status, out, err) in self.run_line(cut).items():
            self.assertEqual((status, out.splitlines(), err.splitlines()[-1]), (1, ["first", "par"], self.unreached()),
                             shell)

    def test_a_join_script_that_comes_runs_as_before_with_the_code_in_its_environment(self):
        # the script reads its own standard input to its end, as a script that `sh` reads from a pipe does
        script = "#!/bin/sh\necho 'echo ran with $FLEET_JOIN; cat; echo end of the input; exit 3'\n"
        for shell, (status, out, err) in self.run_line(script).items():
            self.assertEqual((status, out.splitlines(), err), (3, [f"ran with {self.CODE}", "end of the input"], ""),
                             shell)

    @unittest.skipUnless(APP.is_dir(), NO_APP)
    def test_a_macs_line_keeps_the_one_shape_that_the_macs_installer_takes(self):
        """The Mac's installer runs only a line of one shape (setup.sh `join`; `MacInstallerLink` in the app), and it
        refuses every other: a Mac's line that took the VPS's stop would end every Mac's link. (The VPS line's words
        of INSTALL-PROMPT.md B3 are test_hub_install.PromptThroughSudo's.)"""
        shape = re.search(r"grep -Eq '(\^curl [^']+)' \|\|", (self.APP / "Installer" / "setup.sh").read_text())
        self.assertIsNotNone(shape)
        self.assertRegex(self.line(kind="mac", tags=None), shape[1])

    @unittest.skipUnless(APP.is_dir(), NO_APP)
    def test_the_sentence_is_one_that_the_app_tries_again_after(self):
        """The app reads a stop by its mark (`InstallPlan.stopMarks`) as `installer_stopped`, and by the rows of
        `InstallCause` as `hub_no_answer`, which `InstallRetry` tries again for a join: the sentence must carry both,
        in the app's own words, so that every app since the retries (Founderizer 0.1.290) tries again."""
        core = self.APP / "Sources" / "FleetCore"
        marks = re.search(r"static let stopMarks = \[([^\]]+)\]", (core / "MachineInstall.swift").read_text())
        self.assertIsNotNone(marks)
        sentence = self.unreached()
        mark = next((m for m in re.findall(r'"([^"]+)"', marks[1]) if m in sentence), None)
        self.assertTrue(mark and sentence.startswith(mark), sentence)
        # InstallCause.of(sentence:): the words after the mark, and the first row that they hold, in the rows' order
        rows = re.findall(r'Row\(part: "([^"]+)", cause: \.(\w+)(, whole: true)?\)',
                          (core / "InstallCause.swift").read_text())
        said = sentence.split(mark)[-1].strip().lower()
        first = next((cause for part, cause, whole in rows if (said == part if whole else part in said)), None)
        self.assertEqual(first, "hubNoAnswer", said)
        self.assertIn(sentence, self.line())


class CodeOverHubPort(OwnerAPI):
    """**The fleet's code over the hub's own port** (owner feature code_over_hub_port; the plan install-auto-repair,
    part 2): git's smart HTTP protocol, read only, for the repository that the git service serves, through the real
    `git http-backend`; and the framing rules that keep a kept connection whole. A stand-in program in the place of
    git shows what no real git does on cue: an answer that never ends, one of 48 MiB, one that git cuts off."""

    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="fleet-code-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        for patcher in (patch.dict(os.environ, {"HOME": str(self.root)}),       # the git service's base path
                        patch.object(hub, "served_repository", lambda: "fleet-pilot.git"),
                        patch.dict(hub.CODE_KEYED, {"unsure": False})):     # a hub whose start got git's answer
            patcher.start()
            self.addCleanup(patcher.stop)
        self.kit = self.root / "seed"
        git("init", "-q", str(self.kit))
        (self.kit / "README").write_text("seed\n")
        git("add", "-A", cwd=self.kit)
        git("commit", "-q", "-m", "seed", cwd=self.kit)
        self.served = self.root / "fleet-pilot.git"
        git("clone", "-q", "--bare", str(self.kit), str(self.served))
        (self.served / "git-daemon-export-ok").touch()          # as hubsetup.py marks the fleet's repository
        self.url = self.base + "/code/fleet-pilot.git"
        self.client = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and "proxy" not in k.lower()}
        self.client.update(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1", HOME=str(self.root))
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # ---- helpers
    def git_client(self, *args, cwd=None, env=None):
        return subprocess.run(["git", "-c", "protocol.version=2", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                              cwd=cwd, env=env or self.client, capture_output=True, text=True, timeout=60)

    def status(self, path, method="GET", body=None, headers=None):
        request = urllib.request.Request(self.base + path, data=body, method=method, headers=headers or {})
        try:
            with self.opener.open(request, timeout=30) as answer:
                answer.read()
                return answer.status
        except urllib.error.HTTPError as answer:
            with answer:
                return answer.code

    def raw(self, head, body=b""):
        """One request as bytes, on a connection of its own: the answer's status, after the hub closed the connection
        (a recv that times out fails the test)."""
        port = self.server.server_port
        with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
            conn.sendall(head.replace("HOST", f"127.0.0.1:{port}").encode() + body)
            data = b""
            while chunk := conn.recv(65536):
                data += chunk
        return int(data.split(b" ", 2)[1])

    def stand_in(self, script):
        """The program in the place of `git http-backend`: `sh -c script`."""
        patcher = patch.object(hub, "CODE_BACKEND", ["sh", "-c", script])
        patcher.start()
        self.addCleanup(patcher.stop)

    def runs_free(self):
        """Every run of git's has ended: all of CODE_RUNS can be taken (and is given back). The hub's thread gives its
        run back after the client read the answer's end, so this reads again, up to 200 times."""
        for _ in range(200):
            taken = 0
            while taken < 9 and hub.CODE_RUNS.acquire(blocking=False):
                taken += 1
            for _ in range(taken):
                hub.CODE_RUNS.release()
            if taken == 8:
                return True
            time.sleep(0.05)
        return False

    # ---- tests
    def test_a_clone_and_a_fetch_take_the_served_commits(self):
        clone = self.root / "clone"
        done = self.git_client("clone", "-q", self.url, str(clone))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(git("rev-parse", "HEAD", cwd=clone), git("rev-parse", "HEAD", cwd=self.served))
        # A new commit on the served repository, which the fetch takes. 40 commits of the clone's own make its
        # requests longer than 1 KB, which git sends gzipped.
        work = self.root / "work"
        git("clone", "-q", str(self.served), str(work))
        git("commit", "-q", "--allow-empty", "-m", "new", cwd=work)
        git("push", "-q", "origin", "HEAD", cwd=work)
        for n in range(40):
            git("commit", "-q", "--allow-empty", "-m", f"own {n}", cwd=clone)
        done = self.git_client("fetch", "-q", "origin", cwd=clone)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(git("rev-parse", "FETCH_HEAD", cwd=clone), git("rev-parse", "HEAD", cwd=work))
        self.assertTrue(self.runs_free())

    def test_a_gzip_request_is_unpacked_and_answered(self):
        def packet(text):
            data = text.encode()
            return b"%04x" % (len(data) + 4) + data
        body = gzip.compress(packet("command=ls-refs\n") + packet("object-format=sha1\n") + b"0001"
                             + packet("symrefs\n") + b"0000")
        request = urllib.request.Request(self.url + "/git-upload-pack", data=body, headers={
            "Content-Type": "application/x-git-upload-pack-request", "Content-Encoding": "gzip",
            "Git-Protocol": "version=2", "Accept": "application/x-git-upload-pack-result"})
        with self.opener.open(request, timeout=30) as answer:
            said = answer.read()
            self.assertEqual(answer.headers["Content-Type"], "application/x-git-upload-pack-result")
            self.assertEqual(answer.headers["Transfer-Encoding"], "chunked")
        head = git("rev-parse", "HEAD", cwd=self.served)
        self.assertIn(f"{head} refs/heads/main".encode(), said)

    def test_a_gzip_request_is_unpacked_here_and_never_past_one_mib(self):
        """git http-backend unpacks a gzip request with no limit, so the hub unpacks it itself: a body of 1 KiB that
        unpacks to 2 MiB, a body that is no gzip stream, and one with bytes after its stream are refused, and git
        gets no Content-Encoding (a review of 16 November 2026)."""
        def post(body):
            return self.status("/code/fleet-pilot.git/git-upload-pack", "POST", body, {
                "Content-Type": "application/x-git-upload-pack-request", "Content-Encoding": "gzip",
                "Git-Protocol": "version=2"})
        large = gzip.compress(b"0032have 0123456789abcdef0123456789abcdef01234567\n" * 43000)
        self.assertLess(len(large), 64 << 10)
        self.assertEqual(post(large), 413)
        self.assertEqual(post(b"not gzip at all"), 413)
        whole = gzip.compress(b"0014command=ls-refs\n0000")
        self.assertEqual(post(whole + b"more"), 413)
        self.assertEqual(post(whole + whole), 413)
        self.assertEqual(hub.code_unpack(whole), b"0014command=ls-refs\n0000")
        self.assertIsNone(hub.code_unpack(gzip.compress(b"x" * (hub.CODE_BODY_MAX + 1))))
        self.assertEqual(len(hub.code_unpack(gzip.compress(b"x" * hub.CODE_BODY_MAX))), hub.CODE_BODY_MAX)
        self.assertTrue(self.runs_free())

    def test_a_push_another_repository_and_every_other_path_are_refused(self):
        upload = {"Content-Type": "application/x-git-upload-pack-request"}
        for path, method, body, headers, code in (
                ("/code/fleet-pilot.git/info/refs?service=git-receive-pack", "GET", None, {}, 403),
                ("/code/fleet-pilot.git/git-receive-pack", "POST", b"0000", upload, 403),
                ("/code/other.git/info/refs?service=git-upload-pack", "GET", None, {}, 404),
                ("/code/origin.git/info/refs?service=git-upload-pack", "GET", None, {}, 404),
                ("/code/fleet-pilot.git/info/refs", "GET", None, {}, 404),          # git's dumb protocol
                ("/code/fleet-pilot.git/HEAD", "GET", None, {}, 404),
                ("/code/fleet-pilot.git/objects/info/packs", "GET", None, {}, 404),
                ("/code/..%2Ffleet-pilot.git/info/refs?service=git-upload-pack", "GET", None, {}, 404),
                ("/code/fleet-pilot.git/info/refs?service=git-upload-pack", "POST", b"0000", upload, 404),
                ("/code/fleet-pilot.git/git-upload-pack", "GET", None, {}, 404),
                ("/code/fleet-pilot.git/git-upload-pack", "POST", b"0000", {"Content-Type": "text/plain"}, 415),
                ("/code/fleet-pilot.git/git-upload-pack", "POST", b"0000", dict(upload, **{"Content-Encoding": "br"}),
                 415)):
            with self.subTest(path=path, method=method):
                self.assertEqual(self.status(path, method, body, headers), code)
        before = git("for-each-ref", cwd=self.served)
        done = self.git_client("push", self.url, "HEAD:refs/heads/pushed", cwd=self.kit)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual(git("for-each-ref", cwd=self.served), before)
        # The guards of every route: Funnel, and a Host that is not this hub's.
        path = "/code/fleet-pilot.git/info/refs?service=git-upload-pack"
        self.assertEqual(self.status(path, headers={"Tailscale-Funnel-Request": "1"}), 403)
        # A page's script that a browser on a machine of the fleet runs sends one of these, and git sends neither.
        self.assertEqual(self.status(path, headers={"Sec-Fetch-Site": "same-origin"}), 403)
        self.assertEqual(self.status(path, headers={"Origin": self.base}), 403)
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        conn.putrequest("GET", path, skip_host=True)
        conn.putheader("Host", "example.com")
        conn.endheaders()
        self.assertEqual(conn.getresponse().status, 421)
        conn.close()
        self.assertTrue(self.runs_free())

    def test_a_body_that_no_route_reads_is_refused_and_the_connection_ends(self):
        """A chunked body (`Transfer-Encoding`): the hub reads Content-Length bytes, so the chunks would stay on the
        kept connection as the next request. A GET, HEAD or DELETE reads no body at all. A fetch's request is at most
        1 MiB, refused before it is read."""
        self.assertEqual(self.raw("POST /join HTTP/1.1\r\nHost: HOST\r\nTransfer-Encoding: chunked\r\n\r\n",
                                  b"5\r\nhello\r\n0\r\n\r\n"), 411)
        self.assertEqual(self.raw("GET /join HTTP/1.1\r\nHost: HOST\r\nContent-Length: 5\r\n\r\n", b"hello"), 400)
        self.assertEqual(self.raw("GET /join HTTP/1.1\r\nHost: HOST\r\nTransfer-Encoding: chunked\r\n\r\n",
                                  b"0\r\n\r\n"), 400)
        self.assertEqual(self.raw("DELETE /mcp HTTP/1.1\r\nHost: HOST\r\nContent-Length: 2\r\n\r\n", b"{}"), 400)
        self.assertEqual(self.raw("POST /code/fleet-pilot.git/git-upload-pack HTTP/1.1\r\nHost: HOST\r\n"
                                  "Content-Type: application/x-git-upload-pack-request\r\n"
                                  f"Content-Length: {hub.CODE_BODY_MAX + 1}\r\n\r\n"),
                         413)
        # The same route by an encoded path, and in the form of a whole address: the cap reads the route's own parts.
        for target in ("/%63ode/fleet-pilot.git/git-upload-pack",
                       f"http://127.0.0.1:{self.server.server_port}/code/fleet-pilot.git/git-upload-pack"):
            self.assertEqual(self.raw(f"POST {target} HTTP/1.1\r\nHost: HOST\r\n"
                                      "Content-Type: application/x-git-upload-pack-request\r\n"
                                      f"Content-Length: {hub.CODE_BODY_MAX + 1}\r\n\r\n"), 413, target)
        # A length of 0 is no body: the request is answered as before.
        self.assertEqual(self.raw("GET /join HTTP/1.1\r\nHost: HOST\r\nContent-Length: 0\r\nConnection: close\r\n"
                                  "\r\n"), 200)

    def test_a_client_that_stops_reading_ends_git_s_process_group(self):
        """The whole group: real git runs children of its own (upload-pack, pack-objects), and one that writes nothing
        for a time never meets a closed pipe. So the stand-in has a child that writes nothing, which only an end of the
        whole group ends."""
        pid_file, child_file = self.root / "pid", self.root / "child"
        self.stand_in(f"echo $$ > {pid_file}; sleep 300 & echo $! > {child_file}; printf 'Content-Type: "
                      "application/x-git-upload-pack-advertisement\\r\\n\\r\\n'; exec cat /dev/zero")

        def end_child():            # a run that failed leaves no sleep behind
            with contextlib.suppress(OSError, ValueError):
                os.kill(int(child_file.read_text()), signal.SIGKILL)
        self.addCleanup(end_child)
        port = self.server.server_port
        with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
            conn.sendall(f"GET /code/fleet-pilot.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"
                         f"Host: 127.0.0.1:{port}\r\n\r\n".encode())
            taken = 0
            while taken < 1 << 20:
                taken += len(conn.recv(65536))
        for pid in (int(pid_file.read_text()), int(child_file.read_text())):
            for _ in range(200):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            else:
                self.fail(f"the stand-in of git, or its child, still runs after its client went ({pid})")
        self.assertTrue(self.runs_free())

    def test_a_large_answer_streams_through_and_the_hub_does_not_hold_it(self):
        size = 48 << 20
        self.stand_in("printf 'Content-Type: application/x-git-upload-pack-advertisement\\r\\n\\r\\n'; "
                      f"head -c {size} /dev/zero")
        tracemalloc.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=30)
            conn.request("GET", "/code/fleet-pilot.git/info/refs?service=git-upload-pack")
            answer, got = conn.getresponse(), 0
            self.assertEqual(answer.status, 200)
            while piece := answer.read(65536):
                got += len(piece)
            conn.close()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(got, size)
        self.assertLess(peak, 8 << 20, "the hub held the answer in memory")
        self.assertTrue(self.runs_free())

    def test_git_that_fails_after_its_head_gives_a_cut_answer(self):
        self.stand_in("printf 'Content-Type: application/x-git-upload-pack-result\\r\\n\\r\\n'; printf part; exit 1")
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=30)
        conn.request("GET", "/code/fleet-pilot.git/info/refs?service=git-upload-pack")
        answer = conn.getresponse()
        self.assertEqual(answer.status, 200)
        with self.assertRaises(http.client.IncompleteRead):
            answer.read()
        conn.close()
        self.assertTrue(self.runs_free())

    def test_the_runs_at_once_have_a_limit(self):
        taken = [hub.CODE_RUNS.acquire(blocking=False) for _ in range(8)]
        try:
            self.assertTrue(all(taken))
            request = urllib.request.Request(self.url + "/info/refs?service=git-upload-pack")
            with self.assertRaises(urllib.error.HTTPError) as refused:
                self.opener.open(request, timeout=30)
            with refused.exception:
                self.assertEqual((refused.exception.code, refused.exception.headers["Retry-After"]), (503, "60"))
        finally:
            for _ in taken:
                hub.CODE_RUNS.release()

    def test_git_gets_an_environment_made_from_nothing_and_its_head_is_read_with_care(self):
        hostile = {"GIT_DIR": "/elsewhere", "GIT_CONFIG_PARAMETERS": "'core.pager=evil'", "REMOTE_USER": "someone",
                   "GIT_HTTP_EXPORT_ALL": "1", "PATH_TRANSLATED": "/etc", "GIT_PROJECT_ROOT": "/"}
        with patch.dict(os.environ, hostile):
            env = hub.code_environment("POST", "/fleet-pilot.git/git-upload-pack", "", 12,
                                       "application/x-git-upload-pack-request", "version=2")
        self.assertEqual(env, {"PATH": hub.CODE_PATH, "GIT_PROJECT_ROOT": str(self.root),
                               "PATH_INFO": "/fleet-pilot.git/git-upload-pack", "QUERY_STRING": "",
                               "REQUEST_METHOD": "POST", "CONTENT_LENGTH": "12",
                               "CONTENT_TYPE": "application/x-git-upload-pack-request",
                               "HTTP_GIT_PROTOCOL": "version=2"})
        self.assertEqual(hub.code_head(b"Status: 403 Forbidden\r\nContent-Type: text/plain\r\nSet-Cookie: x=1\r\n"
                                       b"Cache-Control: no-cache"),
                         (403, [("Content-Type", "text/plain"), ("Cache-Control", "no-cache")]))
        self.assertEqual(hub.code_head(b"Status: abc\nContent-Type: text/plain")[0], 502)
        self.assertIsNone(hub.code_split(b"Content-Type: text/plain\r\n"))
        for protocol, kept in (("version=2", True), ("version=2:object-format=sha1", True), ("version=2\nX: y", False),
                               ("version=2 rm -rf /", False), ("v=2", False)):
            self.assertEqual(bool(hub.CODE_PROTOCOL.fullmatch(protocol)), kept, protocol)
        self.assertIn("code_over_hub_port", hub.ui_features())

    # ---- who reads the configuration ref (~/dev/founderizer-plans/config-ref-access-2026-11-28/design.md)
    ALL = {"HEAD", "refs/heads/main", "refs/heads/config"}

    def readers(self):
        """The served repository with a configuration ref of a commit of its own, and a reader of each kind with its
        key: the agents nova and lea on worker-1, kai there with no server of its own yet ("placed": false), the Linux
        server worker-5 and the Mac worker-6, noa on worker-7 with no key, ivo on worker-8 that has no address, the
        hub's own machine with no vault program, the owner's computer whose app fetches with the agent's key, and a
        join code that waits for its join (as a new app makes it, with no name). The keys by reader."""
        work = self.root / "config-work"
        git("clone", "-q", str(self.served), str(work))
        git("checkout", "-q", "-b", "config", cwd=work)
        (work / "profiles.md").write_text("the fleet's own configuration\n")
        git("add", "-A", cwd=work)
        git("commit", "-q", "-m", "config", cwd=work)
        git("push", "-q", "origin", "config", cwd=work)
        self.config = git("rev-parse", "refs/heads/config", cwd=self.served)
        worker = {"role": "worker", "runtime": "claude", "machine": "worker-1", "can": []}
        hub.TEAM = {"hub": {"machine": "hub", "port": 8765},
                    "addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2", "worker-1": "127.0.0.5",
                                  "worker-5": "127.0.0.7", "worker-6": "127.0.0.8", "worker-7": "127.0.0.11"},
                    "servers": {"worker-5": {"kind": "linux", "user": "fleet"}, "worker-6": {"kind": "mac",
                                                                                            "user": "dana"}},
                    "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                               "nova": dict(worker), "lea": dict(worker), "kai": dict(worker, placed=False),
                               "noa": dict(worker, machine="worker-7"),        # an agent with no key
                               "ivo": dict(worker, machine="worker-8")}}       # a machine with no address
        keys = {name: f"key-of-{name}-" + name[0] * 30 for name in ("nova", "lea", "kai", "ivo", "worker-5",
                                                                     "worker-6", "owner")}
        keys.update(join="ABCDEFGHJKLM")
        for agent in ("nova", "lea", "kai", "ivo"):
            hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,?)",
                  (agent, sha(keys[agent]), hub.now(), "127.0.0.5"))
        for server in ("worker-5", "worker-6"):
            hub.q("INSERT INTO server_keys(server,sha256,created) VALUES(?,?,?)", (server, sha(keys[server]), hub.now()))
        folder = self.root / "owner-key"
        folder.mkdir()
        hub.CFG["owner_key_dir"] = str(folder)
        self.addCleanup(lambda: (hub.CFG.pop("owner_key_dir", None), hub.OWNER_KEY.update(stamp=None, value=None)))
        hub.keep_owner_key(sha(keys["owner"]))
        hub.q("INSERT INTO join_codes(sha256,name,kind,created,expires) VALUES(?,?,?,?,?)",
              (sha("ABCDEFGHJKLM"), "", "linux", hub.now(), hub.now() + 1800))
        self.app_says(hub.CODE_APP_FEATURE)
        self.vault_program, self.vault_conf = hub.CODE_VAULT_PROGRAM, hub.CODE_VAULT_CONF     # root's own, kept
        for patcher in (patch.object(hub, "CODE_VAULT_PROGRAM", str(self.root / "fleet-vault-program")),  # none yet
                        patch.object(hub, "CODE_VAULT_CONF", str(self.root / "vault.json")),     # and no broker
                        patch.object(hub, "CODE_VAULT_OWNER", os.getuid())):     # root's, as this test's own files
            patcher.start()
            self.addCleanup(patcher.stop)
        return keys

    def program(self, text, mode=0o755):
        """The vault program of the hub's machine, as the installers put it: this text (or bytes), mode 755; and the
        vault broker's own file, so that the machine has a broker."""
        Path(hub.CODE_VAULT_CONF).write_text("{}\n")
        path = Path(hub.CODE_VAULT_PROGRAM)
        path.write_bytes(text) if isinstance(text, bytes) else path.write_text(text, newline="")
        os.chmod(path, mode)

    def local_template(self, release=None, user=None):
        """Setup's local form of the vault program, as the root step `vault.py configure --source local` writes it:
        vault.program_text(vault.local_source(<the repository that the hub serves>, <user>)) with its own places
        (default user: the hub's). `release`: a place of another release of vault.py for program_text, such as the lock
        file of the root step's round 3 (/run/fleet-vault-program.lock), so that the text is not this release's."""
        source = hubsetup.vault.local_source(self.served, user or pwd.getpwuid(os.getuid()).pw_name)
        return hubsetup.vault.program_text(source, **(release or {}))

    def app_says(self, *names, key=None, db="test-generation"):
        """The newest word of the app of the owner's computer (X-Fleet-Draws), as draws_heard keeps it: these names,
        with the owner's key of now (or `key`), in this generation (or `db`)."""
        hub.q("INSERT OR REPLACE INTO app_draws(app,key,db,names,said) VALUES(?,?,?,?,?)",
              (hub.DRAWS_COMPUTER, key or hub.owner_key()["sha256"], db, json.dumps(list(names)), hub.now()))
        hub.DRAWN.update(db=None, apps={})

    def keyed(self, key=None, caller=None, source="127.0.0.9", reader=None):
        """The environment of a git process that sends these headers (None: not sent), as Release's helper gives
        them (design R2): GIT_CONFIG_* entries of http.extraHeader for that one process, never `-c` on its argv."""
        heads = ([f"Authorization: Bearer {key}"] if key is not None else []) + \
            ([f"X-Fleet-Caller: {caller}"] if caller is not None else []) + \
            ([f"X-Fleet-Reader: {reader}"] if reader is not None else []) + [f"X-Test-Source: {source}"]
        env = dict(self.client, GIT_CONFIG_COUNT=str(len(heads)))
        for n, head in enumerate(heads):
            env[f"GIT_CONFIG_KEY_{n}"], env[f"GIT_CONFIG_VALUE_{n}"] = "http.extraHeader", head
        return env

    def refs(self, key=None, caller=None, source="127.0.0.9", reader=None):
        """git ls-remote of the served repository by this reader: (its exit code, the refs that it lists, its
        stderr)."""
        done = self.git_client("ls-remote", self.url, env=self.keyed(key, caller, source, reader))
        return done.returncode, {line.split("\t")[1] for line in done.stdout.splitlines() if "\t" in line}, done.stderr

    def refused(self, words, *reader):
        """This reader's fetch fails with these words, which git prints, and lists no ref."""
        code, refs, said = self.refs(*reader)
        self.assertEqual((code, refs), (128, set()), said)
        self.assertIn(f"remote: {words}\n", said)
        self.assertIn("returned error: 403", said)

    def asked(self, headers):
        """The status and the words of a GET info/refs with these headers."""
        request = urllib.request.Request(self.url + "/info/refs?service=git-upload-pack", headers=headers)
        try:
            with self.opener.open(request, timeout=30) as answer:
                return answer.status, answer.read()
        except urllib.error.HTTPError as answer:
            with answer:
                return answer.code, answer.read()

    def test_a_key_of_the_fleet_reads_both_refs_and_one_that_does_not_match_is_refused_in_words(self):
        """The design's point 1 and R3: an agent's key with its name, from its own machine, reads `config`. A key or a
        header that does not match is refused with words that git prints, never answered with what a fetch with no key
        gets (both refs, in step (a)): a helper whose key broke then fails its fetch and says so. The key is checked
        against the name that it gives, not against every key of the address; an agent with no server of its own yet
        reads nothing with its key; and a wrong machine key is not counted with the wrong join codes of POST /join."""
        keys, words = self.readers(), hub.CODE_WORDS
        code, refs, said = self.refs(keys["nova"], "agent nova", "127.0.0.5")
        self.assertEqual((code, refs), (0, self.ALL), said)
        clone = self.root / "keyed"
        done = self.git_client("clone", "-q", "-b", "config", self.url, str(clone),
                               env=self.keyed(keys["nova"], "agent nova", "127.0.0.5"))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(git("rev-parse", "HEAD", cwd=clone), self.config)
        self.assertEqual(self.refs()[:2], (0, self.ALL))           # no key, in step (a): both refs, as before
        self.assertEqual(hub.join_answer("worker-9")["repo"], "git://127.0.0.2/fleet-pilot.git")
        for said, reader in (
                (words["agent"].format(name="nova"), ("not-the-key", "agent nova", "127.0.0.5")),
                (words["agent"].format(name="lea"), (keys["nova"], "agent lea", "127.0.0.5")),
                (words["agent"].format(name="nova"), (keys["nova"], "agent nova", "127.0.0.7")),
                (words["agent"].format(name="nova"), (keys["worker-5"], "agent nova", "127.0.0.5")),
                (words["agent"].format(name="kai"), (keys["kai"], "agent kai", "127.0.0.5")),      # no server yet
                (words["agent"].format(name="ivo"), (keys["ivo"], "agent ivo", "127.0.0.12")),     # no address
                (words["server"], (keys["nova"], "server", "127.0.0.5")),
                (words["caller_missing"], (keys["nova"], None, "127.0.0.5")),
                (words["key_missing"], (None, "agent nova", "127.0.0.5")),
                (words["caller_unknown"], (keys["nova"], "agent", "127.0.0.5")),
                (words["caller_unknown"], (keys["nova"], "nova", "127.0.0.5")),
                (words["caller_unknown"], (keys["nova"], "session", "127.0.0.5")),     # a session fetches nothing
                (words["reader_unknown"], (keys["nova"], "agent nova", "127.0.0.5", "vault")),
                (words["reader_unknown"], (keys["worker-5"], "server", "127.0.0.7", "backup")),
                (words["caller_missing"], (None, None, "127.0.0.5", "vault"))):
            with self.subTest(reader=reader[1:]):
                self.refused(said, *reader)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM join_failures")["n"], 0)
        self.assertTrue(self.runs_free())

    def test_only_a_vault_program_that_lacks_the_keys_finds_the_release_that_brings_them_in_the_ref_s_place(self):
        """hub.vault_step says in which namespace of git's this fetch reads. Bugs: another reader gets the older
        commit too, or the requests of one fetch read two repositories."""
        keys, asked = self.readers(), []
        other = git("commit-tree", "-p", self.config, "-m", "one more", self.config + "^{tree}", cwd=self.served)
        git("update-ref", "refs/namespaces/apart/refs/heads/config", other, cwd=self.served)
        env = lambda *reader: self.keyed(keys["worker-5"], "server", "127.0.0.7", *reader)
        with patch.object(hub, "vault_step", lambda server: asked.append(server) or "apart"):
            for reader, commit in (("vault",), other), ((), self.config), ((None,), self.config):
                with self.subTest(reader=reader):
                    folder = self.root / f"reader-{commit[:8]}-{len(reader)}"
                    git("init", "-q", "--bare", str(folder))
                    done = self.git_client("fetch", "-q", self.url, "+refs/heads/config:refs/heads/config", cwd=folder,
                                           env=env(*reader))
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual(git("rev-parse", "refs/heads/config", cwd=folder), commit)
        self.assertEqual(set(asked), {"worker-5"})
        self.assertEqual(self.refs(keys["worker-5"], "server", "127.0.0.7", "vault")[1], self.ALL |
                         {"refs/namespaces/apart/refs/heads/config"})

    def test_a_server_its_vault_program_and_the_owners_computer_each_read_with_their_own_key(self):
        """Setup's form and R6: a server key from its server's address reads as that server, and with X-Fleet-Reader:
        vault as its vault program, a reader of its own; the owner's key reads from the owner's address. The words of a
        wrong owner key are those of a computer that registered no key, so a stranger does not learn which it is."""
        keys, words = self.readers(), hub.CODE_WORDS
        for reader in ((keys["worker-5"], "server", "127.0.0.7"), (keys["worker-5"], "server", "127.0.0.7", "vault"),
                       (keys["owner"], "owner", "127.0.0.1")):
            with self.subTest(reader=reader[1:]):
                code, refs, said = self.refs(*reader)
                self.assertEqual((code, refs), (0, self.ALL), said)
        self.assertEqual({(r["kind"], r["name"]) for r in hub.q("SELECT kind, name FROM config_reads")},
                         {("server", "worker-5"), ("vault", "worker-5"), ("owner", "owner")})
        self.refused(words["server"], keys["worker-5"], "server", "127.0.0.8")
        self.refused(words["server"], keys["worker-5"], "server", "127.0.0.8", "vault")
        self.refused(words["owner"], keys["owner"], "owner", "127.0.0.9")
        self.refused(words["owner"], "not-the-key", "owner", "127.0.0.1")
        hub.CFG.pop("owner_key_dir")
        hub.OWNER_KEY.update(stamp=None, value=None)
        self.refused(words["owner"], keys["owner"], "owner", "127.0.0.1")

    def test_a_join_code_reads_from_the_first_address_that_reads_with_it_and_a_spent_or_old_one_does_not(self):
        """R4: a join code that waits for its join reads both refs, in each form that POST /join takes (join.sh sends
        its twelve capitals), and the read does not use it. Its first read binds it to that address, with one line in
        the log that names the address and not the code: another address then reads nothing with it, and its POST
        /join is refused too, and neither counts as a wrong code: only a value that is no code does, as in POST /join.
        Once used, the code still reads from its address until it expires, as often as its join line runs again there.
        The owner's and the hub's own address read nothing with a code; a replaced and an expired code are refused. A
        join code's read is no reader's keyed read: the joining machine is not a reader of step (c) yet."""
        keys, words = self.readers(), hub.CODE_WORDS
        for code in ("ABCDEFGHJKLM", "ABCD-EFGH-JKLM", "abcd efgh jklm"):
            with self.subTest(code=code):
                done, refs, said = self.refs(code, "join", "127.0.0.9")
                self.assertEqual((done, refs), (0, self.ALL), said)
        self.assertEqual(tuple(hub.q1("SELECT used, canceled, address FROM join_codes")), (None, None, "127.0.0.9"))
        lines = [r["what"] for r in hub.q("SELECT what FROM log WHERE what LIKE 'a join code was read%'")]
        self.assertEqual(lines, ["a join code was read for the first time, from 127.0.0.9: only that address reads "
                                 "and joins with it"])
        self.assertFalse(hub.q("SELECT 1 FROM log WHERE what LIKE '%ABCDEFGHJKLM%' OR what LIKE '%EFGH-JKLM%'"))
        self.refused(words["join"], keys["join"], "join", "127.0.0.10")
        with self.assertRaises(hub.Refusal) as refused:
            hub.join_server("127.0.0.10", {"code": keys["join"], "key_sha256": "0" * 64, "kind": "linux",
                                           "user": "fleet", "ssh_port": None})
        self.assertEqual(refused.exception.status, 403)
        self.refused(words["join_here"], keys["join"], "join", "127.0.0.1")
        self.refused(words["join_here"], keys["join"], "join", "127.0.0.2")
        hub.q("UPDATE join_codes SET used=?", (hub.now(),))
        for _ in range(hub.JOIN_TRIES + 1):         # the join line, run again on the same machine
            self.assertEqual(self.refs(keys["join"], "join", "127.0.0.9")[:2], (0, self.ALL))
        self.refused(words["join"], keys["join"], "join", "127.0.0.10")
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM join_failures")["n"], 0)
        for change in ("canceled=1", "expires=1"):
            hub.q("UPDATE join_codes SET used=NULL, canceled=NULL, expires=?", (hub.now() + 1800,))
            hub.q(f"UPDATE join_codes SET {change}")
            with self.subTest(change=change):
                self.refused(words["join"], keys["join"], "join", "127.0.0.9")
        hub.q("UPDATE join_codes SET used=1, canceled=NULL")         # used, and expired since
        self.refused(words["join"], keys["join"], "join", "127.0.0.9")
        self.assertEqual(hub.q("SELECT * FROM config_reads"), [])

    def test_a_keyed_read_is_kept_by_its_reader_and_its_key_and_never_by_its_key(self):
        """R5: step (c) waits for each reader's keyed read, so the hub keeps one row for each reader, with the time
        that its key was registered and the count of its fetches with that key (one GET info/refs each: a clone's POSTs
        are the same fetch). A new key starts the count again. The row holds no key and no key's hash: the records go
        into each copy of the fleet. A refused fetch and a fetch with no key are no keyed read."""
        keys = self.readers()
        t0 = hub.now()
        self.refs(keys["nova"], "agent nova", "127.0.0.5")
        self.refs(keys["nova"], "agent nova", "127.0.0.5")
        done = self.git_client("clone", "-q", "-b", "config", self.url, str(self.root / "server-clone"),
                               env=self.keyed(keys["worker-5"], "server", "127.0.0.7"))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.refs(keys["owner"], "owner", "127.0.0.1")
        self.refs("not-the-key", "agent lea", "127.0.0.5")
        self.refs()
        rows = [dict(r) for r in hub.q("SELECT * FROM config_reads ORDER BY kind, name")]
        made = {r["agent"]: r["created"] for r in hub.q("SELECT agent, created FROM agent_keys")}
        self.assertEqual([(r["kind"], r["name"], r["reads"], r["key_made"]) for r in rows],
                         [("agent", "nova", 2, made["nova"]), ("owner", "owner", 1, hub.owner_key()["since"]),
                          ("server", "worker-5", 1, hub.q1("SELECT created FROM server_keys WHERE server='worker-5'")[0])])
        for row in rows:
            self.assertLessEqual(t0, row["first"])
            self.assertLessEqual(row["first"], row["last"])
        kept = json.dumps(rows)
        for key in keys.values():
            self.assertNotIn(key, kept)
            self.assertNotIn(sha(key), kept)
        hub.q("UPDATE agent_keys SET sha256=?, created=? WHERE agent='nova'", (sha("a-new-key-of-nova"), t0 + 5))
        self.refs("a-new-key-of-nova", "agent nova", "127.0.0.5")
        self.assertEqual(tuple(hub.q1("SELECT reads, key_made FROM config_reads WHERE name='nova'")), (1, t0 + 5))

    def test_wrong_join_codes_past_the_limit_are_refused_quietly_and_a_machine_key_is_never_counted(self):
        """POST /join's rule, JOIN_TRIES wrong codes of one address in JOIN_WINDOW: past it a join code is refused
        before it is read, a right one too, so 60 bits are not guessed over /code/, and the count is POST /join's own,
        so neither route gives more tries. The count stops at its limit, and its writes wake no app. A machine key is
        not counted: 256 bits are not guessed, and a machine whose key broke keeps the join that repairs it."""
        keys, words = self.readers(), hub.CODE_WORDS
        wrong = {"Authorization": "Bearer ZZZZZZZZZZZZ", "X-Fleet-Caller": "join", "X-Test-Source": "127.0.0.5"}
        state = hub.CHANGE["state"]
        for n in range(hub.JOIN_TRIES):
            self.assertEqual(self.asked(wrong), (403, (words["join"] + "\n").encode()), n)
        for _ in range(3):
            self.assertEqual(self.asked(wrong), (429, (words["tries"] + "\n").encode()))
        self.assertEqual(self.asked(dict(wrong, Authorization=f"Bearer {keys['join']}"))[0], 429)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM join_failures WHERE address='127.0.0.5'")["n"], hub.JOIN_TRIES)
        self.assertEqual(hub.CHANGE["state"], state)
        with self.assertRaises(hub.Refusal) as refused:
            hub.join_server("127.0.0.5", {"code": keys["join"], "key_sha256": "0" * 64, "kind": "linux",
                                          "user": "fleet", "ssh_port": None})
        self.assertEqual(refused.exception.status, 429)
        code, refs, said = self.refs(keys["lea"], "agent lea", "127.0.0.5")
        self.assertEqual((code, refs), (0, self.ALL), said)
        for _ in range(hub.JOIN_TRIES + 1):
            self.assertEqual(self.asked({"Authorization": "Bearer not-the-key", "X-Fleet-Caller": "server",
                                         "X-Test-Source": "127.0.0.6"})[0], 403)
        self.assertEqual(hub.q1("SELECT COUNT(*) n FROM join_failures WHERE address='127.0.0.6'")["n"], 0)
        hub.q("UPDATE join_failures SET ts=ts-601")
        self.assertEqual(self.refs(keys["join"], "join", "127.0.0.5")[:2], (0, self.ALL))

    def test_after_step_c_a_fetch_with_no_key_is_refused_but_a_machine_that_slept_through_the_release_reads(self):
        """Step (c): a fetch with no key is refused with words (on a hub from before the split, main's own history
        holds old configuration). A machine of team.json still reads both refs with no key from its own address while
        it reads its status to the hub with its own key now (its server service's, or the helper's of an agent with a
        key) and no such reading names the feature of keyed fetches: its helper slept through the release that keys its
        fetches, and its next release comes only through `config`. The log counts such reads. A machine that left
        Tailscale or whose key broke sends no such reading, so the next node at its address reads nothing; the hub's
        own address and the owner's read nothing with no key. A fetch with a key reads both refs."""
        keys, words = self.readers(), hub.CODE_WORDS
        hub.kv_set(hub.CODE_KEYED_ONLY, hub.now())
        t0 = hub.now()
        patcher = patch.dict(hub.CODE_STRANDED, clear=True)      # the log's count starts with this test
        patcher.start()
        self.addCleanup(patcher.stop)

        def reading(table, who, at, features=()):
            column = "server" if table == "server_status" else "agent"
            hub.q(f"INSERT OR REPLACE INTO {table}({column},data,reported) VALUES(?,?,?)",
                  (who, json.dumps({"features": list(features)}), at))
        self.refused(words["key_required"])
        self.refused(words["key_required"], None, None, "127.0.0.7")         # worker-5 reads no status
        reading("server_status", "worker-5", t0 - hub.MACHINE_STALE - 60)
        self.refused(words["key_required"], None, None, "127.0.0.7")         # and none now
        reading("server_status", "worker-5", t0)
        for _ in range(3):
            code, refs, said = self.refs(source="127.0.0.7")
            self.assertEqual((code, refs), (0, self.ALL), said)
        self.assertEqual([r["what"] for r in hub.q("SELECT what FROM log WHERE what LIKE 'worker-5 fetched%'")],
                         ["worker-5 fetched the configuration with no key from its own address 1 time since this hub "
                          "started: its helper is older than the release that keys its fetches. Its next release comes "
                          "from here; if it fetches over git:// only, run its join line again, or repair it from the "
                          "app"])
        self.assertEqual(self.refs(keys["worker-5"], "server", "127.0.0.7", "vault")[0], 0)
        self.assertEqual(self.refs(source="127.0.0.7")[:2], (0, self.ALL))   # its vault program is no word of it
        reading("server_status", "worker-5", t0, [hub.CODE_FEATURE])
        self.refused(words["key_required"], None, None, "127.0.0.7")         # its fetches are keyed
        reading("machine_status", "lea", t0)                                  # worker-1: an agent with a key
        self.assertEqual(self.refs(source="127.0.0.5")[:2], (0, self.ALL))
        reading("machine_status", "nova", t0 + 3600, [hub.CODE_FEATURE])     # after now, and it names it: it closes
        self.refused(words["key_required"], None, None, "127.0.0.5")
        reading("machine_status", "nova", t0 - 30, [hub.CODE_FEATURE])      # older than lea's, and it names it
        self.refused(words["key_required"], None, None, "127.0.0.5")
        reading("machine_status", "noa", t0)                                  # worker-7: an agent with no key
        self.refused(words["key_required"], None, None, "127.0.0.11")
        reading("server_status", "worker-6", t0 + 3600)                     # after now: the clock went back
        self.refused(words["key_required"], None, None, "127.0.0.8")
        reading("server_status", "hub", t0)
        self.refused(words["key_required"], None, None, "127.0.0.2")         # the hub's own address
        self.refused(words["key_required"], None, None, "127.0.0.1")         # the owner's computer
        self.assertEqual(hub.join_answer("worker-9")["repo"], "http://127.0.0.2:8765/code/fleet-pilot.git")
        with self.opener.open(self.base + "/join", timeout=30) as answer:
            self.assertIn('REPO="http://127.0.0.2:8765/code/fleet-pilot.git"', answer.read().decode())
        code, refs, said = self.refs(keys["nova"], "agent nova", "127.0.0.5")
        self.assertEqual((code, refs), (0, self.ALL), said)
        want = self.root / "want-keyed"
        git("init", "-q", str(want))
        done = self.git_client("fetch", "-q", self.url, self.config, cwd=want,
                               env=self.keyed(keys["nova"], "agent nova", "127.0.0.5"))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(self.runs_free())

    def with_read_output(self):
        """This hub as one that has the fleet tool read_output (CODE_TOOL), which main has since d2632cc5b."""
        if not any(tool[1] == hub.CODE_TOOL for tool in hub.TOOLS):
            patcher = patch.object(hub, "TOOLS", hub.TOOLS + [("all", hub.CODE_TOOL, None, "")])
            patcher.start()
            self.addCleanup(patcher.stop)

    def without_read_output(self):
        """This hub as one of before the fleet tool read_output (CODE_TOOL), for the wait that step (c) has then."""
        patcher = patch.object(hub, "TOOLS", [tool for tool in hub.TOOLS if tool[1] != hub.CODE_TOOL])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_after_step_c_a_post_with_no_get_first_is_refused_too(self):
        """The validator's H1: git's protocol version 2 is stateless, so a fetch can send its POSTs (command=ls-refs,
        command=fetch) with no GET of info/refs first. After step (c), such a POST with no key, or with a wrong key, is
        refused with words, as a GET is, and git runs for neither; with a key it reads `config`."""
        keys, words = self.readers(), hub.CODE_WORDS
        hub.kv_set(hub.CODE_KEYED_ONLY, hub.now())

        def packet(text):
            return b"%04x" % (len(text) + 4) + text.encode()
        ls_refs = packet("command=ls-refs\n") + packet("object-format=sha1\n") + b"0001" + packet("symrefs\n") + b"0000"
        fetch = (packet("command=fetch\n") + packet("object-format=sha1\n") + b"0001" +
                 packet(f"want {self.config}\n") + packet("done\n") + b"0000")

        def post(body, **heads):
            request = urllib.request.Request(self.url + "/git-upload-pack", data=body, headers=dict({
                "Content-Type": "application/x-git-upload-pack-request", "Git-Protocol": "version=2",
                "X-Test-Source": "127.0.0.9"}, **heads))
            try:
                with self.opener.open(request, timeout=30) as answer:
                    return answer.status, answer.read()
            except urllib.error.HTTPError as answer:
                with answer:
                    return answer.code, answer.read()
        wrong = {"Authorization": "Bearer not-the-key", "X-Fleet-Caller": "agent nova", "X-Test-Source": "127.0.0.5"}
        nova = dict(wrong, Authorization=f"Bearer {keys['nova']}")
        ran = self.root / "git-ran"
        with patch.object(hub, "CODE_BACKEND", ["sh", "-c", f"touch {ran}; exit 1"]):     # it marks each start
            for name, body in (("ls-refs", ls_refs), ("fetch", fetch)):
                with self.subTest(command=name):
                    self.assertEqual(post(body), (403, (words["key_required"] + "\n").encode()))
                    self.assertEqual(post(body, **wrong), (403, (words["agent"].format(name="nova") + "\n").encode()))
        self.assertFalse(ran.exists())          # git started for none of them
        status, said = post(ls_refs, **nova)
        self.assertEqual(status, 200)
        self.assertIn(f"{self.config} refs/heads/config".encode(), said)
        status, said = post(fetch, **nova)
        self.assertEqual(status, 200)
        self.assertIn(b"packfile\n", said)
        self.assertTrue(self.runs_free())

    def readings(self, t0, **features):
        """The status readings of the fleet of readers(): nova's helper and the services of worker-5, worker-6 and the
        hub's own machine read now; lea's reading is older than CODE_KEYED_SEEN; kai has no server of its own and
        ghost is in no team.json, though both read now. `features`: the names that each reading gives."""
        for agent, at in (("nova", t0), ("lea", t0 - hub.CODE_KEYED_SEEN - 60), ("kai", t0), ("ghost", t0)):
            hub.q("INSERT OR REPLACE INTO machine_status(agent,data,reported) VALUES(?,?,?)",
                  (agent, json.dumps({"features": features.get(agent, [hub.CODE_FEATURE])}), at))
        for server in ("worker-5", "worker-6", "hub"):
            hub.q("INSERT OR REPLACE INTO server_status(server,data,reported) VALUES(?,?,?)",
                  (server, json.dumps({"features": features.get(server.replace("-", "_"), [hub.CODE_FEATURE])}), t0))

    def test_step_c_waits_for_each_live_machine_its_feature_and_each_reader_with_its_key_of_now(self):
        """R5 and the reads of 28 November 2026: step (c) waits for each agent with a server of its own and each server
        that read their machine in CODE_KEYED_SEEN; for each, its helper's word that every path of the machine is keyed
        (CODE_FEATURE), since the helper's fetch is one reader of many that share its key; a keyed read of each, also of
        a Linux server's vault program, younger than CODE_KEYED_SEEN, since this change's first look, with its key of
        now, but of the hub's own machine its word alone (its service may read by its path, and hub.sh's clone of it
        fetches over git:// until a release moves it); and the owner's computer only on a fleet that takes releases
        early, the only one whose owner's Mac reads the configuration."""
        keys = self.readers()
        self.with_read_output()
        t0 = hub.now()
        hub.kv_set(hub.CODE_KEYED_SINCE, t0 - 10)
        self.readings(t0, worker_6=[])
        self.assertEqual(hub.config_keyed_waits(hub.now()),
                         [("agent", "nova", "read"), ("server", "worker-5", "read"), ("vault", "worker-5", "read"),
                          ("server", "worker-6", "feature"), ("server", "worker-6", "read")])
        hub.TEAM["settings"] = {"releases.early": True}
        self.assertEqual(hub.config_keyed_waits(hub.now())[-1], ("owner", "owner", "read"))
        for reader in ((keys["nova"], "agent nova", "127.0.0.5"), (keys["worker-5"], "server", "127.0.0.7"),
                       (keys["worker-5"], "server", "127.0.0.7", "vault"), (keys["worker-6"], "server", "127.0.0.8")):
            self.assertEqual(self.refs(*reader)[0], 0, reader)
        self.readings(t0)
        self.assertEqual(hub.config_keyed_waits(hub.now()), [("owner", "owner", "read")])
        del hub.TEAM["settings"]
        self.assertEqual(hub.config_keyed_waits(hub.now()), [])
        self.readings(t0, nova=[])
        self.assertEqual(hub.config_keyed_waits(hub.now()), [("agent", "nova", "feature")])
        self.readings(t0)
        made = hub.agent_key("nova")["created"]
        hub.q("UPDATE agent_keys SET created=? WHERE agent='nova'", (made + 1,))     # a new key since its read
        self.assertEqual(hub.config_keyed_waits(hub.now()), [("agent", "nova", "read")])
        hub.q("UPDATE agent_keys SET created=? WHERE agent='nova'", (made,))
        hub.q("UPDATE config_reads SET last=? WHERE name='worker-6'", (t0 - hub.CODE_KEYED_SEEN - 60,))
        hub.q("UPDATE config_reads SET last=? WHERE kind='vault'", (t0 - 20,))      # before this change's first look
        self.assertEqual(hub.config_keyed_waits(hub.now()),
                         [("vault", "worker-5", "read"), ("server", "worker-6", "read")])
        self.readings(t0, hub=[])
        self.assertEqual(hub.config_keyed_waits(hub.now()),
                         [("server", "hub", "feature"), ("vault", "worker-5", "read"), ("server", "worker-6", "read")])

    def test_fleet_gits_processes_end_while_systemd_still_has_its_unit_loaded(self):
        """Door's NIT of round 15: a fleet-git whose unit file went while systemd still has it loaded (no daemon-reload
        since) still runs its daemon and its sessions, so the hub asks systemd (LoadState) and ends them; "not-found",
        or a home with no folder of units, has none. The bug: a session of before that outlives step (c) because the
        file is gone."""
        folder = Path(self.root, ".config", "systemd", "user")
        state, kill, killed = Path(self.root, "state.sh"), Path(self.root, "kill.sh"), Path(self.root, "killed")
        kill.write_text(f"#!/bin/sh\necho killed >> {killed}\n")
        kill.chmod(0o755)
        for answer, there, ends in (("loaded", True, True), ("not-found", True, False), ("loaded", False, False)):
            with self.subTest(answer=answer, folder=there):
                if there:
                    folder.mkdir(parents=True, exist_ok=True)
                elif folder.exists():
                    shutil.rmtree(Path(self.root, ".config"))
                state.write_text(f"#!/bin/sh\necho {answer}\n")
                state.chmod(0o755)
                with contextlib.suppress(FileNotFoundError):
                    killed.unlink()
                with patch.object(hub, "CODE_GIT_STATE", [str(state)]), \
                        patch.object(hub, "CODE_GIT_KILL", [str(kill)]), patch.object(hub, "CODE_GIT_SYSTEMD", True):
                    self.assertTrue(hub.config_git_sessions_ended())
                self.assertEqual(killed.exists(), ends)

    def test_fleet_gits_processes_end_by_their_cgroup_when_systemctl_cannot(self):
        """Door's SHOULD (c) of round 16 and MUSTs of rounds 17 and 18: when systemctl cannot end fleet-git's processes
        (no user bus, a hub started by hand), the hub sends SIGTERM to each process of its user whose cgroup names
        fleet-git.service, and counts it as done only when each of them ended within 5 seconds, by its pidfd where the
        system has them, else by the state in /proc; never by ps, whose exit 1 also says its own fault. With no /proc,
        or when a read fails for another cause than a process that ended (EMFILE), it is not done. The bugs: a session
        of before that outlives step (c) because systemctl had no bus, or because a read or a ps failed under fd
        pressure and read as "it ended"."""
        unit = Path(self.root, ".config", "systemd", "user", "fleet-git.service")
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text("[Service]\n")
        kill = Path(self.root, "kill.sh")
        kill.write_text("#!/bin/sh\necho 'Failed to connect to bus: No medium found' >&2\nexit 1\n")
        kill.chmod(0o755)
        broken_ps = Path(self.root, "ps")
        broken_ps.write_text("#!/bin/sh\nexit 1\n")         # procps's exit 1 of a fault of its own
        broken_ps.chmod(0o755)
        proc, real_open = Path(self.root, "proc"), open
        child_stats = {}

        def member(script):
            one = subprocess.Popen(["sh", "-c", script], start_new_session=True)
            self.addCleanup(one.wait)
            self.addCleanup(lambda: one.poll() is None and os.killpg(one.pid, signal.SIGKILL))
            time.sleep(0.2)
            Path(proc, str(one.pid)).mkdir(parents=True)
            Path(proc, str(one.pid), "cgroup").write_text(
                "0::/user.slice/user-1000.slice/user@1000.service/app.slice/fleet-git.service\n")
            stat = Path(proc, str(one.pid), "stat")
            if Path("/proc/self/stat").is_file():
                stat.symlink_to(f"/proc/{one.pid}/stat")
            else:   # macOS has no /proc. Read the actual child's state when the hub asks for it.
                child_stats[str(stat)] = one
            return one

        def ended(pidfds=True, pressed=None):
            def reads(path, *args, **kw):
                if pressed and str(path).endswith(pressed):
                    raise OSError(errno.EMFILE, "Too many open files")
                if str(path) in child_stats:
                    child = child_stats[str(path)]
                    state = "S" if child.poll() is None else "Z"
                    return io.StringIO(f"{child.pid} (sh) {state}\n")
                return real_open(path, *args, **kw)
            with patch.object(hub, "CODE_GIT_KILL", [str(kill)]), patch.object(hub, "CODE_GIT_SYSTEMD", True), \
                    patch.object(hub, "KIT_PROC", str(proc)), patch.object(hub, "KIT_PS", str(broken_ps)), \
                    patch.object(hub, "CODE_PIDFD", pidfds and hub.CODE_PIDFD), \
                    patch.object(hub, "open", reads, create=True):
                return hub.config_git_sessions_ended()
        for pidfds in (True, False):
            for script, ends in (("sleep 60", True), ("trap '' TERM; sleep 60", False)):
                with self.subTest(pidfds=pidfds, script=script):
                    one = member(script)
                    self.assertEqual(ended(pidfds), ends)       # a ps that fails changes nothing of it
                    self.assertEqual(one.poll() is not None or not hub.kit_pid_alive(one.pid), ends)
                    shutil.rmtree(proc)
            for pressed in ("/cgroup", "/stat"):
                with self.subTest(pidfds=pidfds, pressed=pressed):
                    one = member("trap '' TERM; sleep 60")
                    self.assertFalse(ended(pidfds, pressed))    # EMFILE: not done
                    shutil.rmtree(proc)
        with patch.object(hub, "CODE_GIT_KILL", [str(kill)]), patch.object(hub, "CODE_GIT_SYSTEMD", True), \
                patch.object(hub, "KIT_PROC", str(Path(self.root, "no-proc"))):
            self.assertFalse(hub.config_git_sessions_ended())
        alive = subprocess.Popen(["sleep", "60"])
        self.addCleanup(alive.wait)
        self.addCleanup(alive.kill)
        with patch.object(hub, "KIT_PROC", str(Path(self.root, "no-proc"))), \
                patch.object(hub, "KIT_PS", str(broken_ps)):
            self.assertTrue(hub.kit_pid_alive(alive.pid))           # a ps that fails: it runs, for every caller

    def test_a_start_after_step_c_tries_again_an_end_of_fleet_gits_sessions_that_failed(self):
        """Door's NIT of round 16: a start of the hub after step (c), whose git daemon's setting is off, tries again an
        end of fleet-git's processes that systemd did not confirm before (CODE_SESSIONS_DUE), with the user's own bus
        (XDG_RUNTIME_DIR, Door's SHOULD (b) of round 16). The bugs: a session of before that only a look would end,
        and a hub started by hand whose systemctl reaches no systemd."""
        unit = Path(self.root, ".config", "systemd", "user", "fleet-git.service")
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text("[Service]\n")
        said = Path(self.root, "kill.env")
        kill = Path(self.root, "kill.sh")
        kill.write_text(f"#!/bin/sh\necho \"$XDG_RUNTIME_DIR\" >> {said}\n")
        kill.chmod(0o755)
        hub.kv_set(hub.CODE_KEYED_ONLY, hub.now() - 60)
        subprocess.run(["git", "--git-dir", str(self.served), "config", "daemon.uploadpack", "false"], check=True)
        hub.kv_set(hub.CODE_SESSIONS_DUE, hub.now() - 30)
        environment = dict(os.environ, XDG_RUNTIME_DIR="/run/user/0")    # another user's folder (Door's NIT)
        with patch.object(hub, "CODE_GIT_KILL", [str(kill)]), patch.object(hub, "CODE_GIT_SYSTEMD", True), \
                patch.dict(os.environ, environment, clear=True):
            hub.config_keyed_start(hub.now())
        self.assertEqual(said.read_text(), f"/run/user/{os.getuid()}\n")
        self.assertIsNone(hub.kv_get(hub.CODE_SESSIONS_DUE))

    def test_step_c_begins_after_git_daemon_is_off_with_one_line_and_each_look_keeps_it_off(self):
        """While step (c) waits, the log names what it waits for, once a day. Once nothing waits, git daemon is told
        to serve the repository no more first, then every process of fleet-git ends (an upload-pack of a connection of
        before reads the refs at each command of protocol v2, Door's MUST 1 of route 2 round 4), and only when systemd
        says that it did, the mark's fleet key and the hub's time follow, with one line. Each later look
        sets git daemon off again, so a copy of the repository that comes back while the hub runs cannot serve `config`
        over git://: the looks run on a thread of their own, which a tick() that fails or hangs cannot hold."""
        keys = self.readers()
        self.with_read_output()
        t0 = hub.now()
        hub.kv_set(hub.CODE_KEYED_SINCE, t0 - 10)
        self.readings(t0)
        for reader in ((keys["worker-5"], "server", "127.0.0.7"), (keys["worker-5"], "server", "127.0.0.7", "vault"),
                       (keys["worker-6"], "server", "127.0.0.8")):
            self.assertEqual(self.refs(*reader)[0], 0, reader)
        daemon = ["git", "--git-dir", str(self.served), "config", "--get", "daemon.uploadpack"]

        def look():
            hub.CODE_KEYED["at"] = None
            hub.config_keyed_check(hub.now())

        def said(words):
            return [r["what"] for r in hub.q("SELECT what FROM log") if words in r["what"]]
        ran_long = time.monotonic() - hub.MACHINE_STALE - 1         # the hub's process ran past its first minutes
        with patch.dict(hub.CODE_KEYED, {"at": None, "told": set(), "started": ran_long, "clock": None}):
            look()
            look()
            self.assertEqual(said("once each of these does so"),
                             ["Only the fleet's own machines will read its configuration once each of these does so "
                              "with its key: agent nova has not read it with its key"])
            hub.kv_set(hub.CODE_KEYED_TOLD, t0 - hub.CODE_KEYED_TELL - 1)
            look()
            self.assertEqual(len(said("once each of these does so")), 2)
            self.assertFalse(hub.config_keyed_only())
            self.assertNotEqual(subprocess.run(daemon, capture_output=True).returncode, 0)
            self.assertEqual(self.refs(keys["nova"], "agent nova", "127.0.0.5")[0], 0)
            unit = Path(self.root, ".config", "systemd", "user", "fleet-git.service")      # a Linux hub's fleet-git
            unit.parent.mkdir(parents=True, exist_ok=True)
            unit.write_text("[Service]\n")
            session = subprocess.Popen(["sleep", "60"])     # an upload-pack of a git:// connection of before
            self.addCleanup(session.kill)
            kill, broken = Path(self.root, "kill.sh"), Path(self.root, "broken")
            kill.write_text(f"#!/bin/sh\n[ -e {broken} ] && {{ echo 'Failed to kill unit' >&2; exit 1; }}\n"
                            f"kill {session.pid}\n")
            kill.chmod(0o755)
            broken.touch()
            fleet_key = ["git", "--git-dir", str(self.served), "config", "--get", hub.CODE_REPO_FLEET]
            with patch.object(hub, "CODE_GIT_KILL", [str(kill)]), patch.object(hub, "CODE_GIT_SYSTEMD", True), \
                    patch.object(hub, "config_git_cgroup_ended", lambda: False):     # and no fallback could
                look()                  # systemd did not end fleet-git's processes: no step (c), no fleet key
                self.assertFalse(hub.config_keyed_only())
                self.assertIsNone(session.poll())
                self.assertNotEqual(subprocess.run(fleet_key, capture_output=True).returncode, 0)
                self.assertTrue(said("could not end the git:// connections of before step (c)"))
                broken.unlink()
                look()
            self.assertIsNotNone(session.wait(10))          # the session of before ended before step (c) began
            self.assertTrue(hub.config_keyed_only())
            self.assertEqual(subprocess.run(daemon, capture_output=True, text=True).stdout.strip(), "false")
            look()
            self.assertEqual(len(said("so from now on only they read it")), 1)
            subprocess.run(["git", "--git-dir", str(self.served), "config", "--unset", "daemon.uploadpack"],
                           check=True)
            passes = []

            class Stop(BaseException):
                pass

            class Clock:
                def __getattr__(self, name):
                    return getattr(time, name)

                def sleep(self, _seconds):
                    passes.append(1)
                    if len(passes) > 1:
                        raise Stop          # the timers' second pass: the test has its one look
            hub.CODE_KEYED["at"] = None
            opened, ls_refs = git_v2_session(self.served)       # a session that opened while it was on
            self.addCleanup(opened.kill)
            self.assertIn(f"refs/heads/{hub.CONFIG_BRANCH}", ls_refs())
            kill.write_text(f"#!/bin/sh\n[ -e {broken} ] && exit 1\nkill {opened.pid}\n")
            broken.touch()
            with patch.object(hub, "time", Clock()), patch.dict(hub.CFG, {"tick": 0}), \
                    patch.object(hub, "tick", lambda: 1 / 0), self.assertRaises(Stop), \
                    patch.object(hub, "CODE_GIT_KILL", [str(kill)]), patch.object(hub, "CODE_GIT_SYSTEMD", True), \
                    patch.object(hub, "config_git_cgroup_ended", lambda: False):
                hub.config_keyed_timer()            # its own thread: tick() is no part of it
            self.assertIsNotNone(hub.kv_get(hub.CODE_SESSIONS_DUE))     # systemd did not do it: the next look tries
            self.assertIn(f"refs/heads/{hub.CONFIG_BRANCH}", ls_refs())  # the hole that it closes
            broken.unlink()
            with patch.object(hub, "CODE_GIT_KILL", [str(kill)]), patch.object(hub, "CODE_GIT_SYSTEMD", True):
                look()
            self.assertIsNotNone(opened.wait(10))
            self.assertIsNone(hub.kv_get(hub.CODE_SESSIONS_DUE))
            self.assertIsNotNone(hub.CODE_KEYED["started"])     # the hold after a start begins with the looks
        self.assertEqual(subprocess.run(daemon, capture_output=True, text=True).stdout.strip(), "false")
        self.assertEqual(said("set to serve the fleet's repository again"),
                         ["git daemon was set to serve the fleet's repository again, and the hub set it off again"])


    def test_step_c_waits_without_the_read_output_tool_and_without_the_repository_folder(self):
        """Door's reads of 28 November 2026: step (c) does not start while this hub has no fleet tool read_output
        (CODE_TOOL), with which a session reads the outputs of other tasks that it read with `git fetch origin` before,
        and it starts once the tool is there; nor while the fleet's repository is not at the folder that the hub names,
        since the git service may then serve a folder of another name; nor while git could not write the setting that
        stops git daemon (the validator's H2), or did not answer within CODE_GIT_LIMIT seconds: then the next look
        tries again. The log says each, once."""
        keys = self.readers()
        self.without_read_output()          # a hub of before the tool
        t0 = hub.now()
        hub.kv_set(hub.CODE_KEYED_SINCE, t0 - 10)
        self.readings(t0)
        for reader in ((keys["nova"], "agent nova", "127.0.0.5"), (keys["worker-5"], "server", "127.0.0.7"),
                       (keys["worker-5"], "server", "127.0.0.7", "vault"), (keys["worker-6"], "server", "127.0.0.8")):
            self.assertEqual(self.refs(*reader)[0], 0, reader)
        self.assertEqual(hub.config_keyed_waits(hub.now()), [("tool", hub.CODE_TOOL, "tool")])

        def look():
            hub.CODE_KEYED["at"] = None
            hub.config_keyed_check(hub.now())
        ran_long = time.monotonic() - hub.MACHINE_STALE - 1         # the hub's process ran past its first minutes
        with patch.dict(hub.CODE_KEYED, {"at": None, "told": set(), "started": ran_long, "clock": None}):
            look()
            self.assertFalse(hub.config_keyed_only())
            self.with_read_output()
            with patch.object(hub, "served_repository", lambda: "gone.git"):
                look()
                look()
                self.assertFalse(hub.config_keyed_only())
            real = hub.code_git

            def refused(*args, **kw):       # git could not write the setting: git daemon serves on
                if args[-2:] == ("daemon.uploadpack", "false"):
                    return 1, "", "could not lock config file"
                return real(*args, **kw)
            with patch.object(hub, "code_git", refused):
                look()
                look()
                self.assertFalse(hub.config_keyed_only())
            slow = self.root / "slow-bin"           # a git that does not answer: the look stops at the limit
            slow.mkdir()
            (slow / "git").write_text(f"#!/bin/sh\nexec {shutil.which('sleep')} 30\n")
            os.chmod(slow / "git", 0o755)
            began = time.monotonic()
            with patch.object(hub, "CODE_PATH", str(slow)), patch.object(hub, "CODE_GIT_LIMIT", 1):
                look()
            self.assertLess(time.monotonic() - began, 10)
            self.assertFalse(hub.config_keyed_only())
            look()
            self.assertTrue(hub.config_keyed_only())
        said = [r["what"] for r in hub.q("SELECT what FROM log")]
        self.assertEqual([w for w in said if "read_output" in w],
                         ["Only the fleet's own machines will read its configuration once each of these does so with "
                          "its key: tool read_output is not a tool of this hub yet"])
        self.assertEqual(len([w for w in said if "gone.git, so the hub cannot tell git daemon" in w]), 1)
        self.assertEqual(len([w for w in said if "could not write the mark of step (c)" in w]), 1)   # the mark first
        self.assertEqual([w for w in said if "could not lock" in w],
                         ["git daemon could not be told to serve the fleet's repository no more: could not lock config "
                          "file"])

    def as_its_own_origin(self):
        """The hub's checkout as hub.sh makes it for a restore: its origin is the repository that the git service
        serves, on the configuration ref."""
        for patcher in (patch.object(hub, "config_kit_origin", lambda: os.path.realpath(self.served)),
                        patch.object(hub, "config_ref", lambda: hub.CONFIG_BRANCH)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def ready(self):
        """readers(), with everything that step (c) waits for done: this hub has read_output, each live machine names
        CODE_FEATURE, and each reader read with its key. The keys by reader."""
        keys = self.readers()
        self.with_read_output()
        t0 = hub.now()
        hub.kv_set(hub.CODE_KEYED_SINCE, t0 - 10)
        self.readings(t0)
        for reader in ((keys["nova"], "agent nova", "127.0.0.5"), (keys["worker-5"], "server", "127.0.0.7"),
                       (keys["worker-5"], "server", "127.0.0.7", "vault"), (keys["worker-6"], "server", "127.0.0.8")):
            self.assertEqual(self.refs(*reader)[0], 0, reader)
        self.assertEqual(hub.config_keyed_waits(hub.now()), [])
        return keys

    def test_step_c_waits_for_the_owners_app(self):
        """The validator's CH-S4 and CH-S7: step (c) waits for the app of the owner's computer, the Mac app or the PC
        app, while its newest word (X-Fleet-Draws, with the owner's key of now and in this generation) does not name
        CODE_APP_FEATURE, since
        its machine update runs git fetch over SSH with no key until Setup's app step; an app that no read showed in
        CODE_KEYED_SEEN is not waited for, and a program that reads the state with no such header is no app."""
        keys = self.readers()
        self.with_read_output()
        t0 = hub.now()
        hub.kv_set(hub.CODE_KEYED_SINCE, t0 - 10)
        self.readings(t0)
        for reader in ((keys["nova"], "agent nova", "127.0.0.5"), (keys["worker-5"], "server", "127.0.0.7"),
                       (keys["worker-5"], "server", "127.0.0.7", "vault"), (keys["worker-6"], "server", "127.0.0.8")):
            self.assertEqual(self.refs(*reader)[0], 0, reader)
        self.assertEqual(hub.config_keyed_waits(hub.now()), [])
        app = [("app", "owner", "app")]
        self.app_says("need_pictures")
        self.assertEqual(hub.config_keyed_waits(hub.now()), app)
        self.app_says(hub.CODE_APP_FEATURE, key=sha("the key that the owner's computer had before"))
        self.assertEqual(hub.config_keyed_waits(hub.now()), app)
        self.app_says(hub.CODE_APP_FEATURE, db="another-generation")        # records that came back from a copy
        self.assertEqual(hub.config_keyed_waits(hub.now()), app)
        self.assertTrue(hub.keep_owner_computer(sha(keys["owner"]), "windows", []))     # the owner's computer is a PC
        self.assertEqual(hub.owner_computer()["kind"], "windows")
        self.app_says("need_pictures")              # the PC app's read: its machine update fetches with no key too
        self.assertEqual(hub.config_keyed_waits(hub.now()), app)
        self.app_says(hub.CODE_APP_FEATURE)
        self.assertEqual(hub.config_keyed_waits(hub.now()), [])
        hub.q("DELETE FROM app_draws")
        self.assertEqual(hub.config_keyed_waits(hub.now()), app)
        with patch.dict(hub.CODE_KEYED, {"app": None}):
            hub.draws_heard(hub.DRAWS_COMPUTER, sha(keys["owner"]), None)    # owner_mcp.py or the CLI: no app
            self.assertIsNone(hub.kv_get(hub.CODE_APP_SEEN))
            hub.draws_heard(hub.DRAWS_COMPUTER, sha(keys["owner"]), f"need_pictures,{hub.CODE_APP_FEATURE}")
        self.assertGreaterEqual(float(hub.kv_get(hub.CODE_APP_SEEN)), t0)
        self.assertEqual(hub.config_keyed_waits(hub.now()), [])
        hub.q("DELETE FROM app_draws")
        hub.kv_set(hub.CODE_APP_SEEN, t0 - hub.CODE_KEYED_SEEN - 60)       # no app of it read in that time
        self.assertEqual(hub.config_keyed_waits(hub.now()), [])
        hub.kv_set(hub.CODE_APP_SEEN, None)
        self.assertEqual(hub.config_keyed_waits(hub.now()), app)            # none kept since this change began
        hub.kv_set(hub.CODE_KEYED_SINCE, t0 - hub.CODE_KEYED_SEEN - 60)
        self.assertEqual(hub.config_keyed_waits(hub.now()), [])

    def test_step_c_waits_until_the_hubs_vault_program_fetches_from_the_repositorys_own_path(self):
        """The validator's CH-S5, CH-S6, CH-M2, CH-S8 and CH-M3: step (c) waits while the vault program of the hub's
        machine is not, byte for byte, the text of Setup's local template for the real path of the repository that the
        hub serves (Setup's vault.program_text of vault.local_source). So no form of the shell can give $repo
        another value: a byte changed, an appended `eval`, a `read repo`, a second assignment, a here-document, a break
        of a line, another path, a link to that folder, /code/ or git:// each keep it waiting. While the hub's code has
        no local template, step (c) waits too. A hub machine with no vault broker is not waited for: its program
        fetches nothing. And the file must be one regular file that root alone can write, read as UTF-8, and a FIFO
        there never holds the look."""
        self.ready()
        path, served = Path(hub.CODE_VAULT_PROGRAM), os.path.realpath(self.served)

        def waits():
            return hub.config_keyed_waits(hub.now())
        self.program(hubsetup.vault_program_script(served))
        self.assertEqual(waits(), [("vault", "hub", "path")])          # the git form with the path: no local form
        good = self.local_template()
        self.program(good)
        with patch.object(hubsetup.vault, "program_text", None):       # a hub's code with no local template
            self.assertEqual(waits(), [("vault", "hub", "release")])
        self.assertEqual(waits(), [])
        self.program(hubsetup.vault_program_script("git://127.0.0.2/fleet-pilot.git"))
        os.remove(hub.CODE_VAULT_CONF)              # a hub whose own server takes no agents: no broker, and its
        self.assertEqual(waits(), [])               # program stops at its first check and fetches nothing
        Path(hub.CODE_VAULT_CONF).mkdir()           # not one regular file: it may be a broker
        self.assertEqual(waits(), [("vault", "hub", "unread")])
        os.rmdir(hub.CODE_VAULT_CONF)
        (self.root / "link.git").symlink_to(self.served)
        changed = good.replace("exit 0\n", "exit 1\n", 1)
        for name, text, wait in (
                ("one byte changed", changed, "release"), ("an eval after it", good + 'eval "repo=$1"\n', "release"),
                ("a read of repo", good.replace("umask 077\n", "read repo </dev/null || :\numask 077\n"), "release"),
                ("a line end after it", good + "\n", "release"), ("a BOM before it", "\ufeff" + good, "release"),
                ("another user", self.local_template(user="someone-else"), "release"),
                ("another release", self.local_template(release={"lock": "/run/fleet-vault-program.lock"}), "release"),
                ("a second assignment", good + "repo=git://127.0.0.2/fleet-pilot.git\n", "git"),
                ("CRLF", good.replace("\n", "\r\n"), "path"),
                ("the git:// template", hubsetup.vault_program_script("git://127.0.0.2/fleet-pilot.git"), "git"),
                ("the /code/ address", hubsetup.vault_program_script("http://127.0.0.2:8765/code/fleet-pilot.git"),
                 "path"),
                ("a link to the folder", hub.hubsetup.vault.program_text(
                    {"kind": "local", "repo": str(self.root / "link.git"), "user": pwd.getpwuid(os.getuid()).pw_name}),
                 "path")):
            self.program(text)
            with self.subTest(shape=name):
                self.assertEqual(waits(), [("vault", "hub", wait)])
        self.program(good.encode().replace(b"umask 077\n", b"umask 077 # \xff\n", 1))     # no UTF-8
        self.assertEqual(waits(), [("vault", "hub", "unread")])
        self.program(good, mode=0o775)          # its group can write it
        self.assertEqual(waits(), [("vault", "hub", "owner")])
        self.program(good)
        with patch.object(hub, "CODE_VAULT_OWNER", os.getuid() + 1):      # not root's: the hub's user's, as in a test
            self.assertEqual(waits(), [("vault", "hub", "owner")])
        real = self.root / "the-program"
        real.write_text(good)
        unread = [("vault", "hub", "unread")]
        for there in ("link", "folder", "fifo"):
            path.unlink() if path.is_symlink() or path.is_file() or path.is_fifo() else path.rmdir()
            {"link": lambda: path.symlink_to(real), "folder": path.mkdir, "fifo": lambda: os.mkfifo(path)}[there]()
            said = []
            look = threading.Thread(target=lambda: said.append(waits()), daemon=True)
            look.start()
            look.join(10)
            if look.is_alive():             # it waits for a writer: one comes, so that the look ends, and the test fails
                os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
                look.join(10)
                self.fail(f"the look of step (c) waited on a {there} at the vault program's path")
            self.assertEqual(said, [unread], there)
        self.assertEqual((self.vault_program, self.vault_conf), (hubsetup.VAULT_UPDATE, hubsetup.VAULT_CONF))

    def test_after_step_c_its_mark_comes_back_with_a_restore_and_the_log_says_when_the_vault_cannot_fetch(self):
        """Step (c) does not end: records from before it that come back with a restore (no CODE_KEYED_ONLY) while git
        daemon serves the repository no more, and that repository holds step (c)'s own mark with this fleet's id, get
        its mark again at the next look, before anything else, though a reader is still waited for. And after step
        (c), while the vault program of the hub's machine cannot fetch (Setup's root step did not run or failed, or a
        release changed the template), and while git does not answer within its limit, so that git daemon may still
        serve, the log says each once a day; step (c) stays."""
        self.ready()
        t0 = hub.now()
        self.assertEqual(hub.config_daemon_off(str(self.served)), "set")
        hub.kv_set(hub.CODE_KEYED_ONLY, t0)
        self.program(hubsetup.vault_program_script("git://127.0.0.2/fleet-pilot.git"))

        def look(at=None):
            hub.CODE_KEYED["at"] = None
            hub.config_keyed_check(hub.now() if at is None else at)

        def said(words):
            return [r["what"] for r in hub.q("SELECT what FROM log") if words in r["what"]]
        with patch.dict(hub.CODE_KEYED, {"at": None, "told": set(), "started": time.monotonic()}):
            look()
            look()
            self.assertEqual(said("an update of the hub's central vault cannot fetch"),
                             [f"The vault program of the hub's machine ({hub.CODE_VAULT_PROGRAM}) still fetches "
                              f"over git://, so an update of the hub's central vault cannot fetch its vault.py: "
                              f"{hub.CODE_VAULT_FIX}"])
            self.assertIn(f"the vault program of the hub's machine still fetches over git://: {hub.CODE_VAULT_FIX}",
                          hub.config_keyed_reading(hub.now())["notes"])      # the doctor reading says it too
            look(t0 + hub.CODE_KEYED_TELL + 1)
            self.assertEqual(len(said("an update of the hub's central vault cannot fetch")), 2)
            self.program(self.local_template())
            look(t0 + 2 * hub.CODE_KEYED_TELL + 2)
            self.assertEqual(len(said("an update of the hub's central vault cannot fetch")), 2)
            self.assertTrue(hub.config_keyed_only())
            slow = self.root / "slow-bin"           # a git that does not answer: git daemon may still serve
            slow.mkdir()
            (slow / "git").write_text(f"#!/bin/sh\nexec {shutil.which('sleep')} 30\n")
            os.chmod(slow / "git", 0o755)
            with patch.object(hub, "CODE_PATH", str(slow)), patch.object(hub, "CODE_GIT_LIMIT", 1):
                look(t0 + 3 * hub.CODE_KEYED_TELL)
                look(t0 + 3 * hub.CODE_KEYED_TELL + 60)
            self.assertEqual(said("may still serve the fleet's repository over git://"),
                             ["git gave no answer about the setting of git daemon (a fault of git, or none within 1 s), "
                              "or could not write it, so git daemon may still serve the fleet's repository over git://: "
                              "the next look tries again"])
            self.assertEqual(hub.config_repo_mark(str(self.served)), (t0, hub.fleet_id()))
            hub.kv_set(hub.CODE_KEYED_ONLY, None)       # the records of a copy from before step (c)
            self.readings(t0, nova=[])                  # in which a reader is still waited for
            look()
            self.assertTrue(hub.config_keyed_only())
        self.assertEqual(len(said("Step (c) holds again")), 1)

    def test_the_health_reading_names_what_step_c_waits_for_and_when_it_began(self):
        """Door's condition 3: a fleet whose step (c) still waits says why in its health reading (GET /ui/health,
        `config_ref`, which the owner's tools read), by each reader and in plain words, so that nobody reads it as
        done; once step (c) holds, it says since when. Of a joined server's vault program it says only whether a
        keyed vault read came. It is no warning: no element of the owner's screen draws it, and
        the read writes nothing."""
        keys = self.ready()
        self.app_says("need_pictures")
        self.program(hubsetup.vault_program_script("git://127.0.0.2/fleet-pilot.git"))
        since = hub.kv_get(hub.CODE_KEYED_SINCE)
        patcher = patch.dict(hub.CODE_KEYED, {"started": time.monotonic() - hub.MACHINE_STALE - 1})
        patcher.start()
        self.addCleanup(patcher.stop)
        owner = {"Authorization": f"Bearer {keys['owner']}", "X-Fleet-Client": "founderizer-swift/1/test"}
        status, health = self.request("/ui/health?db=test-generation", headers=owner)
        self.assertEqual(status, 200, health)
        came = "vault worker-5: a keyed vault read came (the hub cannot tell which program of that server sent it)"
        self.assertEqual(health["config_ref"], {"keyed_only": False, "since": None, "waits": [
            {"reader": "app owner", "why": "does not say machine_update_keyed yet"},
            {"reader": "vault hub", "why": "still fetches over git://"}], "notes": [came]})
        self.assertNotIn("config_ref", {w["kind"] for w in health["warnings"]})
        # Vault's point of round 9: of a joined server the reading says that a keyed vault read came, or did not:
        # the server's service user holds the same key, so it never says that root's program fetches with it
        hub.q("DELETE FROM config_reads WHERE kind='vault' AND name='worker-5'")
        health = self.request("/ui/health?db=test-generation", headers=owner)[1]
        self.assertIn({"reader": "vault worker-5", "why": "sent no keyed vault read yet"}, health["config_ref"]["waits"])
        self.assertEqual(health["config_ref"]["notes"], [])
        self.assertEqual((hub.kv_get(hub.CODE_KEYED_SINCE), hub.kv_get(hub.CODE_KEYED_LAST)), (since, None))
        hub.kv_set(hub.CODE_KEYED_SINCE, None)          # a hub that made no look yet: the read keeps no first one
        self.assertEqual(self.request("/ui/health?db=test-generation", headers=owner)[0], 200)
        self.assertIsNone(hub.kv_get(hub.CODE_KEYED_SINCE))
        os.remove(hub.CODE_VAULT_CONF)              # no vault broker on the hub's machine
        status, health = self.request("/ui/health?db=test-generation", headers=owner)
        self.assertEqual(health["config_ref"]["notes"], ["no vault broker on the hub's machine: nothing to wait for"])
        self.assertNotIn({"reader": "vault hub", "why": "still fetches over git://"}, health["config_ref"]["waits"])
        hub.kv_set(hub.CODE_KEYED_ONLY, 1234.5)
        status, health = self.request("/ui/health?db=test-generation", headers=owner)
        self.assertEqual(health["config_ref"], {"keyed_only": True, "since": 1234.5, "waits": [],
                                                "notes": ["no vault broker on the hub's machine: nothing to wait for"]})

    def test_step_c_counts_no_time_while_the_hub_was_off_and_decides_only_after_the_hub_ran_a_while(self):
        """Door's MUST of round 4 and the reads of round 6: step (c)'s 7 days are of the hub's run time. A hub that was
        off for 8 days (a closed laptop that holds a Mac hub, or a copy of 8 days ago that came back with the time of
        its last look) makes no reader old, so step (c) still waits for each one that it waited for. Within one process
        the wall time that ran ahead of time.monotonic is the gap, so a busy hub whose look came late adds none, and a
        clock that steps forward by a few minutes at a time adds each step; a clock that went back cuts each gap at now,
        so a clock that ran 30 days ahead for one look keeps no reading young for 30 days. And no look decides in the
        first MACHINE_STALE seconds after the looks began: each machine reads its status again first. Then step (c) can
        go."""
        self.ready()
        t0, day = hub.now(), 86400
        self.readings(t0, nova=[])                  # nova's helper does not say the feature
        hub.kv_set(hub.CODE_KEYED_LAST, t0)
        mono = [1000.0]

        class Clock:
            def __getattr__(self, name):
                return getattr(time, name)

            def monotonic(self):
                return mono[0]

        def look(at, ran=0.0, started=None):
            mono[0] += ran
            hub.CODE_KEYED["at"] = None
            hub.CODE_KEYED["started"] = mono[0] - hub.MACHINE_STALE - 1 if started is None else started
            hub.config_keyed_check(at)
        with patch.object(hub, "time", Clock()), \
                patch.dict(hub.CODE_KEYED, {"at": None, "told": set(), "started": None, "clock": None}):
            look(t0 + 8 * day, ran=5)                   # a new process, after the hub was off for 8 days
            self.assertFalse(hub.config_keyed_only())
            self.assertEqual(hub.config_gaps(), [[t0, t0 + 8 * day]])
            at = t0 + 8 * day + 200
            look(at, ran=200)                           # a look that came late, and the hub ran all that time
            self.assertEqual(len(hub.config_gaps()), 1)
            look(at + 600, ran=600)                     # no look for 10 minutes (a frozen process): a gap all the same
            self.assertEqual(hub.config_gaps()[-1], [at, at + 600])
            at += 600
            look(at + 260, ran=60)                      # the clock stepped 200 s forward
            self.assertEqual(hub.config_gaps()[-1], [at + 60, at + 260])
            look(at + 30 * day, ran=60)                 # 30 days ahead for one look
            self.assertFalse(hub.config_keyed_only())
            look(at + 380, ran=60)                      # and back
            self.assertLessEqual(max(b for _, b in hub.config_gaps()), at + 380)
            self.assertLess(hub.run_age(t0 - 100, at + 380 + 3 * day, hub.config_gaps()), 4 * day)
            self.assertGreater(hub.run_age(t0 - 100, at + 380 + 3 * day, hub.config_gaps()), 3 * day)
            self.readings(hub.now())                    # nova says it now
            look(hub.now(), ran=60, started=mono[0] + 60)   # the looks have just begun
            self.assertFalse(hub.config_keyed_only())
            look(hub.now(), ran=60)
            self.assertTrue(hub.config_keyed_only())

    def test_the_gaps_are_kept_by_run_time_and_the_oldest_become_one_span(self):
        """The reads of round 6: a gap counts while the run time from its end to now is less than CODE_KEYED_SEEN and a
        day, whatever their count (a laptop that sleeps often loses none of a week); one older than that changes no
        reading's age and goes. Past CODE_KEYED_GAPS_KEPT, the two oldest become one span, which only counts more time
        as off."""
        t0, day = 10_000_000.0, 86400
        gaps = [[t0 - 20 * day, t0 - 19 * day], [t0 - 7.5 * day, t0 - 7 * day], [t0 - day, t0 - day + 60]]
        self.assertEqual(hub.config_gaps_kept(gaps, t0), gaps[1:])      # the first ended 11.5 days of run time ago
        gaps[1] = [t0 - 9 * day, t0 - 8.5 * day]
        self.assertEqual(hub.config_gaps_kept(gaps, t0), gaps[2:])      # 8.5 days of run time, less its 60 s
        many = [[t0 - 1800 * n - 60, t0 - 1800 * n] for n in range(hub.CODE_KEYED_GAPS_KEPT + 5, 0, -1)]   # 4 days
        kept = hub.config_gaps_kept(many, t0)
        self.assertEqual(len(kept), hub.CODE_KEYED_GAPS_KEPT)
        self.assertEqual(kept[0], [many[0][0], many[5][1]])
        self.assertEqual(kept[1:], many[6:])
        for at in (t0 - 3 * 3600, t0 - 101 * 3600):         # the second is inside the span
            self.assertLessEqual(hub.run_age(at, t0, kept), hub.run_age(at, t0, many))

    def test_the_health_reading_is_read_outside_the_lock_and_a_fault_in_it_fails_nothing_else(self):
        """The reads of round 6: step (c)'s reading may read a file and run git, so GET /ui/health reads it outside the
        hub's lock, and a fault of it is one item of its `waits`, while the rest of the health read answers. Before the
        hold after a start ended, it says so first, as the hub has not seen the new readings yet. The error report's
        warnings do not read it."""
        keys = self.ready()
        owner = {"Authorization": f"Bearer {keys['owner']}", "X-Fleet-Client": "founderizer-swift/1/test"}
        held = []

        def fails(t0, gaps=None, keep=True, came=None):
            free = []

            def probe():                    # another thread takes the lock, and gives it back itself
                took = hub.LOCK.acquire(timeout=1)
                if took:
                    hub.LOCK.release()
                free.append(took)
            other = threading.Thread(target=probe)
            other.start()
            other.join()
            held.append(not free[0])
            raise RuntimeError("a fault of the reading")
        with patch.object(hub, "config_keyed_waits", fails), contextlib.redirect_stderr(io.StringIO()), \
                patch.dict(hub.CODE_KEYED, {"started": time.monotonic()}):
            status, health = self.request("/ui/health?db=test-generation", headers=owner)
        self.assertEqual((status, held), (200, [False]), health)
        self.assertEqual(health["config_ref"]["waits"], [
            {"reader": "the hub", "why": "started less than 10 minutes ago: each machine reads its status again first"},
            {"reader": "the hub", "why": "could not read what step (c) waits for"}])
        self.assertIn("helpers", health)
        with hub.LOCK:
            self.assertNotIn("config_ref", hub.health_view())

    def test_at_its_start_the_hub_puts_back_the_mark_and_the_daemon_before_it_serves(self):
        """Door's SHOULD of round 6 and the validator's CH-S9: a restore of records from before step (c) onto the same
        machine, while git daemon serves the repository no more and the repository holds step (c)'s own mark with this
        fleet's id, gets the mark back in the start itself, before the hub serves a request (main), not at the first
        look after a tick. A `daemon.uploadpack false` that a person set by hand, and another fleet's mark, give none.
        Once step (c) holds, the start sets git daemon off again. And a time of the first look from a clock that went
        back since is now."""
        self.ready()
        t0, served = hub.now(), str(self.served)

        def mark(fleet):
            for key, value in ((hub.CODE_REPO_SINCE, repr(t0 - 60)), (hub.CODE_REPO_FLEET, fleet)):
                subprocess.run(["git", "--git-dir", served, "config", key, value], check=True)
        self.assertEqual(hub.config_daemon_off(served), "set")         # by hand, as a quick fix of a person's
        hub.config_keyed_start(t0)
        self.assertFalse(hub.config_keyed_only())
        mark("0123456789abcdef")                    # another fleet's records came back onto this repository
        hub.config_keyed_start(t0)
        self.assertFalse(hub.config_keyed_only())
        mark(hub.fleet_id())
        hub.config_keyed_start(t0)
        self.assertEqual(float(hub.kv_get(hub.CODE_KEYED_ONLY)), t0 - 60)
        subprocess.run(["git", "--git-dir", served, "config", "--unset", "daemon.uploadpack"], check=True)
        hub.config_keyed_start(t0)
        self.assertEqual(hub.config_daemon_said(served), "false")
        hub.kv_set(hub.CODE_KEYED_SINCE, t0 + 3600)
        self.assertEqual(hub.config_keyed_since(t0), t0)
        self.assertEqual(float(hub.kv_get(hub.CODE_KEYED_SINCE)), t0)


    def test_a_fault_of_the_template_keeps_step_c_waiting_and_one_look_runs_at_a_time(self):
        """The reads of round 7: the hub checks the template's own output once: a text in which the repository's line
        is not exactly one `repo=` with the real path quoted once is no text that lets step (c) go, also when the file
        holds just that text, so a fault of the template never passes. And one look runs at a time: a second caller
        while one runs does nothing."""
        self.ready()
        good = self.local_template()
        for bad in (good + "repo=/elsewhere\n", good.replace("repo=", "repo=x", 1),
                    good.replace(shlex.quote(os.path.realpath(self.served)), os.path.realpath(self.served) + "\\", 1)):
            with self.subTest(bad=bad[-40:]), patch.object(hubsetup.vault, "program_text", lambda source, **k: bad):
                self.assertIsNone(hub.config_vault_text())
                self.program(bad)
                self.assertNotEqual(hub.config_keyed_waits(hub.now()), [])
        self.program(good)
        self.assertEqual(hub.config_keyed_waits(hub.now()), [])
        with patch.dict(hub.CODE_KEYED, {"at": None}):
            self.assertTrue(hub.CODE_KEYED_LOOK.acquire(blocking=False))
            try:
                hub.config_keyed_check(hub.now())
                self.assertIsNone(hub.CODE_KEYED["at"])         # no look ran
            finally:
                hub.CODE_KEYED_LOOK.release()

    def test_a_copy_from_after_step_c_closes_the_configuration_before_it_reaches_the_ref(self):
        """Door's SHOULD of round 7: a copy whose records hold step (c)'s mark, put back also onto a new machine whose
        repository has no mark, closes the configuration before it is committed: the repository's mark with the copy's
        fleet id, git daemon's setting off, and the mark in the running hub's records, so neither /code/ nor git://
        gives the restored configuration with no key until the start that takes it. A copy from before step (c)
        changes nothing. And the start of a hub runs config_keyed_start before it serves (Door's NIT of round 7). A
        restore through the route: test_backup_restore's Restore."""
        self.ready()
        t0, served = hub.now(), str(self.served)
        copy = str(self.root / "copy.db")
        with contextlib.closing(sqlite3.connect(copy)) as db:
            db.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT)")
            db.commit()
        self.as_its_own_origin()
        with hub.config_keyed_restoring(copy, "0123456789abcdef", t0):
            self.assertIsNone(hub.kv_get(hub.CODE_RESTORING))         # a copy from before step (c): nothing at all
        self.assertFalse(hub.config_keyed_only())
        with contextlib.closing(sqlite3.connect(copy)) as db:
            db.execute("INSERT INTO kv(k,v) VALUES(?,?)", (hub.CODE_KEYED_ONLY, str(t0 - 600)))
            db.commit()
        with hub.config_keyed_restoring(copy, "0123456789abcdef", t0):
            self.assertIsNotNone(hub.kv_get(hub.CODE_RESTORING))      # in flight: a start would put it back
        self.assertIsNone(hub.kv_get(hub.CODE_RESTORING))
        self.assertEqual(float(hub.kv_get(hub.CODE_KEYED_ONLY)), t0 - 600)
        self.assertEqual(hub.config_repo_mark(served), (t0 - 600, "0123456789abcdef"))
        self.assertEqual(hub.config_daemon_said(served), "false")
        self.refused(hub.CODE_WORDS["key_required"])
        started = inspect.getsource(hub.main)
        self.assertLess(started.index("config_keyed_start("), started.index("hub_server("))

    def test_a_git_that_gives_no_answer_at_the_start_keeps_the_hubs_port_closed_until_it_does(self):
        """Door's NIT of round 7: after a restore onto the same machine of a copy from before step (c), the start asks
        git whether step (c) held; while git gives no answer, the hub's port refuses a fetch with no key, the log says
        so once and config_ref in its notes, and the first look that gets git's answer opens it again (here, a fleet
        before step (c)). Door's NIT of round 8: a read of the mark with no answer, under a setting that is false, is
        no answer either, and git's "no mark" is not."""
        self.ready()
        slow = self.root / "slow-bin"
        slow.mkdir()
        (slow / "git").write_text(f"#!/bin/sh\nexec {shutil.which('sleep')} 30\n")
        os.chmod(slow / "git", 0o755)
        with patch.dict(hub.CODE_KEYED, {"unsure": False, "at": None, "told": set()}):
            with patch.object(hub, "CODE_PATH", str(slow)), patch.object(hub, "CODE_GIT_LIMIT", 1):
                hub.config_keyed_start(hub.now())
            self.assertTrue(hub.CODE_KEYED["unsure"])
            self.refused(hub.CODE_WORDS["key_required"])
            self.assertIn(hub.CODE_UNSURE, hub.config_keyed_reading(hub.now())["notes"])
            hub.config_keyed_start(hub.now())
            self.assertFalse(hub.CODE_KEYED["unsure"])
            self.assertEqual(self.refs()[:2], (0, self.ALL))
            self.assertNotIn(hub.CODE_UNSURE, hub.config_keyed_reading(hub.now())["notes"])
            # Door's NIT of round 8: under a setting that is false, a read of the mark with no answer is unsure too
            served, real = str(self.served), hub.code_git
            git("--git-dir", served, "config", "daemon.uploadpack", "false")

            def slow_mark(*args, **kw):
                return (hub.CODE_GIT_TIMEOUT, "", "git took longer") if "--get-regexp" in args else real(*args, **kw)
            with patch.object(hub, "code_git", slow_mark):
                hub.config_keyed_start(hub.now())
            self.assertTrue(hub.CODE_KEYED["unsure"])
            self.assertIs(hub.config_repo_mark(served), False)        # no mark, and git said so
            self.assertFalse(hub.config_keyed_only())
        said = [r["what"] for r in hub.q("SELECT what FROM log")]
        self.assertEqual(len([w for w in said if w == hub.CODE_UNSURE]), 1)

    def test_a_mark_with_no_setting_goes_at_the_next_start_so_a_hand_set_daemon_gives_no_step_c(self):
        """The validator's CH-S11 of round 8 and CH-S12 of round 9: the look that would begin step (c) wrote the
        mark's time, and git could not write git daemon's setting after it, so step (c) is not on and the mark has no
        fleet key. A person who sets daemon.uploadpack false by hand while the hub is down gets no step (c) from it at
        the next start; a start with no setting takes it out (one line in the log), and so does a look, a whole mark
        and a part of one. After that a hand-set daemon.uploadpack false gives no step (c), at a start nor at the first
        rule of a look."""
        self.ready()
        served, real = str(self.served), hub.code_git

        def refused(*args, **kw):       # git could not write the setting after the mark
            if args[-2:] == ("daemon.uploadpack", "false"):
                return 1, "", "could not lock config file"
            return real(*args, **kw)
        started = time.monotonic() - hub.MACHINE_STALE - 1
        with patch.dict(hub.CODE_KEYED, {"at": None, "told": set(), "started": started, "clock": None,
                                         "unsure": False}):
            with patch.object(hub, "code_git", refused):
                hub.config_keyed_check(hub.now())
            self.assertFalse(hub.config_keyed_only())
            self.assertEqual(hub.config_repo_mark(served), hub.CODE_MARK_PART)     # CH-S12: no fleet key before it
            git("--git-dir", served, "config", "daemon.uploadpack", "false")      # by hand, with the hub down
            hub.config_keyed_start(hub.now())
            self.assertFalse(hub.config_keyed_only())                           # a part: no rule reads it
            git("--git-dir", served, "config", "--unset", "daemon.uploadpack")
            hub.config_keyed_start(hub.now())
            self.assertIs(hub.config_repo_mark(served), False)
            # Door's tests of round 9: a look that meets a whole mark with no setting takes it out, and a part too
            for keys in ((hub.CODE_REPO_SINCE, hub.CODE_REPO_FLEET), (hub.CODE_REPO_FLEET,)):
                for key in keys:
                    git("--git-dir", served, "config", key, "1234.5" if key == hub.CODE_REPO_SINCE else hub.fleet_id())
                hub.CODE_KEYED["at"] = None
                with patch.object(hub, "config_keyed_waits", lambda *a, **k: [("tool", hub.CODE_TOOL, "tool")]):
                    hub.config_keyed_check(hub.now())
                self.assertIs(hub.config_repo_mark(served), False, keys)
            git("--git-dir", served, "config", "daemon.uploadpack", "false")      # by hand
            hub.config_keyed_start(hub.now())
            self.assertFalse(hub.config_keyed_mark(hub.now(), served))
            self.assertFalse(hub.config_keyed_only())
        said = [r["what"] for r in hub.q("SELECT what FROM log")]
        self.assertEqual(len([w for w in said if "the hub took the mark out" in w]), 1)

    def test_a_fault_of_git_never_reads_as_no_setting_or_no_mark(self):
        """Door's MUST 6 of round 9: git that did not run (no git, an OSError such as EAGAIN), a signal, exit 128 or an
        exit 1 with words on stderr is no answer, never "no setting" or "no mark": so a fault of one read never takes a
        valid mark out, and under a setting that is false the hub's port stays closed until git answers. The setting
        is read as a bool, as git daemon reads it."""
        self.ready()
        served, real = str(self.served), hub.code_git
        hub.config_repo_mark_kept(served, 1234.5)
        git("--git-dir", served, "config", "daemon.uploadpack", "no")
        self.assertEqual(hub.config_daemon_said(served), "false")
        faults = {"none": (hub.CODE_GIT_NONE, "", "Resource temporarily unavailable"), "fatal": (128, "", "fatal: x"),
                  "said": (1, "", "error: could not read config"), "signal": (-9, "", "")}
        for name, fault in faults.items():
            for read in ("daemon.uploadpack", "--get-regexp"):
                with self.subTest(fault=name, read=read):
                    def failing(*args, **kw):
                        return fault if read in args else real(*args, **kw)
                    with patch.object(hub, "code_git", failing), patch.dict(hub.CODE_KEYED, {"unsure": False}):
                        self.assertFalse(hub.config_keyed_mark(hub.now(), served))
                        self.assertTrue(hub.CODE_KEYED["unsure"])
                        self.assertIsNone(hub.config_daemon_said(served) if read == "daemon.uploadpack" else
                                          hub.config_repo_mark(served))
                    self.assertEqual(hub.config_repo_mark(served), (1234.5, hub.fleet_id()))
        git("--git-dir", served, "config", "--unset", "daemon.uploadpack")
        with patch.object(hub, "code_git", lambda *a, **k: faults["fatal"] if "daemon.uploadpack" in a else
                          real(*a, **k)):
            hub.config_keyed_start(hub.now())
        self.assertEqual(hub.config_repo_mark(served), (1234.5, hub.fleet_id()))     # no answer: nothing taken out
        with patch.object(hub, "CODE_PATH", str(self.root / "no-git-here")):
            self.assertEqual(hub.code_git("--version")[0], hub.CODE_GIT_NONE)
        git("--git-dir", served, "config", hub.CODE_REPO_SINCE, "nan")
        self.assertEqual(hub.config_repo_mark(served), hub.CODE_MARK_PART)

    def test_a_restore_that_stopped_inside_its_close_is_put_back_at_the_start(self):
        """Door's SHOULD of round 9 and MUST 1 of round 11: a hub that stops inside a restore's close leaves the values
        from before it in kv (CODE_RESTORING), with its commit's push as the restore noted it; its next start puts them
        back when no push started or when the push ended with git's clean refusal, and keeps step (c) on when the push
        started (its child may still update the ref) or the commit returned. A put-back writes a key of more than one
        value too (--replace-all). And a hub starts with its port closed to a fetch with no key until its start got
        git's answer."""
        self.ready()
        self.as_its_own_origin()
        served, copy_fleet, since = str(self.served), "0123456789abcdef", hub.now() - 600
        for push, landed in ((None, False), ("rejected", False), ("pushing", True), ("landed", True)):
            with self.subTest(push=push):
                hub.kv_set(hub.CODE_KEYED_ONLY, None)
                subprocess.run(["git", "--git-dir", served, "config", "--unset-all", "daemon.uploadpack"],
                               capture_output=True)
                hub.config_repo_mark_cleared(served, told=False)
                before = hub.config_keyed_before(served, since)
                row = dict(before, **({"push": push, "pushed": "a" * 40} if push else {}),
                           **({"commit": "a" * 40} if push == "landed" else {}))
                hub.kv_set(hub.CODE_RESTORING, json.dumps(row))
                hub.config_keyed_close(served, since, copy_fleet)
                self.assertTrue(hub.config_keyed_only())
                hub.config_keyed_start(hub.now())
                self.assertIsNone(hub.kv_get(hub.CODE_RESTORING))
                self.assertEqual(hub.config_keyed_only(), landed)
                self.assertEqual((hub.config_daemon_said(served), hub.config_repo_mark(served)),
                                 ("false", (since, copy_fleet)) if landed else ("", False))
        said = [r["what"] for r in hub.q("SELECT what FROM log")]
        self.assertEqual(len([w for w in said if "put step (c)'s state back" in w]), 2)
        self.assertEqual(len([w for w in said if "after its push started, so step (c) stays on" in w]), 2)
        git("--git-dir", served, "config", "--add", hub.CODE_REPO_SINCE, "1.0")
        git("--git-dir", served, "config", "--add", hub.CODE_REPO_SINCE, "2.0")
        self.assertEqual(hub.config_keyed_put_back({"full": served, "only": hub.kv_get(hub.CODE_KEYED_ONLY),
                                                    "daemon": "false", "mark": ["3.5", hub.fleet_id()]}), ([], ""))
        self.assertEqual(git("--git-dir", served, "config", "--get-all", hub.CODE_REPO_SINCE), "3.5")
        started = subprocess.run([sys.executable, "-c", "import hub; print(hub.CODE_KEYED['unsure'])"], cwd=ROOT,
                                 capture_output=True, text=True, timeout=120)
        self.assertEqual(started.stdout.strip(), "True", started.stderr[-2000:])

    def test_a_row_that_waits_holds_the_look_and_a_row_of_other_records_goes(self):
        """Door's SHOULD 6 and the reader's NIT 2 of round 10, Door's SHOULD 2 of round 11: while a restore's values
        wait to go back (here git cannot write them), a look does nothing else: no step (c), no mark, no setting, even
        with nothing to wait for; but on a hub in step (c) it still sets git daemon off, which only closes. A row of
        another generation of the records (a copy of them taken in the middle of a restore) goes, with a line in the
        log, and step (c) decides by its rule again. And a restart in place never runs while a copy comes back (RESTORE_LOCK):
        the service's restart takes its place."""
        self.ready()
        served = str(self.served)
        started = time.monotonic() - hub.MACHINE_STALE - 1
        hub.kv_set(hub.CODE_RESTORING, json.dumps({"full": str(self.root / "nowhere.git"), "since": 1.0,
                                                   "db": hub.kv_get("db_id"), "mark": ["", ""], "daemon": "",
                                                   "only": None}))      # git cannot put back into a folder not there
        with patch.dict(hub.CODE_KEYED, {"at": None, "told": set(), "started": started, "clock": None}):
            hub.config_keyed_check(hub.now())
            self.assertFalse(hub.config_keyed_only())
            self.assertEqual((hub.config_repo_mark(served), hub.config_daemon_said(served)), (False, ""))
            self.assertIsNotNone(hub.kv_get(hub.CODE_RESTORING))
            row = json.loads(hub.kv_get(hub.CODE_RESTORING))
            hub.kv_set(hub.CODE_RESTORING, json.dumps(dict(row, only="12.5")))    # a hub in step (c) of its own
            hub.CODE_KEYED["at"] = None
            hub.config_keyed_check(hub.now())       # route 1's guard all the same, which only closes
            self.assertTrue(hub.config_keyed_only())
            self.assertEqual(hub.config_daemon_said(served), "false")
            git("--git-dir", served, "config", "--unset", "daemon.uploadpack")
            hub.kv_set(hub.CODE_KEYED_ONLY, None)
            row = json.loads(hub.kv_get(hub.CODE_RESTORING))
            hub.kv_set(hub.CODE_RESTORING, json.dumps(dict(row, db="another-generation", only=None)))
            hub.CODE_KEYED["at"] = None
            hub.config_keyed_check(hub.now())
            self.assertIsNone(hub.kv_get(hub.CODE_RESTORING))
            self.assertTrue(hub.config_keyed_only())
        said = [r["what"] for r in hub.q("SELECT what FROM log")]
        self.assertIn("the hub left the state from before a restore that did not finish, which is not of these "
                      "records; step (c) decides by its rule", said)
        with patch.dict(hub.SERVING, {"server": object()}), patch.object(hub, "code_keeps_port", lambda: True), \
                patch.object(hub, "stop_serving", lambda: True), patch.object(hub.sys, "orig_argv", ["python3"],
                                                                              create=True):
            self.assertTrue(hub.restart_in_place())
            with hub.RESTORE_LOCK:
                self.assertFalse(hub.restart_in_place())
        execs = []                      # and after_serving runs no exec while a copy comes back (Door's SHOULD 4)
        with patch.dict(hub.SERVING, {"exec": True, "exit": False}), \
                patch.object(hub, "exec_again", lambda server: execs.append(server)), \
                patch.object(hub, "quiet_connections_end", lambda fresh: None), \
                patch.object(hub, "calls_drained", lambda: True), \
                patch.object(hub, "error_reports_stopping", lambda: None), \
                patch.object(hub.signal, "signal", lambda *a: None), patch.object(hub.os, "kill", lambda *a: None), \
                patch.object(hub.os, "_exit", lambda code: None), patch.dict(hub.CONNECT, {"server": None}):
            for held in (True, False):
                if held:
                    hub.RESTORE_LOCK.acquire()
                try:
                    hub.after_serving(object())
                finally:
                    if held:
                        hub.RESTORE_LOCK.release()
                if hub.LOCK._is_owned():
                    hub.LOCK.release()          # after_serving takes LOCK for the end of the process
                hub.CLOSING.clear()             # and marks the connections closing, for this process's end
        self.assertEqual(len(execs), 1)         # the exec ran only with no copy on its way back

    def test_the_close_and_the_clear_write_the_mark_in_their_order(self):
        """Door's tests of round 10: a restore's close writes the mark's time, then git daemon's setting, then the
        mark's fleet key (CH-S12); the clear of a mark takes its fleet key out first, and stops there when git cannot
        (the time that stays is a part, which no rule reads)."""
        self.ready()
        served, real, writes = str(self.served), hub.code_git, []

        def watched(*args, **kw):
            if "config" in args and "--get" not in args and "--get-regexp" not in args and "--bool" not in args:
                writes.append(args[args.index("config") + 1:])
            return real(*args, **kw)
        with patch.object(hub, "code_git", watched):
            hub.config_keyed_close(served, 1234.5, "0123456789abcdef")
        self.assertEqual([w[0] for w in writes], [hub.CODE_REPO_SINCE, "daemon.uploadpack", hub.CODE_REPO_SINCE,
                                                  hub.CODE_REPO_FLEET])
        writes.clear()
        with patch.object(hub, "code_git", watched):
            self.assertTrue(hub.config_repo_mark_cleared(served, told=False))
        self.assertEqual(writes, [("--unset-all", hub.CODE_REPO_FLEET), ("--unset-all", hub.CODE_REPO_SINCE)])
        hub.config_repo_mark_kept(served, 1234.5)

        def no_fleet(*args, **kw):
            return (255, "", "could not lock") if args[-2:] == ("--unset-all", hub.CODE_REPO_FLEET) else \
                watched(*args, **kw)
        writes.clear()
        with patch.object(hub, "code_git", no_fleet):
            self.assertFalse(hub.config_repo_mark_cleared(served, told=False))
        self.assertEqual(writes, [])                                # the time was not touched
        self.assertEqual(hub.config_repo_mark(served), (1234.5, hub.fleet_id()))

class HomeReading(ServerService):
    """The home reading (the session wall, version 2, slice 0): what stays in each agent's home, read as that agent's
    own user by a fixed program, posted by the server's own service, and kept by the hub as one row for each item."""

    def reading_of(self, home, proc):
        import home_reading
        return home_reading.Reading(str(home), uid=os.getuid(), proc=str(proc), clock=lambda: 1700000000.0).read()

    def test_the_program_gives_names_sizes_and_digests_and_never_content_and_never_waits(self):
        """A name is data: one with a line end, or a socket's raw byte, is one escaped row; a link is read as a link
        and never followed; a FIFO stops nothing; no byte of a file's content is in the reading; a checkout's HEAD is
        read from git's own files, and its git settings are listed; a process with no task is a row of its own
        beside the same command with a task, and a listener has its port."""
        home, proc = self.root / "agent-home", self.root / "proc"
        for rel, data in ((".local/bin/tool\nrm -rf", b"#!/bin/sh\necho the-secret-body\n"),
                          (".bashrc", b"export PATH=$HOME/.local/bin:$PATH\n"),
                          (".config/systemd/user/stay.service", b"[Service]\nExecStart=/bin/true\n"),
                          ("fleet-vps/fleet.py", b"print('kit')\n"), ("fleet-vps/rules/core.md", b"# Rules\n"),
                          ("fleet-vps/.git/HEAD", b"ref: refs/heads/config\n"), ("fleet-vps/.git/config", b"[core]\n"),
                          ("fleet-vps/.git/refs/heads/config", b"a" * 40 + b"\n"), ("fleet-hang/.git/x", b""),
                          (".fleet/programs/tools/uv-0.9/uv-x86_64/uv", b"uv"),
                          (".fleet/programs/tools/node-24/node-v24/bin/node", b"node"),
                          (".fleet/programs/tools/node-24/node-v24/lib/uv", b"not this one"),
                          (".fleet/programs/npm/mcp-thing/1.0.0@2026-11-01/ready.json", b"{}"),
                          (".fleet/programs/cache/uv/x/uv", b"a cache"),
                          (".fleet/programs/npm/cache/2.0.0@2026-11-01/ready.json", b"{}"),
                          (".fleet/programs/tools/python/cpython-3.12/bin/python3.12", b"python")):
            (home / rel).parent.mkdir(parents=True, exist_ok=True)
            (home / rel).write_bytes(data)
        os.symlink("/etc/passwd", str(home / ".local/bin/link"))
        os.mkfifo(str(home / "fleet-hang/.git/HEAD"))           # an open of it would wait for ever
        os.mkfifo(str(home / ".profile"))
        me = str(os.getpid())
        for pid, comm, parent, task in (("4242", b"node", "1", b"FLEET_TASK=T-15"), ("4243", b"node", "1", b"HOME=/x"),
                                        (me, b"python3", "4300", b"HOME=/x"), ("4300", b"timeout", "4400", b"HOME=/x"),
                                        ("4301", b"crontab", me, b"HOME=/x"), ("4400", b"systemd", "1", b"HOME=/x"),
                                        ("4401", b"stay", "4400", b"HOME=/x")):
            (proc / pid / "fd").mkdir(parents=True)
            (proc / pid / "comm").write_bytes(comm + b"\n")
            (proc / pid / "environ").write_bytes(b"HOME=/x\0" + task + b"\0")
            (proc / pid / "stat").write_bytes(f"{pid} ({comm.decode()}) S {parent} {pid} {pid} 0".encode())
        os.symlink("socket:[777]", str(proc / "4243" / "fd" / "3"))
        (proc / "net").mkdir()
        (proc / "net" / "tcp").write_text(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            f"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  {os.getuid()}        0 1\n"
            f"   1: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000  {os.getuid() + 1}  0 2\n")
        (proc / "net" / "unix").write_bytes(b"Num       RefCount Protocol Flags    Type St Inode Path\n"
                                            b"0000: 00000002 00000000 00010000 0001 01 777 @wait\xffhere\n"
                                            b"0001: 00000002 00000000 00010000 0001 01 778 @not-of-this-user\n")
        said = self.reading_of(home, proc)
        items = {(i["kind"], i["name"]): i for i in said["items"]}
        body = b"#!/bin/sh\necho the-secret-body\n"
        self.assertEqual(items["bin", ".local/bin/tool\\x0arm -rf"],
                         {"kind": "bin", "name": ".local/bin/tool\\x0arm -rf", "size": len(body),
                          "sha256": hashlib.sha256(body).hexdigest()})
        self.assertEqual(items["bin", ".local/bin/link"]["sha256"], hashlib.sha256(b"link:/etc/passwd").hexdigest())
        self.assertNotIn("the-secret-body", json.dumps(said))
        self.assertNotIn("root:", json.dumps(said))                 # the link's target was not read
        self.assertNotIn(("dot", ".profile"), items)                # a FIFO is no file of the reading
        self.assertEqual(items["kit_head", "fleet-vps"]["sha256"], "a" * 40)
        self.assertIsNone(items["kit_head", "fleet-hang"]["sha256"])
        self.assertIn(("kit", "fleet-vps/rules/core.md"), items)
        self.assertIn(("kit_git", "fleet-vps/.git/config"), items)
        self.assertIn(("unit", ".config/systemd/user/stay.service"), items)
        self.assertEqual((items["process", "node T-15"]["task"], items["process", "node (no task)"]["size"]),
                         ("T-15", 1))
        # the reading's own pipeline (its timeout, itself, its crontab) is no process of the agent's; a process that
        # the user's own systemd took over (an `env -i setsid` stay) is one
        self.assertEqual(sorted(k[1] for k in items if k[0] == "process"),
                         ["node (no task)", "node T-15", "stay (no task)", "systemd (no task)"])
        self.assertEqual(sorted(k[1] for k in items if k[0] == "program"),
                         [".fleet/programs/npm/cache/2.0.0@2026-11-01/ready.json",
                          ".fleet/programs/npm/mcp-thing/1.0.0@2026-11-01/ready.json",
                          ".fleet/programs/tools/node-24/node-v24/bin/node",
                          ".fleet/programs/tools/python/cpython-3.12/bin/python3.12",
                          ".fleet/programs/tools/uv-0.9/uv-x86_64/uv"])
        self.assertEqual(said["cut"], [])
        # run by the service itself (a Mac's agent): its parent is no timeout, so that parent and its other
        # children stay in the reading
        (proc / me / "stat").write_bytes(f"{me} (python3) S 4400 {me} {me} 0".encode())
        again = {i["name"] for i in self.reading_of(home, proc)["items"] if i["kind"] == "process"}
        self.assertLessEqual({"systemd (no task)", "stay (no task)", "timeout (no task)"}, again)
        self.assertEqual(sorted(k[1] for k in items if k[0] == "listener"),
                         ["tcp 127.0.0.1:8080", "unix @wait\\xffhere"])
        self.assertTrue(all(re.fullmatch(r"[\x20-\x7e]+", i["name"]) for i in said["items"]))     # plain characters
        self.assertEqual(len(set(items)), len(said["items"]))        # one row each

    def test_the_service_runs_the_program_as_each_agent_user_and_the_hub_keeps_its_rows(self):
        """The command line holds timeout and the system's Python with -I and a file of the service's own, from the
        folder /: never a word of the hub or of an agent, never a program of the agent's PATH. The file holds the
        checkout's own program, the agent can read it and not change it, and it is gone after the round. No more
        than its bound of output reaches the service, however much the agent's processes write. A second round
        within five minutes reads nothing, and a hub's 404 holds the readings for an hour. The hub keeps the rows of
        an agent of this server, and none of an agent of another one. An agent that runs as this service's own user
        is read with this service's Python."""
        self.join_linux()
        svc = self.service()
        self.add_agent(runtime="codex")
        svc.loop(rounds=1)
        shutil.copy(Path(hub.CODE_DIR) / "home_reading.py", self.own / "home_reading.py")
        reading = json.dumps({"version": 1, "read": 1700000000.0, "more": 0, "cut": [],
                              "items": [{"kind": "dot", "name": ".bashrc", "size": 3, "sha256": "b" * 64}]}).encode()
        seen, outputs, writers = [], {}, []

        class Proc:
            """The reading's process: its output is a real pipe; `hold` keeps the write end open, as an agent's
            process can, after the bytes of `next` are in it."""
            def __init__(inner, argv, stdout=None, stderr=None, stdin=None, cwd=None):
                path = next(str(a) for a in argv if str(a).startswith("/tmp/fleet-home-reading-"))
                if os.path.exists(path):
                    seen.append((list(argv), cwd, stderr, Path(path).read_text(), os.stat(path).st_mode & 0o777))
                r, w = os.pipe()
                os.write(w, outputs.get("next", reading))
                if outputs.get("hold"):
                    writers.append(w)
                else:
                    os.close(w)
                inner.stdout = os.fdopen(r, "rb")

            def terminate(inner):
                outputs["terminated"] = True

            kill = terminate

            def wait(inner, timeout=None):
                return 0
        self.addCleanup(lambda: [os.close(w) for w in writers])
        svc.popen = Proc
        me = pwd.getpwuid(os.getuid()).pw_name
        users = {"scout": {"user": "fleet-scout", "uid": 4000}, "vps": {"user": "fleet-vps", "uid": 4001},
                 "studio": {"user": me, "uid": os.getuid()}}
        clock = [5000.0]
        svc.clock = lambda: clock[0]
        svc.homes_at = None
        with patch.object(svc, "agent_users", return_value=users):
            self.assertEqual(svc.homes_round(), 200)
            self.assertIsNone(svc.homes_round())                    # within five minutes: no second reading
        argv, cwd, stderr, text, mode = seen[0]
        self.assertEqual(argv[:4], ["sudo", "-n", "-u", "fleet-scout"])
        self.assertEqual(argv[-7:-1], ["/usr/bin/timeout", "-k", "5", str(self.mod.HOME_READING_TIME),
                                       self.mod.HOME_PYTHON, "-I"])
        self.assertRegex(argv[-1], r"^/tmp/fleet-home-reading-[^/]+\.py$")
        self.assertEqual((cwd, stderr, text, mode),
                         ("/", subprocess.DEVNULL, (self.own / "home_reading.py").read_text(), 0o644))
        self.assertFalse(os.path.exists(argv[-1]))
        self.assertFalse(any(word in " ".join(argv) for word in (self.base, KEY, "/server/")))
        self.assertEqual(seen[2][0][:2], [sys.executable, "-I"])    # this service's own user: no sudo
        rows = hub.q("SELECT agent, kind, name, sha256 FROM home_items ORDER BY agent")
        self.assertEqual([tuple(r) for r in rows], [("scout", "dot", ".bashrc", "b" * 64)])     # vps is not of mini
        # an agent's process that writes without end into the pipe: the service reads its bound and no more
        clock[0] += self.mod.REPORT_EVERY
        outputs.update(next=b"x" * 5000, hold=True)
        with patch.object(svc, "agent_users", return_value={"scout": users["scout"]}), \
                patch.object(self.mod, "HOME_READING_MOST", 100):
            self.assertEqual(svc.home_reading_run(["/tmp/fleet-home-reading-x.py"]), (0, "x" * 101))
            self.assertTrue(outputs.pop("terminated"))
            self.assertEqual(svc.homes_round(), 200)
        self.assertEqual(hub.q1("SELECT error FROM home_readings WHERE agent='scout'")["error"],
                         "the reading gave no object")
        # one that holds the pipe open and writes nothing: the service waits until its deadline and no longer
        outputs.update(next=b"", hold=True)
        started = time.monotonic()
        with patch.object(self.mod, "HOME_READING_WAIT", 0.3):
            self.assertEqual(svc.home_reading_run(["/tmp/fleet-home-reading-x.py"]), (0, ""))
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(outputs.pop("terminated"))
        outputs.update(hold=False)
        # a hub with no such route: no reading for an hour, then one again
        clock[0] += self.mod.REPORT_EVERY
        with patch.object(svc, "agent_users", return_value={"scout": users["scout"]}), \
                patch.object(svc.hub, "call", return_value=(404, {})) as call:
            self.assertEqual(svc.homes_round(), 404)
            clock[0] += self.mod.REPORT_EVERY
            self.assertIsNone(svc.homes_round())
            clock[0] += self.mod.HOME_READING_AGAIN
            self.assertEqual(svc.homes_round(), 404)
        self.assertEqual(call.call_count, 2)

    def test_the_hub_keeps_each_item_once_with_its_changes_and_its_bound(self):
        """A row's changed time moves only when its size, its digest or its task moves, or when it comes back; a
        file that a whole reading no longer has is gone, a cut reading marks nothing gone, and a process that is gone
        leaves no row; at its bound the oldest row that went makes room, and with none the rows stay. A kit file is
        compared with the release of its HEAD, and the HEAD with the revision that the agent's helper reported."""
        rev = hub.kit_revision(fresh=True)
        team = (self.kit / "team.json").read_bytes()
        task = hub.ins("INSERT INTO tasks(title,details,done_when,needs,owner,requester,state,created,attempt) "
                       "VALUES('Build','x','y','none','scout','manager','working',?,1)", (hub.now(),))

        def keep(items, t0, more=0, cut=()):
            checked = hub.home_reading_checked({"read": t0, "more": more, "items": items, "cut": list(cut)})
            with patch.object(hub, "now", return_value=t0), hub.LOCK, hub.transaction():
                hub.home_keep("mini", "scout", *checked)
        bash = lambda sha: {"kind": "dot", "name": ".bashrc", "size": 3, "sha256": sha}
        kit = [{"kind": "kit_head", "name": "fleet-scout", "size": None, "sha256": rev},
               {"kind": "kit", "name": "fleet-scout/team.json", "size": len(team),
                "sha256": hashlib.sha256(team).hexdigest()},
               {"kind": "kit", "name": "fleet-scout/fleet.py", "size": 1, "sha256": "c" * 64},
               {"kind": "kit", "name": "fleet-scout/hub.py", "size": 5000000, "sha256": None}]
        work = {"kind": "process", "name": f"node {hub.tref(task)}", "size": 1, "sha256": None, "task": hub.tref(task)}
        keep([bash("1" * 64), {"kind": "process", "name": "node (no task)", "size": 1, "sha256": None},
              {"kind": "bin", "name": "x\nfake", "size": 1, "sha256": None}] + kit, 100.0)
        keep([bash("1" * 64), work] + kit, 200.0)
        row = lambda kind, name: hub.q1("SELECT * FROM home_items WHERE agent='scout' AND kind=? AND name=?",
                                        (kind, name))
        self.assertEqual(row("dot", ".bashrc")["changed"], 100.0)   # the same: not written again
        self.assertIsNone(row("process", "node (no task)"))         # it went with its session
        self.assertIsNone(row("bin", "x\nfake"))                   # a name with a line end is no name of a reading
        keep([bash("2" * 64), work] + kit, 300.0)
        self.assertEqual(row("dot", ".bashrc")["changed"], 300.0)
        keep(kit, 350.0, more=1, cut=["dot"])                       # cut: what it left out may still be there
        self.assertIsNone(row("dot", ".bashrc")["gone"])
        keep(kit, 400.0)
        self.assertEqual(row("dot", ".bashrc")["gone"], 400.0)
        keep([bash("2" * 64), work] + kit, 500.0)                   # it came back
        self.assertEqual((row("dot", ".bashrc")["gone"], row("dot", ".bashrc")["changed"]), (None, 500.0))
        view = {i["name"]: i for i in hub.homes_view("scout")["agents"][0]["items"]}
        self.assertEqual({n: view[f"fleet-scout/{n}"]["release"] for n in ("team.json", "fleet.py", "hub.py")},
                         {"team.json": "same", "fleet.py": "absent", "hub.py": "unknown"})
        self.assertEqual((view["fleet-scout"]["release"], view[f"node {hub.tref(task)}"]["task_open"]), ("same", True))
        (self.kit / "fleet.py").write_text("print('the release')\n")
        git("add", "fleet.py", cwd=self.kit)
        git("commit", "-q", "-m", "kit", cwd=self.kit)
        kit[0]["sha256"] = git("rev-parse", "HEAD", cwd=self.kit).strip()
        hub._revision_cache.update(at=0.0, value=None)
        local = {"kind": "kit_head", "name": "fleet-local", "size": None, "sha256": "e" * 40}
        old = {"kind": "kit_head", "name": "fleet-old", "size": None, "sha256": rev}
        keep([bash("2" * 64), work, local, old] + kit, 600.0)
        view = {i["name"]: i for i in hub.homes_view("scout")["agents"][0]["items"]}
        self.assertEqual((view["fleet-scout/fleet.py"]["release"], view["fleet-scout"]["release"]),
                         ("differs", "same"))
        # an older commit of the fleet's history is no change; a commit that it does not have is one
        self.assertEqual((view["fleet-old"]["release"], view["fleet-local"]["release"]), ("same", "differs"))
        kit += [local, old]
        self.assertEqual(hub.homes_view("nobody")["agents"][0]["items"], [])
        cap = lambda: patch.object(hub, "HOME_AGENT_ROWS",
                                   hub.q1("SELECT COUNT(*) n FROM home_items WHERE agent='scout'")["n"])
        with cap():
            keep([bash("2" * 64), work, {"kind": "bin", "name": "new", "size": 1, "sha256": None}] + kit, 700.0)
        self.assertIsNone(row("bin", "new"))                        # no row went: the rows stay
        self.assertEqual(hub.homes_view("scout")["agents"][0]["more"], 1)
        keep([work] + kit, 800.0)                                   # .bashrc went
        with cap():
            keep([work, {"kind": "bin", "name": "new", "size": 1, "sha256": None}] + kit, 900.0)
        self.assertIsNotNone(row("bin", "new"))                     # it took the place of the oldest that went
        self.assertIsNone(row("dot", ".bashrc"))
        with cap():                                                 # no file went: a process that went gives room
            keep([{"kind": "bin", "name": "new", "size": 1, "sha256": None},
                  {"kind": "bin", "name": "newer", "size": 1, "sha256": None}] + kit, 1000.0)
        self.assertIsNotNone(row("bin", "newer"))
        many = [{"kind": "bin", "name": f"n{i}", "size": 1, "sha256": None} for i in range(7)]
        keep([{"kind": "process", "name": f"p{i} (no task)", "size": 1, "sha256": None} for i in range(3)] + kit,
             1100.0)
        statements = []
        hub.DB.set_trace_callback(statements.append)
        try:
            with cap():
                keep(many + kit, 1200.0)                            # room: two files that went, three processes
        finally:
            hub.DB.set_trace_callback(None)
        self.assertEqual(sum("ORDER BY gone" in s for s in statements), 1)      # one query for the reading
        self.assertEqual([i["name"] for i in many if row("bin", i["name"])], ["n0", "n1", "n2", "n3", "n4"])
        self.assertEqual((row("bin", "new"), row("bin", "newer")), (None, None))       # the files that went, first
        self.assertEqual(hub.homes_view("scout")["agents"][0]["more"], 2)
        self.assertEqual(hub.home_reading_checked({"read": 10 ** 400, "items": []})[0],
                         {"error": "a reading of another shape"})       # no OverflowError for the whole post


class FollowThroughTheHub(Servers):
    """The joint path of the hub's own commit (config_head, Hub core) and a server service's follow of it
    (lifecycle.follow_config_ref, follow_hub_commit, code_addresses; Release's P3), end to end: a real hub names its
    commit in the server's status answer, and the follow fetches the configuration ref through the hub's real /code/
    route (git http-backend) with real git, into a checkout of the server's. ServerService's job tests keep the ref's
    tip (the hub there runs from a test's copy that /code/ does not serve); this is the path of every real hub (Hub
    core's reader on config-head on the stack, 29 November 2026)."""

    def setUp(self):
        super().setUp()
        lc = hub.lifecycle
        for one in (patch.dict(os.environ, {"HOME": str(self.root)}),      # the hub user's home: the served name
                    patch.dict(lc._CODE_ANSWERED, clear=True), patch.dict(lc._FOLLOWED, clear=True),  # and the root
                    patch.dict(hub.CODE_KEYED, {"unsure": False})):     # that /code/ serves from; a hub whose start
            one.start()                                                 # got git's answer, before step (c): a fetch
            self.addCleanup(one.stop)                                   # with no key reads the ref
        (self.root / "origin.git" / "git-daemon-export-ok").touch()       # served, as hub.sh marks it
        git("checkout", "-q", "-B", hub.CONFIG_BRANCH, cwd=self.kit)
        git("push", "-q", "origin", f"{hub.CONFIG_BRANCH}:refs/heads/{hub.CONFIG_BRANCH}", cwd=self.kit)
        self.checkout = self.root / "server-checkout"         # a server's checkout of one of its agents
        git("clone", "-q", "-b", hub.CONFIG_BRANCH, str(self.root / "origin.git"), str(self.checkout))
        self.said = []
        self.joined()

    def serve_as(self, name):
        """The hub's origin as hub.sh makes it, a bare repository `name` in the home folder of the hub's user."""
        if not (self.root / name).exists():
            os.symlink(self.root / "origin.git", self.root / name)
        git("remote", "set-url", "origin", str(self.root / name), cwd=self.kit)

    def write(self, name, push=True):
        """A commit of the hub's checkout on the ref (one file of the owner's knowledge): data, which any move takes."""
        (self.kit / "knowledge" / "owner").mkdir(parents=True, exist_ok=True)
        (self.kit / "knowledge" / "owner" / f"{name}.md").write_text(f"# {name}\n")
        git("add", "-A", cwd=self.kit)
        git("-c", "user.name=Fleet owner", "-c", "user.email=owner@fleet.invalid", "commit", "-q", "-m", name,
            cwd=self.kit)
        if push:
            git("push", "-q", "origin", f"HEAD:refs/heads/{hub.CONFIG_BRANCH}", cwd=self.kit)
        return git("rev-parse", "HEAD", cwd=self.kit)

    def named(self):
        """The hub's own commit, as the server service reads it from its status answer."""
        status, answer = self.reading()
        self.assertEqual(status, 200, answer)
        return answer.get(hub.CONFIG_HEAD)

    def follow(self, head, base=None):
        """The server service's follow of an agent's checkout (server.Service, the checkout step and update), with its
        own words: the hub's code at code_addresses of the hub's address."""
        return hub.lifecycle.follow_config_ref(str(self.checkout), head=head,
                                               code=hub.lifecycle.code_addresses(base or self.base),
                                               place=str(self.root / "follow"), tell=self.said.append)

    def at(self):
        return git("rev-parse", "HEAD", cwd=self.checkout)

    def test_the_named_commit_comes_through_the_hub_s_code_route_under_each_name(self):
        """Each name that a hub serves its origin under (lifecycle.HUB_REPOSITORIES): the checkout moves to exactly the
        commit that the hub named, and the name that answered is tried first the next time."""
        for name in hub.lifecycle.HUB_REPOSITORIES:
            with self.subTest(name=name):
                self.serve_as(name)
                head = self.write(name)
                self.assertEqual(self.named(), head)
                self.assertIsNone(self.follow(head), self.said)
                self.assertEqual(self.at(), head)
                self.assertTrue(hub.lifecycle.code_addresses(self.base)[0].endswith(f"/code/{name}"))

    def test_a_hub_whose_code_route_does_not_give_the_commit_moves_no_checkout_and_says_why(self):
        """A hub that serves its origin under neither name (404), one that refuses the fetch (step (c), which wants a
        key), one that does not answer, and a ref whose fetch lacks the named commit: the checkout stays where it was,
        with a reason, and never falls back to the ref's tip, git:// or the checkout's own origin, whose tip is newer
        here. The next follow tries again, and moves once the hub serves; a hub that names no commit has the tip
        followed as before, with one line that says so."""
        start = self.at()
        self.serve_as("origin.git")                 # a bare repository of another name: served under neither
        head = self.write("unserved")
        self.assertEqual(self.named(), head)
        for _ in range(2):                          # each round tries again, and stays
            self.assertTrue(self.follow(head))
            self.assertEqual(self.at(), start)
        self.serve_as("founderizer.git")
        with patch.object(hub, "config_keyed_only", lambda: True), patch.object(hub, "code_stranded",
                                                                             lambda *args: None):
            self.assertTrue(self.follow(head))      # refused: no key after step (c)
        self.assertEqual(self.at(), start)
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        self.assertTrue(self.follow(head, base=f"http://127.0.0.1:{port}"))       # no answer at all
        self.assertEqual(self.at(), start)
        lost = self.write("not-on-the-ref", push=False)       # the hub names a commit that its ref lacks
        self.assertTrue(self.follow(lost))
        self.assertEqual(self.at(), start)
        git("reset", "-q", "--hard", head, cwd=self.kit)
        self.assertIsNone(self.follow(head), self.said)        # the hub serves it now
        self.assertEqual(self.at(), head)
        tip = self.write("the-tip")
        self.said.clear()
        self.assertIsNone(self.follow(None))                    # a hub that names no commit of its own
        self.assertEqual(self.at(), tip)
        self.assertEqual(len([line for line in self.said if "named no commit of its own" in line]), 1, self.said)


class ServerMadeRecords(Servers):
    """F17's SP1: the rule of the records of the servers that clients made (server_made_keep), and the mark of an
    install's end. No record here is signed: the routes' check is ServerMadeRoutes'."""

    def keep(self, by="a" * 64, id="1001", statement="{}"):
        row = {"statement": statement, "signature": "s", "key": "k", "by": by, "provider": "hetzner", "id": id,
               "use": "agent", "received": 1.0}
        with hub.transaction():
            return hub.server_made_keep(row)

    def rows(self):
        with hub.LOCK:
            return hub.server_made_rows()

    def test_a_record_stays_as_it_was_signed_after_a_rename_and_after_its_server_left(self):
        """The keeper's remove (design A's SP7) needs the record of a server after Remove took it out of the fleet, and
        a record is what its client signed. A bug here: Remove deletes the proof, or a rename changes a signed record
        (names come back, so a rename by name would also change the record of a removed server)."""
        self.joined("box", "linux", source=OTHER, user="fleet", ssh_port=22)
        self.assertTrue(self.keep(statement="signed as box"))
        self.assertTrue(self.keep(id="1002", statement="signed as box too"))
        before = self.rows()
        with hub.transaction():
            hub.rename_machine_rows("box", "box-2")
        self.assertEqual(self.rows(), before)
        status, receipt = self.owner("/ui/servers/box/remove", base_sha256=self.team_sha())
        self.assertEqual(status, 200, receipt)
        self.assertEqual(self.rows(), before)
        with self.assertRaises(RuntimeError):           # its write is the caller's transaction's
            hub.server_made_keep({})

    def test_one_signer_cannot_take_the_room_of_another_and_nothing_is_deleted(self):
        """A record past the room of its signer, or of a new signer past the room of signers, is refused; a repeat is
        none, also in a full room (an answer that was lost), and a full table deletes nothing. A bug here: a caller that
        signs with keys of its own takes the room of a signer that has records, a send whose answer was lost is refused
        for ever, or the hub makes room by deleting a server's proof."""
        a, b, c = "a" * 64, "b" * 64, "c" * 64
        with patch.object(hub, "SERVER_MADE_EACH", 2), patch.object(hub, "SERVER_MADE_SIGNERS", 2), \
                patch.object(hub, "SERVER_MADE_FULL_SAID", set()):
            self.assertEqual([self.keep(a, "1"), self.keep(a, "1"), self.keep(a, "2")], [True, False, True])
            for by, id in ((a, "3"), (a, "4")):
                with self.assertRaises(hub.Refusal) as refused:
                    self.keep(by, id)
                self.assertEqual(refused.exception.status, 409)
                hub.server_made_full_say()
            self.assertFalse(self.keep(a, "1"))         # a repeat in a full room
            self.assertTrue(self.keep(b, "1"))          # a new signer while there is room for one
            with self.assertRaises(hub.Refusal):
                self.keep(c, "1")
            hub.server_made_full_say()
            self.assertTrue(self.keep(b, "2"))          # b's own room stays
        self.assertEqual(sorted((r["by"][0], r["id"]) for r in self.rows()),
                         [("a", "1"), ("a", "2"), ("b", "1"), ("b", "2")])
        said = [r["what"] for r in hub.q("SELECT what FROM log WHERE what LIKE '%servers that clients made are full%'")]
        self.assertEqual(len(said), 2, said)            # once for each kind of full

    def test_a_clients_mark_stands_only_beside_a_record_of_its_key(self):
        """The mark that a client moved its files' records is kept once, and only for a key that has a record here. A
        bug here: marks with no record fill the list, or a hub with none of a Mac's records (restored from an older
        copy) tells it that all of them are there."""
        def sweep(by):
            with hub.transaction():
                return hub.server_made_swept_keep(by, 1.0)
        with self.assertRaises(hub.Refusal) as refused:
            sweep("a" * 64)
        self.assertEqual(refused.exception.status, 409)
        self.keep("a" * 64)
        self.assertEqual([sweep("a" * 64), sweep("a" * 64)], [True, False])
        with hub.LOCK:
            self.assertEqual(hub.server_made_swept_rows(), ["a" * 64])

    def test_the_mark_of_an_installs_end_is_the_servers_own_and_goes_with_it(self):
        """The mark of a client's install of a server holds only the server's own address, a rename takes it along, and
        Remove takes it. A bug here: a renamed server is installed again, or the mark of a removed server comes back for
        a new server with that name at the same address, and the app places an agent there with no install."""
        self.joined("box", "linux", source=OTHER, user="fleet", ssh_port=22)
        self.assertEqual(self.servers()[1]["box"]["install_ended"], None)
        self.assertEqual(self.owner("/ui/servers/box/install-ended", address=NEW)[0], 409)
        self.assertEqual(self.owner("/ui/servers/nowhere/install-ended", address=OTHER)[0], 404)
        status, receipt = self.owner("/ui/servers/box/install-ended", address=OTHER)
        self.assertEqual(status, 200, receipt)
        self.assertEqual(self.servers()[1]["box"]["install_ended"], OTHER)
        self.assertIsNone(hub.install_ended_view("box", {"addresses": {"box": NEW}}))       # it has another address now
        with hub.transaction():
            hub.rename_machine_rows("box", "box-2")
        self.assertEqual(hub.install_ended_view("box-2", {"addresses": {"box-2": OTHER}}), OTHER)
        self.assertIsNone(hub.install_ended_view("box", {"addresses": {"box": OTHER}}))
        with hub.transaction():
            hub.rename_machine_rows("box-2", "box")
        self.assertEqual(self.owner("/ui/servers/box/remove", base_sha256=self.team_sha())[0], 200)
        self.joined("box", "linux", source=OTHER, user="fleet", ssh_port=22)
        self.assertEqual(self.servers()[1]["box"]["install_ended"], None)


VECTORS = os.path.join(ROOT, "app", "vectors")          # the apps' folder, which the published repository never has


@unittest.skipUnless(os.path.isfile(os.path.join(VECTORS, "server-made.json")),
                     "the apps' folder app/ is not in this tree (the published repository has none)")
class ServerMadeRoutes(Servers):
    """F17's SP1: POST and GET /ui/servers/made, with the records of app/vectors/server-made.json, which FleetCore's
    ServerMade reads too."""

    def setUp(self):
        super().setUp()
        self.vector = json.loads(Path(VECTORS, "server-made.json").read_text())
        hub.kv_set("fleet_id", self.vector["fleet"])

    def sign(self, statement, label=None):
        """(signature, key) of a statement: by the vector's key, or by a key of `label`, with make_vectors.py's own
        P-256 code (vault.py's arithmetic, an RFC 6979 nonce)."""
        import importlib.util
        import vault
        spec = importlib.util.spec_from_file_location("make_vectors_for_test_servers",
                                                      os.path.join(VECTORS, "make_vectors.py"))
        made = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(made)
        d = int(self.vector["private_scalar_hex"], 16) if label is None else made.scalar(label, vault.P256_N)
        return made.b64(made.der(*made.ecdsa_sign(vault, d, statement))), made.point_b64(vault, d)

    def made(self, statement=None, signature=None, key=None, **more):
        return self.owner("/ui/servers/made", statement=self.vector["statement"] if statement is None else statement,
                          signature=self.vector["signature"] if signature is None else signature,
                          key=self.vector["public_key"] if key is None else key, **more)

    def made_read(self):
        status, view = self.request("/ui/servers/made?db=test-generation", source=OWNER)
        self.assertEqual(status, 200, view)
        return view

    def test_the_hub_keeps_a_signed_record_once_and_serves_it_as_it_came(self):
        """The record of app/vectors/server-made.json, which FleetCore's ServerMade writes and reads, is taken, kept
        once for its server and signer, and served byte for byte, with the fleet's id and a client's mark. A bug here:
        the hub refuses the Mac's own form, keeps a second record of a lost answer, or changes the signed text. The
        hub's log names no server, provider or id: the fleet manager reads it."""
        self.assertIn("server_made", self.request("/ui/state", source=OWNER)[1]["ui_features"])
        self.assertEqual(self.owner("/ui/servers/made/swept", by=self.vector["by"])[0], 409)     # no record of it yet
        status, receipt = self.made()
        self.assertEqual((status, receipt["kept"], receipt["by"]), (200, True, self.vector["by"]), receipt)
        status, again = self.made()                     # another request with the same record: an answer that was lost
        self.assertEqual((status, again["kept"]), (200, False), again)
        view = self.made_read()
        self.assertEqual((view["db"], view["fleet"], view["swept"]), ("test-generation", self.vector["fleet"], []))
        self.assertEqual([{k: v for k, v in r.items() if k != "received"} for r in view["records"]],
                         [{"statement": self.vector["statement"], "signature": self.vector["signature"],
                           "key": self.vector["public_key"], "by": self.vector["by"], "provider": "hetzner",
                           "id": "58213977", "use": "agent"}])
        status, swept = self.owner("/ui/servers/made/swept", by=self.vector["by"])
        self.assertEqual((status, swept["kept"]), (200, True), swept)
        self.assertEqual(self.made_read()["swept"], [self.vector["by"]])
        self.assertEqual(self.owner("/ui/servers/made/swept", by="not a by")[0], 400)
        # another key of the owner's, with a statement of its own
        text = self.vector["statement"].replace("58213977", "58213990")
        signature, key = self.sign(text, "another of the owner's keys")
        self.assertEqual(self.made(text, signature, key)[1]["kept"], True)
        self.assertEqual(len(self.made_read()["records"]), 2)
        # a VPS that Add server bought at Hostinger: its id is the VPS's whole number (the Hostinger thread, 27
        # November 2026)
        text = self.vector["statement"].replace('"provider":"hetzner"', '"provider":"hostinger"')
        text = text.replace("58213977", "1048576")
        self.assertEqual(self.made(text, *self.sign(text))[1]["kept"], True)
        self.assertEqual(len(self.made_read()["records"]), 3)
        # a VPS that Add server bought at Contabo: its id is the instance's whole number (Contabo in Add server, 1
        # December 2026)
        text = self.vector["statement"].replace('"provider":"hetzner"', '"provider":"contabo"')
        text = text.replace("58213977", "202435518")
        self.assertEqual(self.made(text, *self.sign(text))[1]["kept"], True)
        self.assertEqual(len(self.made_read()["records"]), 4)
        logged = " ".join(r["what"] for r in hub.q("SELECT what FROM log"))
        for value in ("58213977", "58213990", "worker-3", "hetzner"):
            self.assertNotIn(value, logged)

    def test_a_record_that_is_no_signed_server_made_of_this_fleet_is_refused(self):
        """Each refused text and signature of the vector, another fleet's record, a key that is no point, a field more,
        and a time more than a day ahead: refused, and nothing kept. A bug here: the hub's list fills with records
        that no reader can count, or the form that the keeper checks later differs from the one that the hub took."""
        for case in self.vector["refused_statements"]:
            signature, key = self.sign(case["statement"])           # signed by the right key, of the wrong form
            status, refused = self.made(case["statement"], signature, key)
            self.assertEqual(status, 400, (case["name"], refused))
        for case in self.vector["refused_signatures"]:
            self.assertEqual(self.made(signature=case["signature"])[0], 400, case["name"])
        self.assertEqual(self.made(key=self.vector["other_public_key"])[0], 400)    # another key did not sign it
        self.assertEqual(self.made(key="BAAA")[0], 400)
        self.assertEqual(self.made(project="example")[0], 400)
        ahead = self.vector["statement"].replace("1790000000", str(int(time.time()) + 2 * 86400))
        self.assertEqual(self.made(ahead, *self.sign(ahead))[0], 400)
        hub.kv_set("fleet_id", "fedcba9876543210")                 # the vector's fleet is another fleet now
        self.assertEqual(self.made()[0], 400)
        hub.kv_set("fleet_id", self.vector["fleet"])
        self.assertEqual(self.made_read()["records"], [])
