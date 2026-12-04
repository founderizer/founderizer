"""The agents' browser on a Linux server, the helper's side (build plan 04, S2): its unit and its start, the DevTools
MCP server that a browser task's session gets, the closes and starts at waits, the clear of a login whose grant
ended, and `Helper.sweep_browser` (S2a), which stops an agent's browser and screen-sharing units where no open task
holds them. The live checks of 17 November 2026 on a throwaway x86 Ubuntu 24.04 server ran the real Claude Code
2.1.311 and Codex 0.169.0 through all of it; these tests keep what those checks found."""
import ast
import contextlib
import fcntl
import inspect
import io
import ipaddress
import json
import os
import pwd
import re
import select
import shlex
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import fleet
import hub
import lifecycle
import ports
import server
import vault
from leftovers import scratch_home

STOPS = [["sudo", "-n", "/usr/bin/systemctl", "stop", "fleet-browser@ivy.service"],
         ["sudo", "-n", "/usr/bin/systemctl", "stop", "fleet-vnc@ivy.service"]]


def setUpModule():
    scratch_home()      # no test of this file reads or writes the real ~/.fleet (leftovers.scratch_home)
    os.makedirs(fleet.HOME, exist_ok=True)      # a helper's own folder is always there: its files are written in it
    # The test runner is not a Linux fleet account. Select the fixture account
    # for the client and the separate server process at their OS boundaries.
    for name, result in (("browser_suffix", "ivy"), ("browser_owner", "fleet-ivy")):
        mock = patch.object(fleet, name, return_value=result)
        mock.start()
        unittest.addModuleCleanup(mock.stop)


class SweepBrowser(unittest.TestCase):
    """S2a: a helper that started again, a task that ended while the helper did not run or under a release that took
    the browser back leaves no Chrome running for long; a browser that an open task holds stays."""

    def sweep(self, open_tasks, windows=(), worker=True, at=None, platform="linux", own=True, answer=0, now=5000.0,
              can=("shell", "browser"), gone=None, state=("inactive", "inactive")):
        """One call on a stand-in helper. `windows` are tmux's lines "<name>\\t<needs>", given only to the right
        list-windows; None is a tmux that does not answer, "gone" a session that is not there. `answer` is systemd's
        exit code for each stop, and `state` what its is-active says of each unit. Returns (the stops asked for, when
        the helper counts its last sweep)."""
        helper = types.SimpleNamespace(open_tasks=open_tasks, worker=worker, browser_at=at, session="fleet-ivy",
                                       own_user=lambda: own, conf={"can": list(can)},
                                       browser_data_gone=lambda: (gone if gone is not None else []).append(1))

        def tmux(*args):
            if args != ("list-windows", "-t", "=fleet-ivy:", "-F", "#{window_name}\t#{@fleet_needs}"):
                return subprocess.CompletedProcess(args, 0, "T-1\tnone\n", "")      # another list: not this one
            if windows is None:
                return subprocess.CompletedProcess(args, 1, "", "server exited unexpectedly")
            if windows == "gone":
                return subprocess.CompletedProcess(args, 1, "", "can't find session: fleet-ivy")
            return subprocess.CompletedProcess(args, 0, "".join(w + "\n" for w in windows), "")
        stops = []

        def run(argv, **_):
            if argv[:2] == ["/usr/bin/systemctl", "is-active"]:
                said = dict(zip([cmd[-1] for cmd in STOPS], state))[argv[2]]
                return subprocess.CompletedProcess(argv, 0 if said == "active" else 3, said + "\n", "")
            stops.append(argv)
            return subprocess.CompletedProcess(argv, answer, "", "Failed to connect to bus")
        with patch.object(fleet, "tmux", tmux), patch.object(fleet.sys, "platform", platform), \
                patch.object(fleet.time, "monotonic", lambda: now), contextlib.redirect_stdout(io.StringIO()):
            fleet.Helper.sweep_browser(helper, stop=run)
        return stops, helper.browser_at

    def test_the_units_that_no_open_task_holds_stop(self):
        # A browser task that is not open any more, a task of another kind, a manager (its hub names no open task),
        # no window, and a session that is not there at all.
        for open_tasks, windows, worker in ((["T-2"], ["T-1\tbrowser"], True), (["T-1"], ["T-1\tnone"], True),
                                            (None, ["T-1\tbrowser"], False), ([], [], True), (["T-1"], "gone", True)):
            self.assertEqual(self.sweep(open_tasks, windows, worker), (STOPS, 5000.0), (open_tasks, windows))

    def test_a_browser_that_an_open_task_holds_stays(self):
        self.assertEqual(self.sweep(["T-4", "T-1"], ["home\t", "T-1\tbrowser", "T-3\tnone"]), ([], 5000.0))
        # A window whose needs tmux did not take (its start ran out of time) may be a browser task's.
        self.assertEqual(self.sweep(["T-1"], ["T-1\t"]), ([], 5000.0))

    def test_a_stop_in_systemds_pause_after_a_crash_leaves_no_page_to_keep(self):
        """D5: systemd starts the unit again 2 s after a crash, and its own program deletes the session files then. A
        stop in that pause ends it first, and systemd then says that it ended well (measured on Ubuntu 24.04), so the
        sweep makes the name name nobody; a stop of a Chrome that runs leaves the name."""
        run = tempfile.mkdtemp(prefix="fleet-browser-run-")
        self.addCleanup(lambda: __import__("shutil").rmtree(run, True))
        pages = Path(run, "fleet-browser", "pages-task")
        pages.parent.mkdir()
        for state, wanted in (("activating", "\n"), ("active", f"{DB}\tT-1\tc-1\t1:1\n"),
                              ("", f"{DB}\tT-1\tc-1\t1:1\n")):          # a systemd that does not answer: it stays
            pages.write_text(f"{DB}\tT-1\tc-1\t1:1\n")
            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": run}):
                self.assertEqual(self.sweep([], [], state=(state, "inactive"))[0], STOPS, state)
            self.assertEqual(pages.read_text(), wanted, state)

    def test_only_the_agents_own_os_user_has_these_units(self):
        """The units of a user's systemd are that user's: the helper of an agent that runs as the server's own user
        (an agent from before one OS user for each agent), or as another agent's, stops nothing."""
        helper = types.SimpleNamespace(agent="ivy", conf={"role": "worker"})
        for name, conf, own in (("fleet-ivy", {}, True), ("fleet", {}, False), ("fleet-kai", {}, False),
                                ("fleet-old", {"user": "fleet-old"}, True),
                                ("fleet-ivy", {"user": "fleet-old"}, False)):
            with patch.object(fleet.pwd, "getpwuid", lambda uid, name=name: types.SimpleNamespace(pw_name=name)):
                self.assertIs(fleet.Helper.own_user(types.SimpleNamespace(**dict(vars(helper), conf=conf))), own, name)

    def test_a_stop_that_keeps_failing_is_told_once(self):
        answer = lambda argv, **_: subprocess.CompletedProcess(argv, 1, "", "Failed to connect to bus")
        said = io.StringIO()
        with contextlib.redirect_stdout(said), patch.object(fleet, "BROWSER_TOLD", set()):
            self.assertFalse(fleet.stop_browser_units(answer))
            self.assertFalse(fleet.stop_browser_units(answer))
        self.assertEqual(said.getvalue().splitlines(), [f"the stop of {unit} failed (1): Failed to connect to bus"
                                                        for unit in fleet.lifecycle.BROWSER_UNITS])

    def test_at_each_start_and_then_every_ten_minutes(self):
        """A task that ended under a release that took the browser back, or while a stop was missed, leaves its
        Chrome for ten minutes at most; a stop that systemd did not take is tried again in a minute."""
        self.assertEqual(self.sweep(["T-1"], [], at=5000.0 - 599), ([], 5000.0 - 599))
        self.assertEqual(self.sweep(["T-1"], [], at=5000.0 - 600), (STOPS, 5000.0))
        stops, at = self.sweep(["T-1"], [], answer=1)
        self.assertEqual((stops, at), (STOPS, 5000.0 - fleet.PLACES_EVERY + 60))
        self.assertEqual(self.sweep(["T-1"], [], at=at, now=5059.0), ([], at))
        self.assertEqual(self.sweep(["T-1"], [], at=at, now=5060.0)[0], STOPS)

    def test_an_untick_keeps_the_browser_data_while_a_browser_step_has_not_ended(self):
        """B5 piece 4: a Browser box that went off ends each browser step first, and its browser data goes only once
        systemd says that each step's scope ended; until then the sweep comes again a minute later."""
        run_dir = tempfile.mkdtemp(prefix="fleet-step-run-")
        self.addCleanup(lambda: __import__("shutil").rmtree(run_dir, True))
        step = Path(run_dir, lifecycle.STEP_FOLDER, "T-9-1")
        (step / "profile").mkdir(parents=True)
        gone = []
        with patch.dict(os.environ, {"XDG_RUNTIME_DIR": run_dir}):
            with patch.object(fleet, "systemctl_user", step_systemd(active="active")[1]):
                self.assertEqual(self.sweep(["T-1"], can=("shell",), gone=gone),
                                 (STOPS, 5000.0 - fleet.PLACES_EVERY + 60))
            self.assertEqual((gone, step.exists()), ([], True))
            calls, call = step_systemd()
            with patch.object(fleet, "systemctl_user", call):
                self.sweep(["T-1"], can=("shell",), gone=gone)
        self.assertEqual((gone, step.exists()), ([1], False))
        self.assertIn(("stop", "fleet-step-T-9-1.scope"), calls)

    def test_an_untick_takes_the_agents_own_browser_data_away_once_its_units_ended(self):
        """The owner, 18 November 2026: "Yes, delete them". An agent whose Browser box is off keeps no Chrome profile
        (its cookies and sign-ins), no browser tool and no browser unit, once no open task holds its units and systemd
        says that both have ended (Chrome writes its cookies as it ends); the fleet's Node stays, so does a package
        that an MCP server of the owner's names too, and so does every folder of the agent's own home: a project of its
        own called "browser" too. A stop that systemd did not take, an open browser task, and a Browser box that is on
        delete nothing; a unit that has not ended yet deletes nothing until the sweep a minute later."""
        for kwargs, deleted in ((dict(can=("shell",)), 1), (dict(can=("shell",), answer=1), 0),
                                (dict(can=("shell",), windows=["T-1\tbrowser"]), 0), ({}, 0),
                                (dict(can=("shell",), state=("failed", "inactive")), 1),
                                (dict(can=("shell",), state=("inactive", "deactivating")), 0),
                                (dict(can=("shell",), state=("active", "inactive")), 0)):
            gone = []
            self.sweep(["T-1"], gone=gone, **kwargs)
            self.assertEqual(len(gone), deleted, kwargs)
        self.assertEqual(self.sweep(["T-1"], can=("shell",), state=("deactivating", "inactive")),
                         (STOPS, 5000.0 - fleet.PLACES_EVERY + 60))
        h = helper(dict(CLAUDE, can=["shell"]))
        home = os.path.expanduser("~")
        made = [os.path.join(fleet.browser_profile(), "Default", "Cookies"),
                os.path.join(fleet.package_folder(fleet.BROWSER_MCP_PACKAGE), "ready.json"),
                os.path.join(fleet.programs_dir(), "node", "bin", "node"),
                os.path.join(home, ".config", "systemd", "user", "fleet_browser.service"),
                fleet.Helper.clears_file(h),
                os.path.join(home, "browser", "Default", "Cookies")]          # the agent's own project
        for path in made:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w").close()
        calls, call = systemd()
        owners = {"devtools": {"package": dict(fleet.BROWSER_MCP_PACKAGE), "tools": ["take_snapshot"]}}
        with patch.object(fleet, "systemctl_user", call), patch.object(fleet.lifecycle, "tool_catalog",
                                                                       lambda team: owners):
            fleet.Helper.browser_data_gone(h, team={"mcp": {}})     # the owner's own MCP server runs that package
        self.assertEqual((os.path.exists(made[0]), os.path.exists(made[1])), (False, True))
        h.said.clear()
        with patch.object(fleet, "systemctl_user", call):
            fleet.Helper.browser_data_gone(h, team={})
        self.assertEqual([os.path.exists(p) for p in made], [False, False, True, False, False, True])
        self.assertIn(("daemon-reload",), calls)
        self.assertEqual(h.said, ["its Browser box is off: its browser tool went from this server"])
        h.said.clear()
        fleet.Helper.browser_data_gone(h, team={})                   # nothing there: nothing said
        self.assertEqual(h.said, [])

    def test_nothing_is_decided_on_what_is_not_known(self):
        # Before the first poll, a worker's hub that names no open task, a tmux that does not answer, a Mac (whose
        # browser is the owner's Chrome), and an agent that shares its OS user with others.
        for kwargs in (dict(open_tasks=False), dict(open_tasks=None), dict(open_tasks=["T-1"], windows=None),
                       dict(open_tasks=["T-1"], platform="darwin"), dict(open_tasks=["T-1"], own=False)):
            self.assertEqual(self.sweep(**kwargs), ([], None), kwargs)



CLAUDE = {"role": "worker", "runtime": "claude", "can": ["shell", "browser"], "vault": "none",
          "start": lifecycle.RUNTIMES["claude"]["first_worker"],
          "allow": list(lifecycle.RUNTIMES["claude"]["full_access"]["allow"])}
CODEX = {"role": "worker", "runtime": "codex", "can": ["shell", "browser"], "vault": "none",
         "start": lifecycle.RUNTIMES["codex"]["first_worker"]}
WINDOWS = ("list-windows", "-t", "=fleet-ivy:", "-F", "#{window_name}\t#{@fleet_needs}")
DB = "0123456789ab"        # the hub's database generation of the stand-in helper's last poll
# systemd says that the agent's Chrome runs, and that no sharing of its screen does
ACTIVE = {"is-active": lambda args: (0, "active\n") if args[1] == "fleet_browser.service" else (3, "inactive\n")}


def systemd(answers=None):
    """A stand-in for systemctl_user: (its calls, the function). `answers` gives (code, output) by the call's first
    word; is-active says inactive unless it says otherwise."""
    calls, answers = [], dict({"is-active": (3, "inactive\n")}, **(answers or {}))

    def call(*args, timeout=30):
        calls.append(args)
        answer = answers.get(args[0], (0, ""))
        answer = answer(args) if callable(answer) else answer
        return answer[0], answer[1], answer[2] if len(answer) > 2 else ""
    return calls, call


def tmux_of(windows, attempt=""):
    """A stand-in for tmux: `windows` are the lines "<name>\t<needs>" of this agent's session; None does not answer.
    `attempt` is each window's @fleet_attempt ("<generation>:<attempt>")."""
    def tmux(*args):
        if args[:1] == ("show-options",) and args[-1] == "@fleet_attempt":
            return subprocess.CompletedProcess(args, 0, attempt + "\n" if attempt else "", "")
        if args != WINDOWS:
            return subprocess.CompletedProcess(args, 0, "", "")
        if windows is None:
            return subprocess.CompletedProcess(args, 1, "", "server exited unexpectedly")
        return subprocess.CompletedProcess(args, 0, "".join(w + "\n" for w in windows), "")
    return tmux


def helper(conf=CLAUDE, **fields):
    """A helper of the agent ivy with its own OS user, made as the live check made it, with no constructor."""
    h = fleet.Helper.__new__(fleet.Helper)
    h.agent, h.conf, h.session, h.worker, h.step, h.said = "ivy", dict(conf), "fleet-ivy", True, None, []
    h.browser_waiting, h.browser_retry, h.browser_told, h.open_tasks = set(), {}, {}, ["T-1"]
    h.browser_waits_seen, h.browser_fresh, h.poll_db = {}, set(), DB
    h.say = h.said.append
    h.own_user = lambda: True
    for name, value in fields.items():
        setattr(h, name, value)
    return h


class BrowserUnit(unittest.TestCase):
    """D5 and D12: the agent's browser unit, which only the helper writes and starts."""

    def test_the_unit_holds_one_place_restarts_twice_and_is_never_enabled(self):
        text = ports.browser_unit_files("fleet-ivy")[ports.UNITS + "/fleet-browser@ivy.service"][0]
        for line in ("MemoryMax=1G", "MemorySwapMax=0", "OOMScoreAdjust=900", "Restart=always",
                     "StartLimitBurst=3", "StartLimitIntervalSec=infinity",
                     "ExecStart=/usr/bin/python3 -Es /usr/local/lib/fleet-browser/fleet.py browser-run",
                     "ExecStartPost=/usr/bin/python3 -Es /usr/local/lib/fleet-browser/fleet.py browser-ready"):
            self.assertIn(line + "\n", text)
        self.assertNotIn("[Install]", text)         # no boot and no login start it: the helper alone
        self.assertIn("User=fleet-browser-ivy\n", text)

    @unittest.skipIf(os.getuid() == 0, "root enters each folder")
    def test_a_clean_stop_of_the_browser_is_no_failed_one(self):
        """The files that the agent uploaded go at the unit's stop, as the vault's user, which cannot enter the unit's
        own folder. A command that fails there made each stop a failed one: systemd started Chrome again, and a wait's
        end gave the task no page back (found on a test server on 4 December 2026)."""
        with tempfile.TemporaryDirectory() as folder:
            uploads, home = Path(folder, "run/fleet-browser/ivy/uploads"), Path(folder, "home")
            (uploads / "one").mkdir(parents=True)
            (uploads / "one" / "a.pdf").write_text("a")
            home.mkdir()
            text = ports.browser_unit_files("fleet-ivy")[ports.UNITS + "/fleet-browser@ivy.service"][0]
            command = re.search(r"^ExecStopPost=.* -- (.*)$", text, re.M)[1].replace("/run/", f"{folder}/run/")
            ran = subprocess.run(["/bin/sh", "-c", f"cd {home} && chmod 0 . && exec {command}"], capture_output=True,
                                 text=True)
            home.chmod(0o700)
            self.assertEqual((ran.returncode, list(uploads.iterdir())), (0, []), ran.stderr)

    def test_the_browser_starts_again_after_its_first_task(self):
        """Its folder keeps what the last start left there. Each start but an agent's first was refused, because the
        file of the language was there already (found on a test server on 4 December 2026)."""
        with tempfile.TemporaryDirectory() as folder, patch.object(fleet, "browser_owner", lambda: "fleet-ivy"), \
                patch.object(fleet, "browser_folder", lambda: folder), \
                patch.object(fleet, "browser_profile", lambda: folder + "/profile"):
            for action in ("fresh", "keep", "keep", "fresh"):
                with patch.object(fleet.sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(b'["es_ES.UTF-8", null]'))):
                    fleet.cmd_browser_control(types.SimpleNamespace(action=action))
                self.assertEqual(os.path.exists(folder + "/keep-session"), action == "keep")

    def test_chrome_takes_the_owners_language_and_the_fleets_zone_and_nothing_else(self):
        """A new profile takes its languages from LANG (live: navigator.language "es-ES"), and the pages' times from
        TZ. Both come from team.json into the unit's own text, so a value with a new line would write a line of the
        unit: it gives none."""
        zones = tempfile.mkdtemp(prefix="fleet-zones-")
        self.addCleanup(lambda: __import__("shutil").rmtree(zones, True))
        for name in ("UTC", "Europe/Madrid"):
            Path(zones, name).parent.mkdir(parents=True, exist_ok=True)
            Path(zones, name).write_text("")

        def team(tag=None, zone=None):
            return {"settings": {"owner.language": tag} if tag else {}, "goals": {"timezone": zone} if zone else {}}
        hostile = team("es\nExecStart=/bin/sh", "Europe/Madrid\nExecStartPre=/bin/sh")
        for given, wanted in ((team("es-ES", "Europe/Madrid"), ("es_ES.UTF-8", "Europe/Madrid")),
                              (team("zh-Hans-CN"), ("zh_CN.UTF-8", "UTC")), (team("es-419"), ("es.UTF-8", "UTC")),
                              (team(), (None, "UTC")), (hostile, (None, None)),
                              (team("en-US", "../../etc/passwd"), ("en_US.UTF-8", None)),
                              (team("pt-BR", "America/Sao_Paulo"), ("pt_BR.UTF-8", None))):   # no such zone here
            self.assertEqual(fleet.browser_locale(given, zones=zones), wanted, given)
        # the language that the owner's app shows is the hub's card words' alone (owner.app_language, UI-API.md 1.323):
        # the agent's browser keeps the Mac's first preferred language, which the owner reads
        for tag, app, lang in (("es-ES", "en", "es_ES.UTF-8"), ("en-US", "es", "en_US.UTF-8")):
            mixed = team(tag, "Europe/Madrid")
            mixed["settings"]["owner.app_language"] = app
            self.assertEqual(fleet.browser_locale(mixed, zones=zones)[0], lang, mixed)



# A stdio MCP server as the DevTools MCP answers: a log line and its answer in one write, and its tools in pages.
SERVER = r"""
import json, os, sys
pages = json.loads(sys.argv[1])
def out(*messages):
    os.write(1, "".join(json.dumps(m) + "\n" for m in messages).encode())
for line in sys.stdin:
    m = json.loads(line)
    note = {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "x"}}
    if m.get("method") == "initialize":
        out(note, {"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2025-06-18", "capabilities": {}}})
    elif m.get("method") == "tools/list":
        n = int((m.get("params") or {}).get("cursor") or 0)
        result = dict({"tools": pages[n]}, **({"nextCursor": str(n + 1)} if n + 1 < len(pages) else {}))
        out(note, {"jsonrpc": "2.0", "id": m["id"], "result": result})
"""


class ToolServer(unittest.TestCase):
    """D13 and round 9: a session gets the browser only from a tool server that gives exactly the pinned tools, each
    with its pinned input, by its own list."""

    def test_the_list_is_read_whole_across_pages_and_lines_that_came_together(self):
        pages = [[{"name": "list_pages", "inputSchema": {}}], [{"name": "evaluate_script", "inputSchema": {}}]]
        tools = fleet.mcp_tool_list(sys.executable, ["-c", SERVER, json.dumps(pages)], timeout=20)
        self.assertEqual([t["name"] for t in tools], ["list_pages", "evaluate_script"])

    def test_a_server_that_ends_says_its_own_reason_in_the_refusal(self):
        """A tool server that ends before it answers (a browser step's filter where the hub's name has no address, or
        whose step port is taken) is said to have ended, with its last line of standard error, which goes up the
        line, and with no long wait. One that runs
        but does not answer in time gives none: its usual words there are no cause."""
        code = "import sys; sys.stderr.write('a first line\\nstep-browser: the hub has no address now\\n'); sys.exit(1)"
        with self.assertRaises(fleet.Refused) as said:
            fleet.mcp_tool_list(sys.executable, ["-c", code], timeout=20)
        self.assertEqual(str(said.exception), "the browser's tool server ended before it answered initialize: "
                                              "step-browser: the hub has no address now")

        def broken(argv, stdin=None, stdout=None, stderr=None, env=None):     # its input broke as it ended (EPIPE)
            stderr.write(b"step-browser: the step port 9501 is taken\n")
            stderr.flush()
            read, write = os.pipe()
            os.close(write)
            pipe = types.SimpleNamespace(write=lambda data: (_ for _ in ()).throw(BrokenPipeError(32, "Broken pipe")),
                                         flush=lambda: None, close=lambda: None)
            return types.SimpleNamespace(stdin=pipe, stdout=os.fdopen(read, "rb"), kill=lambda: None,
                                         wait=lambda timeout=None: 1, poll=lambda: 1)
        with self.assertRaises(fleet.Refused) as said:
            fleet.mcp_tool_list(sys.executable, [], timeout=20, popen=broken)
        self.assertEqual(str(said.exception), "the browser's tool server ended before it answered initialize: "
                                              "step-browser: the step port 9501 is taken")
        code = "import sys, time; sys.stderr.write('turning off usage statistics\\n'); time.sleep(30)"
        with self.assertRaises(fleet.Refused) as said:
            fleet.mcp_tool_list(sys.executable, ["-c", code], timeout=2)
        self.assertTrue(str(said.exception).endswith("gave no answer to initialize in 2 s"), said.exception)

    def test_a_tool_or_an_input_that_is_not_pinned_gives_no_browser(self):
        schema = {"type": "object", "properties": {"url": {"type": "string"}}}
        tools = [{"name": "navigate_page", "inputSchema": schema}, {"name": "list_pages", "inputSchema": {}}]
        pinned = {t["name"]: fleet.tool_schema_hash(t["inputSchema"]) for t in tools}
        wider = dict(schema, properties=dict(schema["properties"], initScript={"type": "string"}))
        with patch.object(fleet, "BROWSER_MCP_TOOLS", pinned):
            self.assertIsNone(fleet.browser_tools_fault(tools))
            self.assertIn("more ['evaluate_script']",
                          fleet.browser_tools_fault(tools + [{"name": "evaluate_script", "inputSchema": {}}]))
            self.assertIn("fewer ['list_pages']", fleet.browser_tools_fault(tools[:1]))
            self.assertIn("navigate_page", fleet.browser_tools_fault([dict(tools[0], inputSchema=wider), tools[1]]))
            # a second navigate_page with another input would hide behind the first; a name that is no text
            self.assertIsNotNone(fleet.browser_tools_fault([dict(tools[0], inputSchema=wider)] + tools))
            self.assertIsNotNone(fleet.browser_tools_fault(tools + [{"name": ["x"], "inputSchema": {}}]))


class SocketTransport(unittest.TestCase):
    """The agent's DevTools MCP server reaches its Chrome only through the broker's private socket (R05): a session's
    start of the server (proxy_server: the proxy runs lifecycle.py mcp-start) gives the program the socket's path, and
    browser-socket.cjs connects the pinned client's reserved host to it. The bugs: a setting's name that mcp-start
    refuses (FLEET_CDP_SOCKET, 2 December 2026: no browser task on a Linux server started), or a shim that reads a name
    that the start does not give."""

    def start(self, folder, path, **tool):
        """The command of the browser's tool server as a session's configuration runs it, and the server's settings."""
        with patch.object(fleet, "browser_socket_path", return_value=path), \
                patch.object(fleet, "programs_dir", return_value=folder), \
                patch.object(fleet, "package_ready", return_value={"program": ["/opt/node", "/opt/mcp.js"],
                                                                   "path": "/bin"}):
            args, settings, _ = fleet.proxy_server(dict(fleet.browser_tool(9300), **tool))
        return args[args.index("--") + 1:], settings

    def test_the_sessions_start_gives_the_server_its_socket(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "cdp.sock")
            command, settings = self.start(folder, path)
            words = command[command.index("mcp-start") + 1:]
            options, program = words[:words.index("--")], words[words.index("--") + 1:]
            given = dict(option.split("=", 1) for option in options if not option.startswith("--keep="))
            ran, cwd = [], os.getcwd()
            try:
                lifecycle.mcp_start([o.split("=", 1)[1] for o in options if o.startswith("--keep=")],
                                    given["--path"], given["--folder"], program,
                                    environ=dict(settings, GH_TOKEN="gho_x", HOME=folder),
                                    execve=lambda _file, argv, env: ran.append((argv, env)))
            finally:
                os.chdir(cwd)
        (argv, env), = ran
        shim = os.path.join(fleet.KIT, "browser-socket.cjs")
        self.assertEqual(argv[:4], ["/opt/node", "--require", shim, "/opt/mcp.js"])
        self.assertEqual(env[fleet.BROWSER_SOCKET_SETTING], path)
        self.assertNotIn("GH_TOKEN", env)
        with open(shim, encoding="utf-8") as f:
            self.assertIn(f"process.env.{fleet.BROWSER_SOCKET_SETTING}", f.read())

    @unittest.skipUnless(fleet.shutil.which("node"), "needs the MCP Node runtime")
    def test_pinned_clients_websocket_upgrade_uses_the_private_socket(self):
        with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX) as listener:
            path = os.path.join(folder, "cdp.sock")
            listener.bind(path)
            listener.listen(1)
            listener.settimeout(20)
            program = """const http = require('node:http');
                const req = http.request('http://fleet-browser.invalid/devtools/browser/fleet',
                  {headers: {Connection:'Upgrade', Upgrade:'websocket'}}, res => process.exit(1));
                req.on('upgrade', (_res, sock) => sock.destroy());
                req.end();"""
            # the session's own start of the server (mcp-start, then the shim), with the configuration's settings
            command, settings = self.start(folder, path, package=None, command="node", args=["-e", program])
            env = dict(settings, PATH=os.environ.get("PATH", ""), HOME=folder)
            with subprocess.Popen(command, env=env) as node:
                with listener.accept()[0] as peer:
                    request = peer.recv(4096)
                    self.assertIn(b"GET /devtools/browser/fleet HTTP/1.1", request)
                    self.assertIn(b"fleet-browser.invalid", request)
                    peer.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                self.assertEqual(node.wait(timeout=20), 0)


class SetupCheck(unittest.TestCase):
    """S3: the machine check's item of the Browser box on Linux reads the parts and the port's live proof, in place of a
    fixed failure (the helper's own refusals are BrowserStart's)."""

    def item(self, conf=None, reading=None, port=9301, proof=True, places=None):
        reading = {"state": "ready", "chrome": "158.0.7400.1-1"} if reading is None else reading
        return fleet.lifecycle.browser_item(conf or CLAUDE, "fleet-ivy", reading, port=lambda user: port,
                                            proof=lambda user: proof, places=places)

    def test_the_item_is_ok_only_where_a_browser_task_can_start_now(self):
        """An activation that the item passes gives a task that its helper starts (fleet.Helper.browser_start): an
        item that said ok without the parts, the port or the proof would let an agent take work that fails."""
        self.assertEqual(self.item(), ("capability", "browser", "ok", "This agent's own Chrome is ready on this server."))
        frame = "This agent's own Chrome cannot start on this server yet: {}."
        for kwargs, reason in ((dict(conf=dict(CLAUDE, can=["browser"])), "it needs Claude Code or Codex, with its "
                                                                          "Shell box on"),
                               (dict(conf=dict(CLAUDE, runtime="opencode")), "it needs Claude Code or Codex, with its "
                                                                             "Shell box on"),
                               (dict(conf=dict(CODEX, start=fleet.lifecycle.APP_SERVER)), "it needs Claude Code or "
                                                                                          "Codex, with its Shell box on"),
                               (dict(reading={"state": "unsupported"}), "only a server with x86 Ubuntu 24.04 or 26.04 "
                                                                        "runs one"),
                               (dict(reading={"state": "missing"}), "its browser parts there are not ready yet"),
                               (dict(reading={"state": "table_missing"}), "its browser parts there are not ready yet"),
                               (dict(port=None), "its browser parts there are not ready yet"),
                               (dict(proof=False), "its browser parts there are not ready yet"),
                               # D6: the parts' own fault stays the reason on a server with no room too
                               (dict(places=0, proof=False), "its browser parts there are not ready yet")):
            self.assertEqual(self.item(**kwargs)[2:], ("failed", frame.format(reason)), kwargs)
        self.assertEqual(self.item(places=1)[2], "ok")
        # D6: a server whose room the hub counts at 0 starts no Chrome now. The item says so and is not_verified:
        # failed would keep the owner from activating an agent whose Browser box is a default (D1, hub.item_required)
        kind, ref, state, detail = self.item(places=0)
        self.assertEqual((state, detail), ("not_verified", frame.format("its server has no room for a browser now")))
        with patch.object(hub, "agents", lambda: {"ivy": CLAUDE}):
            self.assertIn("browser", CLAUDE["can"])
            self.assertFalse(hub.item_required("ivy", {"kind": kind, "ref": ref, "state": state}))
            self.assertTrue(hub.item_required("ivy", {"kind": kind, "ref": ref, "state": "failed"}))
        self.assertEqual(fleet.lifecycle.browser_item(CLAUDE, "fleet-ivy", None)[2:],
                         ("failed", frame.format("its browser parts there are not ready yet")))

    def test_the_helper_keeps_the_hub_s_count_of_places_for_the_check(self):
        """D6: the poll's count reaches the setup check through the helper. A helper that kept a hub's old 0 after
        the hub stopped saying, or took another value for a count, would fail the item on a server with room."""
        h = helper()
        h.keep_places(0)
        self.assertEqual(h.browser_places, 0)
        for none in (None, True, "0", {}):
            h.keep_places(none)
            self.assertIsNone(h.browser_places, none)
        h.keep_places(2)
        self.assertEqual(h.browser_places, 2)


class BrowserStart(unittest.TestCase):
    """Helper.browser_start (S2): the start of a browser task's own browser, and the check of its tool server."""

    def setUp(self):
        self.run_dir = tempfile.mkdtemp(prefix="fleet-browser-run-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.run_dir, True))
        self.flag = os.path.join(self.run_dir, "fleet-browser", "keep-session")
        self.unit = Path(os.path.expanduser("~"), ".config", "systemd", "user", "fleet_browser.service")
        with contextlib.suppress(FileNotFoundError):
            self.unit.unlink()                      # each test writes its unit itself (the module's home is shared)
        with contextlib.suppress(FileNotFoundError):
            os.remove(fleet.Helper.clears_file(types.SimpleNamespace(agent="ivy")))

    def start(self, keep=False, conf=CLAUDE, closed=False, port=9300, proof=True, ready=True, fault=None,
              answers=None, clears=None, windows=("T-1\tbrowser",), open_tasks=("T-1",), h=None, listed=None,
              hang=False, run=True, chrome="c-1"):
        """One browser_start of T-1 on a stand-in helper: (systemd's calls, what the tool check ran, the result or the
        refusal). At systemd's start, a line ("flag", whether the one-shot flag is there) and one ("caches", the
        count of cache deletes until then) follow it. `chrome` is the id of the Chrome that answers (None: none)."""
        caches = []

        def started(args):          # the unit's own program writes the screen key anew at each start (cmd_browser_run)
            calls.extend([("flag", os.path.exists(self.flag)), ("caches", len(caches))])
            key = os.path.join(self.run_dir, "fleet-browser", "screen-key")
            with open(key + ".new", "w", encoding="utf-8") as f:
                f.write(str(len(calls)))
            os.replace(key + ".new", key)
            return 0, ""
        calls, call = systemd(dict({"start": started}, **(answers or {})))
        checked = {}

        def tool_list(command, args, env=None, **_):
            checked.update(command=command, args=list(args), env={k: env[k] for k in (*fleet.BROWSER_MCP_SETTINGS, fleet.BROWSER_SOCKET_SETTING)})
            if listed is not None:
                listed.append(1)
            if hang:
                raise fleet.Refused("the browser's tool server gave no answer to tools/list in 90 s")
            return []
        def control(action, data=None):
            if action == "mark":
                key = Path(self.run_dir, "fleet-browser", "screen-key")
                return f"{key.stat().st_ino}:{key.stat().st_mtime_ns}" if key.exists() else ""
            if action == "keep":
                Path(self.flag).touch()
            if action == "fresh":
                Path(self.flag).unlink(missing_ok=True)
                caches.append(1)
            return ""

        h = h or helper(conf, browser_caches=lambda: caches.append(1), browser_clears=clears or (lambda port: None))
        h.open_tasks = list(open_tasks) if open_tasks is not None else None
        with patch.object(fleet, "browser_control", control), patch.object(fleet, "vault_call", return_value={"ok": True}), \
                patch.object(fleet, "browser_port", lambda user=None: port), \
                patch.object(fleet, "browser_proof_holds", lambda user: proof), \
                patch.object(fleet, "package_ready", lambda package: {"program": ["node"], "path": "/bin"} if ready
                             else None), patch.object(fleet, "package_install", lambda package: calls.append(
                                 ("install", package["name"]))), \
                patch.object(fleet, "mcp_tool_list", tool_list), patch.object(fleet, "browser_tools_fault", lambda t: fault), \
                patch.object(fleet, "systemctl_user", call), patch.object(fleet, "tmux", tmux_of(windows)), \
                patch.object(fleet, "chrome_answers", lambda port, wait=5.0: chrome), \
                patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.run_dir}):
            try:
                result = fleet.Helper.browser_start(h, "T-1", keep=keep, closed=closed, run=run)
            except fleet.Refused as e:
                result = e
        return calls, checked, result

    def name(self, task="T-1", chrome="c-1", db=DB, key=None):
        """The name of whose pages the agent's Chrome holds, as browser_start writes it: with the mark of the screen
        key of now, which a start of the unit wrote, unless `key` gives another."""
        folder = Path(self.run_dir, "fleet-browser")
        folder.mkdir(exist_ok=True)
        if not (folder / "screen-key").exists():
            (folder / "screen-key").write_text("key")
        st = (folder / "screen-key").stat()
        (folder / "pages-task").write_text(f"{db}\t{task}\t{chrome}\t{key or f'{st.st_ino}:{st.st_mtime_ns}'}\n")
        return folder / "pages-task"

    def test_no_browser_without_its_port_a_live_proof_or_the_pinned_tools(self):
        for kwargs in (dict(port=None), dict(proof=False), dict(fault="its tools are not the pinned ones")):
            calls, _, result = self.start(**kwargs)
            self.assertIsInstance(result, fleet.Refused, kwargs)
            self.assertFalse([c for c in calls if c[0] == "start"], kwargs)

    def test_only_a_terminal_session_with_its_shell_and_no_sandboxed_policy_gets_a_browser(self):
        """A closed session and an ACP session would not get the browser; and a Codex agent whose start policy is
        app-server runs in Codex's sandbox, whose browser task would get full access in a terminal (review round 1)."""
        grok = dict(CLAUDE, runtime="grok", start=lifecycle.RUNTIMES["grok"]["first_worker"])
        for kwargs in (dict(closed=True), dict(conf=grok), dict(conf=dict(CODEX, start=lifecycle.APP_SERVER)),
                       dict(conf=dict(CLAUDE, can=["browser"]))):
            calls, _, result = self.start(**kwargs)
            self.assertIsInstance(result, fleet.Refused, kwargs)
            self.assertFalse(calls, kwargs)
            # one rule with the hub (S3): what the hub admits a browser task for, the helper starts, and the reverse
            why = lifecycle.linux_browser_refusal(kwargs.get("conf", CLAUDE)) or \
                "a browser on a Linux server needs a session with the agent's shell, and this one is closed"
            self.assertEqual(str(result), f"{why}: its browser task does not start here", kwargs)
        self.assertEqual(self.start(conf=CODEX)[2], fleet.browser_tool(9300))

    def test_a_task_s_start_asks_for_no_chrome_while_the_poll_names_it_waiting(self):
        """S3 (D10): a task's session that starts while the last poll's `waits` names it (a new attempt at a usage
        limit's end, a task with no free place) asks browser_start for its tool only; any other start runs Chrome."""
        for seen, run in (({"T-7": "place"}, False), ({}, True)):
            h, asked = fleet.Helper("ivy", dict(CLAUDE)), {}
            h.browser_waits_seen = seen
            event = {"id": 9, "kind": "task", "task": "T-7", "text": "Read the page",
                     "extra": {"generation": "g", "attempt": 1, "needs": "browser"}}
            with patch.object(fleet.sys, "platform", "linux"), patch.object(h, "look", return_value=[]), \
                    patch.object(h, "say"), patch.object(h, "sync_checkout"), \
                    patch.object(fleet.Helper, "browser_start", lambda self, task, **kw: asked.update(kw) or {"t": 1}), \
                    patch("fleet.start_refusal", lambda *a, **k: None), patch("fleet.programs_wait", lambda *a, **k: None), \
                    patch("fleet.session_credential", return_value=None), patch("fleet.session_env", return_value={}), \
                    patch("fleet.session_command", return_value="true"), patch("fleet.mint_tokens", return_value=None), \
                    patch("fleet.start_window", lambda *a, **k: None), patch("fleet.http", return_value=(200, {})), \
                    patch("fleet.tmux", return_value=subprocess.CompletedProcess([], 0, "", "")):
                h.handle_events([event])
            self.assertIs(asked.get("run"), run, seen)

    def test_a_task_that_waits_at_its_start_gets_its_tool_and_no_chrome(self):
        """S3 (D10): a task whose session starts while the poll's `waits` names it (a new attempt after a usage limit,
        a task with no free place) starts no Chrome; at the wait's end its browser starts as a new one, with no page
        of an earlier task kept."""
        h = helper(CLAUDE)
        calls, _, result = self.start(h=h, run=False)
        self.assertEqual((calls, result), ([("is-active", "fleet_browser.service")], fleet.browser_tool(9300)))
        self.assertEqual((h.browser_waiting, h.browser_fresh), ({"T-1"}, {"T-1"}))
        # a Chrome that still runs is an earlier session's (no other browser window is open): it stops, so that the new
        # session reaches none of its pages
        for closed, wanted in ((True, fleet.browser_tool(9300)), (False, fleet.Refused)):
            ends = []
            h = helper(CLAUDE, browser_close=lambda closed=closed: ends.append(1) or closed)
            _, _, result = self.start(h=h, run=False, answers={"is-active": (0, "active\n")})
            self.assertEqual(len(ends), 1)          # Chrome's own close, which keeps its cookies (D10)
            self.assertTrue(result == wanted if closed else isinstance(result, wanted), (closed, result))
        again = helper(CLAUDE, browser_fresh=None)          # a restart of the helper reads the mark from its file
        self.assertEqual(fleet.Helper.fresh_tasks(again), {"T-1"})
        self.start(h=again)                                 # a start with its Chrome: its pages are its own from now on
        self.assertEqual(fleet.Helper.fresh_tasks(helper(CLAUDE, browser_fresh=None)), set())
        h = helper(CLAUDE)                                  # its next attempt starts in a wait: they stay its own
        self.start(h=h, run=False)
        self.assertEqual((h.browser_waiting, h.browser_fresh), ({"T-1"}, set()))
        for task, state, key in (("T-9", "inactive", None),       # another task's pages
                                 ("T-1", "failed", None),         # its own after crashes (D5)
                                 ("T-1", "activating", None),     # its own while systemd starts Chrome again
                                 ("T-1", "inactive", "1:1")):     # its own, and a start of the unit came since
            self.name(task, key=key)
            h = helper(CLAUDE, browser_close=lambda: True)
            self.start(h=h, run=False, answers={"is-active": (3, state + "\n")})
            self.assertEqual(h.browser_fresh, {"T-1"}, (task, state, key))
        with patch("builtins.open", side_effect=OSError(28, "No space left on device")):
            self.assertEqual(fleet.Helper.fresh_tasks(again, {"T-4"}), {"T-4"})     # a full disk stops no loop

    def test_one_browser_task_for_each_agent_at_a_time(self):
        """D9: two sessions on one Chrome share all its tabs, and a second start would stop the first task's Chrome
        and delete its pages. The window of a task that ended goes a while later: it holds nothing."""
        for windows, open_tasks, refused in ((("T-1\tbrowser", "T-2\tbrowser"), ["T-1", "T-2"], True),
                                             (("T-1\tbrowser", "T-2\tbrowser"), ["T-1"], False),
                                             (("T-1\tbrowser", "T-2\tbrowser"), None, True),     # before a poll
                                             (("T-1\tbrowser", "T-3\tnone", "home\t"), ["T-1", "T-3"], False),
                                             ((), ["T-1"], False), (None, ["T-1"], True)):
            calls, _, result = self.start(windows=windows, open_tasks=open_tasks)
            self.assertIs(isinstance(result, fleet.Refused), refused, (windows, open_tasks))
            self.assertIs(any(c[0] == "start" for c in calls), not refused, (windows, open_tasks))

    def test_the_tool_check_runs_once_for_each_package_and_command(self):
        """A tool server that hangs holds the helper's loop up to 90 s: a wait's end, or the next task, does not run
        the check again for the same package and the same command."""
        listed, h = [], helper(CLAUDE, browser_caches=lambda: None, browser_clears=lambda port: None)
        for _ in range(3):
            self.assertEqual(self.start(h=h, listed=listed)[2], fleet.browser_tool(9300))
        self.assertEqual(listed, [1])
        # A new command requires a fresh check. Reassigning the raw TCP port no longer changes the client.
        with patch.object(fleet, "BROWSER_MCP_ARGS", fleet.BROWSER_MCP_ARGS + ["--test-option"]):
            self.start(h=h, listed=listed)
        self.assertEqual(listed, [1, 1])
        for hang in (False, True):          # its tools not the pinned ones, or a tool server that does not answer
            bad = helper(CLAUDE, browser_caches=lambda: None, browser_clears=lambda port: None)
            for clock, ran in ((1000.0, True), (1300.0, False), (1601.0, True)):     # a failed check: after 600 s
                runs = []
                with patch.object(fleet.time, "monotonic", lambda clock=clock: clock):
                    result = self.start(h=bad, listed=runs, fault=None if hang else "its tools are not the pinned ones",
                                        hang=hang)[2]
                self.assertIsInstance(result, fleet.Refused, (hang, clock))
                self.assertIs(bool(runs), ran, (hang, clock))

    def test_the_tool_server_installs_in_a_thread_while_the_start_waits(self):
        """The helper's loop never waits for a download (package_in_place's rule)."""
        calls, _, result = self.start(ready=False)
        self.assertIsInstance(result, fleet.Installing)
        self.assertEqual(calls, [("install", fleet.BROWSER_MCP_PACKAGE["name"])])
        folder = fleet.package_folder(lifecycle.mcp_package(fleet.BROWSER_SERVER, fleet.BROWSER_MCP_PACKAGE))
        with patch.dict(fleet.PACKAGE_INSTALLS, {folder: {"error": "no such version"}}):
            calls, _, result = self.start(ready=False)
            self.assertIn("no such version", str(result))
            self.assertNotIn(folder, fleet.PACKAGE_INSTALLS)            # the next start tries the install again

    def test_the_root_unit_keeps_its_pages_at_a_waits_end_and_for_its_own_task(self):
        """D5: a task's start loses the profile's last pages, and a wait's end keeps them. A new attempt of the task
        whose pages the running Chrome holds goes on in that Chrome as it is (live, 20 November 2026: the owner passed
        a check by Take over, and the attempt after it, whose cache had gone cold, found a blank page)."""
        calls, _, tool = self.start()
        self.assertEqual(tool, fleet.browser_tool(9300))
        self.assertNotIn(("daemon-reload",), calls)
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])       # a task's start: no pages, its caches
        self.assertFalse(self.unit.exists())
        calls, _, _ = self.start(keep=True)
        self.assertNotIn(("daemon-reload",), calls)          # the same text: no reload
        self.assertEqual(calls[-2:], [("flag", True), ("caches", 0)])        # a wait's end keeps its pages
        calls, _, _ = self.start(answers={"is-active": (3, "failed\n")})   # a flag that a start left goes before
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])     # the next one, which keeps no page
        pages, cleared = Path(self.run_dir, "fleet-browser", "pages-task"), []
        self.assertEqual(pages.read_text().split("\t")[:3], [DB, "T-1", "c-1"])     # each start names its task
        calls, _, tool = self.start(answers=ACTIVE, clears=cleared.append)  # T-1's next attempt: its Chrome goes on
        self.assertEqual((tool, cleared), (fleet.browser_tool(9300), [9300]))         # after the clears that wait
        self.assertEqual([c for c in calls if c[0] in ("stop", "start")], [])
        self.assertIn(("reset-failed", "fleet_browser.service"), calls)    # its start count, as at a start (D5)
        for said, chrome in ((dict(task="T-9"), "c-1"),                    # another task's Chrome
                             (dict(db="ba9876543210"), "c-1"),             # the same number in another hub database
                             (dict(key="1:1"), "c-1"),                     # a start of the unit came since its name
                             (dict(), "c-2"),                              # a Chrome that systemd started again
                             (dict(), None)):                              # a Chrome that does not answer
            self.name(**said)
            calls, _, _ = self.start(answers=ACTIVE, chrome=chrome)
            self.assertIn(("stop", "fleet_browser.service"), calls, (said, chrome))
            self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)], (said, chrome))     # none of its pages
        self.name()
        calls, _, _ = self.start(chrome="c-2")               # its own Chrome ended with no crash: its pages come back,
        self.assertEqual(calls[-2:], [("flag", True), ("caches", 0)])
        self.assertEqual(pages.read_text().split("\t")[2], "c-2")          # and the name gives the new Chrome's id
        self.name(key="1:1")                                 # a start of the unit came since its name: no old page
        calls, _, _ = self.start()
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])
        self.name(key="1:1")                                 # but a wait's end keeps its own task's pages, as before
        calls, _, _ = self.start(keep=True)
        self.assertEqual(calls[-2:], [("flag", True), ("caches", 0)])
        self.name(db="ba9876543210", key="1:1")              # and none of a task of the same number in another database
        calls, _, _ = self.start(keep=True)
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])
        pages.write_text("garbage\n")                         # a name that names nobody keeps nothing
        calls, _, _ = self.start(keep=True)
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])
        self.name()                                          # a task that is to start with a new browser (S3)
        calls, _, _ = self.start(h=helper(CLAUDE, browser_fresh={"T-1"}, browser_caches=lambda: None,
                                          browser_clears=lambda port: None))
        self.assertEqual(calls[-2], ("flag", False))
        calls, _, _ = self.start(answers={"is-active": (3, "failed\n")})   # after crashes (D5): no old page
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])
        self.name("T-9")
        calls, _, _ = self.start(keep=True)                  # a wait's end keeps no page of another task's
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])
        self.unit.parent.mkdir(parents=True, exist_ok=True)
        self.unit.write_text("[Unit]\n")                     # a release changed the unit: its Chrome goes on, and the
        calls, _, _ = self.start(answers=ACTIVE)             # new text holds from its next start
        self.assertNotIn(("daemon-reload",), calls)
        self.assertEqual([c for c in calls if c[0] in ("stop", "start")], [])
        fleet.browser_clears_write(fleet.Helper.clears_file(types.SimpleNamespace(agent="ivy")),
                                   {"7:a": {"origins": ["https://a.test"], "cookies": []}})
        calls, _, _ = self.start(keep=True)                  # a clear waits: the site's pages would load first
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])

    def test_a_start_that_failed_or_a_clear_that_did_not_finish_stops_the_unit(self):
        def fails(port):
            raise fleet.Refused("the browser did not lose a login whose grant ended: Chrome did not answer")
        for kwargs, named in ((dict(answers={"start": (1, "")}, keep=True), False), (dict(clears=fails), False),
                              (dict(clears=fails, answers=ACTIVE), True)):     # its own Chrome, kept as it runs
            if named:
                self.name()
            calls, _, result = self.start(**kwargs)
            self.assertIsInstance(result, fleet.Refused)
            starts = [n for n, c in enumerate(calls) if c[0] == "start"]
            self.assertIn(("stop", "fleet_browser.service"), calls[starts[-1] if starts else 0:], kwargs)
            self.assertFalse(os.path.exists(self.flag), kwargs)
        # a start that keeps no page names nobody before it runs: when it fails before the unit's own program ran,
        # the next try keeps none of the old files either (here a crash's pause, D5)
        self.name()
        self.start(answers={"is-active": (3, "activating\n"), "start": (1, "")}, keep=True)
        calls, _, _ = self.start(keep=True)
        self.assertEqual(calls[-2:], [("flag", False), ("caches", 1)])

    def test_the_owners_take_over_ends_before_a_new_attempt_gets_its_chrome(self):
        """S6: the agent never goes on while the owner can still type on its screen. A start of Chrome ended his
        sharing with the screen; a Chrome that a new attempt keeps as it runs ends it on its own."""
        stops = []

        def running(args):          # the sharing ends at its stop; Chrome runs
            return (3, "inactive\n") if args[1] == "fleet_vnc.service" and stops else (0, "active\n")
        for answers, wanted in (({"is-active": running, "stop": lambda args: stops.append(args[1]) or (0, "")},
                                 fleet.browser_tool(9300)),
                                ({"is-active": (0, "active\n")}, fleet.Refused)):   # a sharing that does not end
            self.name()
            calls, _, result = self.start(answers=answers)
            self.assertIn(("stop", "fleet_vnc.service"), calls)
            self.assertTrue(result == wanted if isinstance(wanted, dict) else isinstance(result, wanted), result)
            self.assertNotIn(("stop", "fleet_browser.service"), calls)
        self.assertEqual(stops, ["fleet_vnc.service"])

    def test_a_start_that_fails_after_the_browser_ends_only_a_chrome_that_it_started(self):
        """A Chrome that the start of a new attempt kept as it ran keeps the task's pages for the next try (the sweep
        stops it where no window comes); one that it started ends, so that no Chrome waits for a session that never
        comes."""
        for kept, wanted in ((True, []), (False, ["close"])):
            h, closes = fleet.Helper("ivy", dict(CLAUDE)), []

            def start(self, task, kept=kept, **kw):
                self.browser_kept = task if kept else None
                return {"t": 1}
            event = {"id": 9, "kind": "task", "task": "T-7", "text": "Read the page",
                     "extra": {"generation": "g", "attempt": 2, "needs": "browser"}}
            with patch.object(fleet.sys, "platform", "linux"), patch.object(h, "look", return_value=[]), \
                    patch.object(h, "say"), patch.object(h, "sync_checkout"), \
                    patch.object(fleet.Helper, "browser_start", start), \
                    patch.object(fleet.Helper, "browser_close", lambda self: closes.append("close") or True), \
                    patch("fleet.start_refusal", lambda *a, **k: None), patch("fleet.programs_wait", lambda *a, **k: None), \
                    patch("fleet.session_credential", side_effect=OSError("the hub did not answer")), \
                    patch("fleet.http", return_value=(200, {})), \
                    patch("fleet.tmux", return_value=subprocess.CompletedProcess([], 0, "", "")):
                h.handle_events([event])
            self.assertEqual(closes, wanted, kept)

    def test_the_session_runs_the_tool_server_that_the_helper_checked(self):
        """Its command, its arguments and its variables, for Claude Code (its MCP file) and for Codex (its -c
        options), as the helper ran them for the check, under a name that no owner's server can have; its pinned
        tools only (Claude Code's allow list, Codex's enabled_tools); and no --chrome and no Chrome extension's tools
        for a browser task on Linux."""
        _, checked, tool = self.start()
        with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet, "team_catalog", dict), \
                patch.object(fleet, "session_env", lambda *a, **k: {}), \
                patch.object(fleet, "package_ready", lambda package: {"program": ["node"], "path": "/bin"}):
            claude = shlex.split(fleet.session_command("ivy", CLAUDE, "read the page", task="T-1", needs="browser",
                                                       generation="g1", session="s1", browser=tool))
            codex = fleet.session_command("ivy", CODEX, "read the page", task="T-1", needs="browser",
                                          generation="g1", session="s1", browser=tool)
        self.assertIsNone(lifecycle.MCP_NAME.fullmatch(fleet.BROWSER_SERVER))
        server = json.loads(Path(claude[claude.index("--mcp-config") + 1]).read_text())["mcpServers"][fleet.BROWSER_SERVER]
        boundary = server["args"].index("mcp-stdio")
        self.assertEqual(server["args"][boundary:], ["mcp-stdio", "--", checked["command"], *checked["args"]])
        self.assertEqual(server["env"], checked["env"])
        wrapped = {k: server[k] for k in ("command", "args", "env")}
        self.assertNotIn("--chrome", claude)
        allow = json.loads(claude[claude.index("--settings") + 1])["permissions"]["allow"]
        self.assertEqual(sorted(a for a in allow if "browser" in a or "chrome" in a),
                         sorted(f"mcp__{fleet.BROWSER_SERVER}__{name}" for name in fleet.browser_tools()))
        envfile = re.match(r"\. (\S+) && rm -f ", codex).group(1)
        said = next(line for line in Path(envfile).read_text().splitlines() if line.startswith("set -- "))
        key = f"mcp_servers.{fleet.BROWSER_SERVER}."
        options = dict(w.split("=", 1) for w in shlex.split(said[7:]) if w.startswith(key))
        self.assertEqual({"command": json.loads(options[key + "command"]), "args": json.loads(options[key + "args"]),
                          "env": {k[len(key + "env."):]: json.loads(v) for k, v in options.items()
                                  if k.startswith(key + "env.")}}, wrapped)
        self.assertEqual(options[key + "default_tools_approval_mode"], '"approve"')
        self.assertEqual(json.loads(options[key + "enabled_tools"]), fleet.browser_tools())


class FakeChrome:
    """Chrome's DevTools as the vault broker calls it: its pages, its cookies and each call. Like Chrome 158 (live, 17
    November 2026), it takes a cookie's delete, a storage clear and a navigation only in a page's session; on the
    browser's own target the clear answers "Internal error". `sticky`: the names of cookies that its delete leaves;
    `again`: the names of cookies that an open page of their site sets again, with a new value."""

    def __init__(self, cookies, pages=(), sticky=(), again=(), slow=0, odd=(), strict=True):
        self.cookies, self.sticky, self.again, self.calls = [dict(c) for c in cookies], set(sticky), set(again), []
        self.pages = {f"P{n}": url for n, url in enumerate(pages)}
        self.sessions, self.slow, self.closing, self.odd, self.limit = {}, slow, {}, list(odd), None
        self.limits, self.lost = [], set()          # the limit at each read of the cookies; the methods that fail
        self.strict = strict                        # no delete while a closed page is still listed

    def call(self, method, params=None, session=None):
        self.calls.append((method, params, session))
        if method in self.lost:
            raise vault.Refused(f"{method}: DevTools ended the connection")
        if method == "Storage.getCookies":
            self.limits.append(None if self.limit is None else self.limit - time.monotonic())
            return {"cookies": [dict(c) for c in self.cookies]}
        if method == "Target.getTargets":
            for target in list(self.closing):           # a closed page goes from the list a moment later
                self.closing[target] -= 1
                if self.closing[target] < 0:
                    del self.closing[target]
            return {"targetInfos": self.odd + [{"targetId": k, "type": "page", "url": v} for k, v in self.pages.items()]
                    + [{"targetId": k, "type": "page", "url": "https://closing.test/"} for k in self.closing]}
        if method == "Target.createTarget":
            self.pages["OWN"] = params["url"]
            return {"targetId": "OWN"}
        if method == "Target.closeTarget":
            self.closing[params["targetId"]] = self.slow
            self.pages.pop(params["targetId"], None)
            return {"success": True}
        if method == "Target.attachToTarget":
            self.sessions[f"S-{params['targetId']}"] = params["targetId"]
            return {"sessionId": f"S-{params['targetId']}"}
        if method == "Target.detachFromTarget":
            return {}
        if session is None:
            raise vault.Refused(f"{method}: Internal error")
        if method == "Network.deleteCookies":
            assert not (self.strict and self.closing), "a cookie went while a closed page could still set it"
            same = lambda c: (c["name"], c["domain"], c["path"], c.get("partitionKey")) == \
                (params["name"], params["domain"], params["path"], params.get("partitionKey"))
            gone = [c for c in self.cookies if same(c) and c["name"] not in self.sticky]
            self.cookies = [c for c in self.cookies if c not in gone]
            site = lambda c: any(c["domain"].lstrip(".") in url for url in self.pages.values())       # embedded
            self.cookies += [dict(c, value=c.get("value", "") + "-new") for c in gone if c["name"] in self.again and site(c)]
        return {}


COOKIES = [{"name": "sid", "domain": ".practice.test", "path": "/", "value": "1"},
           {"name": "hostonly", "domain": "login.practice.test", "path": "/", "value": "2"},
           {"name": "deep", "domain": ".a.practice.test", "path": "/x", "value": "3"},
           {"name": "chips", "domain": ".practice.test", "path": "/", "value": "4",
            "partitionKey": {"topLevelSite": "https://shop.test", "hasCrossSiteAncestor": True}},
           {"name": "NID", "domain": ".google.com", "path": "/", "value": "5"},          # made by the sign-in's reCAPTCHA
           {"name": "NID", "domain": ".google.com", "path": "/", "value": "6",           # in the sign-in's partition
            "partitionKey": {"topLevelSite": "https://practice.test", "hasCrossSiteAncestor": True}},
           {"name": "NID", "domain": ".google.com", "path": "/", "value": "10",          # the same in another site's
            "partitionKey": {"topLevelSite": "https://other.test", "hasCrossSiteAncestor": True}},  # partition
           {"name": "SID", "domain": ".google.com", "path": "/", "value": "7"},          # the agent's own Google session
           {"name": "keep", "domain": "notpractice.test", "path": "/", "value": "8"},    # ends the same, no subdomain
           {"name": "keep", "domain": "127.0.0.1", "path": "/", "value": "9"}]


class BrowserClear(unittest.TestCase):
    """S2, from S5's record: when a site login's grant ends for the agent, its Chrome loses that login."""

    def test_a_grant_end_takes_the_sites_pages_cookies_and_storage_and_leaves_the_rest(self):
        chrome = FakeChrome(COOKIES, pages=("https://login.practice.test/account", "https://news.test/",
                                            "https://www.a.practice.test/x"), slow=3, odd=(None, "x"))
        clear = lifecycle.browser_clear_valid({"origins": ["https://login.practice.test/account?x=1"], "cookies": [
            {"name": "NID", "domain": ".google.com", "partitionKey": {"topLevelSite": "https://practice.test"}},
            {"name": "NID", "domain": ".google.com", "path": "/"}]})
        vault.browser_clear(chrome, clear)
        self.assertEqual(sorted((c["name"], c["domain"], c["value"]) for c in chrome.cookies),
                         [("NID", ".google.com", "10"), ("SID", ".google.com", "7"), ("keep", "127.0.0.1", "9"),
                          ("keep", "notpractice.test", "8")])
        self.assertEqual(chrome.pages, {"P1": "https://news.test/"})        # the site's pages closed, and gone first
        self.assertIn(("Storage.clearDataForOrigin", {"origin": "https://login.practice.test", "storageTypes": "all"},
                       "S-OWN"), chrome.calls)
        closed = [n for n, c in enumerate(chrome.calls) if c[0] == "Target.closeTarget" and c[1]["targetId"] != "OWN"]
        self.assertLess(max(closed), min(n for n, c in enumerate(chrome.calls) if c[0] == "Network.deleteCookies"))

    def test_a_page_that_takes_no_call_is_passed_over_and_the_clears_own_page_stays(self):
        """A page that is gone takes no close: the clear goes on, and its cookie check decides. The clear's own blank
        page stays, so that Chrome never closes its last window and ends."""
        chrome = FakeChrome(COOKIES, pages=("https://login.practice.test/", "https://www.practice.test/"))
        call = chrome.call

        def gone(method, params=None, session=None):
            if method == "Target.closeTarget" and params["targetId"] == "P0":
                del chrome.pages["P0"]
                raise vault.Refused("Target.closeTarget: No target with given id found")
            result = call(method, params, session)
            if method == "Target.createTarget":
                chrome.pages["OWN"] = "https://login.practice.test/x"  # the helper navigates its own tab
            return result
        chrome.call = gone
        vault.browser_clear(chrome, lifecycle.browser_clear_valid({"origins": ["https://login.practice.test"]}))
        self.assertEqual(chrome.pages, {"OWN": "https://login.practice.test/x"})
        self.assertNotIn("sid", [c["name"] for c in chrome.cookies])

    def test_one_clear_that_fails_stops_no_other(self):
        """A clear that cannot finish stays on the list, and the clears after it run (each in its own try); a clear
        that is not of the contract is dropped and said so."""
        h = helper()
        path = fleet.Helper.clears_file(h)
        fleet.browser_clears_write(path, {"7:a": {"origins": ["https://login.practice.test"], "cookies": []},
                                          "8:b": {"origins": ["https://other.test"], "cookies": []},
                                          "9:c": {"origins": ["file:///etc"]}})
        self.addCleanup(lambda: [os.path.exists(f) and os.remove(f) for f in (path, fleet.Helper.clears_file(h, True))])
        chrome = FakeChrome(COOKIES, sticky={"sid"})

        with patch.object(fleet, "vault_call", self.broker(chrome)), self.assertRaisesRegex(fleet.Refused,
                                                                                                    "7: 1 cookie"):
            fleet.Helper.browser_clears(h, 9300)
        self.assertEqual(list(fleet.browser_clears_read(path)), ["7:a"])
        self.assertEqual(fleet.browser_clears_read(fleet.Helper.clears_file(h, True)), {"done": ["8:b", "9:c"]})
        self.assertIn("browser clear 9: an invalid clear in the list was dropped", h.said)
        self.assertIsNotNone(chrome.limit)                  # the run has a time limit of its own
        self.assertIn("OWN", chrome.pages)                  # its own page, the last one, stays: Chrome would end
        self.assertTrue(chrome.limits and all(0 < left <= 60 for left in chrome.limits), chrome.limits)
        self.assertGreater(chrome.limits[0], 50)            # a limit of the run: 60 s from its start
        chrome.pages["P9"] = "https://news.test/"
        fleet.browser_clears_write(path, {"10:d": {"origins": ["https://other.test"], "cookies": []}})
        with patch.object(fleet, "vault_call", self.broker(chrome)):
            fleet.Helper.browser_clears(h, 9300)
        self.assertEqual(chrome.pages, {"P9": "https://news.test/"})       # with another page there, it goes

    def test_a_cookie_that_stays_with_its_value_fails_the_clear_and_one_set_again_does_not(self):
        clear = lifecycle.browser_clear_valid({"origins": ["https://login.practice.test"]})
        with self.assertRaises(vault.Refused):
            vault.browser_clear(FakeChrome(COOKIES, sticky={"sid"}), clear)
        # another site's page that embeds the cleared site stays open, and the embedded part sets its cookie again
        chrome = FakeChrome(COOKIES, pages=("https://news.test/?embed=practice.test",), again={"sid"})
        vault.browser_clear(chrome, clear)
        self.assertIn(("sid", "1-new"), [(c["name"], c["value"]) for c in chrome.cookies])

    def test_only_an_origin_is_a_clear(self):
        valid = lifecycle.browser_clear_valid
        self.assertEqual(valid({"origins": ["https://a.test:443/login?next=1", "http://A.test:8088/", "http://b.test:80",
                                            "https://a.test"], "cookies": None})["origins"],
                         ["https://a.test", "http://a.test:8088", "http://b.test"])
        self.assertEqual(valid({"origins": ["https://a.test"], "cookies": [
            {"name": "x", "domain": "W.test", "partitionKey": {"topLevelSite": "https://a.test"}}]})["cookies"],
            [{"name": "x", "domain": "w.test", "partitionKey": {"topLevelSite": "https://a.test"}}])
        for extra in ({"origins": []}, {"origins": ["https://u@a.test"]}, {"origins": ["file:///etc"]},
                      {"origins": ["javascript:alert(1)"]}, {"origins": ["https://a.test"] * 51},
                      {"origins": ["https://a.test"], "cookies": [{"domain": "a.test"}]},
                      {"origins": ["https://a.test"], "cookies": [{"name": "x", "domain": "a.test/x"}]},
                      {"origins": ["https://a.test"], "cookies": [{"name": "x", "domain": "a.test", "path": "x"}]}, [],
                      {"origins": ["https://a.test./"]}, {"origins": ["https://bücher.test"]}):     # S5 checks the same
            self.assertIsNone(valid(extra), extra)

    @staticmethod
    def broker(chrome):
        def request(body, timeout):
            assert body["op"] == "browser_clear"
            chrome.limit = time.monotonic() + min(timeout, 60)
            try:
                vault.browser_clear(chrome, body["clear"])
            except vault.Refused as e:
                raise fleet.Refused(str(e)) from None
        return request

    def clears(self, h, chrome, clears, write=None):
        """One run of browser_clears on `chrome` with this list; `write` stands for browser_clears_write."""
        fleet.browser_clears_write(fleet.Helper.clears_file(h), clears)
        self.addCleanup(lambda: [os.path.exists(f) and os.remove(f)
                                 for f in (fleet.Helper.clears_file(h), fleet.Helper.clears_file(h, True))])

        with patch.object(fleet, "vault_call", self.broker(chrome)), \
                patch.object(fleet, "browser_clears_write", write or fleet.browser_clears_write):
            fleet.Helper.browser_clears(h, 9300)

    def test_each_clear_keeps_its_queue_entry_when_the_broker_loses_its_connection(self):
        """Each queued clear gets a fresh connection to the broker; only confirmed clears may leave the list."""
        chrome = FakeChrome(COOKIES)
        chrome.lost = {"Network.deleteCookies"}
        h = helper()
        with self.assertRaisesRegex(fleet.Refused, "ended the connection"):
            self.clears(h, chrome, {"7:a": {"origins": ["https://login.practice.test"], "cookies": []},
                                    "8:b": {"origins": ["https://practice.test"], "cookies": []}})
        self.assertEqual(list(fleet.browser_clears_read(fleet.Helper.clears_file(h))), ["7:a", "8:b"])
        self.assertEqual(sum(1 for c in chrome.calls if c[0] == "Network.deleteCookies"), 2)

    def test_a_done_mark_comes_before_the_clear_leaves_the_list(self):
        """A run that stops between the two writes runs the clear again (it does nothing more), never not at all; a
        done file that is not a list is none; no agent's list file is another agent's done file."""
        h, real = helper(), fleet.browser_clears_write

        def list_fails(path, clears):
            if path == fleet.Helper.clears_file(h):
                raise OSError("No space left on device")
            real(path, clears)
        fleet.browser_clears_write(fleet.Helper.clears_file(h, True), {"done": "7:a"})     # not a list
        with self.assertRaises(fleet.Refused):
            self.clears(h, FakeChrome(COOKIES), {"7:a": {"origins": ["https://login.practice.test"], "cookies": []}},
                        write=list_fails)
        self.assertEqual(fleet.browser_clears_read(fleet.Helper.clears_file(h, True)), {"done": ["7:a"]})
        for a, b in (("done-x", "x"), ("x-done", "x"), ("x", "done-x")):
            self.assertNotEqual(fleet.Helper.clears_file(types.SimpleNamespace(agent=a)),
                                fleet.Helper.clears_file(types.SimpleNamespace(agent=b), True), (a, b))

    def test_the_own_page_stays_while_a_page_that_the_clear_closed_is_on_its_way_out(self):
        """Also after a clear that closed a page and then failed (a cookie stayed): Chrome ends with its last window."""
        for sticky in ((), ("sid",)):
            chrome = FakeChrome(COOKIES, pages=("https://login.practice.test/",), slow=10 ** 6,   # never gone in time
                                strict=False, sticky=sticky)
            chrome.limit = time.monotonic() + 0.15
            with self.assertRaisesRegex(vault.Refused, "still open"):
                vault.browser_clear(chrome, {"origins": ["https://login.practice.test"], "cookies": []})
            self.assertIn("OWN", chrome.pages, sticky)

    def test_a_clear_that_fails_is_tried_after_its_back_off_and_not_at_each_event(self):
        tries = []

        def fails(port):
            tries.append(port)
            raise fleet.Refused("the browser did not lose a login whose grant ended: Chrome did not answer")
        h = helper(browser_clears=fails)
        self.addCleanup(lambda: os.path.exists(fleet.Helper.clears_file(h)) and os.remove(fleet.Helper.clears_file(h)))
        with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet, "browser_port", lambda user=None: 9300), \
                patch.object(fleet, "systemctl_user", systemd({"is-active": (0, "active\n")})[1]):
            for event, clock in ((7, 1000.0), (8, 1005.0), (9, 1010.0)):
                with patch.object(fleet.time, "monotonic", lambda clock=clock: clock):
                    fleet.Helper.browser_clear(h, event, {"origins": [f"https://s{event}.test"]})
        self.assertEqual(tries, [9300])

    def test_a_clear_is_kept_once_waits_for_the_next_start_and_comes_again_while_chrome_starts(self):
        applied = []
        h = helper(browser_clears=applied.append)
        extra = {"origins": ["https://login.practice.test"]}
        path = fleet.Helper.clears_file(h)
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)
        with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet, "browser_port", lambda user=None: 9300):
            with patch.object(fleet, "systemctl_user", systemd()[1]):
                fleet.Helper.browser_clear(h, 7, extra)
                fleet.Helper.browser_clear(h, 7, extra)                 # the same event, tried again
                fleet.Helper.browser_clear(h, 7, {"origins": ["https://other.test"]})   # an id that came again
                fleet.Helper.browser_clear(h, 8, {"origins": ["file:///etc"]})          # no clear: left
            self.assertEqual(sorted(c["origins"][0] for c in fleet.browser_clears_read(path).values()),
                             ["https://login.practice.test", "https://other.test"])
            self.assertEqual(applied, [])
            with patch.object(fleet, "systemctl_user", systemd({"is-active": (3, "activating\n")})[1]):
                fleet.Helper.browser_clear(h, 9, extra)             # systemd restarts Chrome: a round applies it later
            self.assertEqual(applied, [])
            with patch.object(fleet, "systemctl_user", systemd({"is-active": (0, "active\n")})[1]):
                fleet.Helper.browser_clear(h, 9, extra)
            self.assertEqual(applied, [9300])
        done = fleet.Helper.clears_file(h, done=True)
        self.addCleanup(lambda: os.path.exists(done) and os.remove(done))
        mark = next(m for m in fleet.browser_clears_read(path) if m.startswith("9:"))
        fleet.browser_clears_write(done, {"done": [mark]})
        fleet.browser_clears_write(path, {})
        with patch.object(fleet.sys, "platform", "linux"), patch.object(fleet, "systemctl_user", systemd()[1]):
            fleet.Helper.browser_clear(h, 9, extra)             # its clear ran, and the event came again: no rerun
        self.assertEqual(fleet.browser_clears_read(path), {})


class BrowserCloseAndWaits(unittest.TestCase):
    """D10: a wait for the owner or for a usage limit gives the browser's place back, and its end brings the pages
    back (live: Chrome restores them after a hard stop too, with --hide-crash-restore-bubble)."""

    def test_a_close_that_chrome_did_not_take_stops_the_unit(self):
        for took, states, stopped, closed in ((True, ["active", "inactive"], False, True),
                                              # systemd would start it again: the stop comes before that start
                                              (True, ["active", "active", "activating", "activating", "inactive"], True, True),
                                              (False, ["active", "active", "inactive"], True, True),
                                              (False, ["active"] * 9, True, False),
                                              (False, ["no bus"], False, True),     # no user manager: no unit
                                              (False, ["no medium"], True, False),  # nothing known: not closed
                                              (False, ["timeout"], True, False)):    # out of time: nothing known
            seen = list(states)

            def is_active(args, seen=seen):         # each answer in turn; the last one stays
                word = seen.pop(0) if len(seen) > 1 else seen[0]
                return {"no bus": (1, "", "Failed to connect to bus: No such file or directory"),
                        "no medium": (1, "", "Failed to connect to bus: No medium found"),
                        "timeout": (1, "", "Command '['systemctl']' timed out after 30 seconds")}.get(word, (0, word + "\n"))
            calls, call = systemd({"is-active": is_active})
            with patch.object(fleet, "systemctl_user", call), patch.object(fleet, "browser_port", lambda user=None: 9300), \
                    patch.object(fleet, "cdp_browser_close", lambda port: took), patch.object(fleet, "BROWSER_CLOSE_WAIT", 0.3):
                self.assertIs(fleet.Helper.browser_close(types.SimpleNamespace()), closed, states)
            self.assertIs(("stop", "fleet_browser.service") in calls, stopped, states)

    def test_a_user_manager_that_no_bus_reaches_round_after_round_runs_no_unit(self):
        """A manager that restarts misses one try; one that is gone misses each: after BROWSER_NO_BUS rounds the
        browser counts as closed, and its wait gives its place back."""
        _, call = systemd({"is-active": (1, "", "Failed to connect to bus: Connection refused")})
        h = types.SimpleNamespace()
        _, active = systemd({"is-active": (0, "active\n")})
        with patch.object(fleet, "browser_port", lambda user=None: 9300), \
                patch.object(fleet, "cdp_browser_close", lambda port: False):
            with patch.object(fleet, "systemctl_user", call):
                self.assertFalse(fleet.Helper.browser_close(h))
            with patch.object(fleet, "systemctl_user", active):     # a round in which the bus answered
                self.assertFalse(fleet.Helper.browser_close(h))
            with patch.object(fleet, "systemctl_user", call):       # the count starts again
                self.assertEqual([fleet.Helper.browser_close(h) for _ in range(fleet.BROWSER_NO_BUS)],
                                 [False] * (fleet.BROWSER_NO_BUS - 1) + [True])

    def test_an_install_that_runs_waits_a_short_time_each_round(self):
        """Installing is no failure: its wait does not grow, so the browser starts soon after the install ends."""
        tries = []
        h = helper()

        def act():
            tries.append(1)
            raise fleet.Installing("the browser's tool server is being installed")
        for clock in (1000.0, 1015.0, 1030.0):
            fleet.Helper.browser_try(h, "T-1", act, now=clock)
        self.assertEqual((len(tries), h.browser_retry["T-1"]), (3, (15, 1045.0)))

    def waits(self, h, waits, windows=("T-1\tbrowser", "T-2\tnone", "T-3\t"), active=False, platform="linux",
              clock=1000.0):
        with patch.object(fleet, "tmux", tmux_of(windows)), patch.object(fleet.sys, "platform", platform), \
                patch.object(fleet.time, "monotonic", lambda: clock), \
                patch.object(fleet, "systemctl_user", systemd({"is-active": (0, "active\n" if active else "inactive\n")})[1]):
            fleet.Helper.browser_waits(h, waits)

    def test_a_wait_closes_the_browser_and_its_end_opens_it_with_its_pages(self):
        done, closes = [], [False, True]
        starts = [fleet.Refused("no live proof"), OSError("No space left on device"), None]

        def start(task, keep=False):
            done.append(("start", task, keep))
            fault = starts.pop(0)
            if fault:
                raise fault
        h = helper(browser_close=lambda: done.append("close") or closes.pop(0), browser_start=start)
        h.open_tasks = ["T-1", "T-2"]
        self.waits(h, {"T-1": "secret", "T-2": "secret"})               # Chrome did not end: after its back-off
        self.waits(h, {"T-1": "secret", "T-2": "secret"}, clock=1005.0)  # not yet
        self.waits(h, {"T-1": "secret", "T-2": "secret"}, clock=1015.0)
        self.waits(h, {"T-1": "secret"}, active=True, clock=1020.0)     # it waits still: nothing more
        for clock in (1030.0, 1040.0, 1046.0, 1100.0):                  # its end: a refused start and a fault of the
            self.waits(h, {"T-2": "limit"}, clock=clock)                # machine, each after its back-off, then it runs
        self.waits(h, {"T-2": "limit"}, active=True, clock=1200.0)      # and then not again
        self.assertEqual(done, ["close", "close"] + [("start", "T-1", True)] * 3)     # T-2 is no browser task
        self.assertEqual(h.browser_waits_seen, {"T-2": "limit"})       # a session that starts now reads it (S3)
        self.assertEqual(h.said, ["T-1: its browser did not end for its wait; its browser step is tried again in 15 s",
                                  "T-1: no live proof; its browser step is tried again in 15 s",
                                  "T-1: OSError: No space left on device; its browser step is tried again in 30 s"])

    def test_a_task_that_started_with_no_chrome_gets_a_new_browser_at_its_wait_s_end(self):
        """S3: its session started during a wait (browser_start's run=False), so the profile's last session is an earlier
        task's: its browser starts without the kept pages, and the mark goes."""
        done = []
        h = helper(browser_start=lambda task, keep=False: done.append((task, keep)))
        fleet.Helper.fresh_tasks(h, {"T-1"})
        h.browser_waiting = {"T-1"}
        self.waits(h, {})
        self.assertEqual((done, fleet.Helper.fresh_tasks(h)), ([("T-1", False)], set()))

    def test_a_wait_that_closes_a_chrome_that_systemd_starts_again_keeps_no_page(self):
        """D5: after a crash systemd starts the unit again a moment later, and its own program deletes the session
        files then. A close for a wait in that moment stops it first, so the wait's end starts Chrome with no page."""
        done = []
        h = helper(browser_close=lambda: True, browser_start=lambda task, keep=False: done.append((task, keep)))
        for waits, state in (({"T-1": "secret"}, "activating"), ({}, "inactive")):
            with patch.object(fleet, "tmux", tmux_of(("T-1\tbrowser",))), patch.object(fleet.sys, "platform", "linux"), \
                    patch.object(fleet, "systemctl_user", systemd({"is-active": (3, state + "\n")})[1]):
                fleet.Helper.browser_waits(h, waits)
        self.assertEqual((done, fleet.Helper.fresh_tasks(h)), ([("T-1", False)], set()))

    def test_the_name_follows_a_chrome_that_systemd_started_again_for_its_task(self):
        """D5 and D9: systemd starts the agent's Chrome again after a crash or a kill at its cap, and the task goes on
        in the new Chrome: its name follows it while the task's window is the one browser window, so that the task's
        next attempt keeps that Chrome. Without the window, or before the unit runs again, the name stays."""
        run = tempfile.mkdtemp(prefix="fleet-browser-run-")
        self.addCleanup(lambda: __import__("shutil").rmtree(run, True))
        folder = Path(run, "fleet-browser")
        folder.mkdir()
        (folder / "screen-key").write_text("key")
        st = (folder / "screen-key").stat()
        old, new = f"{DB}\tT-1\tc-1\t1:1\n", f"{DB}\tT-1\tc-2\t{st.st_ino}:{st.st_mtime_ns}\n"
        other = "ba9876543210\tT-1\tc-1\t1:1\n"           # the same number in another hub database
        for windows, state, before, wanted, generation in (
                ((), "active", old, old, DB), (("T-1\tbrowser",), "activating", old, old, DB),
                (("T-1\tbrowser",), "active", old, new, DB),
                (("T-1\tbrowser",), "active", "\n", new, DB),            # a name of nobody
                (("T-1\tbrowser",), "active", None, new, DB),            # no name: an older helper's Chrome
                (("T-1\tbrowser",), "active", other, other, DB),
                (("T-1\tbrowser",), "active", None, None, "ba9876543210")):   # the window of another database's task
            if before is None:
                (folder / "pages-task").unlink(missing_ok=True)
            else:
                (folder / "pages-task").write_text(before)
            with patch.object(fleet, "screen_key_mark", return_value=f"{st.st_ino}:{st.st_mtime_ns}"), \
                    patch.object(fleet, "tmux", tmux_of(windows, f"{generation}:1")), \
                    patch.object(fleet.sys, "platform", "linux"), \
                    patch.object(fleet, "systemctl_user", systemd({"is-active": (0, state + "\n")})[1]), \
                    patch.object(fleet, "chrome_answers", lambda port, wait=5.0: "c-2"), \
                    patch.object(fleet, "browser_port", lambda user=None: 9300), \
                    patch.dict(os.environ, {"XDG_RUNTIME_DIR": run}):
                fleet.Helper.browser_waits(helper(), {})
            said = (folder / "pages-task").read_text() if (folder / "pages-task").exists() else None
            self.assertEqual(said, wanted, (windows, state, before, generation))

    def test_the_poll_says_which_tasks_chrome_this_helper_closed(self):
        """S3 (D10): a wait's place goes back once no Chrome of it runs: the tasks whose Chrome the helper closed, and
        every open task while its unit is not active; from the first poll on, and nothing on a Mac."""
        for unit, waiting, wanted in (("active\n", {"T-1"}, "T-1"), ("inactive\n", {"T-1"}, "T-1%2CT-2%2CT-3"),
                                      ("active\n", None, ""), ("inactive\n", set(), "T-2%2CT-3"),
                                      ("inactive\n", None, "")):       # no browser work: no question to systemd
            h = helper(browser_waiting=waiting, browser_tasks=["T-2"] if waiting == set() else [])
            h.browser_waiting = waiting
            h.open_tasks = ["T-2", "T-3"]
            with patch.object(fleet, "systemctl_user", systemd({"is-active": (0, unit)})[1]), \
                    patch.object(fleet.sys, "platform", "linux"):
                self.assertEqual(fleet.Helper.browser_closed(h), "&browser_closed=" + wanted, (unit, waiting))
        with patch.object(fleet.sys, "platform", "darwin"):
            self.assertEqual(fleet.Helper.browser_closed(helper()), "")

    def test_a_helper_that_started_again_opens_the_browser_of_an_open_task_that_does_not_wait(self):
        for active, open_tasks, wanted in ((False, ["T-1"], [("start", "T-1", True)]), (True, ["T-1"], []),
                                           (False, ["T-9"], [])):        # a task that ended keeps its window a while
            done = []
            h = helper(browser_waiting=None, browser_close=lambda: done.append("close"),
                       browser_start=lambda task, keep=False: done.append(("start", task, keep)))
            h.open_tasks = open_tasks
            self.waits(h, {}, active=active)
            self.assertEqual(done, wanted, (active, open_tasks))
            self.assertEqual(h.browser_waiting, set())

    def test_a_clear_that_came_during_systemds_own_restart_runs_at_a_round_with_chrome_active(self):
        applied = []
        h = helper(browser_clears=applied.append, browser_close=lambda: True, browser_start=lambda *a, **k: None)
        fleet.browser_clears_write(fleet.Helper.clears_file(h), {"7:a": {"origins": ["https://a.test"], "cookies": []}})
        self.addCleanup(os.remove, fleet.Helper.clears_file(h))
        with patch.object(fleet, "browser_port", lambda user=None: 9300):
            self.waits(h, {})
            self.assertEqual(applied, [])
            self.waits(h, {}, active=True)
        self.assertEqual(applied, [9300])

    def test_nothing_is_decided_on_what_is_not_known(self):
        # a poll that does not say, a tmux that does not answer, a Mac (whose browser is the owner's Chrome), and a
        # helper before the poll that names its open tasks
        for waits, kwargs, open_tasks in ((None, {}, ["T-1"]), ({"T-1": "secret"}, dict(windows=None), ["T-1"]),
                                          ({"T-1": "secret"}, dict(platform="darwin"), ["T-1"]),
                                          ({"T-1": "secret"}, {}, None)):
            done = []
            h = helper(browser_close=lambda: done.append("close"), browser_start=lambda *a, **k: done.append("start"))
            h.open_tasks = open_tasks
            self.waits(h, waits, **kwargs)
            self.assertEqual(done, [], (waits, kwargs))


class ScreenAndReady(unittest.TestCase):
    """The unit's own start (browser-run) and its check (browser-ready)."""

    def test_the_screen_s_number_goes_with_the_screen(self):
        """S7: browser-run starts the agent's screen with screen_arguments, and its display file is there while Chrome
        runs and goes when Chrome ends or the unit stops: a file left behind names a number that another user's X
        server can hold, and the take-over's x11vnc and the live view's capture read that file. The key stays: its
        mark says that no start came since the helper named the Chrome's pages, also after Chrome ended."""
        folder = tempfile.mkdtemp(prefix="fleet-run-")
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        shown, started, seen, handlers = os.path.join(folder, "display"), [], [], {}
        key = os.path.join(folder, "screen-key")

        class Process:
            def __init__(self, args, **kw):
                started.append(args)

            def poll(self):
                return 0

            def wait(self):
                seen.append((Path(shown).read_text(), os.path.exists(key)))
                return 0
            terminate = kill = lambda self: None
        with patch.object(fleet, "browser_folder", lambda: folder), patch.object(fleet, "browser_profile", lambda: folder), \
                patch.object(fleet, "browser_port", lambda user=None: 9301), \
                patch.object(fleet.subprocess, "run", lambda *a, **kw: Path(key).write_text("xauth wrote it")), \
                patch.object(fleet.subprocess, "Popen", Process), patch.object(fleet, "screen_display", lambda fd: "7"), \
                patch.object(fleet.signal, "signal", lambda sign, handler: handlers.update({sign: handler})), \
                self.assertRaises(SystemExit):
            fleet.cmd_browser_run(None)
        fd = started[0][started[0].index("-displayfd") + 1]
        self.assertEqual(started[0], fleet.screen_arguments(os.path.join(folder, "screen-key"), fd))
        self.assertEqual(started[0][-3:], ["-screen", "0", "1280x800x24"])
        self.assertIn("--window-size=1280,800", started[2])         # one size for the screen and Chrome's window
        self.assertIn("--remote-debugging-address=127.0.0.1", started[2])
        self.assertEqual((seen, os.path.exists(shown), os.path.exists(key)), ([("7", True)], False, True))
        Path(shown).write_text("7")                 # a stop of the unit (SIGTERM) while Chrome runs
        Path(key).write_text("xauth wrote it")
        with patch.object(fleet.signal, "signal", lambda *a: None), patch.object(fleet.os, "kill", lambda *a: None):
            handlers[fleet.signal.SIGTERM](fleet.signal.SIGTERM, None)
        self.assertEqual((os.path.exists(shown), os.path.exists(key)), (False, True))

    def test_the_screens_number_is_read_to_its_newline(self):
        """Xvfb writes the number and its newline in two writes; a pipe closed after the first ended it in half of all
        starts (live, 17 November 2026)."""
        read_end, write_end = os.pipe()
        failed = []

        def xvfb():
            try:
                os.write(write_end, b"3")
                time.sleep(0.3)
                os.write(write_end, b"\n")
            except OSError as e:
                failed.append(e)
            finally:
                os.close(write_end)
        writer = threading.Thread(target=xvfb)
        writer.start()
        self.assertEqual(fleet.screen_display(read_end, wait=5), "3")
        os.close(read_end)
        writer.join()
        self.assertEqual(failed, [])
        read_end, write_end = os.pipe()
        os.write(write_end, b"4")                                       # and never its newline
        self.assertIsNone(fleet.screen_display(read_end, wait=0.3))
        os.close(read_end)
        os.close(write_end)

    def test_a_start_deletes_both_copies_of_the_session_unless_a_waits_end_left_its_flag_for_it(self):
        """D5: Chrome 157 and later keep an encrypted copy beside the plain one (probe 2); a flag serves one start."""
        profile = tempfile.mkdtemp(prefix="fleet-profile-")
        self.addCleanup(lambda: __import__("shutil").rmtree(profile, True))
        flag = os.path.join(profile, "keep-session")
        for keep in (True, False):
            for name in ("Sessions", "Sessions_Encrypted"):
                os.makedirs(os.path.join(profile, "Default", name, "x"), exist_ok=True)
            if keep:
                open(flag, "w").close()
            self.assertIs(fleet.drop_session_files(profile, flag), not keep)
            self.assertEqual([os.path.isdir(os.path.join(profile, "Default", n)) for n in ("Sessions", "Sessions_Encrypted")],
                             [keep, keep])
            self.assertFalse(os.path.exists(flag))

    def test_only_a_listener_of_the_units_own_processes_makes_it_ready(self):
        """D11: with the port taken by another process of the agent, Chrome listens on [::1] and that process answers
        on 127.0.0.1, so only a listening socket that a process of this unit's own cgroup holds counts."""
        root = tempfile.mkdtemp(prefix="fleet-ready-")
        self.addCleanup(lambda: __import__("shutil").rmtree(root, True))
        proc, cgroups = os.path.join(root, "proc"), os.path.join(root, "cgroup")
        unit = "/user.slice/user-1002.slice/user@1002.service/app.slice/fleet_browser.service"
        os.makedirs(os.path.join(proc, "self"))
        Path(proc, "self", "cgroup").write_text(f"0::{unit}\n")
        os.makedirs(cgroups + unit)
        Path(cgroups + unit, "cgroup.procs").write_text("100\n101\n")
        for pid, target in (("100", "socket:[555]"), ("101", "/dev/null")):
            os.makedirs(os.path.join(proc, pid, "fd"))
            os.symlink(target, os.path.join(proc, pid, "fd", "7"))
        with patch.object(fleet, "browser_port", return_value=9300), patch.object(fleet.lifecycle, "screen_port", return_value=5910):
            for screen, port in ((False, 9300), (True, 5910)):
                args = types.SimpleNamespace(screen=screen)
                with patch.object(fleet, "listening_inodes", return_value={"555"}) as listeners:
                    self.assertIsNone(fleet.cmd_browser_ready(args, wait=2, proc=proc, cgroups=cgroups))
                    listeners.assert_called_once_with(port, os.getuid())
                with patch.object(fleet, "listening_inodes", return_value={"999"}):
                    with self.assertRaises(SystemExit):
                        fleet.cmd_browser_ready(args, wait=0.3, proc=proc, cgroups=cgroups)

    def test_the_kernels_whole_list_of_sockets_is_read(self):
        """An agent with many sockets pushed another agent's listener past the first 4 MiB of /proc/net/tcp, which
        was all that was read (a review of 17 November 2026)."""
        head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        row = "{:4d}: {} 00000000:0000 {} 00000000:00000000 00:00000000 00000000  {}  0 {}\n"
        many = "".join(row.format(n, "0100007F:C000", "01", 1003, 1000 + n) for n in range(50000))  # over 4 MiB
        tcp = head + many + row.format(1, "0100007F:2454", "0A", 1002, 81) + row.format(2, "00000000:2454", "0A", 1003, 82) \
            + row.format(3, "0100007F:2455", "0A", 1002, 83)
        self.assertGreater(len(tcp), 1 << 22)
        opener = lambda *_a, **_k: io.StringIO(tcp)
        self.assertEqual(fleet.listening_inodes(9300, 1002, opener=opener), {"81"})
        self.assertEqual(fleet.listening_inodes(9300, opener=opener), {"81", "82"})


class DevTools(unittest.TestCase):
    """fleet.Cdp, the helper's own DevTools client (S2), against a stand-in Chrome on a port of this machine."""

    def setUp(self):
        connect = patch.object(fleet, "cdp_connection", lambda port, timeout: socket.create_connection(("127.0.0.1", port), timeout))
        connect.start()
        self.addCleanup(connect.stop)

    def chrome(self, frames, path="/devtools/browser/abc", hold=None):
        """A one-connection stand-in: /json/version, then the WebSocket upgrade, then `frames` (bytes) after the
        first message it reads; `hold` seconds before each byte, for a peer that drips. Returns its port and what it
        read."""
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        port, got = server.getsockname()[1], []

        def serve():
            for _ in range(2):
                with contextlib.suppress(OSError):
                    conn, _ = server.accept()
                    with conn:
                        request = conn.recv(65536).decode("latin-1")
                        if "/json/version" in request.split("\r\n", 1)[0]:
                            body = json.dumps({"webSocketDebuggerUrl": f"ws://127.0.0.1:{port}{path}"}).encode()
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
                            continue
                        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                     b"Connection: Upgrade\r\n\r\n")
                        got.append(conn.recv(65536))
                        for byte in (frames if hold else [frames]):
                            if hold:
                                time.sleep(hold)
                            conn.sendall(byte if isinstance(byte, bytes) else bytes([byte]))
                        with contextlib.suppress(OSError):
                            got.append(conn.recv(65536))
        threading.Thread(target=serve, daemon=True).start()
        return port, got

    @staticmethod
    def frame(data, opcode=0x1, fin=True):
        data = data if isinstance(data, bytes) else json.dumps(data).encode()
        size = len(data)
        head = bytes([(0x80 if fin else 0) | opcode])
        head += bytes([size]) if size < 126 else bytes([126]) + size.to_bytes(2, "big") if size < 65536 else \
            bytes([127]) + size.to_bytes(8, "big")
        return head + data

    def test_a_call_reads_its_answer_past_events_pings_and_frames_of_each_length(self):
        big = {"id": 1, "result": {"cookies": [{"name": "c", "value": "v" * 70000}]}}       # a length of 8 bytes
        whole = self.frame(big)
        frames = self.frame({"method": "Target.targetCreated", "params": {}}) + self.frame(b"", 0x9) + \
            self.frame({"method": "Network.x", "params": {"y": "z" * 300}}) + \
            self.frame(whole[10:40000], 0x1, fin=False) + self.frame(whole[40000:], 0x0)    # in two parts
        port, got = self.chrome(frames)
        with patch.object(fleet, "listening_inodes", lambda port, uid=None: {"1"}):
            with fleet.Cdp(port, 5) as cdp:
                self.assertEqual(cdp.call("Storage.getCookies"), big["result"])
        sent = got[0]                                       # one text frame, masked, as a client's must be
        self.assertEqual((sent[0], bool(sent[1] & 0x80)), (0x81, True))
        mask, data = sent[2:6], sent[6:6 + (sent[1] & 0x7F)]
        self.assertEqual(json.loads(bytes(b ^ mask[i % 4] for i, b in enumerate(data)))["method"], "Storage.getCookies")

    def test_an_error_a_drip_another_users_port_or_a_strange_address_ends_in_cdp_error(self):
        port, _ = self.chrome(self.frame({"id": 1, "error": {"message": "Internal error"}}))
        with patch.object(fleet, "listening_inodes", lambda port, uid=None: {"1"}):
            with fleet.Cdp(port, 5) as cdp:
                with self.assertRaisesRegex(fleet.CdpError, "Internal error"):
                    cdp.call("Storage.clearDataForOrigin")
                cdp.limit = time.monotonic() - 1           # a run of calls that ran out of its time sends nothing
                with self.assertRaisesRegex(fleet.CdpLost, "ran out of its time"):
                    cdp.call("Browser.getVersion")
            port, _ = self.chrome(b"")                          # a call that gets no answer ends at the run's limit
            with fleet.Cdp(port, 5) as cdp:
                cdp.limit, started = time.monotonic() + 0.3, time.monotonic()
                with self.assertRaises(fleet.CdpLost):
                    cdp.call("Browser.getVersion")
                self.assertLess(time.monotonic() - started, 2)
            port, _ = self.chrome(self.frame({"id": 1, "result": {}}), hold=0.2)    # a byte now and then
            started = time.monotonic()
            with fleet.Cdp(port, 1) as cdp, self.assertRaises(fleet.CdpError):
                cdp.call("Browser.getVersion")
            self.assertLess(time.monotonic() - started, 3)
            server = socket.create_server(("127.0.0.1", 0))      # an address answer that comes a byte at a time
            self.addCleanup(server.close)

            def drip():
                with contextlib.suppress(OSError):
                    conn, _ = server.accept()
                    with conn:
                        conn.recv(65536)
                        for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + b" " * 100:
                            time.sleep(0.2)
                            conn.sendall(bytes([byte]))
            threading.Thread(target=drip, daemon=True).start()
            started = time.monotonic()
            with self.assertRaises(fleet.CdpError):
                fleet.Cdp(server.getsockname()[1], 1)
            self.assertLess(time.monotonic() - started, 3)
            port, _ = self.chrome(b"", path="/devtools/browser/abc HTTP/1.1\r\nX-Header: 1")
            with self.assertRaises(fleet.CdpError):
                fleet.Cdp(port, 2)


class ProofGate(unittest.TestCase):
    """fleet.browser_proof_holds, D11: a helper starts no Chrome without a current verdict `holds` of its own."""

    def test_only_a_fresh_verdict_of_this_user_for_the_ports_as_they_are_now(self):
        folder = tempfile.mkdtemp(prefix="fleet-proof-")
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        ports, proof = os.path.join(folder, "ports"), os.path.join(folder, "state")
        Path(ports).write_text("fleet-ivy 9300 5910\n")
        version = __import__("hashlib").sha256(b"fleet-ivy 9300 5910\n").hexdigest()
        for text, age, user, holds in ((f"{version}\nfleet-ivy holds\n", 10, "fleet-ivy", True),
                                       (f"{version}\nfleet-ivy holds\n", 10, "fleet-kai", False),   # another's
                                       (f"{version}\nfleet-ivy open\n", 10, "fleet-ivy", False),
                                       (f"{'0' * 64}\nfleet-ivy holds\n", 10, "fleet-ivy", False),  # another table
                                       (f"{version}\nfleet-ivy holds\n", 901, "fleet-ivy", False),  # too old
                                       (f"{version}\nfleet-ivy holds\n", -61, "fleet-ivy", False),  # from the future
                                       (f"fleet-ivy holds\n{version}\n", 10, "fleet-ivy", False)):
            Path(proof).write_text(text)
            now = os.path.getmtime(proof) + age
            self.assertIs(fleet.browser_proof_holds(user, ports=ports, proof=proof, now=now), holds, (text, age, user))
        os.remove(proof)
        self.assertFalse(fleet.browser_proof_holds("fleet-ivy", ports=ports, proof=proof))

    def test_a_step_starts_only_on_a_verdict_of_its_own_port(self):
        """B5 piece 4: a step needs the line `<user> step holds <port>` of the proof as it is now, for its own port; the
        verdict of the agent's DevTools port, a verdict of another port (the helper and the service read different
        step lines), and a proof of a service from before step ports (no step line) start no step, and a step port
        that does not hold keeps the agent's own browser from nothing."""
        folder = tempfile.mkdtemp(prefix="fleet-proof-")
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        ports, proof = os.path.join(folder, "ports"), os.path.join(folder, "state")
        Path(ports).write_text("fleet-ivy 9300 5910\nfleet-ivy step 9512\n")
        version = __import__("hashlib").sha256(Path(ports).read_bytes()).hexdigest()
        for text, port, step, own in ((f"{version}\nfleet-ivy holds\nfleet-ivy step holds 9512\n", 9512, True, True),
                                      (f"{version}\nfleet-ivy holds\nfleet-ivy step holds 9512\n", 9513, False, True),
                                      (f"{version}\nfleet-ivy holds\n", 9512, False, True),
                                      (f"{version}\nfleet-ivy holds\nfleet-ivy step unread 9512\n", 9512, False, True),
                                      (f"{version}\nfleet-ivy open\nfleet-ivy step holds 9512\n", 9512, True, False)):
            Path(proof).write_text(text)
            self.assertIs(fleet.browser_step_proof_holds("fleet-ivy", port, ports=ports, proof=proof), step, text)
            self.assertIs(fleet.browser_proof_holds("fleet-ivy", ports=ports, proof=proof), own, text)


class TakeOver(unittest.TestCase):
    """Build plan 04, S6 (D7): the sharing of the agent's screen for the owner's take-over. One viewer on loopback with no
    clipboard and a one-time password that x11vnc reads from a file and deletes; never on an AI provider's page; and
    the stop at his answer, acknowledged only once systemd says that the unit ended."""

    PAGES = [{"type": "page", "url": "https://shop.example/check"}, {"type": "service_worker", "url": "https://x/"}]

    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="fleet-takeover-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.folder, True))

    def test_the_screen_keeps_its_picture_from_other_users(self):
        """Measured 21 November 2026 (x86 Ubuntu 24.04, Chrome 158): with MIT-SHM on the agent's Xvfb, Chrome kept its
        window's picture in a memory segment of mode 606 that another agent's OS user read and could write. The screen
        starts with no MIT-SHM and no TCP. It keeps its abstract socket: a name that Xvfb does not hold, another user
        can bind, and X clients try it first (a review of 21 November 2026)."""
        args = fleet.screen_arguments("/run/key", 7)
        self.assertEqual(args[:3], ["Xvfb", "-auth", "/run/key"])
        joined = " ".join(args)
        for pair in ("-extension MIT-SHM", "-nolisten tcp", "-displayfd 7"):
            self.assertIn(pair, joined)
        self.assertNotIn("-nolisten local", joined)

    def test_the_sharing_is_one_viewer_on_loopback_with_no_clipboard_and_its_password_from_a_file(self):
        args = fleet.vnc_arguments("7", "/run/key", 5911, "/run/vnc-password")
        for flag in ("-norc", "-nocmds", "-localhost", "-noipv6", "-nosel", "-noremote", "-novncconnect", "-once",
                     "-noshm"):         # -noshm: no picture of the screen in a memory segment that others read
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("-passwdfile") + 1], "rm:/run/vnc-password")
        self.assertEqual(args[args.index("-rfbport") + 1], "5911")
        self.assertFalse({"-forever", "-shared", "-passwd", "-nopw"} & set(args))
        unit = ports.browser_unit_files("fleet-ivy")[ports.UNITS + "/fleet-vnc@ivy.service"][0]
        self.assertIn("ExecStart=/usr/bin/python3 -Es /usr/local/lib/fleet-browser/fleet.py vnc-run\n", unit)
        self.assertIn("ExecStartPost=/usr/bin/python3 -Es /usr/local/lib/fleet-browser/fleet.py browser-ready --screen\n", unit)
        self.assertIn("User=fleet-browser-ivy\n", unit)
        self.assertNotIn("[Install]", unit)

    def test_vnc_run_starts_x11vnc_only_on_a_running_screen_with_a_new_password(self):
        ran = []
        from unittest.mock import MagicMock
        broker = MagicMock()
        broker.makefile.return_value.__enter__.return_value = io.BytesIO(b'{"ok":true}\n')
        def control(path, timeout, end):
            self.assertEqual(path, "/run/fleet-browser/ivy/vnc.sock")
            return contextlib.nullcontext(broker)
        with patch.object(fleet, "broker_socket", control), patch.object(fleet, "peer_uid", return_value=99), \
                patch.object(fleet.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=99)), \
                patch.object(fleet, "browser_folder", lambda: self.folder), \
                patch.object(fleet.lifecycle, "screen_port", lambda user=None: 5911), \
                patch.object(fleet.os, "execv", lambda program, args: ran.append((program, args))):
            # only the display file names a screen: a key that a dead screen left names a number that another OS
            # user's X server can hold, and x11vnc would connect to it
            Path(self.folder, "screen-key").write_bytes(b"\x01\x00\x00\x03box\x00\x017\x00\x12MIT-MAGIC-COOKIE-1")
            with patch.object(fleet.subprocess, "run", side_effect=AssertionError("no program lists the key")), \
                    self.assertRaisesRegex(SystemExit, "screen does not run"):
                fleet.cmd_vnc_run(None)
            Path(self.folder, "display").write_text("7")
            with self.assertRaisesRegex(SystemExit, "no new one-time password"):
                fleet.cmd_vnc_run(None)
            Path(self.folder, fleet.VNC_PASSWORD).write_text("Ab3dEf7h\n")
            fleet.cmd_vnc_run(None)
            with patch.object(fleet.lifecycle, "screen_port", lambda user=None: None), \
                    self.assertRaisesRegex(SystemExit, "no screen-sharing port"):
                fleet.cmd_vnc_run(None)
        broker.sendall.assert_called_once_with(b'{"op":"browser_takeover"}\n')
        self.assertEqual(ran, [("/usr/bin/x11vnc", fleet.vnc_arguments(
            "7", os.path.join(self.folder, "screen-key"), 5911, os.path.join(self.folder, fleet.VNC_PASSWORD)))])

    def test_preview_reads_only_a_visible_page_through_the_broker(self):
        calls = []
        def call(method, params=None, session=None):
            calls.append(method)
            return {"Target.getTargets": {"targetInfos": [{"type": "page", "targetId": "p"}]},
                    "Target.attachToTarget": {"sessionId": "s"},
                    "Fleet.visibility": {"visible": True},
                    "Page.captureScreenshot": {"data": "/9j/AP/Z"}}.get(method, {})
        with patch.object(fleet, "Cdp") as cdp, patch.object(fleet, "screen_key_mark", return_value="1:2"), \
                patch.object(fleet, "browser_pages_read", return_value=("db", "T-1", "c", "1:2")):
            connection = cdp.return_value.__enter__.return_value
            connection.browser, connection.call = "c", call
            self.assertIsNone(fleet.screen_frame(self.folder, "db", "T-2"))
            self.assertEqual(calls, [])
            self.assertEqual(fleet.screen_frame(self.folder, "db", "T-1")["image"], "/9j/AP/Z")
            self.assertEqual(calls[-2:], ["Page.captureScreenshot", "Target.detachFromTarget"])

    def press(self, pages=None, browser="active", listens=True, taken=True, cdp_fault=None, fault=None, keep=False,
              helper_h=None):
        """One takeover_open on a stand-in helper. Returns (what it posted, systemctl's calls, its lines, the mode of the
        password's file at the start)."""
        posted, modes, secret = [], [], os.path.join(self.folder, fleet.VNC_PASSWORD)

        def start(args):            # x11vnc reads the file at its start and deletes it
            modes.append(oct(os.stat(secret).st_mode & 0o777))
            if listens:
                os.remove(secret)
            return 0, ""
        calls, call = systemd({"is-active": (0, browser + "\n"), "start": start})

        class FakeCdp:
            def __init__(self, port, timeout):
                if cdp_fault:
                    raise cdp_fault

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def call(self, method, params=None):
                return {"targetInfos": pages if pages is not None else TakeOver.PAGES}

        def http(method, path, body=None, timeout=10):
            posted.append((path, dict(body)))
            if fault:
                raise fault
            return 200, {"taken": taken}
        def control(action, data=None):
            if action == "vnc-cancel":
                Path(secret).unlink(missing_ok=True)
                return ""
            self.assertEqual(action, "vnc-password")
            password = fleet.secrets.token_hex(4)
            fleet.write_private(secret, password + "\n")
            return password
        h = helper_h or helper()
        with patch.object(fleet, "browser_control", control), patch.object(fleet.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=800)), \
                patch.object(fleet, "systemctl_user", call), patch.object(fleet, "Cdp", FakeCdp), \
                patch.object(fleet, "http", http), patch.object(fleet, "browser_folder", lambda: self.folder), \
                patch.object(fleet.lifecycle, "browser_port", lambda user=None: 9301), \
                patch.object(fleet.lifecycle, "screen_port", lambda user=None: 5911), \
                patch.object(fleet, "listening_inodes", lambda port, uid=None: {7} if listens and port == 5911 else set()), \
                patch.object(fleet, "VNC_LISTEN_WAIT", 0.5), patch.object(fleet.sys, "platform", "linux"), \
                patch.object(fleet.os.path, "expanduser", lambda p: p.replace("~", self.folder)):
            fleet.Helper.takeover_open(h, {"nonce": "n" * 24, "need": 5})
        return (posted, calls, h) if keep else (posted, calls, h.said, modes)

    def test_a_press_starts_the_sharing_with_a_new_password_and_answers_once(self):
        posted, calls, said, modes = self.press()
        self.assertEqual(len(posted), 1)
        path, body = posted[0]
        self.assertEqual((path, body["nonce"], body["port"]), ("/helper/takeover/ivy", "n" * 24, 5911))
        self.assertRegex(body["password"], r"\A[A-Za-z0-9]{8}\Z")
        self.assertEqual(modes, ["0o600"])
        self.assertLess(calls.index(("stop", "fleet_vnc.service")), calls.index(("start", "fleet_vnc.service")))
        self.assertFalse(any(body["password"] in line for line in said), said)
        self.assertFalse(os.path.exists(os.path.join(self.folder, fleet.VNC_PASSWORD)))
        self.assertNotEqual(self.press()[0][0][1]["password"], body["password"])      # each press a new one

    def test_a_providers_page_or_no_browser_opens_nothing(self):
        for kind, fault, browser, reason in (
                ([{"type": "page", "url": "https://claude.ai/login"}], None, "active", "provider"),
                ([{"type": "iframe", "url": "https://auth.openai.com/authorize"}], None, "active", "provider"),
                (None, None, "inactive", "no_browser"),
                (None, fleet.CdpError("no process of this agent listens"), "active", "no_browser"),
                ([{"type": "page", "url": "http://[::1"}], None, "active", "provider")):   # fails closed
            posted, calls, _, _ = self.press(pages=kind, browser=browser, cdp_fault=fault)
            self.assertEqual(posted[0][1], {"nonce": "n" * 24, "refused": reason}, reason)
            self.assertNotIn(("start", "fleet_vnc.service"), calls, reason)
        posted, calls, _, _ = self.press(pages=[{"type": "page", "url": "https://platform.claude.com/keys"}])
        self.assertIn("password", posted[0][1])         # a provider's API console is no sign-in (provider_site)

    def test_a_start_that_fails_stops_and_answers_screen_at_once(self):
        """A sharing that does not listen in time, and a start whose file step fails (the unit's file or the password's,
        a full disk), answer `screen` to the press at once, with no sharing (an earlier press's sharing ends too) and no
        password file left: else the owner waits out the press's whole time and reads that the screen did not open in
        time."""
        posted, calls, _, _ = self.press(listens=False)
        self.assertEqual(posted[0][1], {"nonce": "n" * 24, "refused": "screen"})
        self.assertEqual(calls[-1], ("stop", "fleet_vnc.service"))
        self.assertFalse(os.path.exists(os.path.join(self.folder, fleet.VNC_PASSWORD)))

        def full(path, text):
            with open(path, "w", encoding="utf-8") as f:
                f.write(text[:3])
            raise OSError(28, "No space left on device")
        with patch.object(fleet, "write_private", full):
            posted, calls, said, _ = self.press()
        self.assertEqual(posted, [("/helper/takeover/ivy", {"nonce": "n" * 24, "refused": "screen"})])
        self.assertNotIn(("start", "fleet_vnc.service"), calls)
        self.assertFalse(os.path.exists(os.path.join(self.folder, fleet.VNC_PASSWORD)))
        self.assertTrue(any("could not start (OSError)" in line for line in said), said)

    def test_a_press_is_answered_once_also_when_its_ack_failed(self):
        """A pending takeover_open that a later poll hands out again (its ack failed) starts nothing: a second start
        would end the viewer that the owner types into."""
        posted, calls, h = self.press(keep=True)
        self.assertEqual(calls.count(("start", "fleet_vnc.service")), 1)
        posted2, calls2, _ = self.press(helper_h=h, keep=True)
        self.assertEqual((posted2, calls2), ([], []))

    def test_a_press_that_nobody_waits_for_any_more_stops_the_sharing(self):
        posted, calls, said, _ = self.press(taken=False)
        self.assertIn("password", posted[0][1])
        self.assertEqual(calls[-1], ("stop", "fleet_vnc.service"))
        import http.client
        posted, calls, said, _ = self.press(fault=http.client.IncompleteRead(b""))   # a fault that it did not name
        self.assertEqual(calls[-1], ("stop", "fleet_vnc.service"))                  # answered once: no second start

    def test_the_close_returns_only_once_systemd_says_that_the_unit_ended(self):
        Path(self.folder, fleet.VNC_PASSWORD).write_text("left\n")
        for state, ends in (("active", False), ("deactivating", False), ("", False), ("inactive", True),
                            ("failed", True)):
            calls, call = systemd({"is-active": (0 if state == "active" else 3, state + "\n")})
            h = helper()
            def cancel(action):
                self.assertEqual(action, "vnc-cancel")
                Path(self.folder, fleet.VNC_PASSWORD).unlink(missing_ok=True)
            with patch.object(fleet, "browser_control", cancel), patch.object(fleet, "systemctl_user", call), \
                    patch.object(fleet, "browser_folder", lambda: self.folder), \
                    patch.object(fleet.sys, "platform", "linux"):
                if ends:
                    fleet.Helper.takeover_close(h, {"need": 5})
                else:
                    with self.assertRaises(fleet.Refused):
                        fleet.Helper.takeover_close(h, {"need": 5})
            self.assertEqual(calls[0], ("stop", "fleet_vnc.service"), state)
        self.assertFalse(os.path.exists(os.path.join(self.folder, fleet.VNC_PASSWORD)))


class HubWaits(unittest.TestCase):
    """hub.browser_waits, the poll's `waits` (D10): the open tasks of an agent that wait long with nothing to do."""

    def test_a_wait_for_the_owner_or_a_usage_limit_and_no_other(self):
        from test_ui_api import quick
        folder = tempfile.mkdtemp(prefix="fleet-hub-waits-")
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        db = quick(sqlite3.connect(os.path.join(folder, "hub.db"), check_same_thread=False))
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        team = {"addresses": {"owner": "127.0.0.1", "hub": "127.0.0.2"},
                "agents": {"manager": {"role": "manager", "runtime": "claude", "machine": "hub", "can": []},
                           "ivy": {"role": "worker", "runtime": "claude", "machine": "hub", "can": ["browser"]},
                           "kai": {"role": "worker", "runtime": "claude", "machine": "hub", "can": ["shell"]}}}
        with patch.object(hub, "DB", db), patch.object(hub, "TEAM", team), patch.object(hub, "team_read", lambda: team):
            hub.DB.executescript(hub.SCHEMA)
            hub.migrate()
            made = []
            for owner, state, waiting_on in (("ivy", "input-required", "N-5"), ("ivy", "input-required", "M-9"),
                                             ("ivy", "working", None), ("ivy", "completed", None),
                                             ("kai", "input-required", "N-6")):
                needs = "browser" if owner == "ivy" else "none"
                text = hub.t_create_task("manager", {"owner": owner, "title": "Read the page",
                                                     "done_when": "the answer is delivered", "needs": needs})
                made.append(int(text.split()[1][2:].rstrip(".")))
                hub.q("UPDATE tasks SET state=?, waiting_on=? WHERE id=?", (state, waiting_on, made[-1]))
            secret, colleague, working = (f"T-{n}" for n in made[:3])
            self.assertEqual(hub.browser_waits("ivy"), {secret: "secret"})      # a colleague's answer comes soon
            # S6 (D10): a take-over's wait keeps its Chrome and its place, also under a usage limit: he needs that screen
            text = hub.t_create_task("manager", {"owner": "ivy", "title": "Solve the page", "done_when": "solved",
                                                 "needs": "browser"})
            taking = int(text.split()[1][2:].rstrip("."))
            nid = hub.ins("INSERT INTO needs(id,title,why,todo,raised,by,kind,takeover_task) VALUES(7,'t','','',?,"
                          "'ivy','takeover',?)", (hub.now(), taking))
            hub.q("UPDATE tasks SET state='input-required', waiting_on=? WHERE id=?", (f"N-{nid}", taking))
            self.assertEqual(hub.browser_waits("ivy"), {secret: "secret"})
            self.assertEqual(hub.browser_waits("kai"), {})                      # no Browser box: nothing to close
            hub.q("INSERT INTO agent_limits(agent,since,until,reset_known) VALUES('ivy',?,?,1)",
                  (hub.now(), hub.now() + 3600))
            self.assertEqual(hub.browser_waits("ivy"), {secret: "limit", colleague: "limit", working: "limit"})


# ---- a colleague's browser step: a Chrome of its own (B5 piece 4, R7b; the five conditions of the area "Door and
# security", 28 November 2026). The live part (a real Chrome against P19's cases) is part 2, on a throwaway server.

STEP_NAMES = ["click", "close_page", "drag", "emulate", "fill", "fill_form", "get_console_message", "get_css_styles",
              "handle_dialog", "hover", "list_console_messages", "list_pages", "navigate_page", "new_page", "press_key",
              "resize_page", "select_page", "take_snapshot", "type_text", "wait_for"]
CLOSED = {"role": "worker", "runtime": "claude", "can": [], "vault": "none",
          "start": "claude --permission-mode dontAsk {chrome} {settings} {prompt}"}


def step_systemd(units="", active="inactive"):
    """A stand-in for systemctl_user for the step units: (its calls, the function). is-active says `active` for each
    unit that it names; list-units lists `units`."""
    calls = []

    def call(*args, timeout=30):
        calls.append(args)
        if args[0] == "list-units":
            return 0, units, ""
        if args[0] == "is-active":
            return (0 if active == "active" else 3), f"{active}\n" * (len(args) - 1), ""
        return 0, "", ""
    return calls, call


class BrowserStep(unittest.TestCase):
    """Helper.step_browser_start, step_browser_end and sweep_steps, and what each runtime offers a step's session."""

    def setUp(self):
        self.run_dir = tempfile.mkdtemp(prefix="fleet-step-run-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.run_dir, True))
        self.root = Path(self.run_dir, lifecycle.STEP_FOLDER)
        for p in (patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.run_dir}),
                  patch.object(fleet.sys, "platform", "linux")):
            p.start()
            self.addCleanup(p.stop)

    def start(self, h=None, reading="ready", fault=None, platform="linux", port=9512, proof=True):
        """One step_browser_start of T-1's attempt 2: (systemd's calls, what the tool check ran, each path that the
        start wrote, the result or the refusal)."""
        calls, call = step_systemd()
        checked, wrote = {}, []

        def tool_list(command, args, env=None, **_):
            checked.update(command=command, args=list(args))
            calls.append(("tool list",))
            return [{"name": "list_pages", "inputSchema": {}}]

        def tools_fault(tools):
            checked["tools"] = tools
            return fault

        def mark(real, writes=lambda args: True):
            def wrapped(path, *args, **kwargs):
                if writes(args):
                    wrote.append(os.path.abspath(path))
                return real(path, *args, **kwargs)
            return wrapped
        writing = lambda args: bool(args and args[0] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
        real_open = open

        def opened(path, mode="r", *args, **kwargs):
            if any(m in mode for m in "wax+"):
                wrote.append(os.path.abspath(path))
            return real_open(path, mode, *args, **kwargs)
        h = h or helper(CLOSED)
        with patch.object(fleet.lifecycle, "browser_reading", lambda: {"state": reading}), \
                patch.object(fleet, "package_ready", lambda package: {"program": ["/opt/node", "/opt/mcp.js"],
                                                                      "path": "/bin"}), \
                patch.object(fleet, "mcp_tool_list", tool_list), \
                patch.object(fleet, "step_tools_fault", tools_fault), patch.object(fleet, "systemctl_user", call), \
                patch.object(fleet, "step_port", lambda: port), \
                patch.object(fleet, "browser_step_proof_holds",
                             lambda user, at: proof and user == pwd.getpwuid(os.getuid()).pw_name and at == port), \
                patch.object(fleet.sys, "platform", platform), \
                patch.object(os, "mkdir", mark(os.mkdir)), patch.object(os, "open", mark(os.open, writing)), \
                patch.object(os, "chmod", mark(os.chmod)), patch.object(os, "replace", mark(os.replace)), \
                patch("builtins.open", opened):
            try:
                result = fleet.Helper.step_browser_start(h, "T-1", 2)
            except fleet.Refused as e:
                result = e
        return calls, checked, wrote, result

    def test_the_step_s_tools_are_an_exact_allow_list_with_no_tool_that_reads_or_writes_a_file(self):
        """Door's condition 3: the list names its tools one by one, each with the pin's input, and none of the tools
        that take a file path; the step's server may give those five besides (the three trace tools its flag drops),
        and a server that gives any other tool, or another input for one, gives no step."""
        self.assertEqual(sorted(fleet.STEP_BROWSER_TOOLS), STEP_NAMES)
        self.assertEqual({n: fleet.BROWSER_MCP_TOOLS[n] for n in STEP_NAMES}, fleet.STEP_BROWSER_TOOLS)
        self.assertEqual(set(fleet.STEP_BROWSER_TOOLS) | set(fleet.STEP_BROWSER_CUT), set(fleet.BROWSER_MCP_TOOLS))
        self.assertFalse(set(fleet.STEP_BROWSER_CUT) & set(fleet.STEP_BROWSER_TOOLS))
        self.assertEqual(set(fleet.STEP_SERVER_TOOLS) - set(STEP_NAMES),
                         {"lighthouse_audit", "screencast_start", "screencast_stop", "take_screenshot", "upload_file"})
        schema = {"type": "object", "properties": {"url": {"type": "string"}}}
        tools = [{"name": "new_page", "inputSchema": schema}, {"name": "upload_file", "inputSchema": {}}]
        pinned = {t["name"]: fleet.tool_schema_hash(t["inputSchema"]) for t in tools}
        self.assertIsNone(fleet.browser_tools_fault(tools, pinned))
        self.assertIn("more ['evaluate_script']",
                      fleet.browser_tools_fault(tools + [{"name": "evaluate_script", "inputSchema": {}}], pinned))
        wider = dict(schema, properties=dict(schema["properties"], filePath={"type": "string"}))
        self.assertIn("new_page", fleet.browser_tools_fault([dict(tools[0], inputSchema=wider), tools[1]], pinned))

    def test_a_start_gives_a_chrome_of_the_step_s_own_with_no_devtools_port_and_writes_only_its_own_folder(self):
        """Interface item 1 and 2: the tool in browser_tool's shape, with the step's tools; the server starts the
        step's Chrome itself (no --browserUrl, no DevTools port) on a fresh profile in the step's own folder of mode
        700, each folder in it 700 too, also under a umask that gives a group its writes (the live proof's 775), each
        request through a proxy, also for loopback, WebRTC only through it and with no mDNS responder, no window, no
        file: address, only http, https, ws and wss addresses (that a WebSocket to a public site then goes to the
        proxy is the live re-check's claim; this test checks the flags), no name that Chrome's own resolver finds
        (each one goes to the proxy), no download of Chrome's own components into the folder in memory; downloads
        denied in that profile. The session's server is the step's filter, whose proxy takes the agent's step port,
        with the server as its child, in the step's scope; the check ran it so and read what the session sees
        (step_tools_fault), and the check's own scope ended right after it, so that the session's start finds the
        scope's name free. Its server fetches no source map of its own, and Chrome's disk cache is capped: the step's
        folder is in memory. Each path that the start wrote is in the step's folder: none in Chrome's managed policy
        folder, which every Chrome of the server reads (Door's condition 1)."""
        umask = os.umask(0o002)                # the user manager's own umask, under which the proof made 775
        try:
            calls, checked, wrote, tool = self.start()
        finally:
            os.umask(umask)
        folder = str(self.root / "T-1-2")
        self.assertEqual(set(tool), {"custom", "package", "args", "settings", "tools", "step"})
        self.assertEqual((tool["package"], tool["settings"], tool["tools"]),
                         (fleet.BROWSER_MCP_PACKAGE, fleet.BROWSER_MCP_SETTINGS, STEP_NAMES))
        args = tool["args"]
        self.assertFalse([a for a in args if a.split("=")[0] in ("--browserUrl", "--wsEndpoint", "--autoConnect",
                                                                 "--isolated") or "remote-debugging" in a])
        self.assertFalse([a for a in args if a.startswith("--proxyServer")])     # the filter's own proxy gives it
        for arg in (f"--executablePath={fleet.BROWSER_CHROME}", f"--userDataDir={folder}/profile",
                    "--chromeArg=--proxy-bypass-list=<-loopback>",
                    "--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--headless",
                    "--fileNavigations=false", "--categoryPerformance=false", "--allowedUrlPattern=http://*:*/*",
                    "--allowedUrlPattern=https://*:*/*", "--allowedUrlPattern=ws://*:*/*",
                    "--allowedUrlPattern=wss://*:*/*", "--no-source-maps", "--chromeArg=--disable-component-update",
                    "--chromeArg=--disable-features=WebRtcHideLocalIpsWithMdns,PersistentHistograms,MediaRouter",
                    "--chromeArg=--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                    f"--chromeArg=--disk-cache-size={fleet.STEP_CACHE}", *fleet.BROWSER_MCP_ARGS):
            self.assertIn(arg, args)
        for part in ("", "home", "tmp", "run", "profile", "profile/Default"):
            self.assertEqual(os.stat(os.path.join(folder, part)).st_mode & 0o777, 0o700, part)
        prefs = json.loads(Path(folder, "profile", "Default", "Preferences").read_text())
        self.assertEqual(prefs["download_restrictions"], 3)
        self.assertEqual(prefs["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp")
        self.assertEqual(checked["args"][checked["args"].index("--") + 1:],
                         [sys.executable, *fleet.isolated_python(), os.path.join(fleet.KIT, "fleet.py"), "step-browser",
                          folder,
                          fleet.urllib.parse.urlsplit(fleet.HUB).hostname or "", "9512", "/opt/node", "/opt/mcp.js"] +
                         args)
        self.assertIn(f"--step={folder}", checked["args"])
        self.assertEqual(checked["tools"], [{"name": "list_pages", "inputSchema": {}}])
        self.assertEqual(calls[calls.index(("tool list",)) + 1], ("stop", "fleet-step-T-1-2.scope"))
        self.assertTrue(wrote)
        self.assertEqual([p for p in wrote if not p.startswith(str(self.root))], [])

    def test_no_step_on_a_mac_without_its_own_user_its_parts_or_the_pinned_tools_and_a_failed_start_ends_whole(self):
        """Interface item 1 and Door's condition 5: a Mac, an agent with no OS user of its own, a server whose
        browser parts are not ready, an agent with no step port in root's ports file (the gate would send its
        Chrome's requests to its own handler, whom the proxy refuses), and an agent whose verdict in the server
        service's live proof is not `holds` (a port that neither the guard nor the table keeps for it: Door's MUST 2
        on the step port's part 3) make nothing; nothing falls back to the agent's own
        Chrome. A server that gives another tool leaves no folder, no scope and no proxy."""
        for kwargs, h in ((dict(platform="darwin"), None), ({}, helper(CLOSED, own_user=lambda: False)),
                          (dict(reading="missing"), None), (dict(port=None), None), (dict(proof=False), None)):
            calls, _, _, result = self.start(h=h, **kwargs)
            self.assertIsInstance(result, fleet.Refused, kwargs)
            self.assertFalse(self.root.exists(), kwargs)
            if kwargs in (dict(port=None), dict(proof=False)):
                self.assertEqual(str(result), fleet.STEP_NO_PORT if "port" in kwargs else fleet.STEP_NO_PROOF)
        calls, _, _, result = self.start(fault="its tools are not the pinned ones: more ['evaluate_script']")
        self.assertIsInstance(result, fleet.Refused)
        self.assertIn("evaluate_script", str(result))
        self.assertEqual(calls[calls.index(("tool list",)) + 1:][:2],
                         [("stop", "fleet-step-T-1-2.scope"), ("stop", "fleet-step-T-1-2.scope")])
        self.assertEqual(os.listdir(self.root), [])

    def test_a_step_of_another_task_of_the_agent_waits_and_a_new_attempt_does_not(self):
        """A1: one step port gives one step at a time for each agent. While a step of another task of the agent has its
        folder, a start is refused with D9's words, and makes nothing: no second session starts with no browser. A
        new attempt of the same task ends its older step first and starts."""
        (self.root / "T-9-1" / "profile").mkdir(parents=True)
        calls, _, _, result = self.start()
        self.assertEqual(str(result), "another browser step of this agent runs; this one starts when it ends")
        self.assertEqual((sorted(os.listdir(self.root)), [c for c in calls if c[0] != "is-active"]), (["T-9-1"], []))
        __import__("shutil").rmtree(self.root / "T-9-1")
        (self.root / "T-1-1" / "profile").mkdir(parents=True)
        calls, _, _, tool = self.start()
        self.assertIsInstance(tool, dict)
        self.assertEqual(sorted(os.listdir(self.root)), ["T-1-2"])
        self.assertIn(("stop", "fleet-step-T-1-1.scope"), calls)

    def test_two_starts_at_once_never_both_find_no_other_step(self):
        """A nit of Door's read: the look for another task's step and the new folder run under one lock of the
        steps' folder, so two starts at once never both find no other step; a lock that another process of the agent
        keeps refuses the start after STEP_LOCK_WAIT seconds, and the start makes nothing."""
        locked = []

        def held():                     # True where the steps' folder is locked now, by another descriptor
            probe = os.open(self.root, os.O_RDONLY)
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return False
            except OSError:
                return True
            finally:
                os.close(probe)
        real_look, real_make = fleet.step_folders, fleet.step_make
        with patch.object(fleet, "step_folders", lambda: locked.append(("look", held())) or real_look()), \
                patch.object(fleet, "step_make", lambda folder: locked.append(("make", held())) or real_make(folder)):
            calls, _, _, tool = self.start()
        self.assertIsInstance(tool, dict)
        self.assertEqual(({what for what, _ in locked}, [held for _, held in locked if not held]), ({"look", "make"}, []))
        keeper = os.open(self.root, os.O_RDONLY)
        self.addCleanup(os.close, keeper)
        fcntl.flock(keeper, fcntl.LOCK_EX)
        __import__("shutil").rmtree(self.root / "T-1-2")
        with patch.object(fleet, "STEP_LOCK_WAIT", 0.3):
            calls, _, _, result = self.start()
        self.assertEqual(str(result), "another start of a browser step of this agent has not ended yet, so this one "
                                      "waits")
        self.assertEqual(os.listdir(self.root), [])

    def test_a_step_ends_whole_once_and_again_with_nothing_left(self):
        """Interface item 3: the end stops the scope (the filter with its proxy, the server and its Chrome), and its
        folder goes only once systemd says that it ended; a second end finds nothing and says so. The end of a task's
        steps takes each attempt of that task and no step of another task whose number starts the same."""
        for key in ("T-1-1", "T-1-2", "T-10-1"):
            (self.root / key / "profile").mkdir(parents=True)
        h = helper(CLOSED)
        calls, call = step_systemd(active="active")
        with patch.object(fleet, "systemctl_user", call):
            self.assertFalse(fleet.Helper.step_browser_end(h, "T-1", 1))       # a stop that systemd did not take
        self.assertTrue((self.root / "T-1-1").exists())
        calls, call = step_systemd()
        with patch.object(fleet, "systemctl_user", call):
            self.assertTrue(fleet.Helper.step_browser_end(h, "T-1"))
            self.assertTrue(fleet.Helper.step_browser_end(h, "T-1"))
            self.assertTrue(fleet.Helper.step_browser_end(h, "T-1", 1))
        self.assertEqual(os.listdir(self.root), ["T-10-1"])
        stops = [c for c in calls if c[0] == "stop"]
        self.assertEqual(stops[:2], [("stop", "fleet-step-T-1-1.scope"), ("stop", "fleet-step-T-1-2.scope")])
        self.assertNotIn("fleet-step-T-10-1.scope", [u for c in calls for u in c])

    def test_the_sweep_ends_each_step_whose_session_ended_and_what_a_crash_left(self):
        """Interface item 3, Vault's answer 1: at the helper's start and then at each poll, a step ends where its
        task is not open, its task's window is gone, or the window runs another attempt; a scope that a crash left
        with no folder ends at the start's reading of systemd. A step of an open task stays while tmux does not
        answer, and nothing is decided before the hub named the open tasks."""
        for key in ("T-1-1", "T-2-1", "T-3-1", "T-4-2"):
            (self.root / key / "profile").mkdir(parents=True)
        units = "fleet-step-T-5-1.scope loaded active running\nfleet-T-7.service loaded active running\n"

        def sweep(open_tasks, answer):
            h = helper(CLOSED, open_tasks=open_tasks)
            calls, call = step_systemd(units)

            def tmux(*args):
                return answer(args)
            with patch.object(fleet, "systemctl_user", call), patch.object(fleet, "tmux", tmux):
                fleet.Helper.sweep_steps(h)
            return sorted(c[1].split(".")[0][len("fleet-step-"):] for c in calls if c[0] == "stop")
        lines = "T-1\tg1:1\nT-3x\tg1:1\nT-4\tg1:3\n"
        listed = lambda args: subprocess.CompletedProcess(args, 0, lines, "")
        silent = lambda args: subprocess.CompletedProcess(args, 124, "", "")
        self.assertEqual(sweep(False, listed), [])
        self.assertEqual(sweep(None, listed), [])
        self.assertEqual(sweep(["T-1", "T-3", "T-4"], silent), ["T-2-1", "T-5-1"])
        self.assertEqual(sweep(["T-1", "T-3", "T-4"], listed), ["T-3-1", "T-4-2", "T-5-1"])
        self.assertEqual(sorted(os.listdir(self.root)), ["T-1-1"])
        self.assertIn("h.loop_round()", inspect.getsource(fleet.cmd_run))      # cmd_run's one body (R17)
        called = {n.func.attr for n in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(fleet.Helper.loop_round))))
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertIn("sweep_steps", called)            # the helper's loop runs it at each poll

    def test_a_step_s_task_gets_its_own_chrome_and_never_the_agent_s(self):
        """Vault's answer 2: the locked start of a step (shell_off says `locked` and `step`, hub.closed_extra) of a
        task of needs none whose extra block says browser_step true gets the step's tool for its attempt, never the
        agent's own Chrome; a step in a start that is not closed, in a closed start that is not the locked form or
        not a step's (it keeps the agent's profile, knowledge or servers), in a step's start that names a server or a
        built-in tool of the agent's (hub.closed_extra names none), or of a task that needs another browser, gets none
        and starts nothing, so that no step's Chrome reaches a session with the agent's shell, files or servers. A
        start without browser_step is as before."""
        got = []
        h = helper(CLOSED, step_browser_start=lambda task, attempt: got.append(("step", task, attempt)) or "step",
                   browser_start=lambda task, **kwargs: got.append(("own", task)) or "own")
        locked = {"locked": True, "built_ins": [], "servers": [], "step": True}
        self.assertEqual(fleet.Helper.task_browser(h, "T-1", {"browser_step": True, "attempt": 2, "shell_off": locked},
                                                   "none"), "step")
        for extra, needs in (({"browser_step": True, "attempt": 2}, "none"),
                             ({"browser_step": True, "attempt": 2, "shell_off": True}, "none"),
                             ({"browser_step": True, "attempt": 2, "shell_off": {"built_ins": []}}, "none"),
                             ({"browser_step": True, "attempt": 2, "shell_off": dict(locked, step=False)}, "none"),
                             ({"browser_step": True, "attempt": 2, "shell_off": dict(locked, locked=False)}, "none"),
                             ({"browser_step": True, "attempt": 2, "shell_off": dict(locked, servers=["crm"])}, "none"),
                             ({"browser_step": True, "attempt": 2, "shell_off": dict(locked, built_ins=["WebSearch"])},
                              "none"),
                             ({"browser_step": True, "attempt": 2, "shell_off": locked}, "browser")):
            with self.assertRaises(fleet.Refused):
                fleet.Helper.task_browser(h, "T-1", extra, needs)
        self.assertEqual(fleet.Helper.task_browser(h, "T-1", {"attempt": 1}, "browser"), "own")
        self.assertIsNone(fleet.Helper.task_browser(h, "T-1", {"browser_step": "yes"}, "none"))
        self.assertEqual(got, [("step", "T-1", 2), ("own", "T-1")])

    def handled(self, event, h=None, active="inactive", **patches):
        """One Helper.handle of `event` on a helper of the agent ivy: (systemd's calls, the refusal or None)."""
        calls, call = step_systemd(active=active)
        h = h or fleet.Helper("ivy", dict(CLAUDE))
        with patch.object(h, "look", return_value=[]), patch.object(h, "say"), patch.object(h, "sync_checkout"), \
                patch.object(fleet, "systemctl_user", call), patch("fleet.http", return_value=(200, {})), \
                patch("fleet.tmux", return_value=subprocess.CompletedProcess([], 0, "", "")), \
                patch("fleet.start_refusal", lambda *a, **k: None), patch("fleet.programs_wait", lambda *a, **k: None):
            with contextlib.ExitStack() as stack:
                for name, value in patches.items():
                    stack.enter_context(patch.object(fleet, name, value))
                try:
                    h.handle(event)
                except Exception as e:      # a Refused, or the fault of a start
                    return calls, e
        return calls, None

    def test_a_stop_a_move_and_a_failed_start_end_the_task_s_step(self):
        """Interface item 3, Vault's answer 2: the stop of a task ends each of its steps, and says so again while
        systemd has not ended its scope (the event comes again); an agent that moved away leaves no step; a start
        whose session cannot start after the step's start ends that step, and never closes the agent's own Chrome."""
        (self.root / "T-7-2" / "profile").mkdir(parents=True)
        stop = {"id": 4, "kind": "stop", "task": "T-7", "extra": {"needs": "none", "generation": "g"}}
        calls, refused = self.handled(stop, active="active")
        self.assertIn("browser step", str(refused))
        self.assertTrue((self.root / "T-7-2").exists())
        calls, refused = self.handled(stop)
        self.assertIsNone(refused)
        self.assertIn(("stop", "fleet-step-T-7-2.scope"), calls)
        self.assertFalse((self.root / "T-7-2").exists())
        (self.root / "T-8-1" / "profile").mkdir(parents=True)
        h = helper(CLOSED, agent="ivy", session="fleet-ivy", browser_data_gone=lambda: None)
        calls, call = step_systemd()
        with patch.object(fleet, "systemctl_user", call), patch.object(fleet, "tmux", lambda *a, **k: None), \
                patch.object(fleet, "stop_browser_units", lambda *a: True), \
                patch.object(fleet, "browser_units_ended", lambda *a: True), \
                patch.object(fleet, "SESSIONS", str(Path(self.run_dir, "sessions"))), \
                patch.object(fleet.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "", "")):
            h.moved_away()
        self.assertIn(("stop", "fleet-step-T-8-1.scope"), calls)
        self.assertFalse((self.root / "T-8-1").exists())
        ended, closed = [], []

        def no_hub(*args, **kwargs):
            raise OSError("the hub did not answer")
        start = {"id": 9, "kind": "task", "task": "T-7", "text": "Read the page",
                 "extra": {"generation": "g", "attempt": 2, "needs": "none", "browser_step": True,
                           "shell_off": {"locked": True, "built_ins": [], "servers": [], "step": True}}}
        with patch.object(fleet.Helper, "step_browser_start", lambda self, task, attempt: {"tools": []}), \
                patch.object(fleet.Helper, "step_browser_end",
                             lambda self, task, attempt=None: ended.append((task, attempt)) or True), \
                patch.object(fleet.Helper, "browser_close", lambda self: closed.append(1) or True):
            calls, refused = self.handled(start, closed_program=lambda *a: None, closed_start=lambda *a: None,
                                          session_credential=no_hub)
        self.assertEqual((ended, closed), ([("T-7", 2)], []))

    def test_the_step_s_server_runs_in_its_scope_with_its_own_home_and_no_session_bus(self):
        """Door's condition 4: mcp-start runs a step's server through systemd-run, in the scope that step_end stops,
        with one browser place of memory and no swap, and the kernel's end of one of its processes at that cap ends
        all of them (OOMPolicy=kill); the server and its Chrome get the step's own HOME and TMPDIR
        and no session bus (through which Chrome leaves the scope), and no other variable of the session. A folder
        that is not a step's own starts nothing."""
        step = self.root / "T-1-2"
        for part in ("home", "tmp", "run"):
            (step / part).mkdir(parents=True)
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        ran = []
        lifecycle.mcp_start([], "/bin", str(step / "run"), ["/opt/node", "/opt/mcp.js"],
                            environ={"HOME": "/home/ivy", "GH_TOKEN": "gho_x", "DBUS_SESSION_BUS_ADDRESS": "unix:x"},
                            execve=lambda program, argv, env: ran.append((argv, env)), step=str(step))
        (argv, env), = ran
        self.assertEqual(argv[0], lifecycle.SYSTEMD_RUN)
        for word in ("--user", "--scope", "--unit=fleet-step-T-1-2.scope",
                     f"--property=MemoryMax={fleet.BROWSER_PLACE}", "--property=MemorySwapMax=0",
                     "--property=OOMPolicy=kill", "--description=Founderizer browser step"):
            self.assertIn(word, argv[:argv.index("--")])
        self.assertEqual(argv[argv.index("--") + 1:], [lifecycle.ENV_PROGRAM, "DBUS_SESSION_BUS_ADDRESS=disabled:",
                                                       "/opt/node", "/opt/mcp.js"])
        self.assertEqual((env["HOME"], env["TMPDIR"]), (str(step / "home"), str(step / "tmp")))
        self.assertFalse({"GH_TOKEN", "DBUS_SESSION_BUS_ADDRESS"} & set(env))
        with self.assertRaises(ValueError):
            lifecycle.mcp_start([], "/bin", str(step / "run"), ["/opt/node"], environ={}, step=str(self.root),
                                execve=lambda *a: ran.append(a))
        self.assertEqual(len(ran), 1)


def free_step_port():
    """A port of the step ports' range (9500 to 9599) that no program of this machine holds now."""
    for port in range(9500, 9600):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            with contextlib.suppress(OSError):
                sock.bind(("127.0.0.1", port))
                return port
    raise unittest.SkipTest("each port of 9500 to 9599 is taken here")


class StepPorts(unittest.TestCase):
    """The part "the step port": the step lines of root's ports file (`<user> step <port>`), which Setup's step writes,
    the gate passes direct and the port rule keeps, by the rule of the area "Door and security"."""

    ROWS = "fleet-ann 9301 5911\nfleet-bob 9302 5912\n"

    def test_a_step_line_keeps_each_row_and_a_faulty_one_goes_alone(self):
        """A step line is no row: each row of a file with step lines is the row of the same file with none (before this
        reader, a step line voided the whole file, and with it each agent's DevTools port). A step line with a fault
        goes alone, and each row and each other step line stay: more or fewer than three words, a port outside 9500 to
        9599, the broker or a name that is not of an agent user's form, a port that this machine keeps for the hub's own
        programs (the hub's port among them), and a later line of a user or of a port that an earlier kept line has,
        while a voided line claims nothing."""
        good = "fleet-ann step 9501\n"
        self.assertEqual(lifecycle.browser_ports(self.ROWS + good), lifecycle.browser_ports(self.ROWS))
        self.assertEqual(lifecycle.browser_step_ports(self.ROWS + good), {"fleet-ann": 9501})
        kept = lifecycle.kept_ports({"hub_port": 9505})
        for bad, said in (("fleet-bob step 9600\n", {}), ("fleet-bob step 9499\n", {}), ("fleet-bob step 95x1\n", {}),
                          ("fleet-bob step 9502 9503\n", {}), ("fleet-bob step\n", {}),
                          ("fleet-vault step 9502\n", {}), ("root step 9502\n", {}), ("fleet-Bob step 9502\n", {}),
                          ("fleet-bob step 9505\n", {}),                                  # the hub's own port
                          ("fleet-bob step 9502\nfleet-bob step 9503\n", {"fleet-bob": 9502}),
                          ("fleet-bob step 9501\nfleet-cyd step 9503\n", {"fleet-cyd": 9503}),
                          ("fleet-bob step 9600\nfleet-bob step 9503\n", {"fleet-bob": 9503})):
            with self.subTest(bad):
                text = self.ROWS + good + bad
                self.assertEqual(lifecycle.browser_ports(text), lifecycle.browser_ports(self.ROWS))
                self.assertEqual(lifecycle.browser_step_ports(text, kept=kept), dict({"fleet-ann": 9501}, **said))
        self.assertEqual(lifecycle.browser_step_ports("fleet-ann 9301\nfleet-ann step 9501\n"), {})   # no contract
        # a voided line claims nothing: the line of a user who has a kept line voids no later line of its port
        text = self.ROWS + "fleet-ann step 9500\nfleet-ann step 9501\nfleet-bob step 9501\n"
        self.assertEqual(lifecycle.browser_step_ports(text), {"fleet-ann": 9500, "fleet-bob": 9501})

    def test_the_server_s_reading_gives_the_step_ports_beside_the_same_rows(self):
        """A3: the server's reading of the browser parts gives the step ports under a key of their own (`step_ports`,
        {user: port}), never in the rows, so that a reader of the rows (the Mac's ServerBrowser.assign, which writes the
        file whole from them) sees the same rows as before, and the hub's check (browser_step_rows) takes them. The
        reading and each helper name the feature `step_port_lines`, under which a writer may write a step line."""
        folder = Path(tempfile.mkdtemp(prefix="fleet-reading-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        Path(folder, "etc").mkdir()
        Path(folder, "etc", "os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        ports = Path(folder, lifecycle.BROWSER_PARTS["ports"].lstrip("/"))
        ports.parent.mkdir(parents=True)

        def read(text):
            ports.write_text(text)
            return lifecycle.browser_reading("linux", root=str(folder), run=lambda argv: (0, "", ""),
                                             machine=lambda: "x86_64", broker=lambda: 4099)
        plain, stepped = read(self.ROWS), read(self.ROWS + "fleet-ann step 9501\nfleet-bob step 9600\n")
        import ports as kept    # B4: the ports that ports.py keeps are read under the same root, never this machine's
        conf = Path(folder, kept.CONF.lstrip("/"))
        conf.parent.mkdir(parents=True)
        conf.write_text(kept.conf_text("fleet", hub_port=9505))
        conf.chmod(0o644)
        with patch.object(kept, "OWNER", os.getuid()):
            self.assertEqual(read(self.ROWS + "fleet-ann step 9505\nfleet-bob step 9506\n")["step_ports"],
                             {"fleet-bob": 9506})
        self.assertEqual((plain["ports"], plain["step_ports"]), (lifecycle.browser_ports(self.ROWS), {}))
        self.assertEqual((stepped["ports"], stepped["step_ports"]), (plain["ports"], {"fleet-ann": 9501}))
        self.assertEqual(lifecycle.browser_step_rows(stepped["step_ports"]), {"fleet-ann": 9501})
        for value in ([], {"fleet-ann": "9501"}, {"fleet-ann": 9600}, {"fleet-vault": 9501},
                      {"fleet-ann": 9501, "fleet-bob": 9501}):
            self.assertIsNone(lifecycle.browser_step_rows(value), value)
        self.assertIn("step_port_lines", lifecycle.FEATURES)
        named = {n.id for n in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(server.Service.reading))))
                 if isinstance(n, ast.Name)}
        self.assertEqual(server.STEP_PORT_LINES, "step_port_lines")
        self.assertIn("STEP_PORT_LINES", named)          # the server's reading names it among its features

    def test_the_ports_that_this_machine_keeps_come_from_ports_py(self):
        """The ports that a step port may not be: ports.py's own list (ports_of), with the hub's port of root's
        configuration on the hub's server, else ports.py's defaults; and the file of the step lines is root's file."""
        import ports
        folder = Path(tempfile.mkdtemp(prefix="fleet-ports-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        conf = folder / "ports.json"
        conf.write_text(ports.conf_text("fleet", hub_port=9505))
        conf.chmod(0o644)
        with patch.object(ports, "CONF", str(conf)), patch.object(ports, "OWNER", os.getuid()):
            self.assertEqual(lifecycle.kept_ports(), {9505, ports.GIT_PORT, ports.GATE_PORT})
            file = folder / "ports"
            file.write_text(self.ROWS + "fleet-ann step 9505\nfleet-bob step 9506\n")
            self.assertIsNone(lifecycle.browser_step_port("fleet-ann", ports=str(file)))
            self.assertEqual(lifecycle.browser_step_port("fleet-bob", ports=str(file)), 9506)
        with patch.object(ports, "CONF", str(folder / "none.json")):
            self.assertEqual(lifecycle.kept_ports(), {ports.HUB_PORT, ports.GIT_PORT, ports.GATE_PORT})


def lookup(table):
    """A stand-in for getaddrinfo: each name's addresses, in their order."""
    def resolve(name, port, type=None, **_):
        if name not in table:
            raise socket.gaierror(socket.EAI_NONAME, "no such name")
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (ip, port or 0, 0, 0) if ":" in ip else (ip, port or 0)) for ip in table[name]]
    return resolve


class StepProxyWall(unittest.TestCase):
    """StepProxy (B5 piece 4; Door's condition 2): the wall of a step's Chrome."""

    REFUSED = ["0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "100.100.100.100", "127.0.0.1", "127.9.9.9",
               "169.254.169.254", "169.254.1.1", "172.16.0.1", "172.31.255.254", "192.0.0.9", "192.0.2.1",
               "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
               "239.255.255.250", "240.0.0.1", "255.255.255.255"]

    def test_only_a_global_unicast_address_that_is_neither_the_hub_s_nor_this_server_s_passes(self):
        """Interface item 5: each range, also as ::ffff:, NAT64 and 6to4 forms of it; the IPv6 ranges outside
        global unicast and the ones inside it that are not global; the hub's and this server's own addresses, in
        each form. A public address passes, in each form."""
        for four in self.REFUSED:
            n = int(ipaddress.IPv4Address(four))
            for text in (four, f"::ffff:{four}", str(ipaddress.IPv6Address((0x64ff9b << 96) | n)),
                         str(ipaddress.IPv6Address((0x2002 << 112) | (n << 80) | 1))):
                self.assertIsNotNone(fleet.step_address_refusal(text), text)
        for six in ("::", "::1", "::127.0.0.1", "fe80::1", "fe80::1%eth0", "fc00::1", "fd00:ec2::254", "ff02::1",
                    "2001:db8::1", "2001::1", "3fff::1", "64:ff9b:1::a9fe:a9fe", "100::1", "5f00::1", "fec0::1"):
            self.assertIsNotNone(fleet.step_address_refusal(six), six)
        for public in ("8.8.8.8", "1.1.1.1", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1",
                       "2606:4700:4700::1111"):
            self.assertIsNone(fleet.step_address_refusal(public), public)
        hub = fleet.step_addresses("hub.example.test", lookup({"hub.example.test": ["9.9.9.9"]}))
        own = frozenset({ipaddress.ip_address("1.0.0.1")})
        for text in ("9.9.9.9", "::ffff:9.9.9.9", "64:ff9b::909:909"):
            self.assertIn("the hub's", fleet.step_address_refusal(text, hub, own))
        self.assertIn("this server's", fleet.step_address_refusal("::ffff:1.0.0.1", hub, own))
        self.assertIsNone(fleet.step_address_refusal("8.8.8.8", hub, own))

    def proxy(self, table, peer=None, hub="hub.example.test", resolve=None):
        """A step's proxy on a port of its own, in a thread: (its port, the sites that it connected to as
        [(address, the site's end)], the names that it looked up after its start)."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        self.addCleanup(listener.close)
        sites, asked = [], []
        resolve = resolve or lookup(table)

        def connect(family, sockaddr):
            ours, theirs = socket.socketpair()
            self.addCleanup(theirs.close)
            sites.append((sockaddr, theirs))
            return ours
        proxy = fleet.StepProxy(hub, uid=4100, resolve=lambda *a, **k: asked.append(a[0]) or resolve(*a, **k),
                                connect=connect, peer=peer or (lambda conn: 4100), own=())
        asked.clear()
        threading.Thread(target=proxy.serve, args=(listener,), daemon=True).start()
        return listener.getsockname()[1], sites, asked

    def ask(self, port, head, answered=True):
        """A client's request head and the start of the proxy's answer (b"" where it closed with none, and where
        `answered` is False, which reads none)."""
        client = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.addCleanup(client.close)
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):   # a refused peer may be closed already
            client.sendall(head)
        answer = b""
        if not answered:
            return client, answer
        with contextlib.suppress(socket.timeout, ConnectionResetError):     # a refused peer: closed with no byte
            while b"\r\n\r\n" not in answer:
                part = client.recv(4096)
                if not part:
                    break
                answer += part
        return client, answer

    def test_a_new_address_of_the_hub_during_a_step_is_refused_too(self):
        """Nit A: the proxy looks the hub's name up again once its last lookup is STEP_HUB_EVERY seconds old, and
        refuses each address that the hub's name had since the step's start; a lookup that fails takes none away."""
        table = {"hub.example.test": ["9.9.9.9"], "alias.example.test": ["8.8.4.4"], "old.example.test": ["9.9.9.9"]}
        proxy = fleet.StepProxy("hub.example.test", uid=4100, resolve=lookup(table), connect=lambda f, a: "site",
                                peer=lambda conn: 4100, own=())
        self.assertEqual(proxy.reach("alias.example.test", 443), ("site", None))
        table["hub.example.test"] = ["8.8.4.4"]
        self.assertEqual(proxy.reach("alias.example.test", 443), ("site", None))     # its last lookup is fresh
        with patch.object(fleet, "STEP_HUB_EVERY", 0):
            self.assertEqual(proxy.reach("alias.example.test", 443), (None, "its address is the hub's"))
            del table["hub.example.test"]
            self.assertEqual(proxy.reach("old.example.test", 443), (None, "its address is the hub's"))
            self.assertEqual(proxy.reach("alias.example.test", 443), (None, "its address is the hub's"))

    def test_a_new_address_of_this_server_during_a_step_is_refused_too(self):
        """Fault 5 of the live proof: the proxy reads this server's own addresses again once its last reading is
        STEP_HUB_EVERY seconds old, as a union, so that an address that the server gets during a long step is refused
        too, and one that it lost stays refused."""
        readings = iter([{ipaddress.ip_address("8.8.4.4")}, {ipaddress.ip_address("8.8.8.8")}, set()])
        table = {"old.example.test": ["8.8.4.4"], "new.example.test": ["8.8.8.8"]}
        proxy = fleet.StepProxy("", uid=4100, resolve=lookup(table), connect=lambda f, a: "site",
                                peer=lambda conn: 4100, read_own=lambda: frozenset(next(readings)))
        self.assertEqual(proxy.reach("old.example.test", 443), (None, "its address is this server's"))
        self.assertEqual(proxy.reach("new.example.test", 443), ("site", None))      # its last reading is fresh
        with patch.object(fleet, "STEP_HUB_EVERY", 0):
            self.assertEqual(proxy.reach("new.example.test", 443), (None, "its address is this server's"))
            self.assertEqual(proxy.reach("old.example.test", 443), (None, "its address is this server's"))

    def test_a_prefix_that_a_local_route_gives_this_server_whole_is_this_server_s(self):
        """A nit of Door's read: a local route of a whole prefix (`ip route add local 1.2.3.0/24 dev lo`, IPv4 and
        IPv6, and an IPv6 /128 of an address on no interface) makes the kernel answer every address of it itself, so
        each one is this server's, as each address of its interfaces is; a route that only leads to a network (link,
        gateway) makes none of its addresses this server's, and neither does a local route of the whole space of a
        table that only a rule selects (TPROXY's `local 0.0.0.0/0 dev lo table 100`, and IPv6's ::/0, whose table
        ipv6_route does not say), which would make every address this server's; a smaller prefix of such a table
        counts."""
        folder = Path(tempfile.mkdtemp(prefix="fleet-own-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        (folder / "if_inet6").write_text("2a0100000000000000000000000000aa 02 40 00 80     eth0\n")
        (folder / "fib_trie").write_text(
            "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 9.9.9.0\n        /24 link UNICAST\n"
            "Local:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 9.9.9.5\n        /32 host LOCAL\n"
            "     |-- 1.2.3.0\n        /24 host LOCAL\n     |-- 127.0.0.0\n        /8 host LOCAL\n"
            "Id 100:\n  +-- 0.0.0.0/0 2 0 2\n     |-- 0.0.0.0\n        /0 host LOCAL\n"
            "     |-- 5.6.7.0\n        /24 host LOCAL\n")
        zero, ends = "0" * 32, "00000000 00000001 00000000"
        (folder / "ipv6_route").write_text(
            f"26064700000000000000000000000000 40 {zero} 00 {zero} {ends} 80000001       lo\n"
            f"2a010000000000000000000000000000 20 {zero} 00 {zero} {ends} 00000001     eth0\n"
            f"2a0100000000000000000000000000aa 80 {zero} 00 {zero} {ends} 80200001       lo\n"
            f"2a0100000000000000000000000000cc 80 {zero} 00 {zero} {ends} 80000001       lo\n"
            f"{zero} 00 {zero} 00 {zero} {ends} 80000001       lo\n")
        own = fleet.own_addresses(str(folder / "if_inet6"), str(folder / "fib_trie"), str(folder / "ipv6_route"))
        for text in ("9.9.9.5", "1.2.3.77", "::ffff:1.2.3.77", "2606:4700::99", "2a01::aa", "2a01::cc", "5.6.7.8"):
            self.assertEqual(fleet.step_address_refusal(text, own=own), "its address is this server's", text)
        for text in ("9.9.9.77", "2a01::bb", "8.8.8.8"):
            self.assertIsNone(fleet.step_address_refusal(text, own=own), text)

    def test_two_lookups_of_the_hub_at_one_time_lose_no_address(self):
        """Nit N1: one lookup of the hub's name at a time, so that two requests whose lookups give different answers
        keep both. The first lookup here waits up to half a second for the second one to start, which only a lock
        keeps from starting."""
        count, second = [0], threading.Event()

        def resolve(name, port, type=None, **_):
            count[0] += 1
            n = count[0]
            if n == 2:
                second.wait(0.5)
            if n == 3:
                second.set()
            ip = {1: "9.9.9.9", 2: "8.8.4.4", 3: "8.8.8.8"}[n]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]
        proxy = fleet.StepProxy("hub.example.test", uid=4100, resolve=resolve, connect=lambda f, a: None,
                                peer=lambda conn: 4100, own=())
        with patch.object(fleet, "STEP_HUB_EVERY", 0):
            first = threading.Thread(target=proxy.hub_addresses)
            first.start()
            for _ in range(200):
                if count[0] >= 2:
                    break
                time.sleep(0.005)
            other = threading.Thread(target=proxy.hub_addresses)
            other.start()
            first.join(10)
            other.join(10)
        self.assertLessEqual({ipaddress.ip_address(ip) for ip in ("9.9.9.9", "8.8.4.4", "8.8.8.8")}, proxy.hub)

    def test_many_refusals_write_a_bounded_number_of_lines(self):
        """Security nit: a page can make many refusals; the proxy's log has each kind at most once a minute, with the
        count of the lines held back, and each refusal still gets its answer."""
        proxy = fleet.StepProxy("hub.example.test", uid=4100,
                                resolve=lookup({"hub.example.test": ["9.9.9.9"], "inner.example.test": ["10.0.0.1"]}),
                                connect=lambda f, a: None, peer=lambda conn: 4100, own=())
        sent, now, log = [], [1000.0], io.StringIO()
        conn = types.SimpleNamespace(sendall=sent.append)
        with patch.object(fleet.time, "monotonic", lambda: now[0]), contextlib.redirect_stderr(log):
            for _ in range(50):
                proxy.answer(conn, b"CONNECT inner.example.test:443 HTTP/1.1", b"")
                proxy.answer(conn, b"CONNECT nowhere.example.test:443 HTTP/1.1", b"")
            now[0] += fleet.STEP_LOG_EVERY
            proxy.answer(conn, b"CONNECT inner.example.test:443 HTTP/1.1", b"")
        lines = log.getvalue().splitlines()
        self.assertEqual((len(sent), len(lines)), (101, 3))
        self.assertIn("(49 more of this kind since its last line)", lines[-1])
        self.assertFalse([line for line in lines if "example.test" in line or "10.0.0.1" in line])

    def test_a_tunnel_and_a_plain_request_go_to_the_address_that_the_proxy_checked(self):
        """Interface item 5: one lookup, and a connection to the one address of the name that passed, never to
        the private one beside it; a CONNECT tunnel carries both ways; a plain http request reaches the site in its
        origin form, with no proxy header and no second request on its connection."""
        port, sites, asked = self.proxy({"www.example.test": ["10.0.0.7", "93.184.215.14"]})
        client, answer = self.ask(port, b"CONNECT www.example.test:443 HTTP/1.1\r\nHost: www.example.test:443\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 "), answer)
        (address, site), = sites
        self.assertEqual((address, asked), (("93.184.215.14", 443), ["www.example.test"]))
        client.sendall(b"ping")
        site.settimeout(10)
        self.assertEqual(site.recv(4), b"ping")
        site.sendall(b"pong")
        self.assertEqual(client.recv(4), b"pong")
        client, _ = self.ask(port, b"GET http://www.example.test/a?b=1 HTTP/1.1\r\nHost: www.example.test\r\n"
                                   b"Proxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n", answered=False)
        for _ in range(100):
            if len(sites) == 2:
                break
            time.sleep(0.05)
        (address, site) = sites[1]
        site.settimeout(10)
        head = b""
        while b"\r\n\r\n" not in head:
            head += site.recv(4096)
        self.assertEqual(address, ("93.184.215.14", 80))
        self.assertTrue(head.startswith(b"GET /a?b=1 HTTP/1.1\r\n"), head)
        self.assertIn(b"\r\nHost: www.example.test\r\n", head)
        self.assertIn(b"\r\nConnection: close\r\n", head)
        self.assertNotIn(b"Proxy-Connection", head)

    def test_a_websocket_goes_to_an_address_that_passes_and_is_refused_at_one_that_does_not(self):
        """Door's condition for ws and wss (fix 1 of the live proof): a WebSocket goes through the same wall. Chrome
        tunnels it with CONNECT: refused with the same words at a blocked target, and to an allowed one the
        handshake and its frames pass both ways, to the checked address. Its handshake as a plain request (GET ws://
        with Upgrade), which another client could send, takes the same checks and words, and reaches the site with its
        Upgrade and Connection headers, so that it can become a WebSocket."""
        port, sites, _ = self.proxy({"www.example.test": ["93.184.215.14"], "inner.example.test": ["10.0.0.7"]})

        def body(client, answer):
            client.settimeout(10)
            with contextlib.suppress(OSError):
                while True:
                    part = client.recv(4096)
                    if not part:
                        break
                    answer += part
            return answer.partition(b"\r\n\r\n")[2]

        def read(sock, size):
            sock.settimeout(10)
            got = b""
            while len(got) < size:
                part = sock.recv(4096)
                if not part:
                    break
                got += part
            return got
        refused = fleet.STEP_REFUSED_WORDS.encode() + b"\n"
        client, answer = self.ask(port, b"CONNECT inner.example.test:80 HTTP/1.1\r\nHost: inner.example.test:80\r\n"
                                        b"Proxy-Connection: keep-alive\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 403 "), answer)
        self.assertEqual(body(client, answer), refused)
        client, answer = self.ask(port, b"GET ws://inner.example.test/chat HTTP/1.1\r\nHost: inner.example.test\r\n"
                                        b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 403 "), answer)
        self.assertEqual(body(client, answer), refused)
        self.assertEqual(sites, [])
        handshake = (b"GET /chat HTTP/1.1\r\nHost: www.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
        switched = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x02hi"
        client, answer = self.ask(port, b"CONNECT www.example.test:80 HTTP/1.1\r\nHost: www.example.test:80\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 "), answer)
        (address, site), = sites
        self.assertEqual(address, ("93.184.215.14", 80))
        client.sendall(handshake)
        self.assertEqual(read(site, len(handshake)), handshake)
        site.sendall(switched)
        self.assertEqual(read(client, len(switched)), switched)
        client.sendall(b"\x81\x82" + b"\0" * 4 + b"ho")         # a frame of the page's, after the handshake
        self.assertEqual(read(site, 8), b"\x81\x82" + b"\0" * 4 + b"ho")
        self.ask(port, b"GET ws://www.example.test/chat HTTP/1.1\r\nHost: www.example.test\r\nUpgrade: websocket\r\n"
                       b"Connection: Upgrade\r\nProxy-Connection: keep-alive\r\n\r\n", answered=False)
        for _ in range(100):
            if len(sites) == 2:
                break
            time.sleep(0.05)
        address, site = sites[1]
        head = read(site, 1)
        while b"\r\n\r\n" not in head:
            head += read(site, 1)
        self.assertEqual(address, ("93.184.215.14", 80))
        self.assertTrue(head.startswith(b"GET /chat HTTP/1.1\r\n"), head)
        for line in (b"\r\nUpgrade: websocket\r\n", b"\r\nConnection: Upgrade\r\n"):
            self.assertIn(line, head)
        self.assertNotIn(b"Connection: close", head)
        self.assertNotIn(b"Proxy-Connection", head)

    def test_a_name_of_the_hub_a_private_answer_and_another_user_get_no_connection(self):
        """Interface item 5: the hub by its name and by another name of its address, and a name whose addresses are
        loopback and private, and one with no address, get a 403 and no connection, all with the same words: they tell
        the page nothing of the hub's addresses or of a name's lookup. A connection of another OS user gets no byte
        and no lookup."""
        port, sites, asked = self.proxy({"hub.example.test": ["9.9.9.9"], "alias.example.test": ["9.9.9.9"],
                                         "inner.example.test": ["127.0.0.1", "::ffff:10.0.0.1"]})
        bodies = set()
        for name in (b"hub.example.test", b"alias.example.test", b"inner.example.test", b"nowhere.example.test"):
            client, answer = self.ask(port, b"CONNECT " + name + b":443 HTTP/1.1\r\n\r\n")
            self.assertTrue(answer.startswith(b"HTTP/1.1 403 "), (name, answer))
            client.settimeout(10)
            with contextlib.suppress(OSError):
                while True:
                    part = client.recv(4096)
                    if not part:
                        break
                    answer += part
            bodies.add(answer.partition(b"\r\n\r\n")[2])
        self.assertEqual(bodies, {fleet.STEP_REFUSED_WORDS.encode() + b"\n"})
        self.assertEqual(sites, [])
        port, sites, asked = self.proxy({"www.example.test": ["93.184.215.14"]}, peer=lambda conn: 4242)
        _, answer = self.ask(port, b"CONNECT www.example.test:443 HTTP/1.1\r\n\r\n")
        self.assertEqual((answer, sites, asked), (b"", [], []))

    def test_p19_s_loopback_and_metadata_forms_get_no_connection_by_the_real_lookup(self):
        """P19's own forms of loopback, the unspecified address and the metadata address, as Chrome can send them
        in a CONNECT or a plain request, through the machine's real lookup: no connection."""
        port, sites, _ = self.proxy({}, hub="", resolve=socket.getaddrinfo)
        for target in (b"127.0.0.1:80", b"2130706433:80", b"0.0.0.0:80", b"localhost:80", b"[::1]:80",
                       b"[::ffff:127.0.0.1]:80", b"169.254.169.254:80", b"[::ffff:a9fe:a9fe]:80",
                       b"[64:ff9b::a9fe:a9fe]:80"):
            _, answer = self.ask(port, b"CONNECT " + target + b" HTTP/1.1\r\n\r\n")
            self.assertTrue(answer.startswith(b"HTTP/1.1 403 "), (target, answer))
        _, answer = self.ask(port, b"GET http://[::1]:9300/json/list HTTP/1.1\r\nHost: [::1]:9300\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 403 "), answer)
        self.assertEqual(sites, [])

    def test_the_peer_is_the_user_of_the_other_end_by_the_kernel_s_table(self):
        """Interface item 5: the user of a connection is read from the kernel's table of sockets, by the row whose
        ends are this connection's seen from the other side; a row of another user names that user, and no row
        names nobody."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        client = socket.create_connection(listener.getsockname(), timeout=10)
        self.addCleanup(client.close)
        conn, _ = listener.accept()
        self.addCleanup(conn.close)
        if os.path.exists("/proc/net/tcp"):
            self.assertEqual(fleet.tcp_peer_uid(conn), os.getuid())
        form = lambda end: "%08X" % int.from_bytes(socket.inet_aton(end[0]), sys.byteorder) + ":%04X" % end[1]
        with tempfile.NamedTemporaryFile("w", suffix=".tcp", delete=False) as f:
            f.write("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
                    f"   0: {form(conn.getsockname())} {form(conn.getpeername())} 01 0:0 00:0 0 {os.getuid()} 0 1\n"
                    f"   1: {form(conn.getpeername())} {form(conn.getsockname())} 01 0:0 00:0 0 4242 0 2\n")
        self.addCleanup(os.remove, f.name)
        self.assertEqual(fleet.tcp_peer_uid(conn, tables=((f.name, False),)), 4242)
        self.assertIsNone(fleet.tcp_peer_uid(conn, tables=((os.devnull, False),)))


# The stand-in server of the step's filter: it says its arguments in a file, answers each request with its own method,
# and asks the session for roots and for a model's words at its start.
STEP_SERVER = r"""
import json, os, sys
with open(sys.argv[1] + ".new", "w") as f:
    json.dump({"args": sys.argv[2:], "pid": os.getpid(), "proxy": os.environ.get("HTTPS_PROXY"),
               "node": os.environ.get("NODE_USE_ENV_PROXY")}, f)
os.replace(sys.argv[1] + ".new", sys.argv[1])
print(json.dumps({"jsonrpc": "2.0", "id": "r1", "method": "roots/list"}), flush=True)
print(json.dumps({"jsonrpc": "2.0", "id": "s1", "method": "sampling/createMessage", "params": {}}), flush=True)
for line in sys.stdin:
    message = json.loads(line)
    if "method" in message and "id" in message:
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {"method": message["method"]}}),
              flush=True)
    elif "method" not in message:
        with open(sys.argv[1] + ".answers", "a") as f:
            f.write(line)
"""
# `fleet.py step-browser` as its helper runs it, with a ports file of the test's own in place of root's: its step line
# is the file's one line `step`, and the port is the test's (StepLine reads it again at each change of the file); the
# live proof holds for that port, and the lock of its step port is in the test's folder
STEP_FILTER = r"""
import sys
sys.path.insert(0, sys.argv[1])
import fleet
ports, port = sys.argv[2], int(sys.argv[3])
fleet.lifecycle.BROWSER_PARTS["ports"] = ports
fleet.step_port = lambda path=None: port if open(path or ports).read() == "step\n" else None
fleet.browser_step_proof_holds = lambda user, at: at == port
fleet.STEP_RUN = ports.rsplit("/", 1)[0]
sys.argv = ["fleet.py"] + sys.argv[4:]
fleet.main()
"""


class StepFilterWall(unittest.TestCase):
    """StepFilter (B5 piece 4; Door's condition 3): the filter between a step's session and its tool server."""

    SNAPSHOT = {"type": "object", "properties": {"verbose": {"type": "boolean"}, "filePath": {"type": "string"}},
                "required": ["filePath"]}
    NAVIGATE = {"type": "object", "properties": {"url": {"type": "string"}, "type": {"type": "string"}}}
    UPLOAD = {"type": "object", "properties": {"uid": {"type": "string"}, "filePaths": {"type": "array"}}}

    def setUp(self):
        tools = {"take_snapshot": self.SNAPSHOT, "navigate_page": self.NAVIGATE, "new_page": self.NAVIGATE,
                 "upload_file": self.UPLOAD}
        self.tools = [{"name": n, "inputSchema": schema} for n, schema in tools.items()]
        pinned = {n: fleet.tool_schema_hash(schema) for n, schema in tools.items()}
        for p in (patch.object(fleet, "STEP_SERVER_TOOLS", pinned),
                  patch.object(fleet, "STEP_BROWSER_TOOLS", {n: pinned[n] for n in pinned if n != "upload_file"})):
            p.start()
            self.addCleanup(p.stop)
        self.server, self.session, self.exits = io.BytesIO(), io.BytesIO(), []
        self.f = fleet.StepFilter("/run/user/4100/fleet-step/T-1-2", types.SimpleNamespace(stdin=self.server),
                                  io.BytesIO(), self.session, exit=self.exits.append)

    def said(self, stream):
        """Each message that the filter wrote to a side since the last look."""
        out = [json.loads(line) for line in stream.getvalue().splitlines()]
        stream.seek(0)
        stream.truncate()
        return out

    def client(self, **message):
        self.f.from_client(json.dumps(dict({"jsonrpc": "2.0"}, **message)).encode() + b"\n")

    def answer(self, **message):
        self.f.from_server(json.dumps(dict({"jsonrpc": "2.0"}, **message)).encode() + b"\n")

    def listed(self, tools):
        self.client(id=1, method="tools/list")
        self.answer(id=1, result={"tools": tools})
        self.said(self.server)
        return self.said(self.session)

    def test_the_session_sees_only_the_step_s_tools_with_no_file_field_and_a_server_with_more_gives_none(self):
        """The server's own list must be the pin; the session sees the step's tools only, and take_snapshot with no
        filePath. A server that gives one more tool gives the session an error and no call passes, also in an answer
        to no tools/list of the session's, and so does an answer to one that holds no list of tools."""
        (got,) = self.listed(self.tools)
        shown = {t["name"]: t["inputSchema"] for t in got["result"]["tools"]}
        self.assertEqual(sorted(shown), ["navigate_page", "new_page", "take_snapshot"])
        self.assertEqual(shown["take_snapshot"], {"type": "object", "properties": {"verbose": {"type": "boolean"}},
                                                  "required": []})
        self.assertIsNone(fleet.step_tools_fault(got["result"]["tools"]))
        self.answer(id="not-asked", result={"tools": self.tools + [{"name": "evaluate_script", "inputSchema": {}}]})
        (got,) = self.said(self.session)
        self.assertIn("evaluate_script", got["error"]["message"])
        for result in ({"tools": "all of them"}, ["take_snapshot"], {"tools": [self.tools[0], "upload_file"]}):
            self.listed(self.tools)
            self.client(id=3, method="tools/list")
            self.said(self.server)
            self.answer(id=3, result=result)
            (got,) = self.said(self.session)
            self.assertIn("gives no browser", got["error"]["message"], result)
        self.client(id=2, method="tools/call",
                    params={"name": "navigate_page", "arguments": {"url": "https://a.test/"}})
        self.assertEqual(self.said(self.server), [])
        self.assertTrue(self.said(self.session)[0]["result"]["isError"])

    def test_a_tool_outside_the_list_a_file_path_and_an_address_that_is_not_http_are_refused(self):
        """Each refused call gets the filter's own error answer and never reaches the server: a call before the
        list was checked, a tool outside the list, a file path at any depth, a field that the tool does not take, and
        new_page or navigate_page to file:, chrome:, view-source:, javascript: or an address with a space before it.
        An http or https address passes."""
        self.client(id=9, method="tools/call", params={"name": "new_page", "arguments": {"url": "https://a.test/"}})
        self.assertEqual(self.said(self.server), [])
        self.listed(self.tools)
        refused = [("upload_file", {"uid": "1", "filePaths": ["/home/ivy/.ssh/id_ed25519"]}),
                   ("evaluate_script", {}), ("take_snapshot", {"filePath": "/home/ivy/notes.md"}),
                   ("take_snapshot", {"verbose": True, "extra": {"outputPath": "/tmp/x"}}),
                   ("navigate_page", {"url": "https://a.test/", "initScript": "1"})] + \
            [(tool, {"url": url}) for tool in ("new_page", "navigate_page")
             for url in ("file:///etc/passwd", "chrome://history", "view-source:https://a.test/", "javascript:1",
                         " file:///etc/passwd", "https:a.test", "devtools://devtools/bundled/inspector.html",
                         "http://[x")]
        for number, (name, arguments) in enumerate(refused, 10):
            self.client(id=number, method="tools/call", params={"name": name, "arguments": arguments})
            (got,) = self.said(self.session)
            self.assertEqual((got["id"], got["result"]["isError"]), (number, True), (name, arguments))
        self.assertEqual(self.said(self.server), [])
        for number, (name, arguments) in enumerate([("new_page", {"url": "https://a.test/x?y=1"}),
                                                    ("navigate_page", {"url": "HTTP://a.test/"}),
                                                    ("navigate_page", {"type": "back"}),
                                                    ("take_snapshot", {"verbose": True})], 40):
            self.client(id=number, method="tools/call", params={"name": name, "arguments": arguments})
        self.assertEqual([m["id"] for m in self.said(self.server)], [40, 41, 42, 43])
        self.assertEqual(self.said(self.session), [])

    def test_the_filter_answers_roots_itself_and_gives_the_session_no_request_of_the_server(self):
        """The server gets the step's own tmp folder as its one root, from the filter; a request of the server for a
        model's words or a person's answer gets an error, and none of them reaches the session. The session's
        initialize offers the server roots and nothing else; a request that the server should not answer gets the
        filter's error, and only the server's notifications of its own list pass."""
        self.client(id=1, method="initialize", params={"protocolVersion": "2025-06-18", "capabilities": {
            "roots": {"listChanged": True}, "sampling": {}, "elicitation": {}}})
        (sent,) = self.said(self.server)
        self.assertEqual(sent["params"]["capabilities"], {"roots": {"listChanged": False}})
        self.answer(id="r1", method="roots/list")
        self.answer(id="s1", method="sampling/createMessage", params={"messages": []})
        self.answer(id="e1", method="elicitation/create", params={"message": "your password?"})
        roots, sampling, elicitation = self.said(self.server)
        self.assertEqual(roots, {"jsonrpc": "2.0", "id": "r1", "result": {"roots": [
            {"uri": "file:///run/user/4100/fleet-step/T-1-2/tmp", "name": "step"}]}})
        self.assertEqual((sampling["id"], elicitation["id"]), ("s1", "e1"))
        self.assertIn("error", sampling)
        self.assertIn("error", elicitation)
        self.assertEqual(self.said(self.session), [])
        self.client(id=2, method="resources/list")
        self.client(method="notifications/roots/list_changed")
        self.assertEqual(self.said(self.server), [])
        self.assertIn("error", self.said(self.session)[0])
        self.answer(method="notifications/resources/updated", params={"uri": "file:///home/ivy/notes.md"})
        self.answer(method="notifications/message", params={"level": "info", "data": "x"})
        self.assertEqual([m["method"] for m in self.said(self.session)], ["notifications/message"])

    def test_the_end_leaves_no_process_of_the_step_s_scope_and_none_of_another(self):
        """The filter's end ends its server, then each other process of its own step scope, by the kernel's list of
        that scope, once; where it runs in another scope, it ends nothing there."""
        def sleeper():
            return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stdin=subprocess.PIPE)
        server, chrome = sleeper(), sleeper()
        for p in (server, chrome):
            self.addCleanup(lambda p=p: (p.kill(), p.wait()))
        folder = Path(tempfile.mkdtemp(prefix="fleet-scope-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        scope = "/user.slice/app.slice/fleet-step-T-1-2.scope"
        (folder / "cgroup").write_text(f"0::{scope}\n")
        Path(folder, *scope.split("/"), "cgroup.procs").parent.mkdir(parents=True)
        Path(folder, *scope.split("/"), "cgroup.procs").write_text(f"{os.getpid()}\n{chrome.pid}\n")
        fleet.step_scope_kill("T-1-3", cgroup=str(folder / "cgroup"), root=str(folder))
        self.assertIsNone(chrome.poll())
        real = fleet.step_scope_kill
        kill = lambda key: real(key, cgroup=str(folder / "cgroup"), root=str(folder))
        f = fleet.StepFilter("/run/user/4100/fleet-step/T-1-2", server, io.BytesIO(), io.BytesIO(),
                             exit=self.exits.append)
        with patch.object(fleet, "step_scope_kill", kill):
            f.end(0)
            f.end(1)
        self.assertEqual(self.exits, [0])
        self.assertIsNotNone(server.wait(10))
        self.assertIsNotNone(chrome.wait(10))

    def test_a_second_end_waits_in_another_thread_and_returns_in_the_same_one(self):
        """The end runs once, to its kill of the scope's processes: an end that another thread starts meanwhile (the
        session's input ends while the server's side ends the step) waits, so that Python's own exit never cuts the
        first one short with Chrome still running; one in the same thread (a signal during the end) returns."""
        release, killed, exits, inner = threading.Event(), [], [], []

        class Server:
            stdin = io.BytesIO()

            def terminate(self):
                pass

            def wait(self, timeout=None):
                step.end(1)                 # a signal in this thread, during the end
                inner.append("returned")
                release.wait(10)
        step = fleet.StepFilter("/run/user/4100/fleet-step/T-1-2", Server(), io.BytesIO(), io.BytesIO(),
                                exit=exits.append)
        with patch.object(fleet, "step_scope_kill", killed.append):
            first = threading.Thread(target=step.end, args=(0,), daemon=True)
            first.start()
            for _ in range(200):
                if inner:
                    break
                time.sleep(0.01)
            second = threading.Thread(target=step.end, args=(0,), daemon=True)
            second.start()
            second.join(0.5)
            self.assertTrue(second.is_alive())
            release.set()
            first.join(10)
        self.assertEqual((inner, killed, exits), (["returned"], ["T-1-2"], [0]))
        self.assertTrue(second.is_alive())

    def test_an_end_whose_streams_a_signal_left_locked_still_ends_the_scope(self):
        """A signal in the middle of a write leaves its stream locked: its close and its flush raise RuntimeError. The
        end goes on: the scope's processes end, and so does the process. So it does where a write of another thread
        holds the session's lock and waits for ever (a full pipe): the end leaves the flush out, which would wait for
        that lock."""
        class Locked:
            def write(self, data):
                return len(data)

            def close(self):
                raise RuntimeError("reentrant call inside <_io.BufferedWriter name='<stdout>'>")

            flush = close
        killed, exits = [], []
        server = types.SimpleNamespace(stdin=Locked(), terminate=lambda: None, wait=lambda timeout=None: 0)
        step = fleet.StepFilter("/run/user/4100/fleet-step/T-1-2", server, io.BytesIO(), Locked(), exit=exits.append)
        with patch.object(fleet, "step_scope_kill", killed.append):
            step.end(0)
        self.assertEqual((killed, exits), (["T-1-2"], [0]))

        class Waits:
            def flush(self):
                with step.session_lock:     # as a write of the session's stream would
                    pass
        killed.clear()
        exits.clear()
        step = fleet.StepFilter("/run/user/4100/fleet-step/T-1-2", server, io.BytesIO(), Waits(), exit=exits.append)
        step.session_lock.acquire()         # another thread's write, which waits for ever
        ending = threading.Thread(target=step.end, args=(0,), daemon=True)
        with patch.object(fleet, "step_scope_kill", killed.append):
            ending.start()
            ending.join(10)
        self.assertFalse(ending.is_alive())
        self.assertEqual((killed, exits), (["T-1-2"], [0]))

    def test_a_step_line_that_leaves_root_s_ports_file_ends_the_step_and_its_proxy_takes_no_connection(self):
        """Door's MUSTs 3 and 4 on the step port's part 3: an older writer's rewrite of root's ports file takes the
        step lines away with the table rules that keep a step port for its agent, and so does a Mac that stops writing
        them; from then on only the step's own check fences the port. StepLine holds while root's file gives the agent
        this port, and a row of the agent's own (the proof tries and stops the steps of the rows' agents only), reads
        the file again at each change of it, and once it does not hold, it never holds again; the proxy then takes no
        connection, and the filter's watch ends the step, also where its own look fails."""
        folder = Path(tempfile.mkdtemp(prefix="fleet-line-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        ports = folder / "ports"

        def write(text):
            (folder / "ports.new").write_text(text)
            os.replace(folder / "ports.new", ports)
        write("fleet-ivy 9300 5910\nfleet-ivy step 9512\n")
        with patch.object(fleet.lifecycle.pwd, "getpwuid", lambda uid: types.SimpleNamespace(pw_name="fleet-ivy")), \
                patch.object(fleet.lifecycle, "kept_ports", lambda conf=None, root="": set()):
            line = fleet.StepLine(9512, str(ports))
            self.assertTrue(line.still())
            self.assertFalse(fleet.StepLine(9513, str(ports)).still())
            write("fleet-ivy 9300 5910\n")                 # an older writer's rewrite: no step line
            self.assertFalse(line.still())
            write("fleet-ivy 9300 5910\nfleet-ivy step 9512\n")
            self.assertFalse(line.still())                  # gone once is gone
            write("fleet-kai 9301 5911\nfleet-ivy step 9512\n")
            self.assertFalse(fleet.StepLine(9512, str(ports)).still())     # a step line with no row of the agent's
        ended, looks = [], iter([True, True, False])
        with contextlib.redirect_stderr(io.StringIO()) as log:
            fleet.step_line_watch(types.SimpleNamespace(still=lambda: next(looks)),
                                  types.SimpleNamespace(end=ended.append), every=0)
        self.assertEqual(ended, [0])
        self.assertIn("left root's ports file", log.getvalue())

        def fails():
            raise OSError("a look that fails")
        with self.assertRaises(OSError), contextlib.redirect_stderr(io.StringIO()) as log:
            fleet.step_line_watch(types.SimpleNamespace(still=fails), types.SimpleNamespace(end=ended.append), every=0)
        self.assertEqual(ended, [0, 0])
        self.assertIn("the watch of this step's line failed (OSError)", log.getvalue())
        holds = [True]
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        self.addCleanup(listener.close)
        proxy = fleet.StepProxy("", uid=4100, resolve=lookup({"www.example.test": ["10.0.0.7"]}),
                                connect=lambda f, a: None, peer=lambda conn: 4100, own=(), line=lambda: holds[0])
        threading.Thread(target=proxy.serve, args=(listener,), daemon=True).start()
        for holding, starts in ((True, b"HTTP/1.1 403 "), (False, b"")):
            holds[0] = holding
            with socket.create_connection(listener.getsockname(), timeout=10) as client:
                answer = b""
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    client.sendall(b"CONNECT www.example.test:443 HTTP/1.1\r\n\r\n")
                    answer = client.recv(64)
            self.assertTrue(answer.startswith(starts) if starts else answer == b"", (holding, answer))

    def test_no_filter_starts_where_the_hub_s_name_has_no_address(self):
        """Interface item 5: with no address of the hub's name at the filter's start, the hub's number would pass the
        proxy, so the step has no browser at all: no server and no Chrome start."""
        folder = Path(tempfile.mkdtemp(prefix="fleet-filter-"), "T-1-2")
        folder.mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(folder.parent, True))
        started = []

        def no_name(*args, **kwargs):
            raise socket.gaierror(socket.EAI_NONAME, "no such name")
        with patch.object(fleet.socket, "getaddrinfo", no_name), \
                patch.object(fleet.subprocess, "Popen", lambda *a, **k: started.append(a)):
            for hub in ("hub.example.test", ""):
                with self.assertRaises(SystemExit):
                    fleet.cmd_step_browser([str(folder), hub, "9550", sys.executable])
        self.assertEqual(started, [])

    def test_a_step_port_that_another_program_holds_gives_no_browser(self):
        """The part "the step port": the proxy listens only on the agent's own step port, never on another; where
        another program holds that port, the filter does not start, and neither do its server and its Chrome, which
        would send the step's requests to that program (fail closed); nor where root's ports file does not give the
        agent that port (Door's MUST 3 on the step port's part 3: no step line, no proxy), nor where the live proof
        has no verdict `holds` for that port now (MUST 2: the session starts its filter after the helper's check, and
        again later), read while it holds the lock of its step port, which the proof's listener holds while it holds
        that port for its try. That lock is the step's own, by the agent's uid: one that stays taken starts nothing and
        binds nothing, and the lock that the agent's own browser start holds for long keeps no step waiting."""
        folder = Path(tempfile.mkdtemp(prefix="fleet-filter-"), "T-1-2")
        folder.mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(folder.parent, True))
        port, started, proof, read = free_step_port(), [], [True], []
        locks = folder.parent / str(os.getuid()) / "fleet-browser"
        locks.mkdir(parents=True)
        squatter = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(squatter.close)
        squatter.bind(("127.0.0.1", port))
        squatter.listen(1)

        def held(name):                 # True where that lock is taken now, by another descriptor
            with open(locks / name, "a") as probe:
                try:
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return False
                except OSError:
                    return True

        def holds(user, at):
            read.append(held("step.lock"))
            return proof[0] and user == pwd.getpwuid(os.getuid()).pw_name and at == port

        def refused(words):
            with self.assertRaises(SystemExit) as said:
                fleet.cmd_step_browser([str(folder), "127.0.0.1", str(port), sys.executable])
            self.assertIn(words, str(said.exception.code))
        with patch.object(fleet.subprocess, "Popen", lambda *a, **k: started.append(a)), \
                patch.object(fleet, "STEP_RUN", str(folder.parent)), patch.object(fleet, "STEP_BIND_WAIT", 0.3), \
                patch.object(fleet, "step_port", lambda path=None, port=port: port), \
                patch.object(fleet, "browser_step_proof_holds", holds):
            with open(locks / "port.lock", "a") as browser:
                fcntl.flock(browser, fcntl.LOCK_EX)             # the agent's own browser starts meanwhile
                refused(f"the step port {port} is taken")       # a whole and right list of words
            self.assertEqual(read, [True])                      # the proof, read under the step's own lock
            squatter.close()
            with patch.object(fleet, "step_port", lambda path=None: None):
                refused(f"does not give this agent the step port {port}")
            proof[0] = False
            refused(fleet.STEP_NO_PROOF)
            proof[0] = True
            with open(locks / "step.lock", "a") as keeper:
                fcntl.flock(keeper, fcntl.LOCK_EX)              # the proof's listener holds the step port
                refused("the lock of its step port stayed taken for 0.3 s")
            free = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(free.close)
            free.bind(("127.0.0.1", port))                      # nothing of the filter's holds the port
            free.close()
            for port in ("9600", "0"):                                       # no step port, the kernel's choice
                with self.assertRaises(SystemExit, msg=port) as said:
                    fleet.cmd_step_browser([str(folder), "127.0.0.1", port, sys.executable])
                self.assertIn("needs the folder of a browser step", str(said.exception.code))
        self.assertEqual(started, [])

    def test_the_filter_holds_the_step_s_proxy_and_its_server_gets_that_proxy(self):
        """`fleet.py step-browser`: the server starts with --proxyServer at the end of its arguments, at the filter's
        own proxy on the agent's step port that it was given, which refuses loopback (where the kernel's table of
        sockets is there to say who asks: on a Mac the proxy answers nobody), and with that proxy for its own requests;
        the filter answers the server's roots and sampling itself and passes the session's requests. It ends with its
        server when the session's input ends, when a signal comes, and when its step line leaves root's ports file
        (Door's MUST 3 on the step port's part 3), and then nothing listens on the step port."""
        for ending in ("input", "signal", "line"):
            folder = Path(tempfile.mkdtemp(prefix="fleet-filter-"), "T-1-2")
            (folder / "tmp").mkdir(parents=True)
            self.addCleanup(lambda folder=folder: __import__("shutil").rmtree(folder.parent, True))
            said, fixed, ports = folder / "server-args", free_step_port(), folder.parent / "ports"
            ports.write_text("step\n")
            step = subprocess.Popen([sys.executable, "-E", "-s", "-c", STEP_FILTER, fleet.KIT, str(ports), str(fixed),
                                     "step-browser", str(folder), "127.0.0.1", str(fixed), sys.executable, "-c",
                                     STEP_SERVER, str(said)],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.addCleanup(lambda step=step: (step.kill(), step.wait()))
            for _ in range(400):
                if said.exists() and said.read_text():
                    break
                time.sleep(0.05)
            server = json.loads(said.read_text())
            self.assertEqual(server["args"][-1], f"--proxyServer=127.0.0.1:{fixed}", ending)
            port = fixed
            self.assertEqual((server["proxy"], server["node"]), (f"http://127.0.0.1:{port}", "1"))
            with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
                answer = b""
                with contextlib.suppress(ConnectionResetError, BrokenPipeError):
                    client.sendall(b"CONNECT 127.0.0.1:22 HTTP/1.1\r\n\r\n")
                    answer = client.recv(64)
            self.assertTrue(answer.startswith(b"HTTP/1.1 403 ") or
                            (answer == b"" and not os.path.exists("/proc/net/tcp")), answer)
            step.stdin.write(b'{"jsonrpc":"2.0","id":5,"method":"ping"}\n')
            step.stdin.flush()
            self.assertTrue(select.select([step.stdout], [], [], 20)[0])
            self.assertEqual(json.loads(step.stdout.readline()),
                             {"jsonrpc": "2.0", "id": 5, "result": {"method": "ping"}})
            answered = Path(str(said) + ".answers")
            for _ in range(100):
                if answered.exists() and len(answered.read_text().splitlines()) == 2:
                    break
                time.sleep(0.05)
            answers = [json.loads(line) for line in answered.read_text().splitlines()]
            self.assertEqual([a["id"] for a in answers], ["r1", "s1"])
            self.assertEqual(answers[0]["result"]["roots"][0]["uri"], (folder / "tmp").as_uri())
            if ending == "input":
                step.stdin.close()
            elif ending == "signal":
                step.send_signal(signal.SIGTERM)
            else:                               # an older writer's rewrite of the file, with no step line
                (folder.parent / "ports.new").write_text("fleet-ivy 9300 5910\n")
                os.replace(folder.parent / "ports.new", ports)
            self.assertEqual(step.wait(20), 0, ending)
            with self.assertRaises(ConnectionRefusedError, msg=ending):
                socket.create_connection(("127.0.0.1", port), timeout=10).close()
            for _ in range(100):
                with contextlib.suppress(ProcessLookupError):
                    os.kill(server["pid"], 0)
                    time.sleep(0.05)
                    continue
                break
            with self.assertRaises(ProcessLookupError):
                os.kill(server["pid"], 0)


if __name__ == "__main__":
    unittest.main()
