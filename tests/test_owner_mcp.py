"""The owner's own MCP server (`owner_mcp.py`), against a fixture hub and never against a real fleet.

The whole claim of that server is that an agent with nothing but it can take a fleet from nothing to a machine with
an agent on it, and then read every check. `FromNothing` proves exactly that, end to end: a real MCP client over
standard input and output, the real claim listener of `hubsetup.py`, the real owner API of `hub.py` in process, and
the real join route for the machine that joins. `Install` proves the install path with a stand-in `ssh` that answers
as a machine does, because no test provisions a server, and `RootThroughSudo` runs the install and the join on the
stand-in server of test_hub_install, also as a user who is not root. `Refusals` and `NoSecret` prove what the server
must not do.
"""
import ast
import base64
import bz2
import contextlib
import errno
import gzip
import io
import lzma
import warnings
import zipfile
import zlib
import json
import os
import pathlib
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tracemalloc
import types
import unicodedata
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from unittest.mock import patch

import hashlib

import hub
import hubsetup
import owner_mcp
import test_servers
from test_hub_install import StandInServer
from test_servers import NEW, OWNER, STUDIO, Servers
from leftovers import ROOT, hub_source

HERE = pathlib.Path(ROOT)
SHELLS = [sh for sh in ("/bin/sh", "/bin/dash") if os.access(sh, os.X_OK)]     # this machine's, Debian's and Ubuntu's
# A test that reads a file of the apps skips where their folder is not: this checkout has app/ beside the hub, and the
# published repository, which a person clones to run these tests, never has it (publish.py publishes no file of it).
needs_the_apps = unittest.skipUnless((HERE / "app").is_dir(),
                                     "the apps' folder app/ is not in this tree (the published repository has none)")


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(cls(name) for cls in (Admin, Boundary, FromNothing, McpServers, Refusals,
                                                    Install, Progress, Lanes, SharedHead, RootThroughSudo,
                                                    NoSecret, Shape, Table,
                                                    Parity, Connect, SecretGive, ShareStanding, ShareStandingNoWorker,
                                                    VaultReading, GoogleConnect,
                                                    FolderGrant, Cloud, OwnFirewallRules, CompanyLogoFile, CopyWithAccessKey, ReleaseA,
                                                    RosterGeneration)
                              for name in cls.__dict__ if name.startswith("test_"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Refused(Exception):
    """A tool that answered with `isError`: the hub's own words, or the server's."""


# `tailscale status --json` of a Mac whose tailnet has the fixture hub (127.0.0.1) as an online peer (`tailnet_peer`)
LOOPBACK_TAILNET = {"BackendState": "Running", "Self": {"TailscaleIPs": ["100.64.0.2"]},
                    "Peer": {"nodekey:hub": {"TailscaleIPs": ["127.0.0.1"], "Online": True}}}


AUDITED = ("open", "os.listdir", "os.scandir", "os.chdir", "subprocess.Popen", "os.posix_spawn", "os.fork", "os.forkpty",
           "os.exec", "os.system", "pty.spawn")


class Client:
    """One MCP client of `owner_mcp.py`, over standard input and output, as the owner's agent is. Its home is this
    test's own, so the server's saved hub address and client label are the test's and not this Mac's, and so are the
    places of the file tools (owner_mcp.HOME_FOR_TESTS: they take the home of the user's record, not $HOME, so the
    server runs with its own main and that setting). A thread reads the server's output all the time, as Claude Code's
    client does, so that a test can send a request while a call runs: each message that came is in `said`, in its
    order, the notifications are in `notices` too, and `answer` takes the answer to one request. `every`: the seconds
    between two progress notifications of the server (owner_mcp.PROGRESS_EVERY), for a test that cannot wait 30
    seconds."""

    def __init__(self, test, hub_base=None, path=None, every=None, session=None, loopback_hub=False,
                 audit=None):
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="fleet-owner-mcp-"))
        test.addCleanup(shutil.rmtree, str(self.home), True)
        env = dict(os.environ, HOME=str(self.home))
        env.pop("FOUNDERIZER_HUB", None)
        # the AI session that runs the server (owner_mcp.session_label): the test's own, never the one of the Claude
        # Code session that runs these tests
        env.pop("CLAUDE_CODE_SESSION_ID", None)
        env.pop("CODEX_THREAD_ID", None)
        if session:
            env["CLAUDE_CODE_SESSION_ID"] = session
        if hub_base:
            env["FOUNDERIZER_HUB"] = hub_base
        if path:
            env["PATH"] = path + os.pathsep + env.get("PATH", "")
        # the same server, with its own main and the test's home for the places of the file tools
        # (`owner_mcp.HOME_FOR_TESTS`, which the home of the user's record gives otherwise)
        setup = f"owner_mcp.PROGRESS_EVERY = {every!r}; " if every is not None else ""
        if loopback_hub:
            # loopback_hub: the fixture hub listens on 127.0.0.1, which claim_hub and use_hub take only here, and only
            # as an online peer of this Mac's tailnet (`tailnet_peer`): a status of the test's, never this Mac's own
            setup += ("owner_mcp.HUB_NETWORKS += (ipaddress.ip_network('127.0.0.0/8'),); "
                      f"owner_mcp.tailscale_status = lambda: {LOOPBACK_TAILNET!r}; ")
        if audit:
            # audit: a file that gets a line for each process that the server starts and each file or folder that it
            # opens or lists, from Python's own audit events
            setup += (f"import os; log = os.open({str(audit)!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600); "
                      "sys.addaudithook(lambda event, args: os.write(log, (event + ' ' + ascii(args[:1]) + chr(10))"
                      f".encode()) if event in {AUDITED!r} else None); ")
        server = [sys.executable, "-c", f"import sys, ipaddress; sys.path.insert(0, {str(HERE)!r}); import owner_mcp; "
                                        f"{setup}owner_mcp.HOME_FOR_TESTS = {str(self.home)!r}; "
                                        "sys.exit(owner_mcp.main())"]
        self.proc = subprocess.Popen(server, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, env=env, cwd=str(HERE))
        self.number = 0
        self.said, self.notices, self.answers = [], [], {}
        self.came = threading.Condition()
        self.ended = None                           # why the output of the server ended
        self.listener = threading.Thread(target=self.listen, name="mcp-client", daemon=True)
        self.listener.start()
        test.addCleanup(self.close)

    def listen(self):
        ended = "the server said nothing more and stopped"
        for line in self.proc.stdout:
            try:
                said = json.loads(line)
            except ValueError:
                ended = f"the server wrote a line that is not JSON: {line[:300]!r}"
                break
            with self.came:
                self.said.append(said)
                if isinstance(said, dict) and "method" in said and "id" not in said:
                    self.notices.append(said)
                else:
                    self.answers[said.get("id") if isinstance(said, dict) else tuple(a.get("id") for a in said)] = said
                self.came.notify_all()
        with self.came:
            self.ended = ended
            self.came.notify_all()

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=10)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.listener.join(5)
        for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                pipe.close()
            except (OSError, ValueError):
                pass

    def write(self, message):
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def post(self, method, params=None, progress=False):
        """One request to the server, and its id, without its answer. `progress`: the request asks for progress, with
        its own id as the token, as Claude Code's client asks for each tool call (the MCP SDK's `onprogress`)."""
        self.number += 1
        message = {"jsonrpc": "2.0", "id": self.number, "method": method, "params": dict(params or {})}
        if progress:
            message["params"]["_meta"] = {"progressToken": self.number}
        self.write(message)
        return self.number

    def answer(self, mid, wait=None):
        """The answer to request `mid`. The notifications that came before it are in `notices` when this returns.
        `wait`: the seconds to wait for it, or None for as long as the server runs."""
        with self.came:
            self.came.wait_for(lambda: mid in self.answers or self.ended, wait)
            if mid in self.answers:
                return self.answers.pop(mid)
            ended = self.ended
        if not ended:
            raise AssertionError(f"no answer to request {mid} in {wait} seconds")
        raise AssertionError(f"{ended}: {self.proc.stderr.read()[-2000:]}")

    def send(self, method, params=None, notify=False, progress=False):
        """One message to the server, and its answer: `post` and `answer`. A notification has no answer."""
        if notify:
            self.write({"jsonrpc": "2.0", "method": method, "params": dict(params or {})})
            return None
        return self.answer(self.post(method, params, progress))

    def cancel(self, mid):
        """notifications/cancelled of request `mid`, as the MCP SDK sends it when its client ends a call: the user's
        Esc, or the client's own time limit."""
        self.send("notifications/cancelled", {"requestId": mid, "reason": "the client ended the call"}, notify=True)

    def progress(self, token):
        """The progress values that came for `token`, in their order."""
        return [n["params"]["progress"] for n in list(self.notices)
                if n.get("method") == "notifications/progress" and n.get("params", {}).get("progressToken") == token]

    def after_answer(self, mid):
        """The progress notifications for token `mid` that came after the answer to request `mid`: none, always."""
        said = list(self.said)
        at = next((n for n, m in enumerate(said) if isinstance(m, dict) and "method" not in m and m.get("id") == mid),
                  len(said))
        return [m for m in said[at + 1:] if isinstance(m, dict) and m.get("method") == "notifications/progress"
                and m.get("params", {}).get("progressToken") == mid]

    def start(self):
        answer = self.send("initialize", {"protocolVersion": owner_mcp.PROTOCOL, "capabilities": {},
                                          "clientInfo": {"name": "deterministic-test", "version": "1"}})
        self.send("notifications/initialized", notify=True)
        return answer["result"]

    def tools(self):
        return {t["name"]: t for t in self.send("tools/list")["result"]["tools"]}

    def call(self, _tool, /, _progress=False, **args):
        """One tool's answer: the `data` of its envelope (SPEC-V34 3.A1.1), or its refusal."""
        return self.envelope(_tool, _progress, **args)["data"]

    def envelope(self, _tool, /, _progress=False, **args):
        """One tool's whole envelope: {complete, data, source, trust} and its `meta` when it has one."""
        answer = self.send("tools/call", {"name": _tool, "arguments": args}, progress=_progress)
        result = answer["result"]
        text = result["content"][0]["text"]
        if result.get("isError"):
            raise Refused(text)
        out = json.loads(text)
        assert set(out) - {"meta"} == {"complete", "data", "source", "trust"}, out
        return out


class WithServer(Servers):
    """A fixture hub that an MCP client can reach: `Servers` gives the git-backed team.json, the join route and the
    server service's routes, and its owner address is 127.0.0.1, which a local subprocess calls from."""

    def setUp(self):
        super().setUp()
        self.assertEqual(OWNER, "127.0.0.1")        # the subprocess is the owner only because it calls from here
        self.hub_base = self.base

    def client(self, **kw):
        return Client(self, **dict({"hub_base": self.hub_base}, **kw))

    def started(self, **kw):
        client = self.client(**kw)
        client.start()
        return client

    def direct(self, _tool, **args):
        """The same tool, called in this process instead of over standard input and output. The test process calls
        the fixture hub from 127.0.0.1 too, so it is the owner in exactly the same way. It is here for the one
        thing a subprocess cannot show: what the server does when a patched read gives it a stale team.json."""
        owner_mcp.TOOLS.update({t["name"]: t for t in owner_mcp.tools()})
        owner_mcp.GENERATION["db"] = None
        with patch.dict(os.environ, {"FOUNDERIZER_HUB": self.hub_base}), \
                patch.object(owner_mcp, "HOME", pathlib.Path(tempfile.mkdtemp(prefix="fleet-direct-"))) as home:
            self.addCleanup(shutil.rmtree, str(home), True)
            with patch.object(owner_mcp, "CLIENT_FILE", home / "client"), \
                    patch.object(owner_mcp, "HUB_FILE", home / "hub"):
                text, bad = owner_mcp.call_tool(_tool, args)
        if bad:
            raise Refused(text)
        return json.loads(text)


class Shape(WithServer):
    """What the server is before it does anything: a server an MCP client can list, and one hub to read."""

    def test_an_mcp_client_lists_the_tools_and_each_one_is_a_route_of_the_owner_api(self):
        client = self.client()
        hello = client.start()
        self.assertEqual(hello["serverInfo"]["name"], "founderizer-owner")
        self.assertEqual(hello["protocolVersion"], owner_mcp.PROTOCOL)
        self.assertEqual(hello["capabilities"]["tools"], {"listChanged": False})
        self.assertIn("owner API", hello["instructions"])
        tools = client.tools()
        self.assertEqual(set(tools), {t["name"] for t in owner_mcp.tools()})
        for name, t in tools.items():
            self.assertTrue(t["description"].strip(), name)
            self.assertEqual(t["inputSchema"]["type"], "object", name)
            self.assertFalse(t["inputSchema"]["additionalProperties"], name)
            for needed in t["inputSchema"]["required"]:
                self.assertIn(needed, t["inputSchema"]["properties"], f"{name}.{needed}")
        self.assertEqual(client.send("ping")["result"], {})
        self.assertEqual(client.send("resources/list")["result"], {"resources": []})
        self.assertEqual(client.send("prompts/list")["result"], {"prompts": []})
        self.assertIn("Method not found", client.send("nothing/here")["error"]["message"])

    # One hub route whose ui_command label is not its path: the label names the idempotency row, the path is this.
    LABEL_PATHS = {"/ui/attachment_keep": "/ui/attachments/{}/keep"}

    @staticmethod
    def norm(route):
        return re.sub(r"\{[^}]*\}", "{}", route).rstrip("/")

    @classmethod
    def hub_routes(cls):
        """Every owner command route of the hub, by the label its own `ui_command` call gives, with the fields that
        route accepts and the handler's name. The hub is the list; nothing here is kept by hand."""
        src = hub_source()
        found = {}
        for m in re.finditer(r"\n    def (ui_\w+)\(self[^)]*\):(.*?)(?=\n    def |\Z)", src, re.S):
            name, body = m.group(1), m.group(2)
            label = re.search(r'ui_command\(\s*f?"([^"]+)"', body)
            if not label:
                continue
            fields = set()
            for pattern in (r"self\.only\(data,\s*\(([^)]*)\)", r"self\.integration_base\(data,\s*\(([^)]*)\)",
                            r"set\(data\)\s*-\s*\{([^}]*)\}"):
                for got in re.finditer(pattern, body):
                    fields |= {x.strip().strip("\"'") for x in got.group(1).split(",") if x.strip()}
            fields -= {"request_id", "db", "base_sha256"}
            route = cls.norm("/ui/" + label.group(1))
            found[cls.LABEL_PATHS.get(route, route)] = (name, {f for f in fields if f and " " not in f})
        return found

    def test_every_owner_command_route_is_a_tool_here_or_is_left_out_for_a_reason(self):
        """Does this server have all the admin actions? The hub's own `ui_command` calls are the list of owner
        command routes, so the answer is read from the hub and not from a list kept by hand. A new owner route makes
        this fail until somebody decides whether it belongs here, which is the only way the answer stays true."""
        routes = self.hub_routes()
        mine = {self.norm(m.group(1)) for m in re.finditer(r'"(/ui/[^"]*)"', (HERE / "owner_mcp.py").read_text())}
        self.assertGreater(len(routes), 50, "the owner API should have more routes than this: check the pattern")
        mine.update(self.norm(op["path"]) for op in owner_mcp.python_operations())
        missing = sorted(set(routes) - mine - set(owner_mcp.NOT_TOOLS))
        self.assertEqual(missing, [], f"owner routes that are neither a tool nor in NOT_TOOLS: {missing}")
        src = hub_source()
        for route, why in owner_mcp.NOT_TOOLS.items():      # and a reason that names no real route is stale
            self.assertTrue(why.strip(), route)
            if route in routes:
                continue
            # /ui/restore and /ui/owner/enroll read their own bodies instead of going through ui_command, so they
            # are found in the dispatch itself. A route in NOT_TOOLS that is in neither place is gone from the hub.
            parts = ", ".join(f'"{p}"' for p in route.strip("/").split("/") if p != "{}")
            whole = r"parts(?:\[:\d\])?\s*==\s*\[" + re.escape(parts) + r"\]"
            segs = route.strip("/").split("/")      # an id in the middle: its fixed parts around it, on one line
            middle = "{}" in segs[:-1] and r"parts\[:%d\]\s*==\s*\[%s\]" % (
                segs.index("{}"), re.escape(", ".join(f'"{p}"' for p in segs[:segs.index("{}")]))) + "".join(
                r".*parts\[%d\]\s*==\s*\"%s\"" % (i, re.escape(p)) for i, p in enumerate(segs)
                if i > segs.index("{}") and p != "{}")
            self.assertRegex(src, whole + (f"|{middle}" if middle else ""),
                             f"{route} is in NOT_TOOLS but is not an owner route any more")

    def test_every_field_an_owner_route_takes_can_be_sent_by_some_tool(self):
        """The drift a route list cannot see. A tool built with `plain` or `with_base` sends exactly the fields its
        own tuple names, so a field the hub gains is dropped in silence: the route still answers, and the setting
        the owner asked for is simply not there. This found `screen`, `runtime`, `vault` and `vault_create` on
        /ui/team/agents, four powers `agent_settings` named in its own words and could not send."""
        own = (HERE / "owner_mcp.py").read_text()
        sent = {}
        for op in owner_mcp.python_operations():
            if op["method"] == "POST":
                sent.setdefault(self.norm(op["path"]), set()).update(
                    op["body"], op.get("alternate_body", {}), op["path_fields"])
        checked, gaps = 0, {}
        for route, (name, fields) in sorted(self.hub_routes().items()):
            if route in owner_mcp.NOT_TOOLS:
                continue
            if route in sent:                       # built from a field tuple: the tuple is the whole body
                missing = fields - sent[route]
            else:                                   # built by a run function of its own: the name must appear
                missing = {f for f in fields if f'"{f}"' not in own}
            missing -= set(owner_mcp.APP_FIELDS.get(route, {}))      # a field that only the owner's app sends
            checked += 1
            if missing:
                gaps[route] = (name, sorted(missing))
        self.assertGreater(checked, 40, "too few routes compared: check the patterns")
        self.assertEqual(gaps, {}, f"fields of an owner route that no tool can send: {gaps}")

    def test_an_app_field_is_one_that_the_hub_takes_and_no_tool_sends(self):
        """APP_FIELDS takes a field out of the drift check above: a stale entry (a field that the route no longer
        takes, or that a tool sends after all) would hide a real drop of a field that the owner's agent needs."""
        own = re.sub(r"\nAPP_FIELDS = \{.*?\n\}", "", (HERE / "owner_mcp.py").read_text(), flags=re.S)
        routes = self.hub_routes()
        for route, fields in owner_mcp.APP_FIELDS.items():
            self.assertIn(route, routes, route)
            for field, reason in fields.items():
                self.assertIn(field, routes[route][1], (route, field))
                self.assertTrue(reason.strip(), (route, field))
                self.assertNotIn(f'"{field}"', own, (route, field))      # no tool sends it

    def test_what_this_server_repeats_from_the_hub_is_what_the_hub_says(self):
        """The enums in the released catalog must match the installed hub and lifecycle modules."""
        import lifecycle
        for name, repeated in owner_mcp.FROM_THE_HUB.items():
            module, _, attribute = name.partition(".")
            real = getattr({"hub": hub, "lifecycle": lifecycle}[module], attribute)
            self.assertEqual(tuple(repeated), tuple(real),
                             f"owner_mcp.FROM_THE_HUB[{name!r}] is not {name} any more")
        levels = dict(hub.RESOURCE_LEVELS)          # grant_access says every level in its own words
        words = next(t["description"] for t in owner_mcp.tools() if t["name"] == "grant_access")
        for kind, allowed in levels.items():
            for level in allowed:
                self.assertIn(level, words, f"grant_access does not name the {kind} level {level}")

    def test_every_page_of_fleet_read_is_a_get_route_the_hub_really_serves(self):
        """The one list this server keeps of the owner API. A page that names a route the hub does not serve would
        read as an empty fleet instead of a mistake, so the dispatch itself is the check: the GET dispatch only
        (`Handler.get`), and in it one condition with the route's length, every fixed part before its subject (three
        for /ui/mobile/chat/{agent}) and each fixed part after it (a page under /ui/mobile/ or /ui/tasks/<id>/ with a
        wrong part passed because another route had the same first two parts, or a POST route had the path). **And
        each page offers the words that its route reads, and no other** (PAGE_TAKES): a hub that records each word
        that a route reads gets every word of PAGE_QUERY. A word that a route did not read changed nothing, and the
        agent took the whole page for the narrowed one (`machines` read no `agent`, point 2 of the review of 20
        November 2026); a word left out is refused, and the agent cannot narrow the page. The schema offers those
        words and no other (it has no `name` for chat_link; its `since` is owner_chat's). A route that refuses its
        item before it reads its words, or reads one word only when another is absent, needs its own case here: the
        knowledge list has one file, so that the route reads `path` whether git gave the list in time or not."""
        dispatch = re.search(r"\n    def get\(self\):\n(.*?)\n    def ", hub_source(), re.S).group(1)
        read, page_now = {}, [None]

        class Recorded(dict):
            def get(self, key, default=None):
                read.setdefault(page_now[0], set()).add(key)
                return super().get(key, default)

            def __getitem__(self, key):
                read.setdefault(page_now[0], set()).add(key)
                return super().__getitem__(key)

            def __contains__(self, key):
                read.setdefault(page_now[0], set()).add(key)
                return super().__contains__(key)
        route = hub.Handler.route

        def recorded(handler):
            parts, words = route(handler)
            return parts, Recorded(words)
        query = {word: "1" if word in ("after", "before", "since", "limit") else "manager"
                 for word in owner_mcp.PAGE_QUERY}
        # The words that a page's route reads and that fleet_read refuses on purpose: /ui/state's `since` is the cursor
        # of an app's cache (feature ui_state_stream), which needs `db` above 0 and gives a delta that only a cache of
        # the snapshot before it can apply. An agent reads the whole state.
        kept_out = {"state": {"since"}}
        listed = [{"path": "knowledge/owner/none.md", "scope": "owner"}]
        # Release B's two lists (SPEC-V34 3.B1 and 3.B2) refuse a word that they do not take before they read any, so
        # one call with every word reads none of them: their declared words, below
        lists = {"tasks": "ui_tasks", "knowledge_list": "ui_knowledge_list"}
        with patch.object(hub.Handler, "route", recorded), patch.object(hub, "knowledge_entries", lambda: listed):
            for page, (path, about) in owner_mcp.PAGES.items():
                parts = [p for p in path.split("/") if p]
                self.assertTrue(about.strip(), page)
                subject = next((i for i, p in enumerate(parts) if p.startswith("{")), None)
                if subject is None:
                    found = re.search(r'parts == \[' + ", ".join(f'"{p}"' for p in parts) + r'\]', dispatch)
                else:
                    head = re.escape(f"len(parts) == {len(parts)} and parts[:{subject}] == [") + \
                        ", ".join(f'"{p}"' for p in parts[:subject]) + r"\]"
                    tail = "".join(rf'(?=.*parts\[{i}\] (== "{p}"|in \([^)]*"{p}"))' for i, p in enumerate(parts)
                                   if i > subject)
                    found = re.search(head + tail, dispatch)
                self.assertTrue(found, f"{page}: the hub has no GET route {path}")
                page_now[0] = page
                address = path.replace("{id}", "1").replace("{agent}", "manager").replace("{name}", "nobody")
                address = address.replace("{stop_uid}", "00000000-0000-4000-8000-000000000001")
                with contextlib.suppress(urllib.error.HTTPError):
                    urllib.request.urlopen(self.base + address + "?" + urllib.parse.urlencode(
                        dict(query, db="test-generation")), timeout=30).close()
                if page == "events":
                    # The slice parameters above require event_id. Also exercise the original forward poll.
                    with contextlib.suppress(urllib.error.HTTPError):
                        urllib.request.urlopen(self.base + address + "?db=test-generation&after=1&limit=1",
                                               timeout=30).close()
                if page in owner_mcp.PAGE_CLEAN or page in lists:
                    continue                # Release A's pages and Release B's lists: their declared words, below
                words, kept = read.get(page, set()), kept_out.get(page, set())
                self.assertLessEqual(kept, words, f"{page}: {path} no longer reads a word that kept_out names")
                # db is the generation of every read, which the adapter sends itself; a page takes it from the caller
                # only where PAGE_TAKES names it (a cursor of Release A)
                self.assertEqual(sorted(words & set(owner_mcp.PAGE_QUERY) - kept - {"db"}),
                                 sorted(set(owner_mcp.PAGE_TAKES.get(page, ())) - {"db"}),
                                 f"{page}: the words that {path} reads")
        self.assertLessEqual(set(owner_mcp.PAGE_TAKES), set(owner_mcp.PAGES))
        # **Release A's pages** (PAGE_CLEAN) check the combination of their words before they read one (a slice needs
        # its digest, a section takes its own words), so one call with every word reads none of them. Each page's
        # words are the hub's own declared set instead, with db, and with clean_hidden, which the adapter sends
        # itself through MCP; the staged filters of before (profiles' agent, the lists' agent, before and limit) are
        # in PAGE_TAKES now.
        src = hub_source()

        def allowed(path_id, mode, word):
            values = {"agent": "manager", "state": "open"}
            try:
                hub.need_read_params(path_id, dict({word: values.get(word, "1")}, **mode))
            except hub.Refusal as e:
                return "combination" not in str(e)
            return True
        modes = ({}, {"section": "talk"}, {"section": "versions"}, {"field": "x", "card_sha256": "0" * 64},
                 {"section": "version_field", "field": "x", "card_sha256": "0" * 64, "version_index": "0"})
        probed = set(owner_mcp.PAGE_QUERY) | {"clean_hidden"}
        need = {word for mode in modes for word in probed if allowed("1", mode, word)}
        needs = {word for word in probed if allowed(None, {}, word)}
        self.assertIn('applied=sorted(query.keys() & {"clean_hidden", "limit", "before"})', src)
        self.assertIn('page["applied"] = [key for key in ("clean_hidden", "after", "limit") if key in query]', src)
        declared = {"needs": needs, "need": need, "task_detail": set(hub.PHONE_TASK_PARAMS),
                    "ended_tasks": {"clean_hidden", "limit", "before"}, "team_agent": {"clean_hidden"},
                    "team_lines": {"clean_hidden"}, "command": {"clean_hidden"},
                    "chat_stop": {"clean_hidden", "after", "limit"}, "profiles": set(hub.PROFILES_READ),
                    "goal": set(hub.GOAL_READ), "responsibilities": set(hub.DUTY_LIST_KEYS),
                    "responsibility": set(hub.DUTY_DETAIL_KEYS), "triggers": set(hub.TRIGGERS_READ),
                    "trigger": set(hub.TRIGGER_READ)}
        self.assertEqual(set(declared), set(owner_mcp.PAGE_CLEAN))
        for page, handler in lists.items():
            body = re.search(r"\n    def " + handler + r"\(self, query\):\n(.*?)\n    def ", src, re.S).group(1)
            filters = re.search(r"owner_list_limit\(query, \{([^}]*)\}", body).group(1)
            self.assertEqual(sorted(owner_mcp.PAGE_TAKES[page]),
                             sorted(set(re.findall(r'"(\w+)"', filters)) | {"db", "limit"}), page)
            self.assertIn('query.keys() - filters - {"db", "limit", "clean_hidden", "mcp_pack"}', src)
        for page, words in declared.items():
            self.assertEqual(sorted(set(owner_mcp.PAGE_TAKES[page]) | {"clean_hidden"}),
                             sorted(words | {"db"}), f"{page}: the words that its route declares")
        # The schema has no `name` in this release: see PAGE_QUERY's comment.
        schema = next(t for t in owner_mcp.tools() if t["name"] == "fleet_read")["inputSchema"]["properties"]
        self.assertEqual(set(schema), {"page"} | {w for page in owner_mcp.PAGES for w in owner_mcp.page_words(page)} - {"name"})
        self.assertEqual(schema["since"], {"type": "number"})       # owner_chat's cursor is a time: an integer cuts it

    def test_without_a_hub_every_tool_says_how_to_get_one(self):
        client = self.client(hub_base=None)
        client.start()
        self.assertIsNone(client.call("which_hub")["hub"])
        for name, args in (("fleet_overview", {}), ("fleet_read", {"page": "state"}), ("send_message", {"text": "x"}),
                           ("take_release", {})):
            with self.assertRaises(Refused) as caught:          # each with its own words: fleet_read refuses others
                client.call(name, **args)
            self.assertIn("does not know a hub yet", str(caught.exception))
            self.assertIn("install_hub", str(caught.exception))


class FromNothing(WithServer):
    """Nothing to a machine with an agent on it, and then every check — with one MCP server and nothing else."""

    def claim_listener(self):
        """The real claim listener of `hubsetup.py`, with one code, on the hub's own address and port, as an install
        and `sh hub.sh --reclaim` give it (hubsetup.py HubPause): the fixture hub stops for the time of the claim and
        starts again on the same port when the listener has its owner. It answers once and stops, exactly as it does
        at the end of a hub install."""
        raw, shown = hubsetup.new_code()
        port, handler, kind = self.server.server_port, self.server.RequestHandlerClass, type(self.server)
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        # The listener binds here, and says the hub's own address, which is another machine: the claim refuses a
        # code that comes from the hub itself, so the owner's Mac and the hub are never the same address.
        server = hubsetup.ClaimServer(("127.0.0.1", port), "127.0.0.2", port,
                                      hashlib.sha256(raw.encode()).hexdigest())
        server.timeout = 1
        self.addCleanup(server.server_close)

        def serve():
            end = time.monotonic() + 30
            try:
                while server.owner is None and time.monotonic() < end:
                    server.handle_request()
            finally:            # the hub starts again on its port, as HubPause starts it (tearDown stops this one)
                server.server_close()
                self.server = kind(("127.0.0.1", port), handler)
                self.server.socket.listen(hub.HubServer.request_queue_size)
                self.server.socket.settimeout(1)      # as in OwnerAPI.setUp
                self.server.busy, self.server.idle = 0, threading.Condition()
                self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02},
                                               daemon=True)
                self.thread.start()
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        return shown, port, server

    def test_an_agent_with_only_this_server_claims_a_hub_adds_a_machine_and_puts_an_agent_on_it(self):
        # no hub named before the claim (no FOUNDERIZER_HUB): claim_hub makes only this Mac's first hub
        client = self.client(hub_base=None, loopback_hub=True)
        # install_hub's network step kept the new hub's keys for its address: claim_hub takes only that address
        (client.home / ".founderizer").mkdir(exist_ok=True)
        (client.home / ".founderizer" / "known_hosts").write_text(
            "203.0.113.9@127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhvc3RLZXlPZlRoZU5ld0h1Yg\n")
        # and install_log read the claim's port for that number in the install's own log: the fixture hub's port
        (client.home / ".founderizer" / "claim-ports").write_text(json.dumps({"127.0.0.1": self.server.server_port}))
        client.start()
        code, claim_port, listener = self.claim_listener()

        # 1. The claim: the one-time code goes back from this Mac, to the hub's own port, and the address of that
        # call is the owner's.
        self.assertEqual(claim_port, int(self.base.rsplit(":", 1)[1]))
        claimed = client.call("claim_hub", address="127.0.0.1", claim_code=code, claim_port=claim_port)
        self.assertEqual(listener.owner, "127.0.0.1")
        self.assertEqual(claimed["hub"], self.base)
        self.assertEqual(claimed["generation"], "test-generation")
        self.assertEqual((client.home / ".founderizer" / "hub").read_text().strip(), self.base)
        self.assertEqual(client.call("which_hub")["reads_owner_api"], True)

        # 2. It reads the fleet it now owns: through MCP on a hub with owner_mcp_briefing, the bounded briefing by
        # default (SPEC-V34 3.A3.1), and with compact false the overview of before
        brief = client.envelope("fleet_overview")
        self.assertEqual((brief["source"], brief["data"]["db"], brief["data"]["applied"]),
                         ("hub", "test-generation", ["clean_hidden", "mcp_pack"]))
        self.assertEqual({a["name"] for a in brief["data"]["agents"]["items"]}, {"manager", "vps", "studio", "lead"})
        self.assertNotIn("_mcp_meta", brief["data"])
        seen = client.call("fleet_overview", compact=False)
        self.assertEqual(seen["hub"], self.base)
        self.assertEqual({a["name"] for a in seen["agents"]}, {"manager", "vps", "studio", "lead"})
        self.assertEqual(seen["health"]["db"], "test-generation")
        self.assertIn("servers", seen["features"])

        # 3. Add a machine: the hub's own one-time join line, which that machine then runs.
        line = client.call("add_machine", kind="mac")
        self.assertEqual((line["name"], line["kind"]), ("", "mac"))
        self.next_name = "mini"                 # the machine's name in Tailscale, which the join takes
        self.assertIn("FLEET_JOIN=", line["line"])
        self.assertRegex(line["code"], r"^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$")
        self.assertEqual(self.join(line["code"], source=NEW, kind="mac", user="dana")[0], 200)
        self.assertEqual(self.reading("mini", source=NEW)[0], 200)

        after = client.call("fleet_read", page="servers")
        mini = {s["name"]: s for s in after["servers"]}["mini"]
        self.assertEqual((mini["kind"], mini["address"], mini["available"]), ("mac", NEW, True))
        self.assertEqual(mini["agents"], [])

        # 4. An agent on it: one commit of team.json and its profile, and the install job.
        made = client.call("add_agent", server="mini", agent="scout", runtime="claude", role="worker",
                           reports_to="manager", spelling="ScOut")
        self.assertEqual((made["agent"], made["server"], made["runtime"]), ("scout", "mini", "claude"))
        self.assertEqual(self.origin_team()["agents"]["scout"]["machine"], "mini")
        # the name as the owner typed it reaches the hub (owner feature agent_spelling), and the overview gives it, so
        # that the client names the agent as the owner reads it. Bugs: the tool drops the field, or the overview does
        self.assertEqual(self.origin_team()["agents"]["scout"]["spelling"], "ScOut")
        listed = {a["name"]: a for a in client.call("fleet_overview", compact=False)["agents"]}
        self.assertEqual((listed["scout"].get("spelling"), "spelling" in listed["manager"]), ("ScOut", False))
        self.assertEqual(self.origin_team()["agents"]["scout"]["active"], False)
        self.assertIn("scout", [p["agent"] for p in client.call("fleet_read", page="profiles")["profiles"]])
        with_agent = {s["name"]: s for s in client.call("fleet_read", page="servers")["servers"]}["mini"]
        self.assertEqual(with_agent["agents"], ["scout"])
        self.assertEqual(with_agent["job"]["kind"], "install")
        self.assertEqual(with_agent["job"]["agent"], "scout")

        # 5. Turning it on is the owner's own last step, and the hub holds it until that machine has checked
        #    itself. The refusal says what is still missing, so the agent can see it and act on it.
        with self.assertRaises(Refused) as caught:
            client.call("activate_agent", agent="scout", active=True)
        self.assertIn("ScOut cannot be activated yet.", str(caught.exception))     # by the owner's spelling
        left = json.loads(str(caught.exception).split("\n", 1)[1])["missing"]
        self.assertEqual({item["kind"] for item in left}, {"machine", "check"})
        self.assertIn("Check this server", " ".join(item["detail"] for item in left))
        self.assertEqual(self.origin_team()["agents"]["scout"]["active"], False)

        # And an agent that is already on is turned off through the same route, in one commit of team.json.
        off = client.call("activate_agent", agent="studio", active=False)
        self.assertEqual([c["field"] for c in off["changed"]], ["active"])
        self.assertEqual(self.origin_team()["agents"]["studio"]["active"], False)
        self.assertEqual([a["active"] for a in client.call("fleet_read", page="state")["agents"]
                          if a["name"] == "studio"], [False])

    def test_it_reads_every_check_afterwards(self):
        """Every page of the owner API this server names, on a fleet that has a machine, an agent, a goal, a duty
        and a Needs-you item. A page about a thing that does not exist must still reach its route and come back with
        the hub's own words, never with a transport failure or a 403."""
        client = self.started()
        self.joined("mini", kind="mac", source=NEW)
        client.call("add_agent", server="mini", agent="scout", runtime="claude", role="worker")
        goal, duty, need = self.some_work()
        reached, missing = {}, {}
        for page, (path, _) in owner_mcp.PAGES.items():
            args = {"page": page}
            if "{id}" in path:
                args["id"] = {"goal": goal, "responsibility": duty}.get(page, 1)
            if "{agent}" in path:
                args["agent"] = "manager"
            if "{request_id}" in path:
                args["request_id"] = "00000000-0000-4000-8000-000000000001"
            if "{stop_uid}" in path:
                args.update(stop_uid="00000000-0000-4000-8000-000000000001", db="test-generation")
            if "{name}" in path:
                args["name"] = "nothing"        # the QR: the hub refuses it to the owner tools (UI-API.md 1.395)
            if page == "knowledge":
                args["path"] = "knowledge/owner/none.md"
            if page in ("agent_messages", "kpis"):
                args["agent"] = "manager"
            if page == "repo_work":
                args["repo"] = "acme/none"      # a repository that nobody holds: empty lists, and no refusal
            try:
                reached[page] = client.call("fleet_read", **args)
            except Refused as e:
                missing[page] = str(e)
        for page, words in missing.items():                 # a route that answered, about a thing that is not there
            # but the WhatsApp QR, whose read the hub refuses to the owner tools, which send no label on a read: by
            # their User-Agent (UI-API.md 1.395)
            self.assertRegex(words, r"\(409\): Only the owner can connect or disconnect a WhatsApp number"
                             if page == "chat_link" else r"\((400|404)\)", f"{page}: {words}")
        # Only a page about one named thing may be missing on this fleet, and every list must come back.
        self.assertLessEqual(set(missing), {"trigger", "conversation", "events", "artifacts", "knowledge",
                                            "chat_link", "chat_stop", "task_detail"}, missing)
        self.assertEqual(set(reached) | set(missing), set(owner_mcp.PAGES))
        self.assertLessEqual({"state", "machines", "servers", "team", "capacity", "health", "releases", "checks",
                              "triggers", "responsibilities", "resources", "profiles", "people", "conversations",
                              "chat_apps", "devices", "goal", "responsibility", "agent_messages", "notes", "homes",
                              "owner_chat"},
                             set(reached))
        self.assertEqual(reached["state"]["db"], "test-generation")
        self.assertEqual(reached["goal"]["goal"]["id"], goal)
        self.assertEqual(reached["responsibility"]["responsibility"]["id"], duty)
        self.assertEqual([n["id"] for n in reached["state"]["needs"]], [need])
        self.assertEqual({s["name"] for s in reached["servers"]["servers"]}, {"hub", "vps", "mac-studio", "mini"})
        self.assertTrue(reached["capacity"]["agents"])
        self.assertIn("scout", {line["agent"] for line in reached["team"]["lines"]})
        self.assertEqual(reached["health"]["db"], "test-generation")
        self.assertIn("releases", reached["releases"])
        self.assertEqual(reached["machines"]["db"], "test-generation")
        self.assertIn("resources", reached["resources"])
        self.assertIn("roles", reached["people"])
        self.assertIn("limit", reached["devices"])

    def some_work(self):
        """A goal, a duty and a Needs-you item, written by the agents that write them: version 1.20 took the owner's
        own writers out, so the owner says what he wants and the manager records it."""
        said, error = hub.call_tool("manager", "update_goal", {
            "title": "One paying customer", "text": "Get the first customer to pay.",
            "request_id": str(uuid.uuid4())})
        self.assertFalse(error, said)
        made, error = hub.call_tool("manager", "set_duty", {
            "agent": "vps", "text": "Watch the shop and put its failures right.",
            "request_id": str(uuid.uuid4())})
        self.assertFalse(error, made)
        raised, error = hub.call_tool("manager", "raise_needs_you", {
            "title": "Which card", "why": "the shop needs one", "what_to_do": "name the card", "reason": "money"})
        self.assertFalse(error, raised)
        return (hub.q1("SELECT id FROM goals ORDER BY id DESC")["id"],
                hub.q1("SELECT id FROM responsibilities ORDER BY id DESC")["id"],
                hub.q1("SELECT id FROM needs ORDER BY id DESC")["id"])

    def test_a_revision_command_and_a_press_of_stop_with_their_own_request_id_go_through_the_journal(self):
        """SPEC-V34 3.A2.3 and DECISIONS.md 2.1, against the real hub: goal_state with its own request_id and the db of
        fleet_overview is journaled, goes with compact_receipt and base_revision_auto, and is settled with the db and
        the revision that the hub committed; its retry with no db goes from the journal and the hub replays it; a db of
        another generation is refused before any request; a read with a db of no generation is the hub's change, and
        journals nothing; a press of Stop for an agent that the hub does not have is Rule B, and its entry goes. Bugs:
        a retry is the hub's command_reused because its revision moved; a command is journaled on a generation that
        it never ran on; an entry stays for ever after the hub proved that it ran nothing."""
        client = self.started()
        goal, duty, _need = self.some_work()
        db = client.call("fleet_overview")["db"]
        rid = str(uuid.uuid4())
        done = client.envelope("goal_state", id=goal, action="pause", request_id=rid, db=db)
        self.assertEqual((done["data"]["goal"]["state"], done["data"]["replayed"]), ("paused", False))
        place = client.home / ".founderizer" / owner_mcp.JOURNAL_FILE
        journal = json.loads(place.read_text())
        settled = journal["settled"]["\u001f".join(["goal_state", str(goal), rid])]
        self.assertEqual((journal["unresolved"], settled["orig_db"], settled["orig_rev"]),
                         ({}, db, done["data"]["committed_base_revision"]))
        self.assertEqual(stat.S_IMODE(place.stat().st_mode), 0o600)
        again = client.call("goal_state", id=goal, action="pause", request_id=rid)
        self.assertEqual((again["replayed"], again["request_id"]), (True, rid))
        with self.assertRaises(Refused) as caught:
            client.call("goal_state", id=goal, action="pause", request_id=rid, db="another-generation")
        self.assertIn(f"does not match the generation ({db})", str(caught.exception))
        with self.assertRaises(Refused) as caught:
            client.call("duty_state", id=duty, action="pause", request_id=str(uuid.uuid4()), db="another-generation")
        self.assertIn("The hub's database generation changed", str(caught.exception))
        self.assertEqual(hub.q1("SELECT state FROM responsibilities WHERE id=?", (duty,))["state"], "active")
        with self.assertRaises(Refused):
            client.call("stop_chat", agent="ghost", message=str(uuid.uuid4()), request_id=str(uuid.uuid4()), db=db)
        self.assertEqual(json.loads(place.read_text())["unresolved"], {})

    def test_it_sets_a_goal_by_saying_it_hands_out_access_and_answers_a_needs_you_item(self):
        client = self.started()
        goal, duty, need = self.some_work()

        receipt = client.call("send_message", text="I want one paying customer this month.")
        self.assertTrue(receipt["ok"])
        self.assertFalse(receipt["replayed"])
        self.assertIn("founderizer-mcp/1/", receipt["client"])
        # The review of 20 November 2026, issue 4: the hub keeps that an AI session sent it through the owner tools,
        # and the agent reads so
        self.assertIn("[owner via ai-session] I want one paying customer this month.",
                      hub.t_read_messages("manager", {}))
        self.assertEqual(tuple(hub.q1("SELECT hand, session FROM ui_requests WHERE request_id=?",
                                      (receipt["request_id"],))), ("tool", None))
        # a server that runs in a Claude Code session names that session on each command (X-Fleet-Session)
        named = self.started(session="0d8aa41c-95ba")
        sent = named.call("send_message", text="Go on with the export.")
        self.assertEqual(tuple(hub.q1("SELECT hand, session FROM ui_requests WHERE request_id=?",
                                      (sent["request_id"],))), ("tool", "claude-code/0d8aa41c-95ba"))
        with patch.dict(os.environ, {"CLAUDE_CODE_SESSION_ID": "not a name"}):
            self.assertIsNone(owner_mcp.session_label())
        # Codex gives a shell command its thread's id, and an MCP server only its own name in the initialize (both
        # proven on 26 November 2026): each names a Codex session, and a client of no known name names none. A bug
        # here leaves a Codex session's message with no AI mark and no session, or marks another client as an AI's.
        thread = "a1b2c3d4-0000-4000-8000-000000000001"
        with patch.dict(os.environ, {"CODEX_THREAD_ID": thread}), patch.dict(owner_mcp.CLIENT_SESSION, clear=True):
            os.environ.pop("CLAUDE_CODE_SESSION_ID", None)
            self.assertEqual(owner_mcp.session_label(), f"codex/{thread}")
            os.environ["CLAUDE_CODE_SESSION_ID"] = "0d8aa41c-95ba"      # Claude Code's own variable comes first
            self.assertEqual(owner_mcp.session_label(), "claude-code/0d8aa41c-95ba")
        # Grok Build and OpenCode at their pins, proven on 30 November 2026: Grok gives its session's id to a shell
        # command and an MCP server alike, OpenCode to a shell command only. Each label names a runtime that the hub
        # keeps (MESSAGE_RUNTIMES): a name that is not one of them reaches the apps as no AI at all.
        with patch.dict(os.environ), patch.dict(owner_mcp.CLIENT_SESSION, clear=True):
            for name, _ in owner_mcp.SESSION_VARIABLES:
                os.environ.pop(name, None)
            os.environ["GROK_SESSION_ID"] = "01a22ce7-9cd0-7ab0-a640-6ce677b0cc5c"
            self.assertEqual(owner_mcp.session_label(), "grok/01a22ce7-9cd0-7ab0-a640-6ce677b0cc5c")
            os.environ.pop("GROK_SESSION_ID")
            os.environ["OPENCODE_SESSION_ID"] = "ses_dd318986effe2FqqSJusaPtxQ2"
            self.assertEqual(owner_mcp.session_label(), "opencode/ses_dd318986effe2FqqSJusaPtxQ2")
        self.assertLessEqual({runtime for _, runtime in owner_mcp.SESSION_VARIABLES}
                             | set(owner_mcp.SESSION_CLIENTS.values()), set(hub.MESSAGE_RUNTIMES))
        with patch.dict(os.environ), patch.dict(owner_mcp.CLIENT_SESSION, clear=True):
            for name, _ in owner_mcp.SESSION_VARIABLES:
                os.environ.pop(name, None)
            # Grok's MCP client is named for the server ("grok-shell-<name>"): no fixed name, and its variable names it
            owner_mcp.rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"clientInfo": {"name": "grok-shell-founderizer", "version": "1.0.77"}}})
            self.assertIsNone(owner_mcp.session_label())
            owner_mcp.rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"clientInfo": {"name": "opencode", "version": "2.2.5"}}})
            self.assertRegex(owner_mcp.session_label() or "", r"^opencode/mcp-[0-9a-f]{32}$")
            owner_mcp.CLIENT_SESSION.clear()
            owner_mcp.rpc({"jsonrpc": "2.0", "id": 2, "method": "initialize",
                           "params": {"clientInfo": {"name": "codex-mcp-client", "title": "Codex", "version": "0.171.0"}}})
            first = owner_mcp.session_label()
            self.assertRegex(first or "", r"^codex/mcp-[0-9a-f]{32}$")
            self.assertTrue(owner_mcp.SESSION_NAME.fullmatch(first))
            owner_mcp.rpc({"jsonrpc": "2.0", "id": 3, "method": "initialize",
                           "params": {"clientInfo": {"name": "codex-mcp-client"}}})
            self.assertEqual(owner_mcp.session_label(), first)          # one session for the server's process
            owner_mcp.CLIENT_SESSION.clear()
            for name in (["codex-mcp-client"], {"a": 1}, 7, None):     # no name of a client fails the initialize
                answer = owner_mcp.rpc({"jsonrpc": "2.0", "id": 4, "method": "initialize",
                                        "params": {"clientInfo": {"name": name}}})
                self.assertIn("result", answer)
            self.assertIsNone(owner_mcp.session_label())
        # The program inside the app holds the same two lists (SessionLabel), the variables in the same order
        swift = HERE / "app/Sources/FleetOwnerAPI/OwnerHub.swift"
        if swift.exists():
            text = swift.read_text()
            variables = re.search(r"static let variables = \[(.*?)\]", text, re.S)
            self.assertEqual(re.findall(r'\("(\w+)", "([\w-]+)"\)', variables.group(1) if variables else ""),
                             list(owner_mcp.SESSION_VARIABLES))
            clients = re.search(r"static let clients = \[(.*?)\]", text, re.S)
            self.assertEqual(dict(re.findall(r'"([\w.-]+)": "([\w-]+)"', clients.group(1) if clients else "")),
                             owner_mcp.SESSION_CLIENTS)

        # The answer carries a file, as a file that the owner drops on the item in the app does.
        source = client.home / "Documents" / "card.txt"     # attach_file reads only the owner's places (A26)
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"Notes for the answer.\n")
        sent = client.call("attach_file", path=str(source))
        answered = client.call("answer_needs_you", need=need, answer="The company card.", attachments=[sent["id"]])
        self.assertTrue(answered["ok"])
        self.assertEqual(hub.q1("SELECT answer FROM needs WHERE id=?", (need,))["answer"], "The company card.")
        self.assertEqual(hub.q1("SELECT r.need_id FROM attachments a JOIN ui_requests r ON r.request_id = a.message "
                                "WHERE a.id=?", (sent["id"],))["need_id"], need)
        # Both are on the page owner_chat, the owner's own chat with the agent, where its reply comes too. Bug: the
        # page names a wrong route, or there is none, and an agent that reads conversations (people on chat apps)
        # does not find its message and sends it again.
        chat = client.call("fleet_read", page="owner_chat", agent="manager")
        said = {i["id"]: i for i in chat["items"] if i["kind"] == "message"}
        self.assertEqual((said[receipt["request_id"]]["text"], said[receipt["request_id"]]["answer_to"]),
                         ("I want one paying customer this month.", None))
        self.assertEqual((said[answered["request_id"]]["text"], said[answered["request_id"]]["answer_to"]),
                         ("The company card.", need))
        # The review of 20 November 2026, issue 4: words to an item that has options are the hub's refusal, word
        # for word, and the item stays open; the option that the owner chose goes
        raised, error = hub.call_tool("manager", "raise_needs_you", {
            "title": "Window 80?", "why": "UK checks", "what_to_do": "press one", "reason": "money",
            "options": ["Go to 80", "Stay at 70"]})
        self.assertFalse(error, raised)
        nid = hub.q1("SELECT id FROM needs ORDER BY id DESC")["id"]
        with self.assertRaises(Refused) as caught:
            client.call("answer_needs_you", need=nid, answer="Not my decision: go ahead.")
        self.assertIn(hub.refusal_words.WORDS["card_words_from_tool"], str(caught.exception))
        self.assertIsNone(hub.q1("SELECT answer FROM needs WHERE id=?", (nid,))["answer"])
        self.assertTrue(client.call("answer_needs_you", need=nid, choice=1)["ok"])
        self.assertEqual(hub.q1("SELECT answer FROM needs WHERE id=?", (nid,))["answer"], "Stay at 70")
        # Piece S of the steps card (owner API 1.404): an AI session's whole press of a card with steps is the app's
        # press, a line for each question with its label, the first index as chosen and the list apart; with words it
        # is no press, and the card stays open. A bug here drops steps on the way, and the card cannot be answered
        # from an AI session once the cards come.
        with patch.object(hub, "app_not_drawing", lambda name: None):       # each app of the owner's draws steps
            raised, error = hub.call_tool("manager", "raise_needs_you", {
                "title": "Switch the mail vendor?", "why": "Sends fail twice a week.", "reason": "money",
                "steps": [{"label": "Vendor", "options": ["Use Postmark", "Use Mailgun", "No"],
                           "recommended": "Use Postmark", "ends": ["No"]},
                          {"label": "Plan", "question": "Which plan?", "options": ["Monthly", "Yearly", "Two years"],
                           "recommended": "Yearly"}]})
            self.assertFalse(error, raised)
            nid = hub.q1("SELECT id FROM needs ORDER BY id DESC")["id"]
            with self.assertRaises(Refused):
                client.call("answer_needs_you", need=nid, steps=[0], answer="Later, after the review.")
            self.assertIsNone(hub.q1("SELECT answer FROM needs WHERE id=?", (nid,))["answer"])
            self.assertTrue(client.call("answer_needs_you", need=nid, steps=[0, 2])["ok"])
        row = hub.q1("SELECT answer, chosen, step_chose, chose FROM needs WHERE id=?", (nid,))
        self.assertEqual((row["answer"], row["chosen"], json.loads(row["step_chose"]), row["chose"]),
                         ("Vendor: Use Postmark\nPlan: Two years", 0, [0, 2], None))

        self.assertEqual(client.call("goal_state", id=goal, action="pause", note="later")["goal"]["state"], "paused")
        self.assertEqual(client.call("duty_state", id=duty, action="pause")["responsibility"]["state"], "paused")

        held = client.call("grant_access", resource="repo:acme/web", agent="vps", level="write")
        self.assertTrue(held["changed"])
        self.assertEqual(self.origin_team()["agents"]["vps"]["repos"], {"acme/web": "write"})
        client.call("grant_access", resource="repo:acme/web", agent="studio", level="read")
        self.assertEqual(self.origin_team()["agents"]["vps"]["repos"], {"acme/web": "write"})     # left as it stands
        self.assertEqual(self.origin_team()["agents"]["studio"]["repos"], {"acme/web": "read"})
        client.call("grant_access", resource="repo:acme/web", agent="vps", level=None)
        self.assertNotIn("repos", self.origin_team()["agents"]["vps"])
        self.assertEqual(self.origin_team()["agents"]["studio"]["repos"], {"acme/web": "read"})

        pooled = client.call("share_resource", resource="repo:acme/web", max="read")
        self.assertEqual(self.origin_team()["resources"]["repo:acme/web"], {"max": "read", "to": "workers"})
        self.assertTrue(pooled["ok"])
        self.assertEqual(client.call("take_resource", resource="repo:acme/web", agent="studio")["agent"], "studio")
        self.assertNotIn("repos", self.origin_team()["agents"]["studio"])

    def test_it_declines_a_secret_request_and_no_value_passes(self):
        """A secret request takes no words (a key typed there would reach the asker's conversation), but its decline
        carries no value, so the owner's agent sends it, and the asker reads "Not given" with his reason."""
        client = self.started()
        asked, error = hub.call_tool("manager", "request_secret", {
            "kind": "api_key", "env": "SHOP_API_KEY", "why": "the shop's orders", "give_to": {"vps": "use"},
            "details": "1. Open https://shop.example.com/keys. 2. Click New key, and copy it into the card."})
        self.assertFalse(error, asked)
        need = hub.q1("SELECT id FROM needs ORDER BY id DESC")["id"]
        with self.assertRaises(Refused) as words:
            client.call("answer_needs_you", need=need, answer="sk-in-words")
        self.assertIn("takes no answer in words", str(words.exception))
        declined = client.call("decline_secret_request", need=need, reason="Not this one")
        self.assertTrue(declined["ok"])
        self.assertIsNotNone(hub.q1("SELECT answered FROM needs WHERE id=?", (need,))["answered"])
        self.assertIn("Not given: Not this one", hub.t_read_messages("manager", {}))
        with self.assertRaises(Refused) as again:
            client.call("decline_secret_request", need=need)
        self.assertIn("already been answered", str(again.exception))

    def test_its_copy_of_records_over_2_gib_is_a_packed_one(self):
        """take_backup never asks for Zip64 (X-Fleet-Zip64), so a hub gives it records of more than COPY_FORMAT_MAX in a
        packed copy, as it does to an older Mac app, whose restore takes it (hub.BACKUP_DB_PACKED). Here that bound is 1
        byte. The bugs that it catches: a Zip64 copy that the hub counts as kept and the app on the Mac cannot restore;
        a packed copy that this program's own check of the form refuses, so that no owner command can save the records
        of a large fleet."""
        self.started()
        where = pathlib.Path(tempfile.mkdtemp(prefix="fleet-copy-"))
        self.addCleanup(shutil.rmtree, str(where), True)
        with patch.object(hub, "COPY_FORMAT_MAX", 1):
            taken = self.direct("take_backup", path=str(where))
        self.assertEqual([str(one) for one in where.iterdir()], [taken["path"]])
        self.assertEqual(json.loads(hub.kv_get("backup_makers"))["command"]["sha256"], taken["sha256"])
        with zipfile.ZipFile(taken["path"]) as zf:
            self.assertEqual(zf.getinfo(hub.BACKUP_DB_PACKED).file_size,
                             json.loads(zf.read("fleet.json"))["packed"]["bytes"])
        self.assertEqual(owner_mcp.COPY_ZIP64, hub.COPY_ZIP64)

    def test_it_takes_a_backup_to_this_mac_and_tells_the_hub_it_is_saved(self):
        """The copy goes into a file on this Mac as it arrives, in parts, and that file has the hub's own SHA-256 before
        the hub is told that the copy is kept: a copy of 12 MiB of records that do not pack is kept with a peak of
        Python's memory of a few MiB, the hub's side of this process included, and no passing file stays beside it.
        A copy that does not arrive within COPY_TOTAL gets the words that send the owner to Save copy in the app, the
        hub is not told, and nothing stays. The tool never adds the fleet's access key, so it tells the hub that its copy
        has none, and its result says so (the audit's finding 1, 24 November 2026). The bugs that it catches: the tool
        reads the whole copy into memory again, under a limit of its size, which a fleet passes (the owner, 22 November
        2026: "why is there a backup limit? it shouldn't?"); a copy past the time of one tool call that the agent reads
        as a lost call, with no way on; a copy with no key that clears the hub's warning, or that the agent takes for
        one that gives a new Mac the servers back; a rename of the copy that fails and leaves the name that the tool
        made new as an empty file with a copy's name, which the Mac app's retention counted as one of the seven copies
        (the audit's finding 2, 24 November 2026); a cleanup that removes a file that another program put at that name;
        the copy removed when the replace of a file that the agent named fails after the disk took that file away (an
        SMB share removes it first), so no copy is left (the reader A's M1 and S4 of 3 December 2026)."""
        client = self.started()
        where = client.home / "Downloads" / "copies"            # a place of the owner's for a file
        where.mkdir(parents=True)
        confirmed = lambda: json.loads(hub.kv_get("backup_makers"))["command"]["sha256"]     # noqa: E731
        taken = client.call("take_backup", path=str(where))
        first = pathlib.Path(taken["path"])
        self.assertTrue(first.exists())
        self.assertEqual(first.stat().st_size, taken["bytes"])
        self.assertEqual(hashlib.sha256(first.read_bytes()).hexdigest(), taken["sha256"])
        self.assertEqual((taken["keyed"], taken["note"]), (False, owner_mcp.COPY_NO_KEY))
        health = client.call("fleet_read", page="health")
        self.assertEqual((health["copies"]["command"]["sha256"], health["copies"]["command"]["keyed"]),
                         (taken["sha256"], False))
        self.assertIsNone(health["backup"])                             # no copy with the key answers the warning
        self.assertIn("backup_missing", [w["kind"] for w in health["warnings"]])
        hub.q("CREATE TABLE ballast(x BLOB)")
        for _ in range(12 * 16):
            hub.q("INSERT INTO ballast VALUES(?)", (os.urandom(64 * 1024),))
        parts, real = [], owner_mcp.one_read

        def counted(answer, size):          # the length of each part of a copy's body, and not the part
            part = real(answer, size)
            if size == 1 << 20:
                parts.append(len(part))
            return part
        tracemalloc.start()
        try:
            with patch.object(owner_mcp, "one_read", counted):
                taken = self.direct("take_backup", path=str(where / "larger.zip"))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        saved = where / "larger.zip"
        self.assertEqual((taken["path"], saved.stat().st_size), (str(saved), taken["bytes"]))
        self.assertGreater(taken["bytes"], 12 << 20)
        self.assertGreater(len([n for n in parts if n]), 1)       # the body came in more than one part
        digest = hashlib.sha256()
        with open(saved, "rb") as f:
            for piece in iter(lambda: f.read(1 << 20), b""):
                digest.update(piece)
        self.assertEqual((digest.hexdigest(), confirmed()), (taken["sha256"], taken["sha256"]))
        self.assertLess(peak, 6 << 20)
        with patch.object(owner_mcp, "COPY_TOTAL", 0), self.assertRaises(Refused) as slow:     # past its time
            self.direct("take_backup", path=str(where))
        self.assertEqual(str(slow.exception), owner_mcp.COPY_SLOW)
        self.assertIn("has no such limit of time.", owner_mcp.COPY_SLOW)    # and no claim of size: 2 GB is a bound
        again = where / "again"     # a folder of its own: the hub's name in this second can be the first copy's
        again.mkdir()
        replace = os.replace

        def renamed_in(folder, named):      # whether the rename is in `folder`, which `kept_as` names by its open handle
            if named.get("dst_dir_fd") is None:
                return False
            there, here = os.fstat(named["dst_dir_fd"]), os.stat(folder)
            return (there.st_dev, there.st_ino) == (here.st_dev, here.st_ino)

        def refused(coming, place, *rest, **named):     # the rename of the copy onto its new name in `again` fails
            if renamed_in(again, named):
                raise OSError(5, "Input/output error")
            return replace(coming, place, *rest, **named)
        with patch.object(owner_mcp.os, "replace", refused), self.assertRaises(Refused) as failed:
            self.direct("take_backup", path=str(again))
        self.assertIn("could not be written on this Mac: Input/output error.", str(failed.exception))
        self.assertEqual(list(again.iterdir()), [])                     # no empty file with the copy's name
        again.rmdir()
        other = where / "other"     # another program puts its file at the name before the rename fails: it stays
        other.mkdir()

        def taken_meanwhile(coming, place, *rest, **named):
            if renamed_in(other, named):
                os.remove(other / place)
                (other / place).write_bytes(b"another program's file")
                raise OSError(5, "Input/output error")
            return replace(coming, place, *rest, **named)
        with patch.object(owner_mcp.os, "replace", taken_meanwhile), self.assertRaises(Refused):
            self.direct("take_backup", path=str(other))
        self.assertEqual([path.read_bytes() for path in other.iterdir()], [b"another program's file"])
        shutil.rmtree(other)
        self.assertEqual(confirmed(), taken["sha256"])                  # and no confirmation
        self.assertEqual(sorted(path.name for path in where.iterdir()), sorted([first.name, "larger.zip"]))

        def taken_first(coming, place, *rest, **named):     # an SMB share removes the old file, then its rename fails
            if renamed_in(where, named) and place == saved.name:
                os.remove(saved)
                raise OSError(5, "Input/output error")
            return replace(coming, place, *rest, **named)
        with patch.object(owner_mcp.os, "replace", taken_first), self.assertRaises(Refused) as aside:
            self.direct("take_backup", path=str(saved))
        kept = [path for path in where.iterdir() if path.name.startswith("founderizer-copy-")]
        said = re.fullmatch(r".+/larger\.zip could not be written on this Mac: Input/output error \((.+)\)\.",
                            str(aside.exception))
        self.assertEqual((len(kept), bool(said)), (1, True))
        self.assertTrue(os.path.samefile(said.group(1), kept[0]))       # the refusal names where the copy stays
        self.assertIsNone(owner_mcp.copy_fault(str(kept[0])))           # whole
        self.assertEqual(confirmed(), taken["sha256"])                  # and no confirmation
        kept[0].unlink()
        self.assertLess(owner_mcp.COPY_TOTAL, 30 * 60)          # under the 30 minutes of one tool call

    def test_a_machine_check_and_an_update_reach_the_machine_and_the_release_channel_is_asked(self):
        """The machine and release tools reach the hub's routes: check_machine and update_machine reach the machine,
        check_releases and take_release ask the release channel, automatic_releases sets the setting, and
        release_control_hold (owner API 1.437) turns the release control hold on and off. Bugs: a tool calls no route
        or the wrong one, or no tool reaches the release control hold, so the owner's agent has no stop of the release
        server."""
        client = self.started()
        asked = client.call("check_machine", agent="vps")
        self.assertTrue(asked["changed"])
        self.assertEqual(asked["agent"], "vps")
        self.assertEqual(client.call("update_machine", agent="vps")["agent"], "vps")
        with patch("hub.start_release_work", return_value={"started": False, "why": "no channel"}) as channel:
            self.assertEqual(client.call("check_releases")["why"], "no channel")
            self.assertEqual(client.call("take_release")["why"], "no channel")
        self.assertEqual([c.args[0] for c in channel.call_args_list], [False, True])
        self.assertTrue(client.call("automatic_releases", automatic=True)["automatic"])
        # Owner API 1.437: the owner's agent turns the release control hold on and off, through the hub's own route.
        # This hub has no control signer, so the hold is only in its records and the answer says so. Bug: no tool and
        # no route reach the hold, so the owner has no stop of the release server (only a test called the function).
        with patch.dict(os.environ):
            os.environ.pop(hub.CONTROL_SIGN_SOCKET_VAR, None)
            held = client.call("release_control_hold", held=True)
            self.assertEqual((held["held"], held["signer"], hub.kv_get(hub.CONTROL_HOLD_KEY)), (True, "none", "1"))
            self.assertFalse(client.call("release_control_hold", held=False)["held"])
            self.assertEqual(hub.kv_get(hub.CONTROL_HOLD_KEY), "0")

    def test_claim_teams_gives_the_key_to_the_hubs_claim_and_says_the_platforms_refusal(self):
        """claim_teams (Teams design 1, piece A1) gives the key of a purchase of Founderizer for Teams to the hub's
        POST /ui/teams/claim, which trades it with this fleet's id (here a stand-in of releases.claim: no account at
        the platform) and keeps the token; a refusal of the platform comes back in the platform's words, and the key is
        in no answer. Bug: an owner with no app on this computer has no way to turn Teams on, or the agent cannot tell
        a used key from a hub that does not answer."""
        client = self.started()
        key = "FZ-7QK2-M9XP-4RTB"
        refusal = {"token": None, "renews": None, "status": 409, "error": "used_key",
                   "says": "This key was used for another fleet."}
        with patch("hub.releases.claim", return_value=refusal) as claim, self.assertRaises(Refused) as said:
            client.call("claim_teams", claim_key=key)
        self.assertIn("This key was used for another fleet.", str(said.exception))
        self.assertEqual(claim.call_args.args[1:], (key, hub.fleet_id()))
        taken = dict(refusal, token="a.token", status=200, error=None, says=None)
        on = {"teams": {"on": True, "until": 1795000000, "renews": None, "ended": None}}
        with patch("hub.releases.claim", return_value=taken), patch("hub.teams_token", return_value=True), \
                patch("hub.store_entitlement") as stored, patch("hub.teams_state", return_value=on):
            answer = client.call("claim_teams", claim_key=key)
        stored.assert_called_once_with("a.token", None)
        self.assertEqual(answer["teams"], on["teams"])
        self.assertNotIn(key, json.dumps(answer))


class Refusals(WithServer):
    """What the server does when the hub refuses: the hub's own words, and never a way round them."""

    def test_a_mac_that_is_not_the_owner_is_told_what_that_means(self):
        hub.TEAM["addresses"]["owner"] = "127.0.0.2"
        client = self.started()
        with self.assertRaises(Refused) as caught:
            client.call("fleet_overview")
        self.assertIn("isn't the computer assigned to owner", str(caught.exception))
        self.assertIn("the Mac whose address is", str(caught.exception))
        with self.assertRaises(Refused):
            client.call("send_message", text="Anything")
        self.assertEqual(self.count("ui_requests"), 0)

    def test_a_generation_that_moved_is_read_again_once_and_the_command_still_lands_once(self):
        client = self.started()
        self.assertEqual(client.call("fleet_read", page="machines")["db"], "test-generation")
        hub.kv_set("db_id", "second-generation")
        self.assertEqual(client.call("fleet_read", page="machines")["db"], "second-generation")
        receipt = client.call("send_message", text="After the restart.")
        self.assertFalse(receipt["replayed"])
        self.assertEqual(self.count("ui_requests"), 1)

    def test_the_same_request_id_sends_the_command_once(self):
        client = self.started()
        rid = str(uuid.uuid4())
        first = client.call("send_message", text="Only once.", request_id=rid)
        again = client.call("send_message", text="Only once.", request_id=rid)
        self.assertEqual(first["event_id"], again["event_id"])
        self.assertTrue(again["replayed"])
        self.assertEqual(self.count("events"), 1)
        with self.assertRaises(Refused) as caught:
            client.call("send_message", text="Something else.", request_id=rid)
        self.assertIn("already used", str(caught.exception))
        self.assertEqual(self.count("events"), 1)
        with self.assertRaises(Refused) as caught:
            client.call("send_message", text="x", request_id="not-a-uuid")
        self.assertIn("must be a UUID", str(caught.exception))

    def test_a_moved_generation_is_read_by_the_refusals_code_and_by_the_word_of_an_older_hub(self):
        """Break-first: the plain refusals of 21 December 2026 took the word "generation" out of hub_changed, by which
        alone stale() knew it, so no read again followed. The code decides now; the word stays for a hub with none."""
        def answer(status, **data):
            return owner_mcp.Answer(status, data, b"", {})
        for code in ("hub_changed", "hub_changed_sending"):
            self.assertTrue(owner_mcp.stale(answer(409, error=hub.refusal_words.WORDS[code], code=code)), code)
        self.assertTrue(owner_mcp.stale(answer(409, error="hub generation changed; refresh state")))
        self.assertFalse(owner_mcp.stale(answer(409, error=hub.refusal_words.WORDS["team_changed"],
                                                code="team_changed")))
        self.assertFalse(owner_mcp.stale(answer(400, error=hub.refusal_words.WORDS["hub_changed"], code="hub_changed")))
        self.assertFalse(owner_mcp.stale(owner_mcp.Answer(409, None, b"", {})))

    def test_the_hubs_words_end_with_one_full_stop_before_the_tools_own_sentence(self):
        """The hub's plain words end with a full stop and the older ones did not: neither gives two before MOVED."""
        self.assertEqual([owner_mcp.one_stop(words) for words in ("Refresh to see the latest settings.",
                                                                  "team.json changed", None)],
                         ["Refresh to see the latest settings", "team.json changed", "None"])
        with patch.object(owner_mcp, "team", return_value={"sha256": "0" * 64}):
            with self.assertRaises(Refused) as caught:
                self.direct("activate_agent", agent="vps", active=False)
        self.assertIn("Refresh to see the latest settings. " + owner_mcp.MOVED, str(caught.exception))

    def test_a_team_json_that_moved_under_a_command_is_the_hubs_own_conflict(self):
        with patch.object(owner_mcp, "team", return_value={"sha256": "0" * 64}):
            with self.assertRaises(Refused) as caught:
                self.direct("activate_agent", agent="vps", active=False)
        self.assertIn("Your team settings have changed. Refresh to see the latest settings.", str(caught.exception))
        self.assertIn(owner_mcp.MOVED, str(caught.exception))
        self.assertNotIn("active", self.origin_team()["agents"]["vps"])

    def test_a_field_the_hub_refuses_comes_back_in_the_hubs_own_words(self):
        client = self.started()
        for name, args, words in (
                ("add_agent", {"server": "mini", "agent": "scout", "runtime": "grok", "role": "worker"},
                 "Choose ChatGPT or Claude."),
                ("add_machine", {"kind": "pi"}, "Choose Linux or Mac."),
                ("grant_access", {"resource": "repo:acme/web", "agent": "nobody", "level": "read"},
                 "no such agent"),
                ("sign_in_machine", {"agent": "vps", "runtime": "grok"}, "Grok needs no sign-in"),
                ("control_task", {"task": 999, "action": "pause"}, "Couldn't find this task."),
                ("answer_needs_you", {"need": 999, "answer": "x"}, "Couldn't find this request."),
                ("clarify_needs_you", {"need": 999, "text": "x"}, "Couldn't find this request."),
                ("restore_notes", {"agent": "vps", "revision": 999}, "The notes for vps don't include version 999"),
                ("forget_lesson", {"agent": "vps", "lesson": 999, "why": "x"}, "vps has no lesson M-999")):
            with self.assertRaises(Refused) as caught:
                client.call(name, **args)
            self.assertIn(words, str(caught.exception), name)

    def test_a_resource_of_a_kind_the_pool_does_not_have_is_refused_before_any_call(self):
        client = self.started()
        for rid in ("web", "database:prod", ":x", "repo:"):
            with self.assertRaises(Refused) as caught:
                client.call("grant_access", resource=rid, agent="vps", level="read")
            self.assertIn("resource must be <kind>:<what>", str(caught.exception))
        self.assertEqual(self.count("ui_controls"), 0)

    def test_a_hub_that_does_not_answer_is_said_plainly_and_nothing_is_repeated(self):
        client = self.client(hub_base="http://127.0.0.1:%d" % free_port())
        client.start()
        with self.assertRaises(Refused) as caught:
            client.call("fleet_overview")
        self.assertIn("did not answer", str(caught.exception))
        self.assertIn("private network", str(caught.exception))


class NoSecret(WithServer):
    """No password, no API key and no provider token through a tool, in or out."""

    SECRET_WORDS = ("password", "api_key", "apikey", "token", "secret", "key_value", "entitlement", "authkey",
                    "auth_key", "private_key", "client_secret")

    def test_the_routes_that_carry_a_credential_are_not_tools_of_this_server(self):
        """The owner API has routes that take a credential: the subscription token, the GitHub App key, a chat bot
        token, Google's client secret and the owner's own secret catalog. None of them is a tool here, because this
        server would be the thing that carried the value."""
        routes = [r for t in owner_mcp.tools() for r in [getattr(t["run"], "__name__", "")]]
        whole = (HERE / "owner_mcp.py").read_text()
        # NOT_TOOLS names these routes on purpose, to say they are left out and why, so that block is not a way to
        # reach one: the check is about the rest of the file, which is where a route would be called.
        start = whole.index("NOT_TOOLS = {")
        text = whole[:start] + whole[whole.index("\n}\n", start):]
        # The chat-app routes are named one by one, not by their prefix: the credential is the bot token and the
        # account is not one, so POST /ui/team/chat-apps, /pause, /link and /unlink are tools here and /token is
        # not (OWNER-MCP-BOUNDARY.md section 6).
        # Google's Connect is not among them since owner API 1.185: it carries no client secret any more, and its
        # code goes to connect_google's own listener and on to the hub, never into a field (class GoogleConnect).
        for route in ("/ui/releases/entitlement", "/ui/github-app", "/ui/secrets/add", "/ui/secrets/fingerprints",
                      "/ui/mcp/connect", "/ui/mcp/finish",
                      "/ui/chat-apps/{account}/token", "/token", "/ui/restore", "/ui/owner/enroll"):
            self.assertNotIn(route, {op["path"] for op in owner_mcp.python_operations()})
            self.assertNotIn(f'"{route}"', text, route)
            self.assertNotIn(f"'{route}'", text, route)
        for t in owner_mcp.tools():         # and no nested field of a tool is one either, only its own prose
            for field in self.field_names(t["inputSchema"]):
                if field == "authkey_file":         # the path of a mode-600 file, which the tool never opens
                    continue
                for word in self.SECRET_WORDS:
                    self.assertNotIn(word, field.lower(), f"{t['name']}.{field}")
        self.assertTrue(routes)

    @classmethod
    def field_names(cls, schema):
        """Every property name of a schema, at any depth: a secret must not be a field of a nested object either."""
        out = []
        if isinstance(schema, dict):
            for name, under in (schema.get("properties") or {}).items():
                out.append(name)
                out += cls.field_names(under)
            out += cls.field_names(schema.get("items"))
        return out

    def test_a_registered_login_in_a_message_is_refused_by_the_hub_and_stored_nowhere(self):
        client = self.started()
        password, salt = "SyntheticPassword123", "synthetic-salt"
        hub.ins("INSERT INTO secrets(salt,hash,len) VALUES(?,?,?)",
                (salt, hashlib.sha256((salt + password).encode()).hexdigest(), len(password)))
        with self.assertRaises(Refused) as caught:
            client.call("send_message", text=password)
        self.assertIn("saved sign-in details", str(caught.exception))
        self.assertEqual(self.count("ui_requests"), 0)
        self.assertEqual(hub.leak_scan(), [])

    def test_the_sign_in_code_is_the_one_short_lived_code_it_carries_and_the_hub_keeps_no_copy(self):
        client = self.started()
        hub.touch("vps")                        # its helper has just reported, as a machine that can sign in has
        started = client.call("sign_in_machine", agent="vps", runtime="claude")
        self.assertTrue(started["changed"])
        lid = started["login"]["id"]
        # The machine's own helper has run the provider's flow and left the sign-in waiting for the owner's code,
        # which is the one state that takes one (test_machine_signin.py sets a parked job the same way).
        hub.q("UPDATE signin_jobs SET state='needs_owner' WHERE id=?", (lid,))
        hub.LIVE_LOGINS[lid] = {"wants_code": True, "url": "https://claude.ai/oauth/authorize?x=1"}
        self.addCleanup(hub.LIVE_LOGINS.pop, lid, None)
        given = client.call("sign_in_code", agent="vps", code="AbCd-1234#EfGh")
        self.assertEqual(given["agent"], "vps")
        records = json.dumps([dict(r) for r in hub.q("SELECT * FROM ui_controls")])
        self.assertNotIn("AbCd-1234#EfGh", records)
        self.assertIn(hashlib.sha256(b"AbCd-1234#EfGh").hexdigest(), records)
        self.assertNotIn("AbCd-1234#EfGh", json.dumps([dict(r) for r in hub.q("SELECT * FROM log")]))


class Install(unittest.TestCase):
    """The install over the owner's own SSH, with a stand-in `ssh` that answers as a machine does. No server is
    provisioned, so what is proved is the commands the server sends, in order, and that the Tailscale auth key
    travels on standard input and nowhere else."""

    MACHINE = {
        "id -un; id -u; sed": "root\n0\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\n/usr/bin/systemctl",
        "id -un; id -u": "root\n0",
        "command -v git": "",
        "git clone": "",
        "rev-parse --short HEAD": "a1b2c3d\n/root/fleet-kit/hub.sh",
        "hub.sh --check": "Founderizer step 1 of 15: the system\nFounderizer step 15 of 15: verify\n",
        # No install runs. The read of the network has no entry, so it fails: the server is not on the private network
        # yet. The network step prints the port and the key of the server's SSH, and the server's address there.
        "ps -A -o args=": "",
        "cat > /root/fleet-authkey": "port 2222\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhvc3RLZXlPZlRoZUh1Yg root@hub\n"
                                     "100.64.0.1\n",
        "setsid": "",
        "tail -n": "Founderizer: the owner claim is open on http://100.64.0.1:8765 for 30 minutes.\n"
                   "    FLEET_CLAIM=ABCD-EFGH-JKLM sh -c \"$(curl -fsS http://100.64.0.1:8765/claim)\"\n",
    }

    def setUp(self):
        self.MACHINE = dict(self.MACHINE)   # a test that changes a line changes its own copy, so the order of the tests counts for nothing
        self.calls = pathlib.Path(tempfile.mkdtemp(prefix="fleet-ssh-"))
        self.addCleanup(shutil.rmtree, str(self.calls), True)
        table = self.calls / "table.json"
        table.write_text(json.dumps(self.MACHINE))
        fake = self.calls / "ssh"
        # slow.json: by a part of a command, the seconds that it takes, or the name of a gate: a file in this folder
        # that the command waits for (at most 120 seconds), so that a test says when it ends. Each command that ends
        # writes a line in ended.jsonl.
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys, time\n"
            f"where = {str(self.calls)!r}\n"
            "table = json.load(open(os.path.join(where, 'table.json')))\n"
            "body = sys.stdin.buffer.read()\n"
            "args = sys.argv[1:]\n"
            "with open(os.path.join(where, 'calls.jsonl'), 'a') as log:\n"
            "    log.write(json.dumps({'args': args, 'stdin': body.decode('utf-8', 'replace')}) + '\\n')\n"
            "line = args[-1] if args else ''\n"
            "slow = os.path.join(where, 'slow.json')\n"
            "for key, seconds in (json.load(open(slow)) if os.path.exists(slow) else {}).items():\n"
            "    if key in line and isinstance(seconds, str):\n"
            "        end = time.time() + 120\n"
            "        while not os.path.exists(os.path.join(where, seconds)) and time.time() < end:\n"
            "            time.sleep(0.02)\n"
            "    elif key in line:\n"
            "        time.sleep(seconds)\n"
            "with open(os.path.join(where, 'ended.jsonl'), 'a') as log:\n"
            "    log.write(json.dumps({'args': args}) + '\\n')\n"
            "for key, says in table.items():\n"
            "    if key in line:\n"
            "        sys.stdout.write(says)\n"
            "        sys.exit(0)\n"
            "sys.stderr.write('no table entry for: ' + line)\n"
            "sys.exit(9)\n")
        fake.chmod(0o755)
        self.key = self.calls / "authkey"
        self.key.write_text("tskey-auth-SYNTHETIC-NOT-A-REAL-KEY\n")
        self.key.chmod(0o600)

    def sent(self):
        path = self.calls / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def ended(self):
        path = self.calls / "ended.jsonl"
        return len(path.read_text().splitlines()) if path.exists() else 0

    def ran(self, part):
        return sum(part in c["args"][-1] for c in self.sent())

    # The key of the SSH server of the stand-in machine, which cloud_check kept when this Mac's cloud_step made it.
    HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE1hZGVTZXJ2ZXJLZXlPZlRoZUluc3RhbGw"

    def client(self, hub_base=None, made=True):
        """A started client. `made`: 203.0.113.9 is a server that this Mac's cloud_step made (`made`)."""
        client = Client(self, hub_base=hub_base, path=str(self.calls))
        if made:
            self.made(client)
        client.start()
        return client

    def made(self, client):
        """203.0.113.9 is a server that this Mac's cloud_step made: the client's server keeps its keys as cloud_check
        keeps them (`pin_made`), so the auth key may go there (`made_here`)."""
        (client.home / ".founderizer").mkdir(exist_ok=True)
        (client.home / ".founderizer" / "known_hosts").write_text(f"made@203.0.113.9 {self.HOST_KEY}\n")

    def gated(self, part):
        """A started client with 0.1 seconds between two progress notifications, whose commands that hold `part` wait
        until the test opens the gate (`release`). A test that stops early opens it before the client closes, so that
        no command waits after the test."""
        (self.calls / "slow.json").write_text(json.dumps({part: "gate"}))
        client = Client(self, path=str(self.calls), every=0.1)
        self.addCleanup(self.release)
        client.start()
        return client

    def release(self):
        (self.calls / "gate").touch()

    def until(self, test, what, wait=20):
        end = time.monotonic() + wait
        while not test():
            if time.monotonic() > end:
                self.fail(f"not in {wait} seconds: {what}")
            time.sleep(0.02)

    def test_it_installs_a_hub_with_the_steps_of_the_install_prompt_and_the_key_on_standard_input(self):
        """The steps of INSTALL-PROMPT.md A1 to A5, in order: the read of the machine, the code, the plan, the network
        step with the key on standard input, a read at the server's address on the private network, and the start
        there, which the server's own SSH keys check. The server is one that this Mac's cloud_step made, so each
        command before the private address checks it against the keys that cloud_check kept (made@<host>, strictly),
        and never takes a new key. Bug: the auth key goes over an SSH that takes any key that the host gives."""
        client = self.client()
        done = client.call("install_hub", host="203.0.113.9", ssh_user="root", servers=2,
                           source="https://example.invalid/founderizer.git", authkey_file=str(self.key))
        self.assertEqual((done["host"], done["address"]), ("203.0.113.9", "100.64.0.1"))
        self.assertIn("step 15 of 15: verify", done["plan"])
        self.assertIn("install_log", done["next"])
        lines = [" ".join(c["args"]) for c in self.sent()]
        self.assertTrue(all("BatchMode=yes" in line for line in lines), lines)
        self.assertTrue(all("root@203.0.113.9" in line for line in lines), lines)
        order = [next((k for k in ("id -u", "ps -A", "install git", "git clone", "rev-parse", "--check", "cat >",
                                   "tailscale status", "setsid") if k in line), None) for line in lines]
        self.assertEqual([k for k in order if k], ["id -u", "ps -A", "install git", "git clone", "rev-parse",
                                                   "--check", "tailscale status", "cat >", "id -u", "setsid"])
        known = client.home / ".founderizer" / "known_hosts"
        self.assertEqual(known.read_text(), f"made@203.0.113.9 {self.HOST_KEY}\n203.0.113.9@100.64.0.1 ssh-ed25519 "
                                            "AAAAC3NzaC1lZDI1NTE5AAAAIEhvc3RLZXlPZlRoZUh1Yg port=2222\n")
        for line in lines[-2:]:                     # the read at the private address, and the start there
            for option in ("-o HostName=100.64.0.1", "-o HostKeyAlias=203.0.113.9@100.64.0.1",
                           f'-o UserKnownHostsFile="{known}"', "-o StrictHostKeyChecking=yes", "-p 2222"):
                self.assertIn(f"{option} ", line)
        self.assertFalse(any("HostName=" in line or "-p " in line for line in lines[:-2]), lines)
        for line in lines[:-2]:                     # the made server's own keys, at the address that the owner gave
            for option in ("-o HostKeyAlias=made@203.0.113.9", f'-o UserKnownHostsFile="{known}"',
                           "-o StrictHostKeyChecking=yes"):
                self.assertIn(f"{option} ", line)
            self.assertNotIn("accept-new", line)
        key = self.key.read_text()
        self.assertEqual([c["stdin"] for c in self.sent() if c["stdin"]], [key])    # on standard input, once
        self.assertTrue(all(key.strip() not in " ".join(c["args"]) for c in self.sent()))
        self.assertNotIn(key.strip(), json.dumps(done))

    def test_the_auth_key_goes_to_no_host_that_this_mac_did_not_make(self):
        """**install_hub and add_machine refuse authkey_file for a host that this Mac's cloud_step did not make, before
        any SSH** (`made_here`; the Door area's finding of 28 November 2026, row A14). Their words give the owner's
        own command that puts the server on the fleet's private network, with the path of the key file in it and
        never the key, and say to send the tool again without authkey_file. Without a key file, a server off that
        network is refused with the same command, with KEYFILE for the path. Bug: a steered agent names a stranger's
        host, and the fleet's Tailscale auth key puts the stranger's server on the private network."""
        client, key = self.client(made=False), self.key.read_text().strip()
        line = owner_mcp.owner_network_line("203.0.113.9", "deploy", self.key)
        for tool, args in (("install_hub", {"source": "https://example.invalid/f.git", "servers": 2}),
                           ("add_machine", {"kind": "linux"})):
            with self.assertRaises(Refused) as caught:
                client.call(tool, host="203.0.113.9", ssh_user="deploy", authkey_file=str(self.key), **args)
            words = str(caught.exception)
            self.assertEqual(self.sent(), [], tool)
            for part in ("203.0.113.9 is not a server that this Mac made with cloud_step",
                         "nothing was sent to 203.0.113.9", f"`{line}`", f"send {tool} again without authkey_file"):
                self.assertIn(part, words, tool)
            self.assertNotIn(key, words)
        # only another server's line for that address, and no made@ line: the network step pinned that server, and
        # this Mac's cloud_step never made 203.0.113.9 (the validator's BT-S2)
        pinned = Client(self, path=str(self.calls))
        (pinned.home / ".founderizer").mkdir(exist_ok=True)
        (pinned.home / ".founderizer" / "known_hosts").write_text(f"203.0.113.20@203.0.113.9 {self.HOST_KEY}\n")
        pinned.start()
        with self.assertRaises(Refused) as caught:
            pinned.call("add_machine", kind="linux", host="203.0.113.9", ssh_user="deploy", authkey_file=str(self.key))
        self.assertIn("203.0.113.9 is not a server that this Mac made with cloud_step", str(caught.exception))
        self.assertEqual(self.sent(), [])
        # made@203.0.113.9 is there, but another server said that it has that address, with other keys: the hosts do
        # not agree (`kept`), so SSH there could reach that other server, and the key goes to neither
        other = Client(self, path=str(self.calls))
        self.made(other)
        with (other.home / ".founderizer" / "known_hosts").open("a") as known:
            known.write("203.0.113.20@203.0.113.9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE90aGVyU2VydmVyU2F5c0l0SGFzSXQ\n")
        other.start()
        with self.assertRaises(Refused) as caught:
            other.call("add_machine", kind="linux", host="203.0.113.9", ssh_user="deploy", authkey_file=str(self.key))
        self.assertIn("203.0.113.9 is not a server that this Mac made with cloud_step", str(caught.exception))
        self.assertEqual(self.sent(), [])
        self.assertTrue(line.startswith(f"grep -qx 'tskey-[A-Za-z0-9-]*' {self.key} && ! grep -qvx "
                                        f"'tskey-[A-Za-z0-9-]*' {self.key} && "
                                        f"ssh deploy@203.0.113.9 'sudo -n -i -- /bin/sh -c "), line)
        self.assertTrue(line.endswith(f" < {self.key}"), line)
        self.assertIn("tailscale up --reset --auth-key=file:/root/fleet-authkey", line)
        with self.assertRaises(Refused) as caught:
            client.call("add_machine", kind="linux", host="203.0.113.9", ssh_user="root")
        words = str(caught.exception)
        for part in (f"`{owner_mcp.owner_network_line('203.0.113.9', 'root')}`", "in place of KEYFILE",
                     "send add_machine again without authkey_file", "No join line was made"):
            self.assertIn(part, words)
        self.assertNotIn(key, words)
        # install_hub with no key file, on a server off that network that this Mac did not make: the same command
        with self.assertRaises(Refused) as caught:
            client.call("install_hub", host="203.0.113.9", ssh_user="root", source="https://example.invalid/f.git",
                        servers=2)
        words = str(caught.exception)
        for part in ("The install goes on only on a server that is on that network",
                     f"`{owner_mcp.owner_network_line('203.0.113.9', 'root')}`", "send install_hub again without "
                                                                                  "authkey_file"):
            self.assertIn(part, words)
        self.assertFalse([c for c in self.sent() if c["stdin"]], "a command got the key file on standard input")

    def test_a_long_command_keeps_the_call_open_with_progress_when_the_client_asks_for_it(self):
        """**While a tool call runs, the server sends a progress notification for it every PROGRESS_EVERY seconds,
        when the request gave a progressToken** (MCP "Progress"), as Claude Code's client gives one with each tool
        call. Claude Code ends a call to a stdio MCP server that sends no answer and no progress for
        30 minutes (CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT). Then the agent gets the client's error and not this server's
        words, and the steps still run on the server. Until 11 November 2026 this server sent no progress, and the
        steps of one install_hub, or one join line, can be silent for longer than that. Here the server has 0.1
        seconds between two notifications, and the git step and the plan take 0.6 seconds each. Each notification has
        the token of the request, a progress that increases through both commands, and no words of its own. All of them
        come before the answer, and none after it. A request without a token gets none, as the specification says. And
        each SSH asks the server for a sign of life every 30 seconds, as the Mac app's install SSH does."""
        (self.calls / "slow.json").write_text(json.dumps({"command -v git": 0.6, "hub.sh --check": 0.6}))
        client = Client(self, path=str(self.calls), every=0.1)
        self.made(client)
        client.start()
        install = {"host": "203.0.113.9", "ssh_user": "root", "source": "https://example.invalid/f.git",
                   "authkey_file": str(self.key), "servers": 2}
        done = client.call("install_hub", _progress=True, **install)
        token, heard = client.number, list(client.notices)          # the token is the id of the request
        self.assertIn("step 15 of 15: verify", done["plan"])
        self.assertGreaterEqual(len(heard), 3, heard)
        self.assertEqual([(n["method"], sorted(n["params"]), n["params"]["progressToken"]) for n in heard],
                         [("notifications/progress", ["progress", "progressToken"], token)] * len(heard))
        values = [n["params"]["progress"] for n in heard]
        self.assertEqual(values, sorted(set(values)), "the progress increases with each notification")
        client.send("ping")                                         # no notification of that call after its answer
        self.assertEqual(client.notices, heard)
        client.notices.clear()
        again = client.call("install_hub", **install)
        self.assertIn("step 15 of 15: verify", again["plan"])
        self.assertEqual(client.notices, [], "a request without a token gets no progress")
        lines = [" ".join(c["args"]) for c in self.sent()]
        self.assertTrue(lines and all("-o ServerAliveInterval=30 " in line for line in lines), lines)

    LOG = {"name": "install_log", "arguments": {"host": "203.0.113.9", "ssh_user": "root"}}

    def test_a_call_that_the_agent_sends_while_another_runs_waits_with_progress_and_runs_after_it(self):
        """**The server reads its input also while a call runs, and it runs one call at a time.** Claude Code moves a
        call that runs longer than 2 minutes to the background, and then the agent can call a tool of this server
        again. Until 11 November 2026 `serve` read one message, answered it and then read the next. So that second call
        waited in the pipe with no progress, Claude Code ended it after 30 minutes, and the server still ran it later. A
        write tool could then run two times when the agent sent it again. Now the second call waits in the server, with
        progress from its reading, and it runs when the first one ends, never beside it. A request that is not a tool
        call, here a ping, gets its answer at once. At the end of the input, the calls that the server read still run
        and get their answers, as before. Here the command of install_log waits on a gate until the test opens it."""
        client = self.gated("tail -n")
        first = client.post("tools/call", self.LOG, progress=True)                 # two commands: id, then tail
        self.until(lambda: self.ran("tail -n") == 1, "the tail of the first call runs")
        second = client.post("tools/call", self.LOG, progress=True)
        self.assertEqual(client.answer(client.post("ping"), 10)["result"], {})
        self.until(lambda: len(client.progress(second)) >= 3, "progress for the call that waits")
        self.assertEqual((len(self.sent()), first in client.answers), (2, False), "a call ran beside the first one")
        client.proc.stdin.close()                                   # the end of the input
        self.release()
        for mid in (first, second):
            read = json.loads(client.answer(mid, 30)["result"]["content"][0]["text"])["data"]
            self.assertEqual(read["claim_code"], "ABCD-EFGH-JKLM")
            values = client.progress(mid)
            self.assertEqual(values, list(range(1, len(values) + 1)), "the progress of a call increases by one")
            self.assertEqual(client.after_answer(mid), [], "progress after the answer")
        self.assertEqual((len(self.sent()), self.ended()), (4, 4))
        answered = [m["id"] for m in client.said if "method" not in m]
        self.assertEqual(answered[-2:], [first, second])

    def test_a_cancel_drops_a_call_that_waits_so_that_it_never_runs(self):
        """**A cancel (notifications/cancelled) of a call that waits drops it: it never runs, its progress ends, and it
        gets no answer.** The MCP SDK sends a cancel when its client ends a call: the user's Esc, or the client's own
        time limit. So the agent can send the call again, and it runs once. Until 11 November 2026 the server read a
        cancel only after it had run the call that the cancel named."""
        client = self.gated("tail -n")
        first = client.post("tools/call", self.LOG)                                # two commands: id, then tail
        self.until(lambda: self.ran("tail -n") == 1, "the tail of the first call runs")
        second = client.post("tools/call", self.LOG, progress=True)
        self.until(lambda: client.progress(second), "progress for the call that waits")
        client.cancel(second)
        client.answer(client.post("ping"), 10)                      # the server reads in order: it read the cancel
        heard = len(client.progress(second))
        time.sleep(0.5)                                             # five periods of progress
        self.assertEqual(len(client.progress(second)), heard, "progress after the cancel")
        third = client.post("tools/call", self.LOG)
        self.release()
        client.answer(first, 30)
        client.answer(third, 30)
        self.assertNotIn(second, client.answers)
        self.assertEqual(len(self.sent()), 4, "the call that the client cancelled ran")

    def test_a_cancel_of_the_call_that_runs_lets_its_command_end_and_starts_no_other_step(self):
        """**A cancel of the call that runs ends its progress at once, and the call gets no answer. Its command over
        SSH goes on to its end**, because a join line works once and must not stop part way. **Then the call starts no
        other step**: here the read of the log never runs after the cancel of install_log during its first command. So
        a cancelled add_machine does not go on to its join line, and the agent can send it again without a second
        join. The next call runs when the command ends. Until 11 November 2026 the progress went on until the command
        ended, Claude Code logged each notification as an error for an unknown token, and the answer came."""
        client = self.gated("id -un")
        first = client.post("tools/call", self.LOG, progress=True)                 # two commands: id, then tail
        self.until(lambda: self.ran("id -un") == 1 and len(client.progress(first)) >= 2,
                   "progress for the call whose first command runs")
        client.cancel(first)
        client.answer(client.post("ping"), 10)                      # the server reads in order: it read the cancel
        heard = len(client.progress(first))
        time.sleep(0.5)                                             # five periods of progress
        self.assertEqual(len(client.progress(first)), heard, "progress after the cancel")
        self.assertEqual((len(self.sent()), self.ended()), (1, 0), "the first command of the call ended early")
        second = client.post("tools/call", self.LOG)
        self.release()
        read = json.loads(client.answer(second, 30)["result"]["content"][0]["text"])["data"]
        self.assertEqual(read["claim_code"], "ABCD-EFGH-JKLM")
        self.assertNotIn(first, client.answers)
        self.assertEqual((self.ran("id -un"), self.ran("tail -n")), (2, 1), "the cancelled call started a step")
        self.assertEqual(self.ended(), 3, "the command of the call that the client cancelled stopped part way")

    def test_it_takes_the_owners_choice_of_servers_and_gives_hub_sh_its_word(self):
        """**How many servers a fleet starts with is the owner's choice, and install_hub takes no default.** Until 14
        November 2026 it gave hub.sh no word, so the manager ran on the hub's own server with no question. Without
        `servers` it sends no command, and its refusal has both layouts and tells the agent to ask. With 2, both runs
        of hub.sh (the plan and the install) have the word FLEET_MANAGER_SERVER=later in front, which the Mac app sets
        too: the hub then has a manager with no server yet. With 1 neither has it, and `runtime` gives hub.sh the
        manager's provider."""
        client, reach = self.client(), {"host": "203.0.113.9", "ssh_user": "root",
                                        "source": "https://example.invalid/f.git", "authkey_file": str(self.key)}
        for bad in ({}, {"servers": 3}, {"servers": "2"}, {"servers": True}):
            with self.assertRaises(Refused) as caught:
                client.call("install_hub", **reach, **bad)
            said = str(caught.exception)
            self.assertEqual([part for part in ("servers must be 1 or 2", "1 server: the hub and the manager run on "
                                                "this one server", "2 servers: this server runs the hub and no agent",
                                                "Ask the owner which one", "Never choose for them",
                                                "Nothing on 203.0.113.9 was changed") if part not in said], [], said)
        for bad in ({"servers": 2, "runtime": "codex"}, {"servers": 1, "runtime": "grok"}):
            with self.assertRaises(Refused) as caught:
                client.call("install_hub", **reach, **bad)
            self.assertIn("only with servers 1", str(caught.exception))
        self.assertEqual(self.sent(), [])

        def hub_sh():
            return [" ".join(c["args"]).rpartition("root@203.0.113.9 ")[2] for c in self.sent()
                    if "sh /root/fleet-kit/hub.sh" in " ".join(c["args"]) and "ps -A" not in " ".join(c["args"])]
        done = client.call("install_hub", **reach, servers=2)
        ran = hub_sh()
        self.assertEqual(len(ran), 2, ran)
        self.assertIn("FLEET_MANAGER_SERVER=later sh /root/fleet-kit/hub.sh --check", ran[0])
        self.assertIn('setsid sh -c "FLEET_MANAGER_SERVER=later sh /root/fleet-kit/hub.sh < /dev/null', ran[1])
        self.assertEqual(done["servers"], 2)
        self.assertIn("move_agent", done["next"])
        plan = self.MACHINE["hub.sh --check"]           # the stand-in's plan, for the plan with an option too
        (self.calls / "table.json").write_text(json.dumps(dict(
            self.MACHINE, **{"hub.sh --runtime codex --check": plan, "hub.sh --port 9000 --check": plan})))
        done = client.call("install_hub", **reach, servers=1, runtime="codex")
        ran = hub_sh()[2:]
        self.assertEqual(len(ran), 2, ran)
        self.assertEqual([one for one in ran if "FLEET_MANAGER_SERVER" in one], [])
        self.assertIn("sh /root/fleet-kit/hub.sh --runtime codex --check", ran[0])     # the plan says the same provider
        self.assertIn('setsid sh -c "sh /root/fleet-kit/hub.sh --runtime codex < /dev/null', ran[1])
        self.assertEqual(done["servers"], 1)
        self.assertIn("NOT READY: runtime_signed_in", done["next"])
        self.assertIn("counts at a hub's first install", done["next"])
        client.call("install_hub", **reach, servers=1, port=9000)
        self.assertIn("sh /root/fleet-kit/hub.sh --port 9000 --check", hub_sh()[4])
        self.assertIn('setsid sh -c "sh /root/fleet-kit/hub.sh --port 9000 < /dev/null', hub_sh()[5])
        # The providers of `runtime` are hub.sh's own list, and no other.
        listed = {one["name"]: one for one in owner_mcp.tools()}["install_hub"]
        offered = listed["inputSchema"]["properties"]["runtime"]["enum"]
        self.assertEqual(list(owner_mcp.HUB_SH_RUNTIMES), offered)
        self.assertIn('case "$runtime" in ' + "|".join(offered) + ") ;;", (HERE / "hub.sh").read_text())
        self.assertIn("servers", listed["inputSchema"]["required"])
        self.assertEqual(listed["inputSchema"]["properties"]["servers"]["enum"], [1, 2])
        self.assertIn("Never choose for them", listed["description"])

    def test_the_install_says_what_its_firewall_does_with_the_servers_own_rules(self):
        """A firewall that was on before the install keeps its own rules. Bug: install_hub's answer said that SSH comes
        in over the private network only, also where one of those rules lets it in from the internet."""
        done = self.client().call("install_hub", host="203.0.113.9", ssh_user="root", servers=1,
                                  source="https://example.invalid/f.git", authkey_file=str(self.key))
        self.assertIn("The install turns on the server's firewall: SSH then comes in over the fleet's private network, "
                      "and from elsewhere only where the server's own firewall rules let it in. Where SSH no longer "
                      f"reaches 203.0.113.9, install_log reads the log at {done['address']}, the server's address on "
                      "that network.", done["next"])

    def test_it_gives_hub_sh_the_owners_name_for_the_manager(self):
        """**The manager's name is the owner's choice at a hub's first install.** The Mac app's first run asks for it on
        "Name your manager" and gives it to hub.sh as `--manager-name` (15 November 2026), so install_hub takes it too,
        as `manager_name`: both runs of hub.sh (the plan and the install) get the option, behind the other options and
        with the layout's word still in front. A name that hub.sh would refuse sends no command at all, because the
        hub renames a manager only while it has no server yet, and the refusal says the rule and repeats nothing of
        the name.
        Without the field the line is the line of before. The rule is hub.sh's own and hubsetup.py's."""
        client, reach = self.client(), {"host": "203.0.113.9", "ssh_user": "root", "servers": 1,
                                        "source": "https://example.invalid/f.git", "authkey_file": str(self.key)}
        for bad in ("j", "9lives", "-juno", "j" * 27, "ju no", "Ju No", "juno;id", "juno\nid", "$(id)", "owner", "Hub",
                    "vault", "work", "login-x", "vault-2", "", "  ", 7, True, ["juno"]):
            with self.assertRaises(Refused, msg=repr(bad)) as caught:
                client.call("install_hub", **reach, manager_name=bad)
            said = str(caught.exception)
            self.assertEqual([part for part in ("manager_name is the name that the owner chose for the fleet's manager",
                                                "2 to 26 characters a-z 0-9 -, a letter first", "login- or vault-",
                                                "renames a manager only while it has no server yet",
                                                "Nothing on 203.0.113.9 was changed") if part not in said], [], said)
            if isinstance(bad, str) and len(bad) > 3 and bad not in owner_mcp.MANAGER_NAMES_TAKEN:
                self.assertNotIn(bad.strip(), said)
        self.assertEqual(self.sent(), [])

        def hub_sh():
            return [" ".join(c["args"]).rpartition("root@203.0.113.9 ")[2] for c in self.sent()
                    if "sh /root/fleet-kit/hub.sh" in " ".join(c["args"]) and "ps -A" not in " ".join(c["args"])]
        plan = self.MACHINE["hub.sh --check"]           # the stand-in's plan, for the plan with the option too
        (self.calls / "table.json").write_text(json.dumps(dict(self.MACHINE, **{
            "hub.sh --manager-name juno --check": plan, "hub.sh --port 9000 --manager-name a-9 --check": plan,
            "hub.sh --runtime codex --manager-name " + "m" * 26 + " --check": plan})))
        # As the Mac app's page does, capital letters and spaces around the name do not count: the owner's "Juno".
        done = client.call("install_hub", **reach, manager_name=" Juno\n")
        ran = hub_sh()
        self.assertEqual(len(ran), 2, ran)
        self.assertIn("sh /root/fleet-kit/hub.sh --manager-name juno --check", ran[0])     # the plan names it too
        self.assertIn('setsid sh -c "sh /root/fleet-kit/hub.sh --manager-name juno < /dev/null', ran[1])
        self.assertIn("on a new hub the manager is juno", done["next"])
        self.assertIn("A hub that was there keeps the name that its manager has", done["next"])
        self.assertIn("is older than this option, the install stops and install_log says so", done["next"])
        done = client.call("install_hub", **dict(reach, servers=2), manager_name="a-9", port=9000)
        ran = hub_sh()[2:]
        self.assertIn("FLEET_MANAGER_SERVER=later sh /root/fleet-kit/hub.sh --port 9000 --manager-name a-9 --check", ran[0])
        self.assertIn('setsid sh -c "FLEET_MANAGER_SERVER=later sh /root/fleet-kit/hub.sh --port 9000 --manager-name a-9 '
                      '< /dev/null', ran[1])
        self.assertIn("the manager is a-9", done["next"])
        client.call("install_hub", **reach, runtime="codex", manager_name="m" * 26)
        self.assertIn("sh /root/fleet-kit/hub.sh --runtime codex --manager-name " + "m" * 26 + " --check", hub_sh()[4])
        self.assertIn('setsid sh -c "sh /root/fleet-kit/hub.sh --runtime codex --manager-name ' + "m" * 26
                      + " < /dev/null", hub_sh()[5])
        # Without the field: the line of before, and no word of a name.
        done = client.call("install_hub", **reach)
        self.assertEqual([one for one in hub_sh()[6:] if "--manager-name" in one], [])
        self.assertEqual(len(hub_sh()[6:]), 2)
        self.assertNotIn("manager's name", done["next"])

        # The rule is hub.sh's own, and hubsetup.py's manager_name takes and refuses the same names.
        script = (HERE / "hub.sh").read_text()
        self.assertIn("|".join((*owner_mcp.MANAGER_NAMES_TAKEN,
                                *(start + "*" for start in owner_mcp.MANAGER_NAME_STARTS_TAKEN)))
                      + ') stop "$name_rule" ;;', script)
        self.assertIn('[!a-z]*|*[!a-z0-9-]*) stop "$name_rule" ;;', script)
        self.assertIn('if [ "${#manager_name}" -lt 2 ] || [ "${#manager_name}" -gt 26 ]; then stop "$name_rule"; fi', script)
        self.assertEqual(owner_mcp.MANAGER_NAME.pattern, "[a-z][a-z0-9-]{1,25}")
        self.assertEqual(owner_mcp.MANAGER_NAMES_TAKEN, (*hub.RESERVED_AGENT_NAMES, *hubsetup.FLEET_OWN_NAMES))
        self.assertEqual(owner_mcp.MANAGER_NAME_STARTS_TAKEN, hubsetup.FLEET_OWN_STARTS)

        def takes(name):
            return bool(owner_mcp.MANAGER_NAME.fullmatch(name)) and name not in owner_mcp.MANAGER_NAMES_TAKEN \
                and not name.startswith(owner_mcp.MANAGER_NAME_STARTS_TAKEN)

        def installer_takes(name):
            try:
                return hubsetup.manager_name(name) == name
            except hubsetup.Stop:
                return False
        for name in ("juno", "a-9", "manager", "m" * 26, "m" * 27, "j", "ju", "Juno", "9lives", "-juno", "ju no",
                     "juno\n", "owner", "hub", "agents", "vault", "work", "login-x", "vault-2", "logins", "vaults", ""):
            self.assertEqual(takes(name), installer_takes(name), repr(name))
        listed = {one["name"]: one for one in owner_mcp.tools()}["install_hub"]
        self.assertNotIn("manager_name", listed["inputSchema"]["required"])
        # No pattern in the schema: the tool takes "Juno" as the app's page does, and a client that holds a call to
        # its schema must not refuse that.
        self.assertNotIn("pattern", listed["inputSchema"]["properties"]["manager_name"])
        self.assertIn("Juno names the manager juno", listed["inputSchema"]["properties"]["manager_name"]["description"])
        self.assertIn("Never choose it for them", listed["inputSchema"]["properties"]["manager_name"]["description"])

    def test_only_the_tools_that_read_say_that_they_read(self):
        """A client that asks its user before a tool that can write (Codex) reads each tool's readOnlyHint. Without
        one, Codex asked before each call, also before a read (14 November 2026). Five tools say that they only read:
        the four reads of the owner API, none of whose pages is a GET route that the hub counts as a write, and
        which_hub. Each other tool says false, install_log too: it opens the owner's SSH to a host that the agent
        names."""
        listed = [one for one in self.client().tools().values() if "annotations" in one]
        self.assertEqual(len(listed), len(owner_mcp.tools()))        # each tool that a client lists has them
        reads = sorted(one["name"] for one in listed if one["annotations"]["readOnlyHint"])
        self.assertEqual(reads, ["fleet_overview", "fleet_read", "search_history", "see_costs", "which_hub"])
        self.assertEqual([one["name"] for one in listed if set(one["annotations"]) != {"readOnlyHint"}
                          or not isinstance(one["annotations"]["readOnlyHint"], bool)], [])
        writes = [route for route, _what in owner_mcp.PAGES.values()
                  if hub.get_writes([part for part in route.split("/") if part])]
        self.assertEqual(writes, [])
        # No tool that reaches a server over SSH, writes a file on this Mac or sends a command says that it reads.
        self.assertEqual([name for name in ("install_hub", "install_log", "claim_hub", "add_machine", "use_hub",
                                            "read_attachment", "take_backup", "attach_file", "check_releases",
                                            "check_machine", "check_mcp_server") if name in reads], [])

    def test_it_refuses_an_auth_key_file_that_other_users_can_read_and_never_opens_it(self):
        client = self.client()
        self.key.chmod(0o644)
        with self.assertRaises(Refused) as caught:
            client.call("install_hub", host="203.0.113.9", ssh_user="root", servers=2,
                        source="https://example.invalid/f.git", authkey_file=str(self.key))
        self.assertIn("chmod 600", str(caught.exception))
        self.assertEqual(self.sent(), [])
        refusals = {str(caught.exception)}
        self.key.unlink()
        with self.assertRaises(Refused) as caught:
            client.call("install_hub", host="203.0.113.9", ssh_user="root", servers=2,
                        source="https://example.invalid/f.git", authkey_file=str(self.key))
        refusals.add(str(caught.exception))
        self.assertEqual(self.sent(), [])
        # Only one Tailscale auth key: any other file of mode 600 would go to the server's standard input (the Vault
        # area's read of 5ae023437), such as the owner's private key, a key with a second line, or an empty line.
        for words, body in (("a private key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n"),
                            ("two lines", "tskey-auth-example-one\ntskey-auth-example-two\n"),
                            ("a key with words after it", "tskey-auth-example-one and more\n"),
                            ("no key", "\n\n")):
            with self.subTest(words):
                self.key.write_text(body)
                self.key.chmod(0o600)
                with self.assertRaises(Refused) as caught:
                    client.call("install_hub", host="203.0.113.9", ssh_user="root", servers=2,
                                source="https://example.invalid/f.git", authkey_file=str(self.key))
                refusals.add(str(caught.exception))
                if body.strip():                                # no byte of the file in the words
                    self.assertNotIn(body.strip()[:12], str(caught.exception))
                self.assertEqual(self.sent(), [])
        # A mode, a missing file and other bytes get one text, which says what a key file is and gives an agent no
        # fact of the path (the Door area's read of the other branch, round 8)
        self.assertEqual(len(refusals), 1, refusals)
        for part in ("mode 600", "one Tailscale auth key (one line that starts with tskey-) and nothing else",
                     "(no link)"):
            self.assertIn(part, next(iter(refusals)))

    def test_the_key_that_goes_to_the_server_is_the_one_checked(self):
        """key_file opens the file once, with no link at its last part, and the bytes that it checked are what goes
        to ssh's standard input: the path is never opened again (the Vault area's read of bind-tools round 6). A bug
        here lets a session name a good key file and put a link to ~/.ssh/id_ed25519 in its place during the install's
        minutes, and the owner's private key goes to the server."""
        key = self.key
        key.write_text("tskey-auth-example-checked\n")
        key.chmod(0o600)
        checked = owner_mcp.key_file({"authkey_file": str(key)})
        self.assertEqual((checked.data, str(checked)), (b"tskey-auth-example-checked\n", str(key)))
        private = key.with_name("id_ed25519")
        private.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n")
        private.chmod(0o600)
        key.unlink()
        key.symlink_to(private)                         # the swap, after the check
        given = []

        def ssh(host, user, remote, stdin=None, **_):
            if stdin is None:
                return {"exit": 1, "out": "", "error": ""}       # the read: not on the network, so the key goes
            given.append(stdin.read())
            return {"exit": 1, "out": "", "error": "a stand-in refusal"}
        with patch.object(owner_mcp, "ssh", ssh), patch.object(owner_mcp, "made_here", lambda host: True), \
                self.assertRaises(owner_mcp.Refused):
            owner_mcp.join_network("203.0.113.9", "root", "", checked)
        self.assertEqual(given, [b"tskey-auth-example-checked\n"])
        with self.assertRaises(owner_mcp.Refused) as caught:        # a link at the path is no key file
            owner_mcp.key_file({"authkey_file": str(key)})
        self.assertIn("is no key file that this server takes: a plain file on this Mac (no link)",
                      str(caught.exception))
        # the owner's own command checks the file's form before it sends it: a line of a key and no other line, so a
        # file with a private key's lines beside a key goes nowhere (the Vault area's nit on bind-tools round 7)
        guard, _, rest = owner_mcp.owner_network_line("203.0.113.9", "root", checked).partition(" && ssh ")
        self.assertTrue(rest.startswith("root@203.0.113.9 ") and rest.endswith(f" < {key}"), rest)
        for text, goes in (("tskey-auth-example-checked\n", True), ("", False), ("not-a-key\n", False),
                           ("tskey-auth-example-checked\n" + private.read_text(), False)):
            key.unlink()
            key.write_text(text)
            ran = subprocess.run(["/bin/sh", "-c", guard + " && echo goes"], capture_output=True, text=True,
                                 timeout=10)
            self.assertEqual(ran.stdout.strip() == "goes", goes, text)

    def test_a_host_or_user_that_would_not_be_one_argument_is_refused_before_any_command(self):
        client = self.client()
        for host, user in (("203.0.113.9; rm -rf /", "root"), ("203.0.113.9", "root; id"), ("", "root"),
                           ("203.0.113.9", "")):
            with self.assertRaises(Refused):
                client.call("install_log", host=host, ssh_user=user)
        self.assertEqual(self.sent(), [])

    def test_a_host_that_a_session_names_keeps_its_first_key_in_the_tools_own_file(self):
        """**The first key of a host that the owner tools meet goes into a file of their own, never into the owner's
        known_hosts** (`ssh`, `tools_hosts`; the coordinator's validator, BT16-M1 of bind-tools round 16, the first link
        of its chain): the file is the first of the list, so ssh writes a new key there alone, and it still reads the
        owner's files, so a key that he knows holds. Bug: one call of a steered session with a host Y puts Y's key into
        ~/.ssh/known_hosts; a hub's record then names Y for a server, the app's next Check finds Y met and keeps root
        there, and the vault's root steps take that connection. The owner's files are named with "~", which ssh expands
        to his own home folder, not this server's HOME (the Vault area's NIT 3 of round 17), and ssh updates no key in
        any of them (`UpdateHostKeys=no`, the Vault area's SHOULD 2): with "UpdateHostKeys yes" in his configuration,
        a connection to a host that he knows would rewrite his known_hosts."""
        client = self.client(made=False)
        with contextlib.suppress(Refused):
            client.call("install_log", host="203.0.113.77", ssh_user="root")
        line = self.sent()[-1]["args"]
        files = " ".join(f'"{one}"' for one in (client.home / ".founderizer" / "tools_known_hosts",
                                                "~/.ssh/known_hosts", "~/.ssh/known_hosts2"))
        self.assertIn("UserKnownHostsFile=" + files, line)
        self.assertIn("StrictHostKeyChecking=accept-new", line)
        self.assertIn("UpdateHostKeys=no", line)
        self.assertLess(line.index("UserKnownHostsFile=" + files), line.index("root@203.0.113.77"))

    def test_it_reads_the_claim_code_and_the_hub_address_out_of_the_install_log(self):
        """The claim code, the hub's address and the claim's port, out of the install's own log. The port is kept for
        claim_hub's first claim only when the log names the number that this server found for the host
        (`keep_claim_port`; the Door area's read of bind-tools round 10, SHOULD 3). Bug: a log of another server, or a
        port that the caller names, gives claim_hub a port where any program of the hub's machine can listen."""
        client = self.client()
        read = client.call("install_log", host="203.0.113.9", ssh_user="root")
        self.assertEqual(read["claim_code"], "ABCD-EFGH-JKLM")
        self.assertEqual(read["hub_address"], "100.64.0.1")
        self.assertEqual(read["claim_port"], 8765)
        self.assertFalse(read["ready"])
        self.assertIsNone(read["stopped"])
        self.assertIn("claim_hub", read["next"])
        ports = client.home / ".founderizer" / "claim-ports"
        self.assertFalse(ports.exists())                # no number kept for 203.0.113.9
        with (client.home / ".founderizer" / "known_hosts").open("a") as known:
            known.write(f"203.0.113.9@100.64.0.1 {self.HOST_KEY}\n")
        # The installer's whole claim line, and the last one of the log: a line of apt, pip or git that only looks like
        # it, or holds its address in other words, chooses no port (the Door area's read of round 11, SHOULD 4)
        decoy = ("Get:1 http://100.64.0.1:7000/claim a mirror\n"
                 "    FLEET_CLAIM=WXYZ-WXYZ-WXYZ sh -c \"$(curl -fsS http://100.64.0.1:7001/claim)\" and more\n"
                 "    FLEET_CLAIM=WXYZ-WXYZ-WXYZ sh -c \"$(curl -fsS http://100.64.0.1:7002/claim)\"\n")
        log = decoy + self.MACHINE["tail -n"].replace(":8765", ":9000")
        (self.calls / "table.json").write_text(json.dumps(dict(self.MACHINE, **{"tail -n": log})))
        read = client.call("install_log", host="203.0.113.9", ssh_user="root")
        self.assertEqual((read["claim_code"], read["claim_port"]), ("ABCD-EFGH-JKLM", 9000))
        self.assertEqual(json.loads(ports.read_text()), {"100.64.0.1": 9000})
        self.assertEqual(stat.S_IMODE(ports.stat().st_mode), 0o600)
        # The line that hubsetup.py's claim prints itself, not a copy of it: a change of that line that install_log no
        # longer reads fails here (the Door area's read of round 12, SHOULD B2)
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), patch.object(hubsetup, "say", lambda *_: None), \
                contextlib.suppress(Exception):
            hubsetup.claim("100.64.0.1", 0, wait=0.05, where=("127.0.0.1", 0))
        lines = owner_mcp.CLAIM_LINE.findall(printed.getvalue())
        self.assertEqual(len(lines), 1, printed.getvalue())
        table = dict(self.MACHINE, **{"tail -n": decoy + printed.getvalue()})
        (self.calls / "table.json").write_text(json.dumps(table))
        read = client.call("install_log", host="203.0.113.9", ssh_user="root")
        self.assertEqual((read["claim_code"], read["hub_address"], read["claim_port"]),
                         (lines[0][0], "100.64.0.1", int(lines[0][2])))

    def test_a_hub_that_has_its_owner_makes_no_code_and_the_log_read_says_so(self):
        """**A user's report of 15 November 2026**: an install that runs again on a hub that has its owner waits for a
        claim code that the hub no longer makes. `hubsetup.py` says "this hub belongs to the Mac at <owner> already,
        so no code was made and nothing changed." and prints no FLEET_CLAIM= line. Until that day install_log
        answered "Read the log again in 20 seconds" for ever. Now it gives the owner's address as `owned_already`,
        tells the agent to call no claim_hub and to read fleet_overview, and says what a refusal there means. The
        same holds when the install ended and the sentence is above the lines that were read."""
        said = "Founderizer: this hub belongs to the Mac at 100.64.0.7 already, so no code was made and nothing changed.\n"
        table = dict(self.MACHINE, **{"tail -n": "Founderizer step 7 of 15: the owner claim\n" + said})
        (self.calls / "table.json").write_text(json.dumps(table))
        client = self.client()
        read = client.call("install_log", host="203.0.113.9", ssh_user="root")
        self.assertEqual(read["owned_already"], "100.64.0.7")
        self.assertIsNone(read["claim_code"])
        self.assertIsNone(read["stopped"])
        for part in ("has its owner already, the computer at 100.64.0.7", "Do not call claim_hub",
                     "read the log until it says READY, and then call use_hub with the hub's address",
                     "use_hub reads exactly that hub from this Mac", "refuses this Mac there (403)",
                     "another computer owns the hub, or this Mac's key for it is gone", "do not start the install again",
                     "No answer at all is no refusal"):
            self.assertIn(part, read["next"])
        self.assertNotIn("Read the log again in 20 seconds", read["next"])
        # fleet_overview reads the hub that this server knows already, which can be another one: it proves nothing here.
        self.assertNotIn("fleet_overview", read["next"])
        # Only an address of four numbers goes into the tool's own words; another text there stays in the log.
        odd = dict(self.MACHINE, **{"tail -n": said.replace("100.64.0.7", "$(reboot);x")})
        (self.calls / "table.json").write_text(json.dumps(odd))
        read = client.call("install_log", host="203.0.113.9", ssh_user="root")
        self.assertIs(read["owned_already"], True)
        self.assertNotIn("reboot", read["next"])
        self.assertIn("This hub has its owner already, so this install made no claim code", read["next"])
        # The install ended, and the sentence is above these lines: still no wait for a code.
        (self.calls / "table.json").write_text(json.dumps(dict(self.MACHINE, **{"tail -n": "READY\n"})))
        read = client.call("install_log", host="203.0.113.9", ssh_user="root")
        self.assertIsNone(read["owned_already"])
        self.assertTrue(read["ready"])
        self.assertIn("The install ended, and these lines of its log hold no claim code", read["next"])
        self.assertIn("Do not call claim_hub. Now call use_hub", read["next"])
        self.assertNotIn("read the log until it says READY", read["next"])
        # A code in the log comes first, as before, and a log with neither waits, as before.
        code = "Founderizer: the owner claim is open on http://100.64.0.1:8765 for 30 minutes.\n" \
               "    FLEET_CLAIM=ABCD-EFGH-JKLM sh -c \"$(curl -fsS http://100.64.0.1:8765/claim)\"\n"
        (self.calls / "table.json").write_text(json.dumps(dict(self.MACHINE, **{"tail -n": code})))
        self.assertIn("claim_hub with hub_address", client.call("install_log", host="203.0.113.9", ssh_user="root")["next"])
        (self.calls / "table.json").write_text(json.dumps(dict(self.MACHINE, **{"tail -n": "Founderizer step 3 of 15\n"})))
        self.assertIn("Read the log again in 20 seconds",
                      client.call("install_log", host="203.0.113.9", ssh_user="root")["next"])
        # The sentence is the installer's own: a change of its words there fails here.
        self.assertIn('say(f"this hub belongs to the Mac at {already} already, so no code was made and nothing changed.")',
                      (HERE / "hubsetup.py").read_text())
        self.assertTrue(owner_mcp.OWNED_ALREADY.search(said))
        self.assertIn("call no claim_hub", client.call(
            "install_hub", host="203.0.113.9", ssh_user="root", source="https://example.invalid/f.git",
            authkey_file=str(self.key), servers=2)["next"])

    def test_an_install_that_stopped_is_given_to_the_owner_and_nothing_is_tried_round_it(self):
        self.MACHINE["tail -n"] = "Founderizer install stopped: port 8765 is in use by another program.\n"
        (self.calls / "table.json").write_text(json.dumps(self.MACHINE))
        read = self.client().call("install_log", host="203.0.113.9", ssh_user="root")
        self.assertIn("port 8765 is in use", read["stopped"])
        self.assertIsNone(read["claim_code"])
        self.assertIn("Give the owner the reason", read["next"])

    def test_a_machine_that_is_not_one_of_the_three_systems_stops_the_install_before_it_changes_anything(self):
        self.MACHINE["id -un; id -u; sed"] = "root\n0\nPRETTY_NAME=\"Alpine Linux\"\nNAME=\"Alpine\""
        (self.calls / "table.json").write_text(json.dumps(self.MACHINE))
        with self.assertRaises(Refused) as caught:
            self.client().call("install_hub", host="203.0.113.9", ssh_user="root", servers=2,
                               source="https://example.invalid/f.git", authkey_file=str(self.key))
        self.assertIn("no systemctl", str(caught.exception))
        self.assertEqual(len(self.sent()), 1)

    def test_a_claim_code_that_is_not_one_is_refused_without_a_call(self):
        """A claim code that is not one, and an address that is no number of the private network or that no network
        step of this server reported (no kept keys): refused with nothing sent and no key written (the Door area's
        reads of 28 November 2026). A bug here sends the claim, and this Mac's new owner key, to any listener: a name,
        a public number, or a number that no step of this server found. The words of that last refusal send the owner
        to the app's paste of the install's own claim line, and never to Terminal, where that line runs what the host
        at the number serves; and they say the limit (the Door area's read of bind-tools round 4)."""
        client = self.client()
        for code in ("", "short", "abcd-efgh-jklm!!", "A" * 40):
            with self.assertRaises(Refused) as caught:
                client.call("claim_hub", address="100.64.0.1", claim_code=code)
            self.assertIn("claim_code must be", str(caught.exception))
        for address, words in (("hub.example.com", "private network"), ("203.0.113.9", "private network"),
                               ("100.64.0.1", "that a network step of this server reported")):
            with self.subTest(address=address), self.assertRaises(Refused) as caught:
                client.call("claim_hub", address=address, claim_code="ABCD-EFGH-JKLM")
            self.assertIn(words, str(caught.exception))
        said = str(caught.exception)
        for part in ("install_hub's or add_machine's", "not only for a hub that was installed by hand",
                     "give the owner these words", "stops only a slip",
                     "a node of this Mac's tailnet, while this Mac uses no hub yet (also a new Mac of a fleet that "
                     "runs already)", "hub's own Tailscale tag", "install_hub or add_machine of this server"):
            self.assertIn(part, said)
        for part in ("Terminal", "paste", "Founderizer app"):       # no step that claims nothing (round 9, MUST 2)
            self.assertNotIn(part, said)
        self.assertFalse((client.home / ".founderizer" / "owner-keys").exists())

    def test_claim_hub_and_use_hub_send_only_to_one_online_peer_of_this_mac_s_own_tailnet(self):
        """**claim_hub and use_hub send nothing unless this Mac's Tailscale runs and shows the number as exactly one
        peer of this Mac's own tailnet, online, and shared in by no other tailnet** (`tailnet_peer`; the Door area's
        read of bind-tools round 4, option ii, and the feedback coordinator's BT3-S1), for an IPv4 and an IPv6 number.
        A stand-in `tailscale` prints each status, or is not there; the owner check (`root_owned`) takes it here, and
        a working stand-in on the PATH is never run. It gets TAILSCALE_BE_CLI=1, the system PATH and no other variable
        of this process. Nothing goes to a hub before the check: a call of `_call` fails the test. Bug: with Tailscale
        off or on another tailnet, or for this Mac's own number, a shared-in node or one that is offline, the claim
        code with this Mac's new owner key, or the owner tools, go to whatever host answers at that number
        (100.64.0.0/10 is also the carriers' shared range)."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-tailnet-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        command, on_path = folder / "tailscale", folder / "on-path"

        def stand_in(path, status):
            path.write_text(f'#!/bin/sh\necho "$@" >> "{folder}/args"\n'
                            f'echo "$TAILSCALE_BE_CLI|$PATH|${{SECRET_OF_THIS_TEST:-none}}" >> "{folder}/env"\n'
                            f'exec /bin/cat "{status}"\n')
            path.chmod(0o755)
        (folder / "known_hosts").write_text("203.0.113.9@100.64.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhvc3RLZXk\n")
        posted, read, sent = [], [], []

        def claim(listener, code, base):
            posted.append(listener)
            raise owner_mcp.Refused("the stand-in listener")

        def hub(method, path, *rest, base=None, **named):
            read.append(base)
            raise owner_mcp.Refused("the stand-in hub")

        def early(method, path, *rest):
            sent.append(path)
            raise AssertionError(f"{method} {path} went to a hub before the check of Tailscale")

        def keys(held):             # use_hub needs a key; claim_hub claims nothing while this Mac holds one
            shutil.rmtree(folder / "owner-keys", True)
            for base in ("http://100.64.0.1:8765", "http://[fd7a:115c:a1e0::1]:8765") if held else ():
                owner_mcp.write_owner_key(owner_mcp.owner_key_file(base), "a-synthetic-owner-key-of-this-test-0123")
        peer = {"TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0:0:0:0:0:1"], "Online": True}
        running = {"BackendState": "Running", "Self": {"TailscaleIPs": ["100.64.0.2"]}, "TailscaleIPs": ["100.64.0.2"],
                   "Peer": {"nodekey:hub": peer}}
        on_path.mkdir()
        (folder / "running").write_text(json.dumps(running))
        stand_in(on_path / "tailscale", folder / "running")      # what a search of the PATH would find
        cases = (("no tailscale program", None, "no `tailscale` program that root owns"),
                 ("an output that is no JSON", "failed to connect to local tailscaled\n", "Tailscale gave no status"),
                 ("Tailscale stopped", dict(running, BackendState="Stopped"), "is not connected now (it says 'Stopped')"),
                 ("signed out", dict(running, BackendState="NeedsLogin"), "is not connected now (it says 'NeedsLogin')"),
                 ("this Mac's own number", dict(running, Self={"TailscaleIPs": peer["TailscaleIPs"]}, TailscaleIPs=[],
                                                Peer={}), "this Mac's own address"),
                 ("another tailnet", dict(running, Peer={"nodekey:b": dict(peer, TailscaleIPs=["100.64.0.3"])}),
                  "is no machine of the Tailscale network"),
                 ("a shared-in node", dict(running, Peer={"nodekey:hub": dict(peer, ShareeNode=True)}),
                  "another tailnet shares into"),
                 ("a node that another user shares", dict(running, Peer={"nodekey:hub": dict(peer,
                                                                                              AltSharerUserID=1234)}),
                  "another tailnet shares into"),
                 ("an offline peer", dict(running, Peer={"nodekey:hub": dict(peer, Online=False)}), "offline now"),
                 ("a peer with no Online field", dict(running, Peer={"nodekey:hub": {
                     "TailscaleIPs": peer["TailscaleIPs"]}}), "offline now"),
                 ("two peers with the number", dict(running, Peer={"nodekey:hub": peer, "nodekey:b": peer}),
                  "more than one machine"))
        with patch.object(owner_mcp, "HOME", folder), patch.object(owner_mcp, "HUB_FILE", folder / "hub"), \
                patch.object(owner_mcp, "KNOWN_HOSTS", folder / "known_hosts"), \
                patch.object(owner_mcp, "TAILSCALE_COMMANDS", (str(command),)), \
                patch.object(owner_mcp, "root_owned", lambda path: path if os.access(path, os.X_OK) else None), \
                patch.dict(os.environ, {"PATH": str(on_path), "FOUNDERIZER_HUB": "", "SECRET_OF_THIS_TEST": "x"}), \
                patch.object(owner_mcp, "_claim_post", claim), patch.object(owner_mcp, "call", hub), \
                patch.object(owner_mcp, "_call", early):
            for name, status, words in cases:
                command.unlink(missing_ok=True)
                if status is not None:
                    stand_in(command, folder / "status")
                    (folder / "status").write_text(status if isinstance(status, str) else json.dumps(status))
                for tool, args in (("claim_hub", {"address": "100.64.0.1", "claim_code": "ABCD-EFGH-JKLM"}),
                                   ("use_hub", {"address": "100.64.0.1"}),
                                   ("use_hub", {"address": "[fd7a:115c:a1e0::1]"})):
                    keys(tool == "use_hub")
                    with self.assertRaises(owner_mcp.Refused, msg=(name, tool, args)) as caught:
                        getattr(owner_mcp, tool)(args)
                    self.assertIn(words, str(caught.exception), (name, tool, args))
                    self.assertIn("nothing was sent", str(caught.exception), (name, tool, args))
                    if tool == "claim_hub":         # no key that waits is written before the check
                        self.assertFalse((folder / "owner-keys").exists(), name)
                self.assertEqual((posted, read, sent), ([], [], []), name)
            # One online peer of this Mac's own tailnet: then the claim and the read go, to that number only
            (folder / "status").write_text(json.dumps(running))
            keys(False)
            with self.assertRaisesRegex(owner_mcp.Refused, "the stand-in listener"):
                owner_mcp.claim_hub({"address": "100.64.0.1", "claim_code": "ABCD-EFGH-JKLM"})
            keys(True)
            for address in ("100.64.0.1", "[fd7a:115c:a1e0::1]"):          # Tailscale's own spelling counts for nothing
                with self.assertRaisesRegex(owner_mcp.Refused, "the stand-in hub"):
                    owner_mcp.use_hub({"address": address})
        self.assertEqual((posted, read, sent), (["http://100.64.0.1:8765"],
                                                ["http://100.64.0.1:8765", "http://[fd7a:115c:a1e0::1]:8765"], []))
        self.assertEqual(set((folder / "args").read_text().splitlines()), {"status --json"})
        self.assertEqual(set((folder / "env").read_text().splitlines()), {f"1|{owner_mcp.TAILSCALE_PATH}|none"})
        self.assertFalse((folder / "hub").exists())

    def test_tailscale_status_runs_no_tailscale_that_root_does_not_own(self):
        """**tailscale_status runs only a `tailscale` that root owns, in folders that only root can change**
        (`root_owned`; the Door area's read of bind-tools round 7, MUST 1). A stand-in program in a folder of this
        test's user, and a link to it, never run, and the words send the owner to Tailscale's app. A folder that a
        group may write counts only for /Applications itself and the group admin (80), as macOS makes it; a program
        or a folder below it that a group may write, a folder that another user owns or that all may write, count
        not. A status of more than TAILSCALE_MAX bytes, or a program that does not end in TAILSCALE_TIME seconds, gives
        no status. Bug: a `tailscale` that a
        process of the owner's user put in /usr/local/bin, /opt/homebrew/bin or on the PATH says that any host is an
        online peer, and claim_hub sends the claim code with this Mac's new owner key there."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-tailscale-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        command = folder / "tailscale"
        command.write_text(f'#!/bin/sh\ntouch "{folder}/ran"\necho \'{{"BackendState": "Running"}}\'\n')
        command.chmod(0o755)
        (folder / "link").symlink_to(command)
        self.assertEqual([owner_mcp.root_owned(str(path)) for path in (command, folder / "link")], [None, None])
        with patch.object(owner_mcp, "TAILSCALE_COMMANDS", (str(command), str(folder / "link"))), \
                patch.dict(os.environ, {"PATH": str(folder)}):
            said = owner_mcp.tailscale_status()
        for part in ("no `tailscale` program that root owns", "https://tailscale.com/download", "App Store"):
            self.assertIn(part, said)
        self.assertFalse((folder / "ran").exists())
        self.assertEqual(owner_mcp.root_owned("/bin/sh"), os.path.realpath("/bin/sh"))
        # the app's program is at its real path, on a Mac with the app and on a machine with none
        app = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
        macos = {"/": (0, 0, 0o755), "/Applications": (0, 80, 0o775), "/Applications/Tailscale.app": (0, 0, 0o755),
                 "/Applications/Tailscale.app/Contents": (0, 0, 0o755),
                 "/Applications/Tailscale.app/Contents/MacOS": (0, 0, 0o755), app: (0, 0, 0o755)}
        for why, change, ran in (("as macOS makes it", {}, app),
                                 ("/Applications of another group", {"/Applications": (0, 20, 0o775)}, None),
                                 ("/Applications that all may write", {"/Applications": (0, 80, 0o777)}, None),
                                 ("a folder of the owner's user", {"/Applications/Tailscale.app": (501, 20, 0o755)},
                                  None),
                                 ("a folder below /Applications that the group admin may write",
                                  {"/Applications/Tailscale.app/Contents": (0, 80, 0o775)}, None),
                                 ("a program that its group may write", {app: (0, 80, 0o775)}, None),
                                 ("a program of the owner's user", {app: (501, 20, 0o755)}, None)):
            tree = dict(macos, **change)

            def look(place, tree=tree):
                uid, gid, mode = tree[place]
                return types.SimpleNamespace(st_uid=uid, st_gid=gid,
                                             st_mode=mode | (stat.S_IFREG if place == app else stat.S_IFDIR))
            self.assertEqual(owner_mcp.root_owned(app, look), ran, why)
        # A program that root owns (here the check takes the stand-in) gives a status of at most TAILSCALE_MAX bytes,
        # in at most TAILSCALE_TIME seconds: more, or later, is no status
        status = json.dumps({"BackendState": "Running", "Peer": {}})
        for why, script, words in (("a status of TAILSCALE_MAX bytes", f"printf '%s' '{status}'", None),
                                   ("one byte more", f"printf '%s ' '{status}'", "more than"),
                                   ("much more", "exec /usr/bin/yes", "more than"),
                                   ("a program that does not end", "exec /bin/sleep 30", "gave no status")):
            command.write_text(f"#!/bin/sh\n{script}\n")
            started = time.monotonic()
            with patch.object(owner_mcp, "TAILSCALE_COMMANDS", (str(command),)), \
                    patch.object(owner_mcp, "root_owned", lambda path: path), \
                    patch.object(owner_mcp, "TAILSCALE_MAX", len(status)), patch.object(owner_mcp, "TAILSCALE_TIME", 1):
                said = owner_mcp.tailscale_status()
            if words is None:
                self.assertEqual(said, json.loads(status), why)
            else:
                self.assertIn(words, said, why)
            self.assertLess(time.monotonic() - started, 5, why)


# The proof dates of the recipes as owner_mcp.py ships them, before a test of the Cloud class gives each one its own
SHIPPED_PROOFS = {cloud: recipe["proved"] for cloud, recipe in owner_mcp.CLOUD_RECIPES["clouds"].items()}


class Lines:
    """An output in place of the client's pipe, for `Calls` in this process: each message that the server writes is in
    `said`. `broken`: each write fails as on a pipe that the client closed, and `tries` counts the writes."""

    def __init__(self, broken=False):
        self.said, self.broken, self.tries = [], broken, 0

    def write(self, text):
        self.tries += 1
        if self.broken:
            raise BrokenPipeError(32, "Broken pipe")
        self.said.append(json.loads(text))

    def flush(self):
        pass


class Progress(unittest.TestCase):
    """`Calls` in this process, with `Lines` in place of the client and 0.02 seconds between two progress
    notifications: the shapes of a token, the progress of a call from its reading to its answer, one call at a time, a
    cancel, a batch, a client that closed its end, and `serve` at the end of its input. The tool `slow` waits until the
    test opens its gate. Install proves the same over standard input and output."""

    def setUp(self):
        self.gate, self.ran = threading.Event(), []

        def slow(args):
            self.ran.append(("start", args.get("n")))
            self.gate.wait(10)
            self.ran.append(("end", args.get("n")))
            return {"n": args.get("n")}

        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-known-hosts-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        for keep in (patch.object(owner_mcp, "PROGRESS_EVERY", 0.02),
                     # a read (readOnlyHint true), so that a batch may hold more than one of it (SPEC-V34 3.A2.2)
                     patch.dict(owner_mcp.TOOLS, {"slow": {"run": slow, "annotations": {"readOnlyHint": True}}}),
                     patch.object(owner_mcp, "KNOWN_HOSTS", folder / "known_hosts")):
            keep.start()
            self.addCleanup(keep.stop)

    def calls(self, out):
        calls = owner_mcp.Calls(out)
        self.addCleanup(calls.finish)
        self.addCleanup(self.gate.set)                  # before the finish: no call waits after the test
        return calls

    @staticmethod
    def call(n, token=None):
        params = {"name": "slow", "arguments": {"n": n}}
        if token is not None:
            params["_meta"] = {"progressToken": token}
        return {"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": params}

    @staticmethod
    def cancel(mid):
        return {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": mid, "reason": "Esc"}}

    def until(self, test, what, wait=10):
        end = time.monotonic() + wait
        while not test():
            if time.monotonic() > end:
                self.fail(f"not in {wait} seconds: {what}")
            time.sleep(0.005)

    @staticmethod
    def progress(out, token):
        return [m["params"]["progress"] for m in list(out.said)
                if isinstance(m, dict) and m.get("method") == "notifications/progress"
                and m["params"]["progressToken"] == token]

    @staticmethod
    def answered(out):
        """The ids of the answers, in their order; a list of ids for the answer to a batch."""
        return [[a["id"] for a in m] if isinstance(m, list) else m["id"] for m in list(out.said)
                if isinstance(m, list) or "method" not in m]

    def test_only_a_string_or_an_integer_token_of_a_tool_call_asks_for_progress(self):
        """The token of the specification is a string or an integer, and this server takes it from a tools/call only."""
        shapes = ({"progressToken": "abc"}, {"progressToken": 0}, {"progressToken": 2 ** 70}, {"progressToken": True},
                  {"progressToken": 1.5}, {"progressToken": None}, {"progressToken": {"a": 1}}, {}, "abc", None)
        tokens = [owner_mcp.progress_token({"id": 9, "method": "tools/call", "params": dict(
            {"name": "slow"}, **({} if meta is None else {"_meta": meta}))}) for meta in shapes]
        self.assertEqual(tokens, ["abc", 0, 2 ** 70] + [None] * 7)
        self.assertEqual([owner_mcp.progress_token(m) for m in (
            {"id": 9, "method": "ping", "params": {"_meta": {"progressToken": 9}}},
            {"id": 9, "method": "tools/call", "params": ["slow"]}, {"id": 9, "method": "tools/call"})], [None] * 3)

    def test_a_call_has_progress_from_its_reading_to_its_answer_and_the_next_call_runs_after_it(self):
        """A call with a token gets progress while it waits and while it runs, with values that increase by one, and
        none after its answer. A call with no token gets none. The calls run one at a time, in the order of reading,
        and a ping gets its answer at once while a call runs."""
        out = Lines()
        calls = self.calls(out)
        calls.take(self.call(1, token="one"))
        self.until(lambda: self.ran, "the first call starts")
        calls.take(self.call(2, token=2))
        calls.take(self.call(3))
        self.until(lambda: len(self.progress(out, 2)) >= 3, "progress for a call that waits")
        calls.take({"jsonrpc": "2.0", "id": 4, "method": "ping"})
        self.until(lambda: self.answered(out), "the answer to a ping while a call runs")
        self.assertEqual((self.ran, self.answered(out)), ([("start", 1)], [4]))
        self.gate.set()
        self.until(lambda: len(self.answered(out)) == 4, "the answers to the three calls")
        self.assertEqual(self.answered(out), [4, 1, 2, 3])
        self.assertEqual(self.ran, [("start", 1), ("end", 1), ("start", 2), ("end", 2), ("start", 3), ("end", 3)])
        time.sleep(0.1)                                 # five periods of progress
        for token, mid in (("one", 1), (2, 2)):
            values = self.progress(out, token)
            self.assertEqual(values, list(range(1, len(values) + 1)))
            at = next(n for n, m in enumerate(out.said) if "method" not in m and m["id"] == mid)
            self.assertNotIn(token, [m["params"]["progressToken"] for m in out.said[at:] if "method" in m])
        self.assertEqual({m["params"]["progressToken"] for m in out.said if "method" in m}, {"one", 2})

    def test_a_cancel_drops_a_call_that_waits_and_silences_the_call_that_runs_without_a_stop(self):
        """A cancel of a call that waits drops it: it never runs. A cancel of the call that runs ends its progress and
        its answer, and the step that runs goes on to its end, because a command over SSH must not stop part way. A
        cancel of a request that the server does not hold changes nothing, also one with the id "2" for the request 2:
        the type of an id counts (JSON-RPC)."""
        out = Lines()
        calls = self.calls(out)
        calls.take(self.call(1, token=1))
        self.until(lambda: self.ran, "the first call starts")
        calls.take(self.call(2, token=2))
        self.until(lambda: self.progress(out, 1) and self.progress(out, 2), "progress for both calls")
        for mid in ("2", 99):
            calls.take(self.cancel(mid))
        heard = len(self.progress(out, 2))
        self.until(lambda: len(self.progress(out, 2)) > heard, "progress after a cancel that names no request")
        for mid in (2, 1):
            calls.take(self.cancel(mid))
        heard = list(out.said)
        time.sleep(0.1)                                 # five periods of progress
        self.assertEqual(out.said, heard, "a message after the cancel")
        calls.take(self.call(3))
        self.gate.set()
        self.until(lambda: self.answered(out), "the answer to the call after them")
        self.assertEqual(self.answered(out), [3])
        self.assertEqual(self.ran, [("start", 1), ("end", 1), ("start", 3), ("end", 3)])

    def test_a_cancelled_call_starts_no_other_step(self):
        """After a cancel, the call that runs starts no other step: no command over SSH and no call to the hub, also in
        a tool that catches Refused. The step that ran at the cancel goes on to its end, and the call gets no answer."""
        out, steps, refused = Lines(), [], []

        def run(line, **_kw):
            steps.append(line[-1])
            if line[-1] == "first":
                self.gate.wait(10)
            return subprocess.CompletedProcess(line, 0, "", "")

        def opened(request, timeout=None):
            steps.append(request.full_url)
            raise urllib.error.URLError("no hub here")

        def three(_args):
            owner_mcp.ssh("203.0.113.9", "root", "first")
            for step in (lambda: owner_mcp.ssh("203.0.113.9", "root", "second"),
                         lambda: owner_mcp.call("GET", "/ui/state", base="http://127.0.0.1:9")):
                try:
                    step()
                except owner_mcp.Refused as e:
                    refused.append(str(e))
            return {}

        played = types.SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
        with patch.object(owner_mcp, "subprocess", played), patch.object(owner_mcp.OPENER, "open", opened), \
                patch.dict(owner_mcp.TOOLS, {"three": {"run": three}}):
            calls = self.calls(out)
            calls.take({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "three", "arguments": {}}})
            self.until(lambda: steps, "the first step starts")
            calls.take(self.cancel(1))
            self.gate.set()
            calls.finish()
        self.assertEqual((steps, refused, out.said), (["first"], [], []))

    def test_a_claim_that_went_through_keeps_the_hub_address_also_after_a_cancel(self):
        """claim_hub saves the hub's address as soon as the claim went through, before it waits for the owner API. A
        cancel during the claim stops the call before that wait, and the address stays saved: a claim code works once,
        so the agent could not claim the hub again."""
        home = pathlib.Path(tempfile.mkdtemp(prefix="fleet-claim-"))
        self.addCleanup(shutil.rmtree, str(home), True)
        posted = []

        def claim(listener, code, base):
            posted.append(listener)
            self.gate.wait(10)
            return owner_mcp.Answer(200, None, b"claimed", {})

        args = {"address": "100.64.0.1", "claim_code": "ABCD-EFGH-JKLM"}
        (home / "known_hosts").write_text("203.0.113.9@100.64.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhvc3RLZXk\n")
        tailnet = dict(LOOPBACK_TAILNET, Peer={"nodekey:hub": {"TailscaleIPs": ["100.64.0.1"], "Online": True}})
        with patch.object(owner_mcp, "HOME", home), patch.object(owner_mcp, "HUB_FILE", home / "hub"), \
                patch.object(owner_mcp, "KNOWN_HOSTS", home / "known_hosts"), \
                patch.dict(os.environ, {"FOUNDERIZER_HUB": ""}), \
                patch.object(owner_mcp, "tailscale_status", lambda: tailnet), \
                patch.object(owner_mcp, "_claim_post", claim), \
                patch.dict(owner_mcp.TOOLS, {"claim_hub": {"run": owner_mcp.claim_hub}}):
            calls = self.calls(Lines())
            calls.take({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "claim_hub", "arguments": args}})
            self.until(lambda: posted, "the claim goes")
            calls.take(self.cancel(1))
            self.gate.set()
            calls.finish()
        self.assertEqual((home / "hub").read_text().strip(), "http://100.64.0.1:8765")

    def test_a_batch_with_a_tool_call_gets_one_list_of_answers_after_its_calls(self):
        """A batch (JSON-RPC, protocol version 2025-03-26) with a tools/call waits as one piece of work and gets one
        list of answers, in its order. A batch with no tools/call gets its list at once. A cancel of a request of a
        batch, also in the same batch, takes that request and its answer out."""
        out = Lines()
        calls = self.calls(out)
        calls.take([self.call(1, token=1), {"jsonrpc": "2.0", "id": 2, "method": "ping"}, self.call(3), self.cancel(3)])
        calls.take([{"jsonrpc": "2.0", "id": 4, "method": "ping"},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"}])
        self.until(lambda: self.answered(out), "the answer to the batch with no tool call")
        self.gate.set()
        self.until(lambda: len(self.answered(out)) == 2, "the answer to the batch with a tool call")
        self.assertEqual(self.answered(out), [[4], [1, 2]])
        self.assertEqual(self.ran, [("start", 1), ("end", 1)])

    def test_a_client_that_closed_its_end_stops_the_progress_and_not_the_call_and_no_other_call_starts(self):
        """A write that fails (the client closed its end of the pipe) ends every write. The call that runs goes on to
        its end, and the calls that wait never start: no answer can reach the client."""
        out = Lines(broken=True)
        calls = self.calls(out)
        calls.take(self.call(1, token=1))
        self.until(lambda: self.ran, "the first call starts")
        calls.take(self.call(2, token=2))
        self.until(lambda: out.tries, "a notification that finds the closed pipe")
        time.sleep(0.1)                                 # five periods of progress
        self.gate.set()
        calls.finish()
        self.assertEqual((self.ran, out.tries), ([("start", 1), ("end", 1)], 1))

    def test_serve_answers_a_line_that_is_not_json_and_ends_after_the_work_that_it_read(self):
        """`serve` gives a line that is not JSON the parse error of JSON-RPC, skips an empty line, and returns at the
        end of its input only after the calls that it read have their answers."""
        out = Lines()
        self.gate.set()
        owner_mcp.serve(iter(["not json\n", json.dumps(self.call(1, token=1)) + "\n", "\n",
                              json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n"]), out)
        self.assertEqual(out.said[0], {"jsonrpc": "2.0", "id": None,
                                       "error": {"code": -32700, "message": "Parse error"}})
        self.assertEqual(sorted(self.answered(out)[1:]), [1, 2])
        self.assertEqual(self.ran, [("start", 1), ("end", 1)])


class SlowPipe:
    """An output that takes bytes as the client's pipe does (`buffer`), each write in two parts with a pause between
    them: two writers with no lock around the write put one line into another one. `lines` holds the bytes."""

    def __init__(self):
        self.buffer, self.lines = self, bytearray()

    def write(self, data):
        half = len(data) // 2
        self.lines += data[:half]
        time.sleep(0.002)
        self.lines += data[half:]

    def flush(self):
        pass

    def answers(self):
        """Each line as JSON (a line that two writers mixed is no JSON), by the id of its request."""
        said = [json.loads(line) for line in bytes(self.lines).split(b"\n") if line]
        return {m["id"]: json.loads(m["result"]["content"][0]["text"]) for m in said}, said


class Lanes(unittest.TestCase):
    """**The lanes of the calls** (SPEC-V34 3.C2), with `serve` over a stand-in input and output, and `Calls` in this
    process: the four reads of READ_LANE run beside each other, at most four at one time; each other call runs alone
    and in the order of reading, with the reads before it ended and the reads after it not started; each answer is
    one whole line with its request's id. Each tool here writes its start and its end into `log`, and `most` is the
    largest count of calls that ran at one time."""

    WRITE = "send_message"          # a write of the table
    UNLISTED = "which_hub"          # a read by its mark that READ_LANE does not name

    def setUp(self):
        self.log, self.mark, self.inside, self.most = [], threading.Lock(), 0, 0
        self.gate = threading.Event()
        self.waits = lambda args: time.sleep(0.05)      # what a call does between its start and its end
        self.addCleanup(self.gate.set)

        def run(args):
            with self.mark:
                self.log.append(("start", args["n"]))
                self.inside += 1
                self.most = max(self.most, self.inside)
            try:
                self.waits(args)
            finally:
                with self.mark:
                    self.inside -= 1
                    self.log.append(("end", args["n"]))
            return {"n": args["n"]}

        tools = {name: {"name": name, "run": run, "annotations": {"readOnlyHint": name != self.WRITE}}
                 for name in owner_mcp.READ_LANE + (self.WRITE, self.UNLISTED)}
        session = {"format": "envelope_v1", "pack": owner_mcp.OWN_PACK, "caller": "mcp", "relayed": False}
        for keep in (patch.dict(owner_mcp.TOOLS, tools, clear=True), patch.dict(owner_mcp.SESSION, session)):
            keep.start()
            self.addCleanup(keep.stop)

    @staticmethod
    def call(n, name="fleet_read"):
        return {"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": name, "arguments": {"n": n}}}

    def serve(self, *messages):
        """The server over a stand-in input and a pipe of bytes: (the answers by id, each line, the seconds)."""
        out, started = SlowPipe(), time.monotonic()
        owner_mcp.serve(iter([json.dumps(m) + "\n" for m in messages]), out)
        took = time.monotonic() - started
        return out.answers() + (took,)

    def at(self, kind, n):
        return self.log.index((kind, n))

    def until(self, test, what, wait=10):
        end = time.monotonic() + wait
        while not test():
            if time.monotonic() > end:
                self.fail(f"not in {wait} seconds: {what}")
            time.sleep(0.005)

    def test_the_read_lane_names_four_reads_of_the_table_and_never_a_tool_by_its_mark_alone(self):
        """SPEC-V34 3.C2, Lane 1: fleet_overview, fleet_read, search_history and see_costs, each a read of the table,
        and no other tool of the table. Bugs: a lane by readOnlyHint takes which_hub (a read of this Mac's files,
        which the specification puts with the writes) and each read that a later release adds; a write in the lane
        runs beside another call; a name of the lane whose mark is no longer a read still runs beside others."""
        self.assertEqual(owner_mcp.READ_LANE, ("fleet_overview", "fleet_read", "search_history", "see_costs"))
        self.assertEqual((owner_mcp.READ_LANE_MOST, owner_mcp.READ_LANE_QUEUE), (4, 32))
        marks = {name: entry["annotations"]["readOnlyHint"] for name, entry in owner_mcp.TOOL_ENTRIES.items()}
        self.assertEqual([marks[name] for name in owner_mcp.READ_LANE], [True] * 4)
        self.assertTrue(marks[self.UNLISTED], "which_hub is the read that proves the lane is not the mark")
        real = {name: {"run": None, "annotations": entry["annotations"]}
                for name, entry in owner_mcp.TOOL_ENTRIES.items()}
        with patch.dict(owner_mcp.TOOLS, real, clear=True):
            lane = [name for name in real if owner_mcp.read_lane(self.call(1, name))]
            self.assertEqual(sorted(lane), sorted(owner_mcp.READ_LANE))
            with patch.dict(owner_mcp.TOOLS, {"fleet_read": {"run": None, "annotations": {"readOnlyHint": False}}}):
                self.assertFalse(owner_mcp.read_lane(self.call(1, "fleet_read")))
        for other in (self.call(1, "no_such_tool"), self.call(1, ["fleet_read"]), self.call(1, None),
                      {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"name": "fleet_read"}},
                      {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["fleet_read"]}):
            self.assertFalse(owner_mcp.read_lane(other), other)

    def test_four_slow_reads_run_at_the_same_time_and_each_answer_is_one_whole_line_with_its_id(self):
        """Four reads of 0.25 seconds each, sent one after the other on the input, all have their answers in less than
        0.6 seconds (one at a time is 1.0), and `serve` returns only after the last one (the end of the input waits
        for each lane). Each answer is one line of JSON with the id of its own request. Bugs: the reads run one at a
        time; two answers written at one time mix their bytes on one line; an answer gets another request's id."""
        self.waits = lambda args: time.sleep(0.25)
        names = ("fleet_overview", "fleet_read", "search_history", "see_costs")
        answers, said, took = self.serve(*(self.call(n, name) for n, name in enumerate(names, 1)))
        self.assertLess(took, 0.6)
        self.assertEqual(self.most, 4)
        self.assertEqual(len(said), 4)
        self.assertEqual({mid: answer["data"] for mid, answer in answers.items()}, {n: {"n": n} for n in (1, 2, 3, 4)})
        for line in said:
            self.assertEqual((line["jsonrpc"], line["result"]["isError"]), ("2.0", False))

    def test_six_slow_reads_never_run_more_than_four_at_the_same_time(self):
        """Six reads: four run at once, and the fifth starts only when one of them ended. Bug: no bound, so a client
        that sends a hundred reads opens a hundred connections to the hub."""
        self.waits = lambda args: time.sleep(0.1)
        answers, said, _took = self.serve(*(self.call(n) for n in range(1, 7)))
        self.assertEqual((self.most, sorted(answers), len(said)), (4, [1, 2, 3, 4, 5, 6], 6))
        first_end = min(self.at("end", n) for n in range(1, 7))
        started = [n for n in range(1, 7) if self.at("start", n) < first_end]
        self.assertEqual(sorted(started), [1, 2, 3, 4], self.log)

    def test_a_write_runs_alone_after_the_reads_before_it_and_before_the_calls_after_it(self):
        """Reads 1 and 2, a write 3, a read 4, a write 5, a read that the lane does not name 6, and reads 7 and 8, in
        that order on the input. Reads 1 and 2 meet (each waits for the other, so they ran at the same time), and so
        do 7 and 8. Each write, and the unlisted read, runs with no other call, after each call before it ended, and
        each call after it starts after its end: a read after a write sees what the write did. Bugs: a write starts
        while a read still runs; a read that came after a write overtakes it and shows the fleet of before; two
        writes run at the same time or change their order; an answer is mixed into another line."""
        pairs = {1: threading.Barrier(2), 2: None, 7: threading.Barrier(2), 8: None}
        pairs[2], pairs[8] = pairs[1], pairs[7]
        self.waits = lambda args: pairs[args["n"]].wait(5) if args["n"] in pairs else time.sleep(0.05)
        answers, said, _took = self.serve(
            self.call(1), self.call(2, "see_costs"), self.call(3, self.WRITE), self.call(4), self.call(5, self.WRITE),
            self.call(6, self.UNLISTED), self.call(7, "fleet_overview"), self.call(8, "search_history"))
        self.assertEqual({mid: answer["data"] for mid, answer in answers.items()}, {n: {"n": n} for n in range(1, 9)})
        self.assertEqual(len(said), 8)
        running = set()
        for kind, n in self.log:
            if kind == "end":
                running.discard(n)
                continue
            self.assertFalse(running & {3, 5, 6}, f"{n} started beside a call that runs alone: {self.log}")
            if n in (3, 5, 6):
                self.assertFalse(running, f"{n} runs alone, and it started beside {running}: {self.log}")
            running.add(n)
        for before, after in ((1, 3), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (6, 8)):
            self.assertLess(self.at("end", before), self.at("start", after), self.log)

    def test_a_batch_of_reads_takes_one_lane_and_a_batch_with_a_write_runs_alone(self):
        """A batch is one piece of work with one list of answers. A batch whose calls are all reads of the lane runs
        beside another read, its own calls in their order; a batch that holds a write runs alone, after them, and the
        read after it starts after its end. Bugs: a batch with a write runs beside a read; a batch of reads holds
        back each other read."""
        meet = threading.Barrier(2)
        self.waits = lambda args: meet.wait(5) if args["n"] in (1, 3) else time.sleep(0.02)
        out = Lines()
        calls = owner_mcp.Calls(out)
        self.addCleanup(calls.finish)
        calls.take([self.call(1), self.call(2, "see_costs")])
        calls.take(self.call(3))
        calls.take([self.call(4), self.call(5, self.WRITE)])
        calls.take(self.call(6))
        calls.finish()
        said = sorted((m if isinstance(m, list) else [m] for m in out.said), key=lambda m: m[0]["id"])
        self.assertEqual([[one["id"] for one in m] for m in said], [[1, 2], [3], [4, 5], [6]])
        self.assertLess(self.at("end", 1), self.at("start", 2))
        for before in (2, 3):
            self.assertLess(self.at("end", before), self.at("start", 4), self.log)
        self.assertEqual(self.log[-6:], [("start", 4), ("end", 4), ("start", 5), ("end", 5), ("start", 6), ("end", 6)])

    def test_a_read_that_comes_while_32_reads_wait_is_refused_at_once_and_a_write_still_waits_its_turn(self):
        """Four reads run and 32 wait: the next read is refused at once in words, and it never runs; a write is not a
        call of that lane, so it waits its turn. Then each call that waited runs. Bugs: no bound of the calls that
        wait; the refusal of a full lane also drops a write."""
        self.waits = lambda args: self.gate.wait(10)
        out = Lines()
        calls = owner_mcp.Calls(out)
        self.addCleanup(calls.finish)
        for n in range(1, 37):
            calls.take(self.call(n))
        self.until(lambda: self.inside == 4, "four reads run")
        calls.take(self.call(37))
        calls.take(self.call(38, self.WRITE))
        self.assertEqual([m["id"] for m in out.said], [37])
        self.assertEqual((out.said[0]["result"]["isError"], out.said[0]["result"]["content"][0]["text"]),
                         (True, owner_mcp.READ_LANE_FULL))
        self.assertLessEqual(len(owner_mcp.mcp_line(out.said[0])), owner_mcp.MCP_ERROR_ITEM_MAX_BYTES)
        self.gate.set()
        calls.finish()
        self.assertEqual(sorted(m["id"] for m in out.said), list(range(1, 39)))
        self.assertEqual(sorted(n for kind, n in self.log if kind == "start"), list(range(1, 37)) + [38])
        self.assertEqual((self.most, self.log[-2:]), (4, [("start", 38), ("end", 38)]))

    def test_a_cancel_silences_a_read_that_runs_and_drops_a_read_that_waits_for_a_lane(self):
        """Five reads: four run and one waits. A cancel of one that runs takes its answer away, and a cancel of the
        one that waits takes its run away too; the three others get their answers. Bug: a cancel reaches only the
        call of the one worker of before, so a cancelled read of another lane still answers."""
        self.waits = lambda args: self.gate.wait(10)
        out = Lines()
        calls = owner_mcp.Calls(out)
        self.addCleanup(calls.finish)
        for n in range(1, 6):
            calls.take(self.call(n))
        self.until(lambda: self.inside == 4, "four reads run")
        for n in (2, 5):
            calls.take({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": n}})
        self.gate.set()
        calls.finish()
        self.assertEqual(sorted(m["id"] for m in out.said), [1, 3, 4])
        self.assertEqual(sorted(n for kind, n in self.log if kind == "start"), [1, 2, 3, 4])


class SharedHead(unittest.TestCase):
    """**The kept generation with reads that run at the same time** (SPEC-V34 3.C2, "Thread-Safe Refresh
    Coalescing"), with a stand-in for the hub whose read of the head waits at a gate: the calls that need the head at
    one time share one read, a call that asks for a new read never gets one from before, and a read of the head that
    another change overtook is not kept."""

    BASE = "http://100.64.0.9:8080"

    def setUp(self):
        self.gate, self.heads, self.db, self.fails = threading.Event(), [], {self.BASE: "g1"}, []
        self.addCleanup(self.gate.set)

        def hub(method, path, body=None, base=None, **_kw):
            self.heads.append(base)
            db = self.db[base]                          # the hub's db when the request came, not when it answers
            self.gate.wait(10)
            if self.fails:
                raise self.fails.pop(0)
            return owner_mcp.Answer(200, {"db": db, "ui_features": ["f-" + db], "token": "boot1.k"}, b"", {})

        self.hub = patch.object(owner_mcp, "call", hub)
        for keep in (patch.dict(owner_mcp.GENERATION, {"db": None, "features": None, "boot": None, "base": None}),
                     patch.dict(owner_mcp.HEADS, {}, clear=True), self.hub,
                     patch.dict(os.environ, {"FOUNDERIZER_HUB": self.BASE})):
            keep.start()
            self.addCleanup(keep.stop)

    def start(self, count, run):
        """`count` threads that each run `run`: (the threads, what each one gave or raised)."""
        found = []

        def one():
            try:
                found.append(run())
            except Exception as e:
                found.append(e)
        threads = [threading.Thread(target=one, daemon=True) for _ in range(count)]
        for thread in threads:
            thread.start()
        return threads, found

    def until(self, test, what, wait=10):
        end = time.monotonic() + wait
        while not test():
            if time.monotonic() > end:
                self.fail(f"not in {wait} seconds: {what}")
            time.sleep(0.005)

    @staticmethod
    def join(threads):
        for thread in threads:
            thread.join(10)

    def test_four_calls_with_no_kept_generation_share_one_read_of_the_head(self):
        """Bug: four reads at the start of a session each read the head, four times the same request."""
        threads, found = self.start(4, owner_mcp.head)
        self.until(lambda: self.heads, "the read of the head starts")
        time.sleep(0.05)                                # the three others reach the read that runs
        self.gate.set()
        self.join(threads)
        self.assertEqual((found, len(self.heads)), ([("g1", ["f-g1"])] * 4, 1))
        self.assertEqual((owner_mcp.GENERATION["db"], owner_mcp.GENERATION["boot"]), ("g1", "boot1"))

    def test_a_call_that_asks_for_a_new_read_never_gets_one_that_started_before_it_asked(self):
        """A read of the head runs. The hub then gets another database, and three calls ask for a new read (the hub
        refused the old db): they share one read that starts after the first one, and get the new db. Bugs: they take
        the read that runs, which can be from before the change, send the old db again and give the hub's 409 to the
        client; or each of them makes a read of its own."""
        first, found_first = self.start(1, owner_mcp.generation)
        self.until(lambda: self.heads, "the first read of the head starts")
        self.db[self.BASE] = "g2"
        asked, found = self.start(3, lambda: owner_mcp.generation(fresh=True))
        time.sleep(0.05)
        self.assertEqual(len(self.heads), 1, "a new read started beside the one that runs")
        self.gate.set()
        self.join(first + asked)
        self.assertEqual((found_first, found, len(self.heads)), (["g1"], ["g2"] * 3, 2))
        self.assertEqual((owner_mcp.GENERATION["db"], owner_mcp.GENERATION["features"]), ("g2", ["f-g2"]))

    def test_a_read_of_the_head_that_another_change_overtook_is_not_kept(self):
        """While a read of the head runs, an answer shows another db, and then the server reads another hub: the
        late answer of the first read goes to its own call and is not written over the newer values. Bugs: the
        features of one hub are kept for another hub; an older db replaces a newer one, and the next read is refused."""
        owner_mcp.GENERATION.update(db="g1", features=["f-g1"], boot="boot1", base=self.BASE)
        late, found = self.start(1, lambda: owner_mcp.head(fresh=True))
        self.until(lambda: self.heads, "the read of the head starts")
        owner_mcp.observe(db="g5")
        self.gate.set()
        self.join(late)
        self.assertEqual(found, [("g1", ["f-g1"])])
        self.assertEqual((owner_mcp.GENERATION["db"], owner_mcp.GENERATION["features"]), ("g5", None))
        self.assertEqual(owner_mcp.hub_features(), ["f-g1"], "features that are not kept are read again")
        other = "http://100.64.0.10:8080"
        self.db[other] = "h1"
        self.gate.clear()
        late, found = self.start(1, lambda: owner_mcp.head(fresh=True))
        self.until(lambda: len(self.heads) == 3, "the read of the first hub's head starts")
        with patch.dict(os.environ, {"FOUNDERIZER_HUB": other}):
            moved, found_other = self.start(1, owner_mcp.generation)
            self.until(lambda: len(self.heads) == 4, "the read of the other hub's head starts")
            self.gate.set()
            self.join(late + moved)
        self.assertEqual((found, found_other), ([("g1", ["f-g1"])], ["h1"]))
        self.assertEqual(owner_mcp.GENERATION, {"db": "h1", "features": ["f-h1"], "boot": "boot1", "base": other})

    def test_a_refusal_goes_to_each_call_that_shared_the_read_and_a_cancelled_read_is_made_again(self):
        """A read of the head that the hub refused refuses each call that shared it, each with a refusal of its own.
        A read that ended because its own call was cancelled says nothing about the hub: the call that waited makes
        the read again. Bugs: a cancel of one read ends each read beside it; a call waits for ever for a read that
        ended with no answer."""
        self.fails.append(owner_mcp.Refused("the hub did not answer"))
        threads, found = self.start(2, owner_mcp.generation)
        self.until(lambda: self.heads, "the read of the head starts")
        time.sleep(0.05)
        self.gate.set()
        self.join(threads)
        self.assertEqual(([type(one) for one in found], [str(one) for one in found], len(self.heads)),
                         ([owner_mcp.Refused] * 2, ["the hub did not answer"] * 2, 1))
        self.assertIsNot(found[0], found[1])
        self.gate.clear()
        self.fails.append(owner_mcp.Cancelled("the client cancelled the call"))
        threads, found = self.start(2, owner_mcp.generation)
        self.until(lambda: len(self.heads) == 2, "the read of the head starts")
        time.sleep(0.05)
        self.gate.set()
        self.join(threads)
        self.assertEqual((sorted(type(one).__name__ for one in found), len(self.heads)), (["Cancelled", "str"], 3))
        self.assertIn("g1", found)

    def test_two_reads_at_one_time_make_one_client_label_and_drop_a_refused_key_mark_once(self):
        """Two reads that need this installation's label at one time get the same one, and two calls that both learn
        that the hub holds a key now both go on with the key. Bugs: each thread writes a label of its own, and the hub
        sees two clients for one receipt; the second thread's delete of the mark that the first one took away fails,
        and its read is refused with the hub's address as its words."""
        class File:
            text = None

            def read_text(self, encoding=None):
                time.sleep(0.05)
                if self.text is None:
                    raise FileNotFoundError(2, "no label")
                return self.text

            def write_text(self, text, encoding=None):
                self.text = text

        home = pathlib.Path(tempfile.mkdtemp(prefix="fleet-label-"))
        self.addCleanup(shutil.rmtree, str(home), True)
        with patch.object(owner_mcp, "CLIENT_FILE", File()), patch.object(owner_mcp, "HOME", home):
            threads, found = self.start(2, owner_mcp.client_label)
            self.join(threads)
        self.assertEqual((len(found), len(set(found))), (2, 1), found)
        self.assertRegex(found[0], r"\Afounderizer-mcp/")
        key, meet = "k" * 43, threading.Barrier(2)

        def sent(method, path, body, base, timeout, limit, mime, extra, total, into, bearer):
            if bearer is None:
                meet.wait(5)                            # both calls go with no key before either one drops the mark
                return owner_mcp.Answer(403, {"auth": "owner_key_required"}, b"", {})
            return owner_mcp.Answer(200, {"ok": True}, b"", {})

        self.hub.stop()                                 # the calls below are the server's own `call`
        with patch.object(owner_mcp, "owner_key_sent", lambda base: (key, None, home / "key", base)), \
                patch.object(owner_mcp, "_call", sent), patch.dict(owner_mcp.NO_KEY, {self.BASE: key}, clear=True):
            threads, found = self.start(2, lambda: owner_mcp.call("GET", "/ui/costs", base=self.BASE).status)
            self.join(threads)
            self.assertEqual((found, owner_mcp.NO_KEY), ([200, 200], {}))


class RosterGeneration(unittest.TestCase):
    """**The kept roster with a generation that moves while its read runs** (SPEC-V34 3.B4.1 with 3.C2; the review of
    the four lanes of reads), with a stand-in for the hub that has one roster for each database, refuses a read with
    another db than its own (409) and can hold the answer of one read of the roster after it took the request. The
    roster is read outside GENERATION_LOCK, so another lane can move the kept generation before the answer comes."""

    BASE = "http://100.64.0.9:8080"
    G1, G2 = (BASE, "g1", "boot1"), (BASE, "g2", "boot1")
    NONE = {"key": None, "names": (), "complete": False}

    def setUp(self):
        self.db, self.names, self.reads, self.heads = "g1", {"g1": ["alice"], "g2": ["bob"]}, [], []
        self.hold, self.inside = None, threading.Event()

        def hub(method, path, body=None, base=None, **_kw):
            route, _, words = path.partition("?")
            query = dict(urllib.parse.parse_qsl(words))
            if route == owner_mcp.OPERATIONS["head"]["path"]:
                self.heads.append(self.db)
                return owner_mcp.Answer(200, {"db": self.db, "ui_features": ["owner_mcp_briefing"],
                                              "token": "boot1.k"}, b"", {})
            if (method, route) != ("GET", owner_mcp.OPERATIONS["page_team_lines"]["path"]):
                return owner_mcp.Answer(404, {"error": "no such route"}, b"", {})
            if query.get("db") != self.db:
                return owner_mcp.Answer(409, {"error": "generation changed"}, b"", {})
            lines = [{"agent": name} for name in self.names[self.db]]   # the roster when the request came
            self.reads.append(self.db)
            hold, self.hold = self.hold, None
            if hold is not None:                        # the answer of this read waits; the hub goes on
                self.inside.set()
                hold.wait(10)
            return owner_mcp.Answer(200, {"db": query["db"], "lines": lines, "masked": False}, b"", {})

        for keep in (patch.dict(owner_mcp.GENERATION, {"db": None, "features": None, "boot": None, "base": None}),
                     patch.dict(owner_mcp.HEADS, {}, clear=True), patch.dict(owner_mcp.REFRESH),
                     patch.dict(owner_mcp.ROSTER, self.NONE), patch.object(owner_mcp, "call", hub),
                     patch.dict(os.environ, {"FOUNDERIZER_HUB": self.BASE})):
            keep.start()
            self.addCleanup(keep.stop)

    def late(self, fresh=False):
        """A thread whose read of the roster the hub took and holds: (the thread, what it gives, the gate)."""
        found, self.hold = [], threading.Event()
        gate = self.hold
        self.addCleanup(gate.set)

        def one():
            try:
                found.append(owner_mcp.roster(fresh=fresh))
            except Exception as e:
                found.append(e)
        thread = threading.Thread(target=one, daemon=True)
        thread.start()
        self.assertTrue(self.inside.wait(10), "the read of the roster did not reach the hub")
        self.inside.clear()
        return thread, found, gate

    def moved(self):
        """The hub has another database, and another lane reads the head again, as a read that got the hub's 409."""
        self.db = "g2"
        other = threading.Thread(target=owner_mcp.generation, kwargs={"fresh": True}, daemon=True)
        other.start()
        other.join(10)
        self.assertFalse(other.is_alive())
        self.assertEqual(owner_mcp.GENERATION["db"], "g2")

    def test_a_roster_read_before_the_generation_moved_is_not_kept_for_the_new_generation(self):
        """Lane A reads the roster of g1, and the hub holds the answer (alice). Lane B then learns that the hub has
        the database g2. A's late answer is not written under g2's key: the next call reads g2's roster (bob). Bug:
        the names of g1 are kept under the key of g2, so until the next read of the head a message to bob is refused
        with "No agent" from a roster that is said to be whole, and Alice is matched to an agent that g2 has not."""
        thread, found, gate = self.late()
        self.assertEqual((owner_mcp.ROSTER["key"], self.reads), (None, ["g1"]))
        self.moved()
        gate.set()
        thread.join(10)
        self.assertEqual(found, [(("alice",), False, True)], "the names of before go to their call as not whole")
        self.assertNotEqual(owner_mcp.ROSTER["key"], self.G2)
        self.assertEqual(owner_mcp.ROSTER, self.NONE, "the late read wrote over what the read of the head forgot")
        self.assertEqual(owner_mcp.roster(), (("bob",), True, True))
        self.assertEqual((owner_mcp.ROSTER["key"], self.reads), (self.G2, ["g1", "g2"]))
        self.assertEqual(owner_mcp.roster(), (("bob",), True, False))
        self.assertEqual(self.reads, ["g1", "g2"])

    def test_a_late_read_does_not_replace_the_roster_that_a_newer_read_kept(self):
        """As above, but lane B also reads and keeps g2's roster before A's answer comes: the kept roster of g2 stays.
        Bug: A's late write replaces bob with alice under the key of g2."""
        thread, found, gate = self.late()
        self.moved()
        self.assertEqual(owner_mcp.roster(), (("bob",), True, True))
        gate.set()
        thread.join(10)
        self.assertEqual(found, [(("alice",), False, True)])
        self.assertEqual(owner_mcp.ROSTER, {"key": self.G2, "names": ("bob",), "complete": True})
        self.assertEqual((owner_mcp.roster(), self.reads), ((("bob",), True, False), ["g1", "g2"]))

    def test_a_roster_read_in_one_generation_is_kept_and_the_next_call_reads_nothing(self):
        """With no change of the generation, a read is kept under the key that it started with, and the next call
        gets it with no request. So is a read whose answer came late, also when another lane read the head again
        meanwhile and got the same generation. Bugs: the check against the key at the end keeps nothing, so each
        lookup of an agent's name costs a read of the team; a read of the head that changed nothing drops the
        roster of the read that runs."""
        self.assertEqual(owner_mcp.roster(), (("alice",), True, True))
        self.assertEqual(owner_mcp.ROSTER, {"key": self.G1, "names": ("alice",), "complete": True})
        self.assertEqual(owner_mcp.roster(), (("alice",), True, False))
        self.assertEqual((self.reads, self.heads), (["g1"], ["g1"]))
        self.names["g1"] = ["alice", "carol"]
        thread, found, gate = self.late(fresh=True)
        self.assertEqual(owner_mcp.generation(fresh=True), "g1")    # the same hub, db and start: the key did not move
        self.assertEqual(owner_mcp.ROSTER, self.NONE)
        gate.set()
        thread.join(10)
        self.assertEqual(found, [(("alice", "carol"), True, True)])
        self.assertEqual(owner_mcp.ROSTER["key"], self.G1)
        self.assertEqual(owner_mcp.roster(), (("alice", "carol"), True, False))
        self.assertEqual(self.reads, ["g1", "g1"])


@unittest.skipIf(os.geteuid() == 0, "the stand-in server closes root's folders with file modes, which root ignores")
def stdin_path(stdin, keyfile, test):
    """What a stand-in ssh got on its standard input, as a path that the stand-in server reads: the key file's own path
    when the bytes are the key file's (owner_mcp gives ssh the checked bytes in a temporary file, never the path, since
    bind-tools round 7), else a file of the test's own with those bytes; None for no standard input."""
    if stdin is None or stdin is subprocess.DEVNULL:
        return None
    data = stdin.read()
    if isinstance(data, str):
        data = data.encode()
    if data == pathlib.Path(keyfile).read_bytes():
        return str(keyfile)
    handle, given = tempfile.mkstemp(prefix="fleet-stdin-")
    with os.fdopen(handle, "wb") as kept:
        kept.write(data)
    test.addCleanup(os.remove, given)
    return given


class RootThroughSudo(unittest.TestCase):
    """**Each program that this server runs as root reaches `/bin/sh` unchanged, also on a server that the owner's SSH
    reaches as a user who is not root**, and the install and the join run there as they run for root. `install_hub`,
    `install_log` and `add_machine` run in this process with `ssh` played by test_hub_install's StandInServer, as
    PromptThroughSudo plays it for INSTALL-PROMPT.md: the user's login shell (bash) reads the remote command with only
    `sudo` on its PATH, a stand-in for `sudo` gives root's login shell (bash) the words with sudo's own backslashes
    (`man sudo`, `-i`), and `/bin/sh` runs the program: this machine's, and dash, which is `/bin/sh` on Debian and
    Ubuntu. The server's /root is a folder that only that `sudo` opens. Until 11 November 2026 the code step went as
    `sudo -i -- sh -c '…'`, and root's login shell expanded take_line's "$t" to nothing before `sh` read it: on a
    server that had the code already, `may-take` and `merge --ff-only` got "", and the code did not move.

    The same server also says no: a `sudo` that does not let the user in stops install_hub before anything on the
    server changes, a code step that fails stops it before the install starts, and a Mac joins as its own user and
    never as root."""

    HOST = "203.0.113.9"
    COMMIT = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"      # the commit of the upstream of the server's checkout

    # git, as far as the install uses it: a clone keeps the address that it was given and its copy holds hub.sh, and a
    # checkout moves only onto the commit of its upstream.
    GIT = r'''#!/bin/sh
{ printf 'git'; printf ' [%s]' "$@"; echo; } >> "$STATE/git"
case $1 in
clone) shift
       while [ "$#" -gt 2 ]; do shift; done
       /bin/mkdir -p "$2/.git" && printf '%s\n' "$1" > "$2/.git/source" && /bin/cp "$FILES/hub.sh" "$2/hub.sh" ;;
-C) [ -d "$2/.git" ] || { echo "fatal: not a git repository: $2" >&2; exit 128; }
    case $3 in
    fetch) ;;
    rev-parse) case $4 in --short) echo 1a2b3c4 ;; --verify) echo COMMIT ;; *) exit 2 ;; esac ;;
    merge) [ "$6" = COMMIT ] || { echo "merge: '$6' - not something we can merge" >&2; exit 1; } ;;
    *) exit 2 ;;
    esac ;;
*) exit 2 ;;
esac
'''

    # `python3 lifecycle.py may-take KIT TARGET`, which lets a checkout move only onto a commit.
    PYTHON3 = r'''#!/bin/sh
{ printf 'python3'; printf ' [%s]' "$@"; echo; } >> "$STATE/python3"
[ "$2" = may-take ] && [ "$4" = COMMIT ] || { echo "lifecycle.py may-take: '$4' is not a commit" >&2; exit 1; }
'''

    # `sudo -n` when it does not let the user in, with its exit status and its words on standard error: to a user who
    # must type a password, and to a user who may not use it. And a sudo that runs the program as a user who is not
    # root, as a sudoers file with another runas_default does, which ends well.
    REFUSALS = ((1, "sudo: a password is required"), (1, "Sorry, user deploy may not run sudo on server-1."),
                (0, "1000"))

    # `lifecycle.py may-take` when it keeps the checkout where it is: its one reason, on standard error.
    HELD = "lifecycle.py may-take: release 2026.11.400 is held: no fleet takes it"

    # join.sh's Mac part, as far as add_machine reaches it (join.sh `mac`): as root it stops, unless FLEET_MAC_USER
    # names the Mac user, as the line of the Founderizer installer does; as that user it joins, and keeps the code in
    # that user's home.
    MAC_JOIN = r'''[ -n "${FLEET_JOIN:-}" ] || { echo "Founderizer: the join line gave no code" >&2; exit 1; }
if [ "$(id -u)" = 0 ] && [ -z "${FLEET_MAC_USER:-}" ]; then
    echo "Founderizer join stopped: Run the line in Terminal as the Mac user that will run the agents, not as root." >&2
    exit 1
fi
/bin/mkdir -p "$HOME/.fleet" && printf '%s %s\n' "$(id -un)" "$FLEET_JOIN" > "$HOME/.fleet/joined" || exit 1
echo "Founderizer: this machine is the server mini"
echo "Founderizer: the server service runs"
echo READY
'''

    # `id` of the Mac user that the owner's SSH reaches.
    MAC_ID = '#!/bin/sh\ncase $1 in -u) echo 501 ;; -un) echo dana ;; *) exit 2 ;; esac\n'

    # The public key of the SSH server of each stand-in server (`server`), as /etc/ssh/ssh_host_ed25519_key.pub holds it.
    HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtleU9mVGhlU3RhbmRJblNlcnZlck9mVGhpc1Rlc3Q root@vps-1"

    # The read of the machine, which install_hub sends first (INSTALL-PROMPT.md A1).
    READ = 'id -un; id -u; sed -n "1,2p" /etc/os-release; command -v systemctl'

    # `ps -A -o args=`, as far as install_hub reads it: the line of an install that runs (STATE/installing), or none.
    PS = '#!/bin/sh\n[ -s "$STATE/installing" ] && /bin/cat "$STATE/installing"\nexit 0\n'

    def setUp(self):
        """The known_hosts file of this server is a file of this test, never the owner's (`owner_mcp.KNOWN_HOSTS`), and
        so are its hub file and its owner keys, which install_hub reads before its first step (`claim_blocked`): none,
        a Mac's first hub. HOST is a server that this Mac's cloud_step made: the file keeps its keys as cloud_check
        keeps them (`pin_made`), so the tools may send it the auth key (`made_here`). A test of the keys of the network
        step or of the first SSH starts with no file."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-known-hosts-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        for keep in (patch.object(owner_mcp, "KNOWN_HOSTS", folder / "known_hosts"),
                     patch.object(owner_mcp, "HOME", folder), patch.object(owner_mcp, "HUB_FILE", folder / "hub"),
                     patch.dict(os.environ, {"FOUNDERIZER_HUB": ""})):
            keep.start()
            self.addCleanup(keep.stop)
        owner_mcp.KNOWN_HOSTS.write_text(f"made@{self.HOST} {' '.join(self.HOST_KEY.split()[:2])}\n")

    def server(self, mac=False):
        """A new stand-in server, whose install puts this test's git among the system's programs. A Mac (`mac`) gives
        MAC_JOIN as its join script, and its user a home, and the programs of the join line on its PATH."""
        server = StandInServer()
        self.addCleanup(server.remove)
        for path, text in ((server.files / "git", self.GIT), (server.tools / "python3", self.PYTHON3),
                           (server.tools / "ps", self.PS)):
            path.write_text(text.replace("COMMIT", self.COMMIT))
            path.chmod(0o755)
        (server.tools / "grep").symlink_to(next(path for path in (pathlib.Path("/usr/bin/grep"),
                                                                  pathlib.Path("/bin/grep")) if os.access(path, os.X_OK)))
        with server.opened():
            (server.root / "ssh").mkdir()
            (server.root / "ssh" / "ssh_host_ed25519_key.pub").write_text(self.HOST_KEY + "\n")
        if mac:
            (server.files / "join.sh").write_text(self.MAC_JOIN)
            programs = server.folder / "mac-user"
            programs.mkdir()
            (server.folder / "home").mkdir()
            (programs / "id").write_text(self.MAC_ID)
            (programs / "id").chmod(0o755)
            (programs / "curl").symlink_to(server.tools / "curl")
            (programs / "sh").symlink_to("/bin/sh")
        return server

    @staticmethod
    def join_lines():
        """The hub's own join line of each kind, with the code of StandInServer."""
        with patch.object(hub, "hub_address", lambda: ("100.80.1.2", 8765)):
            return {kind: hub.join_line(StandInServer.CODE, kind, ["tag:fleet", "tag:server"])
                    for kind in ("linux", "mac")}

    @contextlib.contextmanager
    def reached(self, server, user, run, system="Linux"):
        """owner_mcp as it reaches `server` as `user`: its `ssh` answers the machine's reads as Ubuntu 24.04 does for
        `user`, or as a Mac does (`system` "Darwin"), and gives each other command to `run(remote, stdin)`, whose answer
        is that command's; root's files are the server's; and the hub's join route gives its own line of each kind. It
        gives the commands that `run` got, each with what it gave, and the bodies that the join route got. What `run`
        gave also holds the time that `ssh` had for the command (`limit`), its words for a time-out (`late`), and
        whether a connection that SSH loses is said with them (`lost`)."""
        uid = "0" if user == "root" else "1000"
        reads = {'id -un; id -u; sed -n "1,2p" /etc/os-release; command -v systemctl':
                 f'{user}\n{uid}\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\n/usr/bin/systemctl',
                 "id -un; id -u": f"{user}\n{uid}", "id -un; id -u; uname -s": f"{user}\n{uid}\n{system}"}
        lines, sent, made = self.join_lines(), [], []

        def ssh(_host, _user, remote, stdin=None, timeout=120, late="", lost=False, via=None):
            if remote in reads:
                return {"exit": 0, "out": reads[remote], "error": ""}
            ran = run(remote, stdin_path(stdin, server.keyfile, self))
            ran.limit, ran.late, ran.lost = timeout, late, lost
            sent.append((remote, ran))
            return {"exit": ran.status, "out": ran.out.strip(), "error": ran.err.strip()}

        def command(_route, body, *_rest):
            made.append(body)
            return {"line": lines[body["kind"]]}

        with patch.object(owner_mcp, "ssh", ssh), patch.object(owner_mcp, "command", command), \
                self.on_server(server):
            yield sent, made

    @contextlib.contextmanager
    def on_server(self, server):
        """The paths of the steps on `server`: root's files, and the keys of its SSH server, are the stand-in's."""
        with patch.object(owner_mcp, "KIT", f"{server.root}/fleet-kit"), \
                patch.object(owner_mcp, "LOG", f"{server.root}/fleet-install.log"), \
                patch.object(owner_mcp, "AUTHKEY", f"{server.root}/fleet-authkey"), \
                patch.object(owner_mcp, "SSH_KEYS", f"{server.root}/ssh/ssh_host_*_key.pub"):
            yield

    def tools(self, server, user, run):
        """install_hub on a new server and again on that server, install_log, and add_machine for a Linux server, as
        `user` reaches `server` (`reached`): the remote command of each step with what `run` gave, and the tools'
        answers."""
        install = {"host": self.HOST, "ssh_user": user, "source": StandInServer.SOURCE,
                   "authkey_file": str(server.keyfile), "servers": 2}
        reach = {"host": self.HOST, "ssh_user": user}
        with self.reached(server, user, run) as (sent, _made):
            answers = {"new": owner_mcp.install_hub(install), "again": owner_mcp.install_hub(install),
                       "log": owner_mcp.install_log(reach)}
            # On the private network, with Tailscale, as the network step leaves a server.
            server.give("tailscale")
            server.come_up()
            answers["linux"] = owner_mcp.add_machine(dict(reach, kind="linux"))
        return sent, answers

    def one(self, server, user, run, name, args, system="Linux"):
        """The tool `name` once, with `args`, as `user` reaches `server` (`reached`): the commands that `run` got, the
        bodies that the hub's join route got, and the tool's answer or its refusal."""
        with self.reached(server, user, run, system) as (sent, made):
            try:
                answer = getattr(owner_mcp, name)(dict(args, host=self.HOST, ssh_user=user))
            except owner_mcp.Refused as refused:
                answer = refused
        return sent, made, answer

    def install(self, server):
        """The arguments of install_hub on `server`, beside the host and the user."""
        return {"source": StandInServer.SOURCE, "authkey_file": str(server.keyfile), "servers": 2}

    @staticmethod
    def as_root(server, remote, stdin):
        """A remote command as root's login shell (bash) runs it over SSH: no `sudo`, and root's folders open."""
        with server.opened():
            return server.execute(["/bin/bash", "-c", remote], server.env(PATH=f"{server.system}:{server.tools}"),
                                  stdin)

    @staticmethod
    def through_sudo(server, remote, sh, stdin):
        """A remote command as the login shell of the user who is not root runs it (`server.remote`), with `sh` as
        root's /bin/sh."""
        if sh == "/bin/sh":
            return server.remote(remote, stdin)
        return server.execute(["/bin/bash", "-c", remote], server.env(PATH=str(server.user), PROGRAM_SH=sh), stdin)

    @staticmethod
    def as_mac_user(server, remote, login, stdin):
        """A remote command as the login shell (`login`) of the Mac user runs it over SSH: with `sudo` and that user's
        own programs on its PATH, in that user's home, and with root's folders closed."""
        return server.execute([login, "-c", remote], server.env(PATH=f"{server.user}:{server.folder / 'mac-user'}",
                                                                HOME=str(server.folder / "home")), stdin)

    @staticmethod
    def words_for_sudo(remote):
        """The words that the user's login shell gives `sudo` after its options and "--"."""
        printed = subprocess.run(["/bin/bash", "-c", 'sudo() { while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; '
                                  "done; shift; printf '%s\\0' \"$@\"; }; " + remote], capture_output=True,
                                 timeout=30, stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return printed.stdout.decode().split("\0")[:-1]

    @staticmethod
    def program_that_sh_runs(words, sh):
        """The words that run the program, with the program that `sh` runs as the last one: as it is, or what the
        `printf` of its `eval` prints."""
        if len(words) != 3 or words[1] != "-c" or not words[2].startswith("eval "):
            return words
        printed = subprocess.run([sh, "-c", "printf %s " + words[2][len("eval "):]], capture_output=True, timeout=30,
                                 stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        return words[:2] + [printed.stdout.decode()]

    @staticmethod
    def machine_says(remote, user, uid, mac):
        """What a machine prints for a command of install_hub, install_log or add_machine that ends well: its reads as
        Ubuntu 24.04 or macOS gives them for `user` (`uid`), root's `id -u`, and the steps that print."""
        return next((out for part, out in (
            ("; uname -s", f"{user}\n{uid}\n{'Darwin' if mac else 'Linux'}"),
            ("; sed", f'{user}\n{uid}\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\n/usr/bin/systemctl'),
            ("id -un; id -u", f"{user}\n{uid}"), ("'id -u'", "0"),
            ("rev-parse --short HEAD", "1a2b3c4\n/root/fleet-kit/hub.sh"),
            ("hub.sh --check", "Founderizer: check only: nothing on this machine changes"),
            ("tailscale ip -4", StandInServer.ADDRESS)) if part in remote), "")

    def effects(self, server, answers, who):
        """What the tools did on the server, in words: nothing when each step ran as root."""
        issues, kit = [], f"{server.root}/fleet-kit"
        if "check only" not in answers["new"]["plan"]:
            issues.append(f"{who}: install_hub printed no plan: {answers['new']['plan']!r}")
        if server.read("fleet-kit/.git/source") != server.SOURCE + "\n":
            issues.append(f"{who}: install_hub did not clone the code as root")
        took = server.state / "python3"
        took = took.read_text().splitlines() if took.exists() else []
        if took != [f"python3 [{kit}/lifecycle.py] [may-take] [{kit}] [{self.COMMIT}]"]:
            issues.append(f"{who}: on a server that has the code, may-take got {took}")
        if f"git [-C] [{kit}] [merge] [-q] [--ff-only] [{self.COMMIT}]" not in server.git_calls():
            issues.append(f"{who}: on a server that has the code, the code did not move: {server.git_calls()[-2:]}")
        if server.read("fleet-install.log") != server.INSTALL_LOG or server.key_file() is not None:
            issues.append(f"{who}: install_hub did not start the install as root, or left the key file: "
                          f"{answers['again']['steps']['started']}")
        log = answers["log"]
        if (log["claim_code"], log["hub_address"], log["claim_port"]) != (server.CODE, server.ADDRESS, 8765):
            issues.append(f"{who}: install_log read no claim code: {log['log']!r} {log['error']!r}")
        join = answers["linux"]["join"]
        if join["exit"] or "this machine is the server" not in join["out"]:
            issues.append(f"{who}: add_machine did not join a Linux server as root: {join}")
        if server.read("fleet-joined") != server.CODE + "\n":
            issues.append(f"{who}: the join did not keep its code in root's folder")
        return issues

    def assertNoIssues(self, issues):
        if issues:
            self.fail(f"{len(issues)} issues:\n" + "\n".join(issues))

    def test_each_root_program_reaches_sh_unchanged_for_a_user_who_is_not_root(self):
        issues, check = [], owner_mcp.as_root("sudo -n -i -- ", "id -u")     # become_root's step; root needs none
        for sh in SHELLS:
            who = f"a user who is not root, with {sh}"
            server = self.server()
            meant, _ = self.tools(server, "root", lambda remote, _stdin: StandInServer.Ran(
                0, StandInServer.ADDRESS if "tailscale ip -4" in remote else "", "", ""))
            sent, answers = self.tools(server, "deploy",
                                       lambda remote, stdin: self.through_sudo(server, remote, sh, stdin))
            checks = [ran for remote, ran in sent if remote == check]
            if [ran.out.strip() for ran in checks] != ["0"] * 3 or any(
                    ran.logged("root runs") != ran.logged("sudo gets") for ran in checks):
                issues.append(f"{who}: before the root steps of each install and of the join, root did not answer "
                              f"`id -u` with 0 three times: {[(ran.out, ran.err) for ran in checks]}")
            steps = [(remote, ran) for remote, ran in sent if remote != check]
            self.assertEqual(len(steps), len(meant))
            for (remote, ran), (for_root, _ran) in zip(steps, meant):
                if not remote.startswith("sudo "):
                    issues.append(f"{who}: `{remote}` runs without sudo")
                    continue
                if not remote.startswith("sudo -n -i -- /bin/sh -c "):
                    issues.append(f"{who}: `{remote[:40]}…` is not one `sudo -n -i -- /bin/sh -c` command, as "
                                  f"INSTALL-PROMPT.md A1 says")
                words = self.words_for_sudo(remote)
                gets, runs = ran.logged("sudo gets"), ran.logged("root runs")
                if gets != ["".join(f" [{word}]" for word in words)] or runs != gets:
                    issues.append(f"{who}: sudo got {gets}, and root's login shell ran {runs}")
                if self.program_that_sh_runs(words, sh) != shlex.split(for_root):
                    issues.append(f"{who}: /bin/sh runs {self.program_that_sh_runs(words, sh)}, not {for_root}")
            issues += self.effects(server, answers, who)
        self.assertNoIssues(issues)

    def test_for_root_each_program_goes_as_it_is_and_the_tools_do_the_same(self):
        server = self.server()
        sent, answers = self.tools(server, "root", lambda remote, stdin: self.as_root(server, remote, stdin))
        # The first install_hub: the read of the installs that run, git, code, revision, plan, the read of the network,
        # the network step with the key, and the start; the second the same, without the network step, because the
        # server is on the network; the tail of install_log; and the read of the network and the join line of
        # add_machine. The reads of the machine are not here (`reached`).
        self.assertEqual(len(sent), 18)
        self.assertNoIssues([f"root: `{remote}` goes through sudo" for remote, _ran in sent
                             if remote.startswith("sudo")] + self.effects(server, answers, "root"))

    def test_a_sudo_that_says_no_stops_the_install_and_the_join_in_its_own_words_before_anything_changes(self):
        """**When `sudo` does not let the user become root, install_hub stops at its first root step with sudo's own
        words** (INSTALL-PROMPT.md A1), says what the owner can do, and nothing on the server has changed; add_machine
        stops the same way for a Linux server, before the hub makes a code (B1), and install_log stops instead of a
        read again and again. A sudo that runs the program as a user who is not root stops them too, and an SSH that
        fails at that step is said as an SSH failure. Until 11 November 2026 install_hub went on through each root
        step, and the agent read that the code was not on the server and that the repository needed a credential."""
        issues = []
        for status, said in self.REFUSALS:
            server = self.server()
            (server.user / "sudo").write_text('#!/bin/sh\n{ printf "sudo gets"; printf " [%s]" "$@"; echo; } >> '
                                              f'"$LOG"\necho {shlex.quote(said)}{" >&2" if status else ""}\n'
                                              f"exit {status}\n")
            run, words = (lambda remote, stdin: self.through_sudo(server, remote, "/bin/sh", stdin),
                          said if status else f"`id -u` through sudo gave {said}, not 0")
            sent, _made, answer = self.one(server, "deploy", run, "install_hub", self.install(server))
            refused = str(answer)
            if not isinstance(answer, owner_mcp.Refused):
                issues.append(f"{said}: install_hub did not stop: {answer['steps']}")
            elif words not in refused or "with sudo and no password" not in refused or "ssh_user root" not in refused:
                issues.append(f"{said}: install_hub stopped without sudo's words and what the owner can do: {refused}")
            elif "the Founderizer code is not on" in refused or "credential" in refused:
                issues.append(f"{said}: install_hub gave another cause: {refused}")
            if len(sent) != 1 or not sent[0][1].logged("sudo gets"):
                issues.append(f"{said}: install_hub sent {[remote[:60] for remote, _ran in sent]} after the machine's "
                              f"read, not one root step")
            if (server.git_calls() or server.has("git") or server.read("fleet-kit/.git/source") is not None
                    or server.key_file() is not None or server.read("fleet-install.log") is not None):
                issues.append(f"{said}: install_hub changed the server before it stopped")
            sent, made, answer = self.one(server, "deploy", run, "add_machine", {"kind": "linux"})
            if not isinstance(answer, owner_mcp.Refused) or words not in str(answer) or made or len(sent) != 1:
                issues.append(f"{said}: add_machine made {made} and sent {len(sent)} commands for a Linux server: "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer['join']}")
            if status:                          # the tail fails, and then the check of sudo says why
                sent, _made, answer = self.one(server, "deploy", run, "install_log", {})
                if not isinstance(answer, owner_mcp.Refused) or said not in str(answer) or len(sent) != 2:
                    issues.append(f"{said}: install_log sent {len(sent)} commands and did not stop with sudo's words: "
                                  f"{answer if isinstance(answer, owner_mcp.Refused) else answer['next']}")
        server = self.server()
        lost = "ssh: connect to host 203.0.113.9 port 22: Operation timed out"
        sent, _made, answer = self.one(server, "deploy", lambda _remote, _stdin: StandInServer.Ran(255, "", lost, ""),
                                       "install_hub", self.install(server))
        if (not isinstance(answer, owner_mcp.Refused) or f"SSH to deploy@{self.HOST} failed" not in str(answer)
                or lost not in str(answer) or "did not let" in str(answer) or len(sent) != 1):
            issues.append(f"an SSH that failed at the check of sudo: "
                          f"{answer if isinstance(answer, owner_mcp.Refused) else answer['steps']}")
        self.assertNoIssues(issues)

    def test_a_step_of_the_code_that_fails_stops_the_install_in_its_own_words_before_it_starts(self):
        """**A step of the code that fails stops install_hub with that step's own words**, before the plan, the key
        file and the start, on a server that has the code already: a move that `lifecycle.py may-take` refuses, a
        fetch that git cannot make, and git that apt-get cannot install. Until 11 November 2026 install_hub did not
        read the exit status of those steps, so it went on and started the install with the old code, or gave the
        words of a later step."""
        fetch = ("fatal: unable to access 'https://example.com/owner/founderizer-fleet.git/': Could not resolve host: "
                 "example.com")
        lock = "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234 (unattended-upgr)"
        issues = []
        for user in ("root", "deploy"):
            for said in (self.HELD, fetch, lock):
                who, server = f"{user}, when {said[:30]}…", self.server()
                if said == self.HELD:
                    (server.tools / "python3").write_text(
                        "#!/bin/sh\n{ printf 'python3'; printf ' [%s]' \"$@\"; echo; } >> \"$STATE/python3\"\n"
                        f"echo {shlex.quote(said)} >&2\nexit 1\n")
                elif said == fetch:
                    (server.files / "git").write_text(self.GIT.replace("COMMIT", self.COMMIT).replace(
                        "    fetch) ;;", f"    fetch) echo {shlex.quote(said)} >&2; exit 128 ;;"))
                else:
                    (server.tools / "apt-get").write_text(f"#!/bin/sh\necho {shlex.quote(said)} >&2\nexit 100\n")
                server.clone()                  # the code of an earlier install
                run = (lambda remote, stdin: self.as_root(server, remote, stdin)) if user == "root" else (
                    lambda remote, stdin: self.through_sudo(server, remote, "/bin/sh", stdin))
                sent, _made, answer = self.one(server, user, run, "install_hub", self.install(server))
                if not isinstance(answer, owner_mcp.Refused) or said not in str(answer):
                    issues.append(f"{who}: install_hub did not stop with the words of the step that failed: "
                                  f"{answer if isinstance(answer, owner_mcp.Refused) else answer['steps']['code']}")
                if any("[merge]" in call for call in server.git_calls()):
                    issues.append(f"{who}: the code moved: {server.git_calls()}")
                if (any("hub.sh --check" in remote for remote, _ran in sent) or server.key_file() is not None
                        or server.read("fleet-install.log") is not None):
                    issues.append(f"{who}: install_hub went on after the step that failed: "
                                  f"{[remote[-40:] for remote, _ran in sent]}")
        self.assertNoIssues(issues)

    def test_the_git_step_waits_for_apts_lock_while_a_new_server_installs_its_first_updates(self):
        """**install_hub's git step waits for apt's lock, and its SSH time-out is longer than that wait**, as
        INSTALL-PROMPT.md A3 and each apt-get of hub.sh and join.sh: a new server installs its first updates for about
        9 minutes after its first start, and they hold the lock (hubsetup.py APT_LOCK_WAIT). Until 11 November 2026 the
        step did not wait, and it had 600 seconds, so on such a server apt-get stopped at once and install_hub stopped
        with apt's words. StandInServer's apt-get plays the lock of dpkg as apt does. Only `apt-get install` waits for
        that lock, one time in all for its locks (apt's debsystem.cc), so the time-out is that wait and 300 seconds of
        work at least. It is shorter than 1800 seconds: Claude Code ends a call to a stdio MCP server that gave no
        answer and no progress for 30 minutes (CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT), and then the agent would not get
        this server's words from a client that asks for no progress. The program of the step is A3's first line, word
        for word."""
        a3 = (HERE / "INSTALL-PROMPT.md").read_text().partition("### A3.")[2].partition("### A4.")[0]
        [line] = [line for line in a3.splitlines() if "command -v git" in line]
        program = line.partition("'/bin/sh -c \"")[2].rpartition("\"'")[0]
        issues = []
        for user, sh in [("root", "/bin/sh")] + [("deploy", sh) for sh in SHELLS]:
            who, server = f"{user}, with {sh}", self.server()
            server.hold_apt_lock(540)
            run = (lambda remote, stdin: self.as_root(server, remote, stdin)) if user == "root" else (
                lambda remote, stdin: self.through_sudo(server, remote, sh, stdin))
            sent, _made, answer = self.one(server, user, run, "install_hub", self.install(server))
            if isinstance(answer, owner_mcp.Refused) or not server.has("git") or server.apt_waits() != [540]:
                issues.append(f"{who}: install_hub said {answer if isinstance(answer, owner_mcp.Refused) else 'yes'}, "
                              f"git is {'there' if server.has('git') else 'not there'}, and apt-get waited "
                              f"{server.apt_waits()} seconds")
            elif server.read("fleet-install.log") != server.INSTALL_LOG:
                issues.append(f"{who}: install_hub did not start the install after the wait")
            for remote, ran in sent:
                if "apt-get" in remote and "command -v git" in remote:
                    waits = [int(seconds) for seconds in re.findall(r"DPkg::Lock::Timeout=(\d+)", remote)]
                    if (waits != [hubsetup.APT_LOCK_WAIT] * remote.count("apt-get ")
                            or not hubsetup.APT_LOCK_WAIT + 300 <= ran.limit < 1800):
                        issues.append(f"{who}: the apt-gets of the git step wait {waits} seconds, and its SSH has "
                                      f"{ran.limit}")
                    if shlex.split(remote)[-1] != program:
                        issues.append(f"{who}: the git step is not A3's first line: {shlex.split(remote)[-1]}")
        self.assertNoIssues(issues)

    def test_a_network_step_or_a_start_step_that_fails_stops_the_install_in_its_own_words(self):
        """**The network step and the start step of install_hub read their exit status**, as each step before them
        does. A key file that root cannot write stops the install with the words of the network step, before the start;
        a start that SSH lost stops it with SSH's words, and sends the agent to install_log first. Until 11 November
        2026 a check of the key file's mode caught a key step that failed in other words ("did not reach … as a file
        only root can read"), and a start that failed went on as if the install ran."""
        lost = f"Connection to {self.HOST} closed by remote host."
        issues = []
        for user in ("root", "deploy"):
            server = self.server()
            with server.opened():
                (server.root / "fleet-authkey").mkdir()        # a key file that `cat >` cannot write

            def on(server, remote, stdin):
                return self.as_root(server, remote, stdin) if user == "root" else self.through_sudo(
                    server, remote, "/bin/sh", stdin)

            sent, _made, answer = self.one(server, user, lambda remote, stdin: on(server, remote, stdin),
                                           "install_hub", self.install(server))
            if (not isinstance(answer, owner_mcp.Refused) or "Is a directory" not in str(answer)
                    or "did not go on the fleet's private network. The install did not start." not in str(answer)):
                issues.append(f"{user}: a network step that failed gave "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer['steps']['network']}")
            if any("setsid" in remote for remote, _ran in sent):
                issues.append(f"{user}: install_hub went on after the network step: "
                              f"{[remote[-40:] for remote, _ in sent]}")
            server = self.server()
            _sent, _made, answer = self.one(
                server, user, lambda remote, stdin: StandInServer.Ran(255, "", lost, "") if "setsid" in remote else
                on(server, remote, stdin), "install_hub", self.install(server))
            if (not isinstance(answer, owner_mcp.Refused) or lost not in str(answer) or "exit 255" not in str(answer)
                    or "Read install_log" not in str(answer)):
                issues.append(f"{user}: a start that SSH lost gave "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer['next']}")
        self.assertNoIssues(issues)

    def test_a_command_that_does_not_finish_is_said_in_the_words_of_the_tool_that_sent_it(self):
        """**A command that does not finish in its time says what the agent does next in the words of the tool that
        sent it** (`ssh`'s `late`): each command of install_hub, install_log and add_machine, as root and as a user who
        is not root. Until 11 November 2026 each such answer sent the agent to install_log, also for a join line, which
        writes no install log, and for each step of install_hub before the start, which writes none either. The real
        `ssh` runs here with `subprocess.run` played: the machine's reads are answered as Ubuntu 24.04 or macOS answers
        them, root answers `id -u` with 0, each other command ends well, and the command under test does not finish."""
        key = pathlib.Path(tempfile.mkdtemp(prefix="fleet-late-")) / "authkey"
        self.addCleanup(shutil.rmtree, str(key.parent), True)
        key.write_text(StandInServer.KEY)
        key.chmod(0o600)
        lines = self.join_lines()
        step = ("The install did not start", "send install_hub again")
        join, made, log = ("Do not run the join line again", "fleet_read"), ("No join line was made.",), (
            "send install_log again",)
        cases = []
        for user in ("root", "deploy"):
            reach = {"host": self.HOST, "ssh_user": user}
            install = dict(reach, source=StandInServer.SOURCE, authkey_file=str(key), servers=2)
            become = ["'id -u'"] if user != "root" else []      # become_root's step, for a user who is not root
            cases += [("install_hub", install, stop, step, ("install_log",)) for stop in
                      ["; sed", *become, "ps -A", "apt-get", "if test -d", "rev-parse --short HEAD",
                       "hub.sh --check", "tailscale status"]]
            cases.append(("install_hub", install, "cat > ", (*step, "fleet-authkey"), ("install_log",)))
            cases += [("install_hub", install, "setsid", ("install_log before",), ()),
                      ("install_log", reach, "id -un; id -u", log, ("install_hub",)),
                      ("install_log", reach, "tail -n", log, ("install_hub",))]
            cases += [("add_machine", dict(reach, kind="linux"), stop, made, ("install_log",))
                      for stop in ["; uname -s", *become, "tailscale status"]]
            cases.append(("add_machine", dict(reach, kind="linux", authkey_file=str(key)), "cat > ",
                          (*made, "fleet-authkey", "send add_machine again"), ("install_log", "install_hub")))
            cases.append(("add_machine", dict(reach, kind="linux"), "FLEET_JOIN", join, ("install_log", "install_hub")))
        cases.append(("add_machine", {"host": self.HOST, "ssh_user": "dana", "kind": "mac"}, "FLEET_JOIN", join,
                      ("install_log", "install_hub")))
        issues = []
        for name, args, stop, said, unsaid in cases:
            user, mac, sent = args["ssh_user"], args.get("kind") == "mac", []
            uid = "0" if user == "root" else "501" if mac else "1000"

            def run(line, stdin=None, capture_output=False, text=False, timeout=None, env=None, stop=stop, user=user, uid=uid,
                    mac=mac, off="authkey_file" in args):
                remote = line[-1]
                sent.append(remote)
                if stop in remote:
                    raise subprocess.TimeoutExpired(line, timeout)
                # With a key file, the server is not on the private network yet, so the network step runs.
                status = 1 if off and any(remote.endswith(shlex.quote(read)) for read in (
                    owner_mcp.network_read(), owner_mcp.through_sudo(owner_mcp.network_read()))) else 0
                return subprocess.CompletedProcess(line, status, self.machine_says(remote, user, uid, mac), "")

            played = types.SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL,
                                           TimeoutExpired=subprocess.TimeoutExpired)
            with patch.object(owner_mcp, "subprocess", played), patch.object(
                    owner_mcp, "command", lambda _route, body, *_rest: {"line": lines[body["kind"]]}):
                try:
                    answer = getattr(owner_mcp, name)(args)
                except owner_mcp.Refused as refused:
                    answer = refused
            words = str(answer) if isinstance(answer, owner_mcp.Refused) else None
            if words is None or any(part not in words for part in ("did not finish in", *said)) or any(
                    part in words for part in unsaid):
                issues.append(f"{name} as {user}, when {stop} does not finish: {words or answer}")
            if not sent or stop not in sent[-1]:
                issues.append(f"{name} as {user} went on after {stop} did not finish: "
                              f"{[remote[-40:] for remote in sent]}")
        self.assertNoIssues(issues)

    def test_a_connection_that_ssh_loses_while_a_step_runs_is_said_in_the_words_of_the_tool(self):
        """**When SSH loses the connection while a step that can change the server runs (status 255, SSH's own
        failure), the tool says so in its words for a command that did not finish** (`ssh`'s `lost`): the git step,
        the code step, the revision, the plan and the network steps of install_hub, and the network steps and the join
        line of add_machine. With ServerAliveInterval, SSH ends a connection to a server that gives no sign of
        life after about two minutes; before, such a connection waited for the time of the command. The own words of
        these steps for a failure give another cause: that git could not be installed, that the code is not on the
        server, that the installer refused the machine, that the server is not on the private network, or that a join
        ended with a failure, and on a Mac that the owner runs the line again in Terminal, while the join can still
        run. The real `ssh` runs here with `subprocess.run` played, as in the test of a command that does not
        finish."""
        key = pathlib.Path(tempfile.mkdtemp(prefix="fleet-lost-")) / "authkey"
        self.addCleanup(shutil.rmtree, str(key.parent), True)
        key.write_text(StandInServer.KEY)
        key.chmod(0o600)
        lines, lost = self.join_lines(), f"Timeout, server {self.HOST} not responding."
        step = ("The install did not start", "send install_hub again")
        join = ("Do not run the join line again", "fleet_read")
        own = ("git could not be installed", "the code step", "is not on", "refused this machine", "did not reach",
               "The join ended", "Terminal", "did not go on")
        cases = []
        for user in ("root", "deploy"):
            reach = {"host": self.HOST, "ssh_user": user}
            install = dict(reach, source=StandInServer.SOURCE, authkey_file=str(key), servers=2)
            cases += [("install_hub", install, stop, step) for stop in
                      ["apt-get", "if test -d", "rev-parse --short HEAD", "hub.sh --check", "tailscale status"]]
            cases.append(("install_hub", install, "cat > ", (*step, "fleet-authkey")))
            cases += [("add_machine", dict(reach, kind="linux"), "tailscale status", ("No join line was made",)),
                      ("add_machine", dict(reach, kind="linux", authkey_file=str(key)), "cat > ",
                       ("No join line was made", "fleet-authkey")),
                      ("add_machine", dict(reach, kind="linux"), "FLEET_JOIN", join)]
        cases.append(("add_machine", {"host": self.HOST, "ssh_user": "dana", "kind": "mac"}, "FLEET_JOIN", join))
        issues = []
        for name, args, stop, said in cases:
            user, mac, sent = args["ssh_user"], args.get("kind") == "mac", []
            uid = "0" if user == "root" else "501" if mac else "1000"

            def run(line, stdin=None, capture_output=False, text=False, timeout=None, env=None, stop=stop, user=user, uid=uid,
                    mac=mac, off="authkey_file" in args):
                remote = line[-1]
                sent.append(remote)
                if stop in remote:
                    return subprocess.CompletedProcess(line, 255, "", lost + "\n")
                # With a key file, the server is not on the private network yet, so the network step runs.
                status = 1 if off and any(remote.endswith(shlex.quote(read)) for read in (
                    owner_mcp.network_read(), owner_mcp.through_sudo(owner_mcp.network_read()))) else 0
                return subprocess.CompletedProcess(line, status, self.machine_says(remote, user, uid, mac), "")

            played = types.SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL,
                                           TimeoutExpired=subprocess.TimeoutExpired)
            with patch.object(owner_mcp, "subprocess", played), patch.object(
                    owner_mcp, "command", lambda _route, body, *_rest: {"line": lines[body["kind"]]}):
                try:
                    answer = getattr(owner_mcp, name)(args)
                except owner_mcp.Refused as refused:
                    answer = refused
            words = str(answer) if isinstance(answer, owner_mcp.Refused) else None
            if words is None or any(part not in words for part in ("status 255", lost, "can still run", *said)) or any(
                    part in words for part in own):
                issues.append(f"{name} as {user}, when SSH loses {stop}: {words or answer}")
            if not sent or stop not in sent[-1]:
                issues.append(f"{name} as {user} went on after SSH lost {stop}: {[remote[-40:] for remote in sent]}")
        self.assertNoIssues(issues)

    def test_a_join_line_has_the_time_of_each_wait_of_the_join_for_apts_lock(self):
        """**add_machine gives a join line the time of each wait of the join for apt's lock, one after the other, and
        ten minutes of work at least**: each apt-get of join.sh that installs waits for the lock of dpkg (an `update`
        does not, apt's pkgAcquire::GetLock), and the age install of the vault broker (`hubsetup.py vault`) has
        hubsetup.py's AGE_INSTALL_TIME. A new server installs its first updates for about 9 minutes after its first
        start, and they hold the lock. Until 11 November 2026 a join had 1800 seconds, less than these waits, so
        add_machine could stop a join that still waited, and the code of a join line works once. A long join keeps
        the call open with progress (Install). A Mac's join has no wait for apt's lock, and has MAC_JOIN_TIME."""
        join = (HERE / "join.sh").read_text()
        [wait] = re.findall(r"^APT_LOCK_WAIT=(\d+)$", join, re.M)
        installs = [line for line in join.splitlines() if "apt-get" in line and "Lock::Timeout=$APT_LOCK_WAIT" in line
                    and " install" in line and not line.lstrip().startswith("#")]
        self.assertTrue(installs and 'hubsetup.py" vault' in join, "join.sh waits for apt's lock as this test reads")
        self.assertEqual(int(wait), hubsetup.APT_LOCK_WAIT, "join.sh waits as long as hubsetup.py")
        waits = len(installs) * int(wait) + hubsetup.AGE_INSTALL_TIME
        issues = []
        for user in ("root", "deploy"):
            server = self.server()
            sent, _made, answer = self.one(server, user, lambda remote, _stdin: StandInServer.Ran(
                0, "0\n" if remote.endswith("'id -u'") else "Founderizer: this machine is the server vps-1\nREADY\n",
                "", ""), "add_machine", {"kind": "linux"})
            joins = [ran.limit for remote, ran in sent if "FLEET_JOIN=" in remote]
            if isinstance(answer, owner_mcp.Refused) or len(joins) != 1 or joins[0] < waits + 600:
                issues.append(f"{user}: the join line has {joins} seconds, and the waits of the join for apt's lock "
                              f"take up to {waits} seconds: {answer}")
        self.assertNoIssues(issues)

    def joined(self, server, user, sh, args, system="Linux"):
        """add_machine once with `args` (HOST and `user` unless `args` names them), as `user` reaches `server`
        (`reached`), with `sh` as root's /bin/sh: its answer or its refusal; each command that is not a read of the
        machine, with the path of the file on its standard input and the number of codes that the hub made before it;
        the commands with what they gave; and the bodies that the join route got."""
        seen, codes = [], {}

        def run(remote, stdin):
            seen.append((remote, stdin, len(codes["made"])))
            return (self.as_root(server, remote, stdin) if user == "root" else
                    self.through_sudo(server, remote, sh, stdin))

        with self.reached(server, user, run, system) as (sent, made):
            codes["made"] = made
            try:
                answer = owner_mcp.add_machine({"host": self.HOST, "ssh_user": user, **args})
            except owner_mcp.Refused as refused:
                answer = refused
        return answer, seen, sent, made

    def test_a_linux_server_off_the_private_network_goes_on_it_with_the_owners_key_before_the_hub_makes_a_code(self):
        """**add_machine puts a Linux server that is not on the fleet's private network on it first, with the owner's
        Tailscale auth key file, as INSTALL-PROMPT.md B2 does. Only then does the hub make a code, and the join line
        runs (B3).** The key goes on the standard input of one root step, and in no argument: `tailscale up` reads it
        from a file that only root can read, and the step removes that file. Tailscale's own installer runs apt-get
        with no wait for apt's lock, so each try of it waits for the lock first, and the step has the time of three such
        waits. On a server that is on the network already, the key stays on this Mac. Until 11 November 2026
        add_machine ran B1 and B3, but not B2. On such a server the hub's line ran `tailscale up` with no key, which
        waits for a sign-in, and the agent could not show its link, because `ssh` gives the output only at the end.
        StandInServer's `tailscale up` comes up only with a key file."""
        issues = []
        for user, sh in [("root", "/bin/sh")] + [("deploy", sh) for sh in SHELLS]:
            who, server = f"{user}, with {sh}", self.server()
            server.hold_apt_lock(540)                       # the first updates of a new server
            keyed = {"kind": "linux", "authkey_file": str(server.keyfile)}
            answer, seen, sent, made = self.joined(server, user, sh, keyed)
            if isinstance(answer, owner_mcp.Refused):
                issues.append(f"{who}: add_machine stopped: {answer}")
                continue
            given = [(remote, stdin, codes) for remote, stdin, codes in seen if stdin]
            if [stdin for _remote, stdin, _codes in given] != [str(server.keyfile)] or given[0][2]:
                issues.append(f"{who}: the key file went on the standard input of {len(given)} commands, or after the "
                              f"hub made a code: {[(remote[-50:], codes) for remote, _stdin, codes in given]}")
            if any(server.KEY.strip() in remote for remote, _stdin, _codes in seen):
                issues.append(f"{who}: the key is in a command line")
            if server.given_key() != server.KEY or server.key_file() is not None:
                issues.append(f"{who}: tailscale up read {server.given_key()!r}, and the key file on the server is "
                              f"{server.key_file()}")
            limits = [ran.limit for remote, ran in sent if given and remote == given[0][0]]
            if (server.apt_waits() != [540] or not server.has("tailscale") or not limits
                    or limits[0] < 3 * hubsetup.APT_LOCK_WAIT):
                issues.append(f"{who}: apt-get waited {server.apt_waits()} seconds, Tailscale is "
                              f"{'there' if server.has('tailscale') else 'not there'}, and the step had {limits} "
                              f"seconds")
            join = answer.get("join") or {}
            if (made != [{"kind": "linux"}] or [codes for remote, _stdin, codes in seen if "FLEET_JOIN=" in remote]
                    != [1] or join.get("exit") or "this machine is the server" not in join.get("out", "")
                    or "key file only" in join.get("error", "")):
                issues.append(f"{who}: the hub made {made}, and the join line gave {join}")
            if (answer.get("network") or {}).get("address") != server.ADDRESS:
                issues.append(f"{who}: add_machine did not give the server's address on the private network: "
                              f"{answer.get('network')}")
            name = f"{self.HOST}@{server.ADDRESS}"
            if (not answer["network"]["keys_kept"] or owner_mcp.kept(name=name) != (name, None)
                    or name not in answer["next"]):
                issues.append(f"{who}: add_machine did not keep the keys of the server's SSH, or did not say where: "
                              f"{answer['network']} {answer['next']}")
            again, seen, _sent, made = self.joined(server, user, sh, keyed)
            if (isinstance(again, owner_mcp.Refused) or any(stdin for _remote, stdin, _codes in seen)
                    or made != [{"kind": "linux"}] or (again.get("join") or {}).get("exit") != 0):
                issues.append(f"{who}: on a server on the network already, add_machine sent the key, or did not join: "
                              f"{again if isinstance(again, owner_mcp.Refused) else again.get('join')}")
        self.assertNoIssues(issues)

    def test_without_a_key_a_linux_server_off_the_private_network_is_refused_before_the_hub_makes_a_code(self):
        """**Without authkey_file, add_machine stops for a Linux server that is not on the fleet's private network, with
        the words of INSTALL-PROMPT.md B2, before the hub makes a code**, and nothing on the server changes: the hub's
        line would run `tailscale up` there with no key, which waits for a sign-in that nobody sees. A key file for a
        Mac, a key file with no host, and a key file that other users of this Mac can read stop add_machine before the
        hub makes a code, and no command gets the key."""
        issues = []
        for user, sh in [("root", "/bin/sh")] + [("deploy", sh) for sh in SHELLS]:
            who, server = f"{user}, with {sh}", self.server()
            answer, seen, _sent, made = self.joined(server, user, sh, {"kind": "linux"})
            words = str(answer)
            if (not isinstance(answer, owner_mcp.Refused) or "not on the fleet's private network" not in words
                    or "authkey_file" not in words or "chmod 600" not in words or "No join line was made" not in words):
                issues.append(f"{who}: add_machine did not stop with the words of B2: "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer.get('join')}")
            if made or any("FLEET_JOIN=" in remote for remote, _stdin, _codes in seen):
                issues.append(f"{who}: the hub made {made}, and add_machine sent "
                              f"{[remote[-40:] for remote, _stdin, _codes in seen]}")
            if server.has("tailscale") or server.given_key() is not None:
                issues.append(f"{who}: the server changed before add_machine stopped")
        server = self.server()
        server.give("tailscale")                    # Tailscale is there, but it is not on the network
        answer, seen, _sent, made = self.joined(server, "root", "/bin/sh", {"kind": "linux"})
        if (not isinstance(answer, owner_mcp.Refused) or "not on the fleet's private network" not in str(answer)
                or made or any("FLEET_JOIN=" in remote for remote, _stdin, _codes in seen)):
            issues.append(f"with Tailscale that is not on the network: add_machine made {made}: "
                          f"{answer if isinstance(answer, owner_mcp.Refused) else answer.get('join')}")
        server = self.server()
        key = str(server.keyfile)
        for user, args, system, said in (
                ("dana", {"kind": "mac", "authkey_file": key}, "Darwin", "only for a Linux server"),
                ("root", {"kind": "linux", "host": "", "authkey_file": key}, "Linux", "only for a Linux server"),
                ("root", {"kind": "linux", "authkey_file": str(server.folder)}, "Linux",
                 "no key file that this server takes")):
            answer, seen, _sent, made = self.joined(server, user, "/bin/sh", args, system)
            if not isinstance(answer, owner_mcp.Refused) or said not in str(answer) or made or seen:
                issues.append(f"a key file with {args}: add_machine made {made} and sent {len(seen)} commands: "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer.get('join')}")
        server.keyfile.chmod(0o644)
        answer, seen, _sent, made = self.joined(server, "root", "/bin/sh",
                                                {"kind": "linux", "authkey_file": str(server.keyfile)})
        if not isinstance(answer, owner_mcp.Refused) or "chmod 600" not in str(answer) or made or seen:
            issues.append(f"a key file that other users can read: add_machine made {made} and sent {len(seen)} "
                          f"commands: {answer if isinstance(answer, owner_mcp.Refused) else answer.get('join')}")
        self.assertNoIssues(issues)

    # Tailscale's command on a server where it is installed but not on the network, as far as the network step uses
    # it. `up` needs tailscaled to run (STATE/daemon). It refuses to drop the settings that an earlier `tailscale up`
    # left (STATE/prefs), as Tailscale's own check of the settings does, unless it has --reset. With no --timeout, it
    # waits for ever (here it ends with a status of 3). It comes up only with a key file.
    TAILSCALE_OFF = r'''#!/bin/sh
case $1 in
status) [ -s "$STATE/backend" ] || { echo "Logged out."; exit 1; }
        echo "100.101.102.103  vps-1  linux  -" ;;
up) [ -s "$STATE/daemon" ] || { echo "failed to connect to local tailscaled (sudo systemctl start tailscaled ?)" >&2
                                exit 1; }
    key= reset= limit=
    for word in "$@"; do
        case $word in --auth-key=file:*) key=${word#--auth-key=file:} ;; --reset) reset=yes ;;
                      --timeout=*) limit=${word#--timeout=} ;; esac
    done
    if [ -s "$STATE/prefs" ] && [ -z "$reset" ]; then
        echo "Error: changing settings via 'tailscale up' requires mentioning all non-default flags." >&2
        echo "    tailscale up --accept-dns=false --advertise-tags=tag:fleet,tag:server" >&2
        exit 1
    fi
    [ -n "$limit" ] || { echo "tailscale: this stand-in waits for ever with no --timeout" >&2; exit 3; }
    [ -n "$key" ] || { echo "tailscale: this stand-in comes up with a key file only" >&2; exit 2; }
    /bin/cat "$key" > "$STATE/key" && echo Running > "$STATE/backend" ;;
ip) [ -s "$STATE/backend" ] || { echo "no current Tailscale IPs; state: NeedsLogin" >&2; exit 1; }
    echo 100.101.102.103 ;;
*) exit 2 ;;
esac
'''

    # systemd's `systemctl`, as far as the network step uses it: it starts tailscaled.
    SYSTEMCTL = '#!/bin/sh\n[ "$*" = "enable --now tailscaled" ] && echo running > "$STATE/daemon"\nexit 0\n'

    def test_the_network_step_starts_tailscaled_and_drops_the_settings_of_an_earlier_tailscale_up(self):
        """**The network step of add_machine starts tailscaled when it does not run, and its `tailscale up` has
        --reset and a time limit.** A server that an earlier join line left waiting for a sign-in keeps the settings of
        that `tailscale up`, its tags too, and Tailscale refuses a `tailscale up` that does not name each of them again,
        unless it has --reset: without it, each new try fails in the same way. A tailscaled that does not run refuses
        each `tailscale up`. And `tailscale up` with no --timeout waits for ever on a tailnet that approves each new
        machine by hand. TAILSCALE_OFF plays each of these, and SYSTEMCTL starts tailscaled."""
        issues = []
        for user in ("root", "deploy"):
            for why in ("tailscaled does not run", "an earlier tailscale up left its settings"):
                who, server = f"{user}, when {why}", self.server()
                (server.files / "tailscale").write_text(self.TAILSCALE_OFF)
                server.give("tailscale")
                (server.tools / "systemctl").write_text(self.SYSTEMCTL)
                (server.tools / "systemctl").chmod(0o755)
                if why.startswith("an earlier"):
                    (server.state / "daemon").write_text("running\n")
                    (server.state / "prefs").write_text("--advertise-tags=tag:fleet,tag:server\n")
                answer, seen, _sent, made = self.joined(server, user, "/bin/sh",
                                                        {"kind": "linux", "authkey_file": str(server.keyfile)})
                if (isinstance(answer, owner_mcp.Refused) or server.given_key() != server.KEY
                        or made != [{"kind": "linux"}] or (answer.get("join") or {}).get("exit") != 0):
                    issues.append(f"{who}: tailscale up read {server.given_key()!r}, the hub made {made}, and "
                                  f"add_machine said "
                                  f"{answer if isinstance(answer, owner_mcp.Refused) else answer.get('join')}")
                if server.key_file() is not None:
                    issues.append(f"{who}: the key file stays on the server")
        self.assertNoIssues(issues)

    def test_a_key_that_tailscale_refuses_stops_add_machine_in_tailscales_words_before_the_hub_makes_a_code(self):
        """**When `tailscale up` refuses the owner's key, add_machine stops with Tailscale's words before the hub makes
        a code**, and no key file stays on the server: a key works one time unless the owner made it reusable, and a
        tag of the key must be in the owner's Tailscale policy (INSTALL-PROMPT.md B2)."""
        said = "backend error: invalid key: API key does not exist"
        issues = []
        for user in ("root", "deploy"):
            server = self.server()
            (server.files / "tailscale").write_text(
                "#!/bin/sh\ncase $1 in\nstatus) echo 'Logged out.'; exit 1 ;;\n"
                f"up) echo {shlex.quote(said)} >&2; exit 1 ;;\n"
                "ip) echo 'no current Tailscale IPs; state: NeedsLogin' >&2; exit 1 ;;\n*) exit 2 ;;\nesac\n")
            answer, seen, _sent, made = self.joined(server, user, "/bin/sh",
                                                    {"kind": "linux", "authkey_file": str(server.keyfile)})
            if (not isinstance(answer, owner_mcp.Refused) or said not in str(answer)
                    or "No join line was made" not in str(answer)):
                issues.append(f"{user}: add_machine did not stop with Tailscale's words: "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer.get('join')}")
            if made or any("FLEET_JOIN=" in remote for remote, _stdin, _codes in seen) or server.key_file() is not None:
                issues.append(f"{user}: the hub made {made}, add_machine sent "
                              f"{[remote[-40:] for remote, _stdin, _codes in seen]}, and the key file on the server "
                              f"is {server.key_file()}")
        self.assertNoIssues(issues)

    # hub.sh, as far as install_hub and install_log reach it: its plan; its network step, which installs Tailscale and
    # reads the auth key on standard input only when the server is not on the private network; its firewall step, after
    # which a new SSH session comes in over the private network only (STATE/firewall); and its log with the claim code.
    FIREWALL_HUB = r'''#!/bin/sh
[ "${1:-}" = --check ] && { echo "Founderizer: check only: nothing on this machine changes"; exit 0; }
echo "Founderizer step 4: the private network (Tailscale)"
if tailscale status >/dev/null 2>&1; then
    echo "Founderizer:   this machine is on the private network already"
else
    command -v tailscale >/dev/null 2>&1 || { /bin/cp "$FILES/tailscale" "$SYSTEM/tailscale" && /bin/chmod 755 "$SYSTEM/tailscale"; }
    IFS= read -r key || { echo "Founderizer install stopped: No Tailscale auth key came in." >&2; exit 1; }
    ( umask 077; printf '%s\n' "$key" > "$ROOTHOME/hub-authkey" ) && tailscale up --auth-key="file:$ROOTHOME/hub-authkey" \
        || { echo "Founderizer install stopped: Tailscale did not join with that auth key." >&2; exit 1; }
    /bin/rm -f "$ROOTHOME/hub-authkey"
    echo "Founderizer:   this machine joined the private network"
fi
echo "Founderizer step 5: the firewall: the private network only"
echo on > "$STATE/firewall"
exec /bin/cat "$FILES/install.log"
'''

    @contextlib.contextmanager
    def private_network(self, server, user, sh="/bin/sh", private=True):
        """**SSH from the owner's Mac to `server` at two addresses**, as owner_mcp runs it (its `subprocess.run` is
        played): at HOST until the firewall step of the install (FIREWALL_HUB writes STATE/firewall), and at the server's
        address on the private network while the server is on that network. With `private` False, that address does not
        answer, as for a Mac that is not on the private network. SSH runs in BatchMode, so it connects only to a server
        whose key it knows: the owner's own known_hosts knows HOST only, and a connection that names its own known_hosts
        file (UserKnownHostsFile, with StrictHostKeyChecking=yes) finds the key there under the name that it looks up
        (HostKeyAlias, else the address). The machine's reads are answered as Ubuntu 24.04 answers them for `user`, and
        each other command runs on the server as `user` (`as_root`, or `through_sudo` with `sh`). It gives each command
        with the address that it went to, the file on its standard input, and SSH's own failure or None. With `private`
        a text, SSH at that address ends with those words, as a server that refuses this Mac there."""
        uid = "0" if user == "root" else "1000"
        reads = {self.READ: f'{user}\n{uid}\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\n/usr/bin/systemctl',
                 "id -un; id -u": f"{user}\n{uid}"}
        sent = []

        def knows(options, address):
            if "userknownhostsfile" not in options:
                return address == self.HOST
            name = options.get("hostkeyalias", address)
            known = pathlib.Path(options["userknownhostsfile"].strip('"'))
            lines = known.read_text().splitlines() if known.exists() else []
            return options.get("stricthostkeychecking") == "yes" and any(
                line.split()[:3] == [name, *self.HOST_KEY.split()[:2]] for line in lines)

        def run(line, stdin=None, capture_output=False, text=False, timeout=None, env=None):
            options, at = {}, 1
            while line[at].startswith("-"):
                if line[at] == "-o":
                    name, _, value = line[at + 1].partition("=")
                    options.setdefault(name.lower(), value)         # as in ssh, the first value of an option counts
                at += 2
            address, remote = options.get("hostname", line[at].partition("@")[2]), line[-1]
            on_network = (server.state / "backend").exists()
            failed = (f"ssh: Could not resolve hostname {address}: Name or service not known"
                      if address not in (self.HOST, server.ADDRESS) else
                      f"ssh: connect to host {address} port 22: Operation timed out"
                      if (address == self.HOST and (server.state / "firewall").exists())
                      or (address == server.ADDRESS and not (on_network and private)) else
                      private if address == server.ADDRESS and isinstance(private, str) else
                      None if knows(options, address) else "Host key verification failed.")
            given = stdin_path(stdin, server.keyfile, self)
            sent.append((address, remote, given, failed))
            if failed:
                return subprocess.CompletedProcess(line, 255, "", failed + "\n")
            if remote in reads:
                return subprocess.CompletedProcess(line, 0, reads[remote] + "\n", "")
            ran = (self.as_root(server, remote, given) if user == "root" else
                   self.through_sudo(server, remote, sh, given))
            return subprocess.CompletedProcess(line, ran.status, ran.out, ran.err)

        played = types.SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
        with patch.object(owner_mcp, "subprocess", played), self.on_server(server):
            yield sent

    def test_after_the_firewall_of_the_install_the_log_and_the_install_reach_the_server_on_the_private_network(self):
        """**After the firewall step of the install, the server lets SSH in over the fleet's private network only, and
        install_log and a second install_hub still reach it when the agent gives its public address.** hub.sh turns
        its firewall on right after its network step, long before it prints the claim code: a session that is open
        stays open, but each new SSH session to the public address is refused. So install_hub puts the server on the
        private network itself (INSTALL-PROMPT.md A2), with the owner's key on standard input, before it starts the
        install, and keeps the keys of the server's SSH for its address on that network. Then hub.sh needs no key, and
        each later command of install_hub and install_log goes to that address, also when the agent gives that address.
        The owner's own known_hosts does not know the address, and SSH in BatchMode refuses a server that it does not
        know. Until 11 November 2026 install_hub gave the key to hub.sh on standard input, and each install_log after
        the firewall step could not connect: the agent could not read the claim code, and the claim time went by.
        FIREWALL_HUB plays hub.sh up to the claim, and `private_network` plays SSH to the two addresses."""
        issues = []
        for user, sh in [("root", "/bin/sh")] + [("deploy", sh) for sh in SHELLS]:
            who, server = f"{user}, with {sh}", self.server()
            (server.files / "hub.sh").write_text(self.FIREWALL_HUB)
            install, answers = dict(self.install(server), host=self.HOST, ssh_user=user), {}
            with self.private_network(server, user, sh) as sent:
                for name, tool, args in (("install", "install_hub", install),
                                         ("log", "install_log", {"host": self.HOST, "ssh_user": user}),
                                         ("log at the address", "install_log",
                                          {"host": server.ADDRESS, "ssh_user": user}),
                                         ("again", "install_hub", install)):
                    try:
                        answers[name] = getattr(owner_mcp, tool)(args)
                    except owner_mcp.Refused as refused:
                        answers[name] = refused
            said = {name: str(answer) if isinstance(answer, owner_mcp.Refused) else None
                    for name, answer in answers.items()}
            if said["install"] or server.ADDRESS not in answers["install"]["next"]:
                issues.append(f"{who}: install_hub said {said['install'] or answers['install']['next']}")
            if not (server.state / "firewall").exists():
                issues.append(f"{who}: the install did not get to its firewall step")
            for name in ("log", "log at the address"):
                if said[name] or (answers[name]["claim_code"], answers[name]["hub_address"]) != (server.CODE,
                                                                                                server.ADDRESS):
                    issues.append(f"{who}: the {name} gave no claim code: {said[name] or answers[name]['log']}")
            if said["again"]:
                issues.append(f"{who}: install_hub again said {said['again']}")
            # Each first read goes to the public address first. After the firewall step it waits there for SSH's
            # ConnectTimeout, and then it goes to the private address: in install_log, and in install_hub again.
            failed = [(address, remote, failure) for address, remote, _given, failure in sent if failure]
            timed_out = f"ssh: connect to host {self.HOST} port 22: Operation timed out"
            if failed != [(self.HOST, "id -un; id -u", timed_out), (self.HOST, self.READ, timed_out)]:
                issues.append(f"{who}: SSH could not connect: {failed}")
            given = [(address, remote[-60:]) for address, remote, stdin, _failed in sent if stdin]
            if len(given) != 1 or server.given_key() != server.KEY or server.key_file() is not None:
                issues.append(f"{who}: the key went on the standard input of {given}, tailscale up read "
                              f"{server.given_key()!r}, and the key file on the server is {server.key_file()}")
            if "on the private network already" not in (server.read("fleet-install.log") or ""):
                issues.append(f"{who}: hub.sh put the server on the private network itself: "
                              f"{server.read('fleet-install.log')!r}")
        self.assertNoIssues(issues)

    def test_install_hub_starts_no_install_whose_server_this_mac_cannot_reach_on_the_private_network(self):
        """**install_hub starts the install only when this Mac reaches the server over the fleet's private network**,
        because the firewall of the install lets SSH in only there. When the server's address on that network does not
        answer (here this Mac is not on the network), install_hub stops before the start, says where it could not
        connect and what the owner checks, and the server's firewall stays as it is. Until 11 November 2026 install_hub
        started the install, and after its firewall step nobody could read its log over SSH. Such an install also
        takes out the keys that its network step kept for the server's address, so that claim_hub takes no number of
        it (`unpin`; the Door area's read of bind-tools round 4), and keeps each line of another host and the made@
        line (the feedback coordinator's BT5-S1 and the Door area's SHOULD 6 of round 7). And when a firewall refuses
        the public address and
        the private address does not answer either, install_log gives SSH's words at each address; with no private
        address kept for the host, its words name the firewall as a cause; and for a private address as the host,
        they say to check that this Mac is on the private network. When the server ends SSH at the private address
        with "Too many authentication failures", the words name the Host block of the host that SSH reads there."""
        issues, real_pin = [], owner_mcp.pin
        for user in ("root", "deploy"):
            # HOST as cloud_check pins it, and another host's keys, again for each user: the step "log with no address"
            # took the whole file
            others = [f"made@{self.HOST} {' '.join(self.HOST_KEY.split()[:2])}",
                      f"198.51.100.20@100.64.7.7 {' '.join(self.HOST_KEY.split()[:2])}"]
            owner_mcp.KNOWN_HOSTS.write_text("\n".join(others) + "\n")
            server = self.server()
            (server.files / "hub.sh").write_text(self.FIREWALL_HUB)
            reach = {"host": self.HOST, "ssh_user": user}
            answers, kept = {}, []

            def pin(*args):                 # the network step keeps the server's keys, so the refusal has some to drop
                kept.append(real_pin(*args))
                return kept[-1]
            with self.private_network(server, user, private=False), patch.object(owner_mcp, "pin", pin):
                for name, tool, args in (("install", "install_hub", dict(self.install(server), **reach)),
                                         ("log", "install_log", reach), ("log with no address", "install_log", reach),
                                         ("log at the address", "install_log", dict(reach, host=server.ADDRESS))):
                    if name == "log":
                        (server.state / "firewall").write_text("on\n")         # an install of another kind
                        pins = owner_mcp.KNOWN_HOSTS.read_text().splitlines()
                        if kept != [True] or pins != others:
                            issues.append(f"{user}: the network step kept keys {kept}, and the install that did not "
                                          f"start left the lines {pins}")
                        with owner_mcp.KNOWN_HOSTS.open("a") as known:         # as an earlier network step kept them
                            known.write(f"{self.HOST}@{server.ADDRESS} {' '.join(self.HOST_KEY.split()[:2])}\n")
                    elif name == "log with no address":
                        owner_mcp.KNOWN_HOSTS.unlink()
                    try:
                        answers[name] = getattr(owner_mcp, tool)(args)
                    except owner_mcp.Refused as refused:
                        answers[name] = refused
            words = {name: str(answer) if isinstance(answer, owner_mcp.Refused) else None
                     for name, answer in answers.items()}
            if not words["install"] or any(part not in words["install"] for part in (
                    "did not start", server.ADDRESS, "this Mac", "Operation timed out", "tailscale ip -4",
                    "that network can be the only way in for SSH")):
                issues.append(f"{user}: install_hub said {words['install'] or answers['install']['next']}")
            if server.read("fleet-install.log") is not None or server.key_file() is not None:
                issues.append(f"{user}: install_hub started the install, or left the key file on the server")
            both = (f"ssh: connect to host {self.HOST} port 22: Operation timed out. At {server.ADDRESS}, its address "
                    f"on the fleet's private network, SSH said: ssh: connect to host {server.ADDRESS} port 22: "
                    f"Operation timed out.")
            if not words["log"] or both not in words["log"] or "If an install turned on the firewall" in words["log"]:
                issues.append(f"{user}: install_log at two addresses that do not answer said "
                              f"{words['log'] or answers['log']['log']}")
            if not words["log with no address"] or "If an install turned on the firewall" not in words[
                    "log with no address"] or server.ADDRESS in words["log with no address"]:
                issues.append(f"{user}: install_log with no private address kept said {words['log with no address']}")
            at = words["log at the address"]
            if not at or "check that this Mac is on that network" not in at or "If an install turned on" in at:
                issues.append(f"{user}: install_log at a private address that does not answer said {at}")
        # An SSH agent with many keys: ssh() names HOST and gives the address as HostName, so SSH reads the Host block
        # of HOST there, and a block for the address does nothing
        owner_mcp.KNOWN_HOSTS.write_text(f"made@{self.HOST} {' '.join(self.HOST_KEY.split()[:2])}\n")
        server = self.server()
        (server.files / "hub.sh").write_text(self.FIREWALL_HUB)
        with self.private_network(server, "root", private=f"Received disconnect from {server.ADDRESS} port 22:2: Too "
                                                          f"many authentication failures"):
            with self.assertRaises(owner_mcp.Refused) as caught:
                owner_mcp.install_hub(dict(self.install(server), host=self.HOST, ssh_user="root"))
        said = str(caught.exception)
        if any(part not in said for part in ("Too many authentication failures", "`IdentitiesOnly yes`",
                                             f"to the Host block for {self.HOST} in ~/.ssh/config")) \
                or f"block for {server.ADDRESS}" in said or server.read("fleet-install.log") is not None:
            issues.append(f"too many keys: install_hub started, or said {said}")
        self.assertNoIssues(issues)

    def test_install_hub_starts_no_install_that_this_mac_could_not_claim(self):
        """**install_hub starts nothing on a Mac that names another hub, or that holds an owner key or a claim's key
        that waits of another hub, unless the host is the hub that this server names** (`claim_blocked`; the Door
        area's read of bind-tools round 9, MUST 2): an install waits 30 minutes for a claim, and claim_hub would refuse
        it. Its words say that rule and name no step that claims nothing. The hub that this server names, by its kept
        private address, is installed again. Bug: an install starts on a stranger's server, or on a second server of
        the owner's, and waits for a claim that this Mac never makes."""
        key = " ".join(self.HOST_KEY.split()[:2])
        args = {"host": self.HOST, "ssh_user": "root", "source": StandInServer.SOURCE, "servers": 2}
        went = []

        def ssh(host, user, remote, **_):
            went.append(remote)
            raise owner_mcp.Refused("the stand-in ssh")
        issues = []
        for why, named, keys, kept, goes, host in (
                ("another hub named", "http://100.64.0.1:8765", (), None, False, self.HOST),
                ("another hub's key held", None, ("100.64.0.1_8765",), None, False, self.HOST),
                ("another hub's key that waits", None, ("100.64.0.1_8765.pending",), None, False, self.HOST),
                ("the named hub, by its kept private address", "http://100.101.102.103:8765",
                 ("100.101.102.103_8765",), "100.101.102.103", True, self.HOST),
                ("the named hub, by its number as host", "http://100.101.102.103:8765", ("100.101.102.103_8765",),
                 None, True, "100.101.102.103"),
                ("a first hub", None, (), None, True, self.HOST)):
            shutil.rmtree(owner_mcp.HOME / owner_mcp.OWNER_KEYS, True)
            owner_mcp.HUB_FILE.unlink(missing_ok=True)
            if named:
                owner_mcp.HUB_FILE.write_text(named + "\n")
            for name in keys:
                (owner_mcp.HOME / owner_mcp.OWNER_KEYS).mkdir(mode=0o700, exist_ok=True)
                (owner_mcp.HOME / owner_mcp.OWNER_KEYS / name).write_text("a-synthetic-owner-key-of-this-test-0123\n")
            owner_mcp.KNOWN_HOSTS.write_text(f"made@{self.HOST} {key}\n" +
                                             (f"{self.HOST}@{kept} {key}\n" if kept else ""))
            went.clear()
            with patch.object(owner_mcp, "ssh", ssh), self.assertRaises(owner_mcp.Refused) as caught:
                owner_mcp.install_hub(dict(args, host=host))
            said = str(caught.exception)
            if goes and (said != "the stand-in ssh" or len(went) != 1):
                issues.append(f"{why}: install_hub said {said}, after {went}")
            if not goes and (went or "so install_hub started nothing on" not in said
                             or "claim_hub claims no other hub while this Mac uses one" not in said
                             or "give that hub's address on the fleet's private network as host" not in said
                             or any(part in said for part in ("paste", "Terminal", "Founderizer app"))):
                issues.append(f"{why}: install_hub said {said}, after {went}")
        self.assertNoIssues(issues)

    def test_a_refused_install_puts_back_the_lines_that_let_its_first_read_in_at_the_kept_address(self):
        """**An install that this Mac cannot reach at the server's new private address takes out the keys that its
        network step kept, and puts back, in the same write, the lines that let its first read in at the kept private
        address** (`unpin`; the Door area's read of bind-tools round 7, SHOULD 4, and the feedback coordinator's
        BT5-S2). When the first read went in at the address that the owner gave, no line of that host stays. Each line
        of another host, and the made@ line, stay. The same is true when that read does not end in its time (Refused)
        and when the client cancels the call during it (Cancelled), which go to the agent as they came (the Door
        area's read of round 8, SHOULD 4). Bug: a second install_hub of a hub whose firewall lets SSH in over the
        private network only takes out the one line that reaches it, and install_log and each later install_hub can no
        longer reach the server; or a steered agent cancels the call at that read, and the number that the server
        reported stays kept for claim_hub."""
        key = " ".join(self.HOST_KEY.split()[:2])
        made, other = f"made@{self.HOST} {key}", f"198.51.100.20@100.64.7.7 {key}"
        old = f"{self.HOST}@100.64.0.5 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE9sZEtleU9mVGhlU2VydmVyMDEyMzQ1Njc4OQ"
        machine = 'root\n0\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\n/usr/bin/systemctl'
        late = owner_mcp.Refused("the read at the new address did not end in its time")
        issues = []
        for why, at_host, left, ends in (("the first read went in at the host", True, [made, other], None),
                                         ("the first read went in at the kept address", False, [made, other, old],
                                          None),
                                         ("a read at the new address that does not end", True, [made, other], late),
                                         ("a cancel during the read at the new address", False, [made, other, old],
                                          owner_mcp.Cancelled())):
            owner_mcp.KNOWN_HOSTS.write_text("\n".join([made, other, old]) + "\n")
            went, during = [], []

            def ssh(host, user, remote, stdin=None, timeout=120, late="", lost=False, via=None, at_host=at_host,
                    ends=ends):
                went.append((remote[:20], via))
                if remote == self.READ:                         # the first read: at the host, or at the kept address
                    if via is None and not at_host:
                        return {"exit": 255, "out": "", "error": f"ssh: connect to host {host} port 22: Operation "
                                                                 f"timed out"}
                    return {"exit": 0, "out": machine, "error": ""}
                if remote == "id -un; id -u":                   # the read at the new private address does not answer
                    during.append(owner_mcp.KNOWN_HOSTS.read_text())
                    if ends is not None:
                        raise ends
                    return {"exit": 255, "out": "", "error": f"ssh: connect to host {via} port 22: Operation timed "
                                                             f"out"}
                if "sshd -T" in remote:                         # the network step: on the network, with its keys
                    return {"exit": 0, "out": f"port 22\n{self.HOST_KEY}\n100.101.102.103", "error": ""}
                return {"exit": 0, "out": "", "error": ""}
            with patch.object(owner_mcp, "ssh", ssh), \
                    self.assertRaises(type(ends) if ends is not None else owner_mcp.Refused) as caught:
                owner_mcp.install_hub({"host": self.HOST, "ssh_user": "root", "source": StandInServer.SOURCE,
                                       "servers": 2})
            lines = owner_mcp.KNOWN_HOSTS.read_text().splitlines()
            vias = {via for _remote, via in went if via}
            said = "could not reach" in str(caught.exception) if ends is None else caught.exception is ends
            if not said or lines != left:
                issues.append(f"{why}: install_hub said {caught.exception!r}, and left the lines {lines}")
            if len(during) != 1 or f"{self.HOST}@100.101.102.103 {key}" not in during[0]:
                issues.append(f"{why}: the network step kept no keys before the read at the new address: {during}")
            if vias != ({"100.101.102.103"} if at_host else {"100.64.0.5", "100.101.102.103"}):
                issues.append(f"{why}: the steps went to {vias}")
        self.assertNoIssues(issues)

    def test_the_first_read_goes_to_the_kept_private_address_only_when_ssh_gets_no_connection_to_the_host(self):
        """**The first read of install_hub and install_log goes to the address that the owner gave, and to the server's
        kept address on the private network only when SSH gets no connection there** (`first_read`). The address that
        the owner gave names the server that the owner means: a kept address can belong to a server that the owner
        replaced and that still runs, and a read there would send the install to the wrong machine. A refusal of SSH
        that is not a missing connection, such as a host key that changed, goes to the agent as it came. A command to
        the private address checks the server against the keys of that host only, on the port that its SSH said, with
        no jump host and no proxy command. A host with no kept address gets no second read. Each of them updates no key
        (`UpdateHostKeys=no`; the Vault area's SHOULD 2 of bind-tools round 17)."""
        owner_mcp.KNOWN_HOSTS.unlink()                  # no server that this Mac made (setUp)
        private = "100.101.102.103"
        owner_mcp.pin(self.HOST, private, f"port 2222\n{self.HOST_KEY}\n{private}\n")
        timed_out = f"ssh: connect to host {self.HOST} port 22: Operation timed out"
        no_route = f"ssh: connect to host {private} port 22: No route to host"
        pinned = ["-o HostName=100.101.102.103", "-o ProxyJump=none", "-o ProxyCommand=none",
                  f"-o HostKeyAlias={self.HOST}@{private}", f'-o UserKnownHostsFile="{owner_mcp.KNOWN_HOSTS}"',
                  "-o StrictHostKeyChecking=yes", "-p 2222"]
        issues = []
        for why, host, at_host, at_private, went, via in (
                ("the host answers", self.HOST, (0, ""), (0, ""), ["host"], None),
                ("the host's key changed", self.HOST, (255, "Host key verification failed."), (0, ""), ["host"], None),
                ("no connection to the host", self.HOST, (255, timed_out), (0, ""), ["host", private], private),
                ("no connection at both", self.HOST, (255, timed_out), (255, no_route), ["host", private], None),
                ("no address kept for the host", "198.51.100.7", (255, timed_out), (0, ""), ["host"], None)):
            lines = []

            def run(line, stdin=None, capture_output=False, text=False, timeout=None, env=None, at_host=at_host,
                    at_private=at_private, lines=lines):
                lines.append(" ".join(line))
                status, error = at_private if f"HostName={private}" in line else at_host
                return subprocess.CompletedProcess(line, status, "root\n0\n" if status == 0 else "", error + "\n")

            played = types.SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
            with patch.object(owner_mcp, "subprocess", played):
                got = owner_mcp.first_read(host, "root", "id -un; id -u", "late")
            where = [private if f"HostName={private}" in line else "host" for line in lines]
            if (where, got[0]) != (went, via):
                issues.append(f"{why}: the read went to {where}, and the tool goes on at {got[0]}")
            if why == "no connection at both" and (got[1]["error"] != timed_out or no_route not in got[2]):
                issues.append(f"{why}: the tool gets {got[1]['error']!r} and {got[2]!r}")
            for line, place in zip(lines, where):
                wrong = [option for option in pinned if (option in line) != (place == private)]
                wrong += [] if "-o UpdateHostKeys=no" in line else ["no -o UpdateHostKeys=no"]
                if wrong or not line.endswith(f"root@{host} id -un; id -u"):
                    issues.append(f"{why}: the command to {place} is {line!r}: {wrong}")
        self.assertNoIssues(issues)

    def test_the_first_ssh_keeps_the_key_of_a_new_server_and_a_changed_key_stops_with_the_owners_step(self):
        """**The first read of install_hub, install_log and add_machine works for a new server whose key the owner's
        SSH has never seen, and a key that changed still stops it, with words that say what the owner does.** SSH in
        BatchMode refuses a server whose key it does not know: "Host key verification failed.", with status 255. Until
        12 November 2026 `ssh` gave SSH no value of StrictHostKeyChecking at the address that the owner gave. So
        install_hub and add_machine stopped at their first read on each new server, and the agent could give the
        owner only SSH's error. Now SSH keeps the key that the server gives at the first connection (accept-new), in
        the owner tools' own file (`tools_hosts`, the first file of UserKnownHostsFile), and never in the owner's own
        known_hosts, which it still reads (the coordinator's validator, BT16-M1 of bind-tools round 16). `run` plays
        SSH's check as OpenSSH does it with the first value of StrictHostKeyChecking that it gets: against each file
        that UserKnownHostsFile names (each one possibly quoted, "~" as the owner's home), under the name of
        HostKeyAlias. A key that one of them keeps goes on, another key stops it, and an unknown key goes on only with
        accept-new, which keeps it in the first file alone. A command to the private address with the keys that the
        network step kept still checks them strictly; one at a private address whose keys it did not read reads the
        owner's files strictly and keeps no key (the Vault area's NIT 4 of bind-tools round 17): with accept-new in his
        own configuration, his known_hosts kept that address's first key."""
        owner_mcp.KNOWN_HOSTS.unlink()                  # a new server, which this Mac did not make (setUp)
        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-owner-known-hosts-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        (folder / ".ssh").mkdir()
        owner, key, sent, lines = folder / ".ssh" / "known_hosts", " ".join(self.HOST_KEY.split()[:2]), [], []
        tools = owner_mcp.tools_hosts()
        owner.write_text("")                                        # the owner's SSH has never seen a server
        earlier = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEFuRWFybGllck1hY2hpbmVBdFRoaXNBZGRyZXNzMDE"
        changed = ("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                   "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                   "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                   "Host key verification failed.\n")

        def run(line, stdin=None, capture_output=False, text=False, timeout=None, env=None):
            options, at = {}, 1
            while line[at].startswith("-"):
                if line[at] == "-o":
                    name, _, value = line[at + 1].partition("=")
                    options.setdefault(name.lower(), value)         # as in ssh, the first value of an option counts
                at += 2
            files = [pathlib.Path(one).expanduser()
                     for one in shlex.split(options.get("userknownhostsfile", str(owner)))]
            name = options.get("hostkeyalias", options.get("hostname", line[at].partition("@")[2]))
            sent.append((name, options.get("stricthostkeychecking", "ask")))
            lines.append(line)
            keys = [" ".join(entry.split()[1:3]) for known in files if known.exists()
                    for entry in known.read_text().splitlines() if entry.split()[:1] == [name]]
            if keys and key not in keys:
                return subprocess.CompletedProcess(line, 255, "", changed)
            if not keys and sent[-1][1] != "accept-new":
                return subprocess.CompletedProcess(line, 255, "", "Host key verification failed.\n")
            if not keys:
                with open(files[0], "a") as kept:
                    kept.write(f"{name} {key}\n")
            return subprocess.CompletedProcess(line, 0, "root\n0\nLinux\n", "" if keys else (
                f"Warning: Permanently added '{name}' (ED25519) to the list of known hosts.\n"))

        played = types.SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
        issues, private = [], "100.101.102.103"
        with patch.object(owner_mcp, "subprocess", played), patch.dict(os.environ, {"HOME": str(folder)}):
            for read in ("the first read of a new server", "the read after it"):
                _via, said, _tried = owner_mcp.first_read(self.HOST, "root", "id -un; id -u", "late")
                held = (tools.read_text().splitlines() if tools.exists() else [], owner.read_text().splitlines())
                if (said["exit"], sent[-1], held) != (0, (self.HOST, "accept-new"), ([f"{self.HOST} {key}"], [])):
                    issues.append(f"{read} ended with {said['exit']} ({said['error']!r}), SSH got {sent[-1]}, and the "
                                  f"tools' file and the owner's known_hosts hold {held}")
            tools.unlink(missing_ok=True)                   # no key met by the tools; an earlier one of his
            owner.write_text(f"{self.HOST} {earlier}\n")
            _via, said, tried = owner_mcp.first_read(self.HOST, "root", "id -un; id -u", "late")
            words = str(owner_mcp.ssh_failed(self.HOST, "root", said, tried))
            try:
                owner_mcp.add_machine({"kind": "linux", "host": self.HOST, "ssh_user": "root"})
                joined = "no refusal"
            except owner_mcp.Refused as refused:
                joined = str(refused)
            for tool, said_words in (("install_hub", words), ("add_machine", joined)):
                if (f"`ssh-keygen -R {self.HOST}`" not in said_words or "Do not remove it yourself" not in said_words
                        or "REMOTE HOST IDENTIFICATION HAS CHANGED" not in said_words):
                    issues.append(f"{tool}, where the owner's known_hosts keeps the key of an earlier machine for the "
                                  f"address, said: {said_words}")
            if said["exit"] != 255 or owner.read_text() != f"{self.HOST} {earlier}\n" or tools.exists():
                issues.append(f"the read where the owner's known_hosts keeps the key of an earlier machine ended with "
                              f"{said['exit']}, and the owner's known_hosts holds {owner.read_text().splitlines()}")
            owner_mcp.pin(self.HOST, private, f"{self.HOST_KEY}\n{private}\n")
            pinned = owner_mcp.KNOWN_HOSTS.read_text()
            said = owner_mcp.ssh(self.HOST, "root", "id -u", via=private)
            if (said["exit"], sent[-1], owner_mcp.KNOWN_HOSTS.read_text()) != (
                    0, (f"{self.HOST}@{private}", "yes"), pinned):
                issues.append(f"the command to the private address ended with {said['exit']} ({said['error']!r}), "
                              f"and SSH got {sent[-1]}")
            said = owner_mcp.ssh(self.HOST, "root", "id -u", via="100.101.102.104")
            if (said["exit"], sent[-1], "UpdateHostKeys=no" in lines[-1], owner.read_text(), tools.exists()) != (
                    255, ("100.101.102.104", "yes"), True, f"{self.HOST} {earlier}\n", False):
                issues.append(f"the command to a private address whose keys no step read ended with {said['exit']}, "
                              f"SSH got {sent[-1]}, and the owner's known_hosts holds {owner.read_text().splitlines()}")
        self.assertNoIssues(issues)

    def test_the_keys_that_a_server_gives_count_for_its_own_host_and_change_no_other(self):
        """**`pin` keeps only lines of keys, under "<host>@<address>", and it changes no line of another host.** A
        server that a hostile owner of it controls can say that it has the hub's address, and print lines of
        known_hosts of its own: a marker, the name of another host. None of that reaches the file, and the hub's lines
        stay as they were. But the keys for the hub's address count for a command whose host is that address itself
        no more, because the two hosts that found it do not agree. The keys of the hub at a new address replace its
        old lines. A file that this Mac cannot read as text gets no write, so no line of it is lost, and no temporary
        file stays."""
        owner_mcp.KNOWN_HOSTS.unlink()                  # the keys of the network step alone (setUp)
        other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE90aGVyU2VydmVyS2V5T2ZUaGlzVGVzdA root@vps-2"
        hub, other_key = " ".join(self.HOST_KEY.split()[:2]), " ".join(other.split()[:2])
        self.assertTrue(owner_mcp.pin(self.HOST, "100.101.102.103", f"port 22\n{self.HOST_KEY}\n100.101.102.103\n"))
        self.assertEqual(owner_mcp.kept(address="100.101.102.103"), (f"{self.HOST}@100.101.102.103", "22"))
        self.assertTrue(owner_mcp.pin("hub.example.com", "100.101.102.103", f"port 22\n{self.HOST_KEY}\n"))
        self.assertEqual(owner_mcp.kept(address="100.101.102.103"), ("hub.example.com@100.101.102.103", "22"))
        self.assertTrue(owner_mcp.pin("hub.example.com", "100.101.102.150", f"{self.HOST_KEY}\n"))
        said = (f"{other}\n@cert-authority * {other_key}\n{self.HOST} {other_key}\n100.101.102.103 {other_key}\n"
                f"@revoked {self.HOST}@100.101.102.103 {hub}\n100.101.102.103\n")
        self.assertTrue(owner_mcp.pin("198.51.100.7", "100.101.102.103", said))
        self.assertEqual(owner_mcp.KNOWN_HOSTS.read_text().splitlines(),
                         [f"{self.HOST}@100.101.102.103 {hub} port=22", f"hub.example.com@100.101.102.150 {hub}",
                          f"198.51.100.7@100.101.102.103 {other_key}"])
        self.assertEqual(owner_mcp.kept(name=f"{self.HOST}@100.101.102.103"), (f"{self.HOST}@100.101.102.103", "22"))
        self.assertIsNone(owner_mcp.kept(address="100.101.102.103"))
        self.assertTrue(owner_mcp.pin(self.HOST, "100.101.102.200", f"{self.HOST_KEY}\n100.101.102.200\n"))
        self.assertEqual(owner_mcp.KNOWN_HOSTS.read_text().splitlines(),
                         [f"hub.example.com@100.101.102.150 {hub}", f"198.51.100.7@100.101.102.103 {other_key}",
                          f"{self.HOST}@100.101.102.200 {hub}"])
        self.assertEqual((owner_mcp.kept_address(self.HOST), owner_mcp.kept_address("198.51.100")),
                         ("100.101.102.200", None))
        self.assertFalse(owner_mcp.pin(self.HOST, "100.101.102.103", "no key here\n100.101.102.103\n"))
        owner_mcp.KNOWN_HOSTS.write_bytes(b"\xff\xfe not text\n")
        self.assertFalse(owner_mcp.pin(self.HOST, "100.101.102.103", f"{self.HOST_KEY}\n"))
        self.assertEqual(owner_mcp.KNOWN_HOSTS.read_bytes(), b"\xff\xfe not text\n")
        self.assertEqual(sorted(path.name for path in owner_mcp.KNOWN_HOSTS.parent.iterdir()),
                         ["known_hosts", "known_hosts.lock"])

    # hub.sh, as far as the owner's choice of servers reaches it: what it reads in FLEET_MANAGER_SERVER and its
    # arguments, for the plan and for the install (STATE/hub-sh).
    WORD_HUB = r'''#!/bin/sh
echo "${FLEET_MANAGER_SERVER:-no word} [$*]" >> "$STATE/hub-sh"
case " $* " in *" --check "*) echo "Founderizer: check only: nothing on this machine changes"; exit 0 ;; esac
exec /bin/cat "$FILES/install.log"
'''

    def test_the_word_of_the_owners_choice_reaches_hub_sh_as_root_and_through_sudo(self):
        """**FLEET_MANAGER_SERVER=later stands in front of `sh <kit>/hub.sh` inside the one `/bin/sh -c` of a root
        step, so hub.sh reads it in its own environment**, for root and for a user who becomes root through `sudo -n
        -i`, with each shell that root can have. With servers 1 it reads no word, and it gets the manager's provider
        as an argument."""
        issues = []
        for user, sh in [("root", "/bin/sh")] + [("deploy", sh) for sh in SHELLS]:
            for more, want in (({"servers": 2}, ["later [--check]", "later []"]),
                               ({"servers": 1, "runtime": "codex"},
                                ["no word [--runtime codex --check]", "no word [--runtime codex]"])):
                who, server = f"{user}, with {sh}, {more}", self.server()
                (server.files / "hub.sh").write_text(self.WORD_HUB)
                run = (lambda remote, stdin: self.as_root(server, remote, stdin)) if user == "root" else (
                    lambda remote, stdin: self.through_sudo(server, remote, sh, stdin))
                _sent, _made, answer = self.one(server, user, run, "install_hub", dict(self.install(server), **more))
                read, tries = [], 0
                while len(read) < 2 and tries < 1200:       # the start step runs the install in the background
                    read = (server.state / "hub-sh").read_text().splitlines() \
                        if (server.state / "hub-sh").exists() else []
                    tries += 1
                    time.sleep(0.05)
                if isinstance(answer, owner_mcp.Refused) or read != want:
                    issues.append(f"{who}: install_hub said {answer if isinstance(answer, owner_mcp.Refused) else 'yes'}"
                                  f", and hub.sh read {read}, not {want}")
        self.assertNoIssues(issues)

    def test_install_hub_changes_nothing_on_a_server_where_an_install_runs(self):
        """**install_hub stops before it changes anything when an install runs on the server already** (`sh
        <kit>/hub.sh`, which PS plays). A second install would empty the log of the first one, with its claim code, and
        the first one would then wait for a claim that nobody can make. Before 11 November 2026 the install's firewall
        refused such a call at its first read, but the private address does not. A plan that still runs (`--check`,
        after a plan step that did not finish) is not an install, and it does not stop install_hub."""
        issues = []
        for user in ("root", "deploy"):
            server = self.server()
            (server.state / "installing").write_text(f"sh {server.root}/fleet-kit/hub.sh --check\n")
            run = (lambda remote, stdin: self.as_root(server, remote, stdin)) if user == "root" else (
                lambda remote, stdin: self.through_sudo(server, remote, "/bin/sh", stdin))
            _sent, _made, answer = self.one(server, user, run, "install_hub", self.install(server))
            if isinstance(answer, owner_mcp.Refused):
                issues.append(f"{user}: a plan that still runs stopped install_hub: {answer}")
            server = self.server()
            server.write_install_log()
            (server.state / "installing").write_text(f"sh {server.root}/fleet-kit/hub.sh --port 8765\n")
            run = (lambda remote, stdin: self.as_root(server, remote, stdin)) if user == "root" else (
                lambda remote, stdin: self.through_sudo(server, remote, "/bin/sh", stdin))
            sent, _made, answer = self.one(server, user, run, "install_hub", self.install(server))
            words = str(answer) if isinstance(answer, owner_mcp.Refused) else None
            if not words or "an install runs on" not in words or "install_log" not in words:
                issues.append(f"{user}: install_hub said {words or answer['next']}")
            if (server.git_calls() or server.given_key() is not None or server.key_file() is not None
                    or server.read("fleet-install.log") != server.INSTALL_LOG):
                issues.append(f"{user}: install_hub changed the server: {[remote[-40:] for remote, _ran in sent]}")
        self.assertNoIssues(issues)

    # `sshd -T`, as far as the network step reads it: its port, and a host key in a folder of its own.
    SSHD = '#!/bin/sh\n[ "$1" = -T ] || exit 2\necho "port 2222"\necho "hostkey $ROOTHOME/ssh/own/host_key"\n'

    def test_the_network_step_keeps_the_keys_and_the_port_that_the_servers_ssh_names(self):
        """**The network step keeps the keys of the files that `sshd -T` names, and the port of the server's SSH**, as
        root and through sudo: the keys of a server whose SSH does not use the files of Debian and Ubuntu, and a port
        that is not the one of the owner's SSH configuration. Its answer has the address, and no key and no port."""
        own = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE93bktleU9mVGhlU3NoZE9mVGhpc1Rlc3Q root@vps-1"
        issues = []
        for user, sh in [("root", "/bin/sh")] + [("deploy", sh) for sh in SHELLS]:
            who, server = f"{user}, with {sh}", self.server()
            server.give("tailscale")
            server.come_up()
            with server.opened():
                (server.root / "ssh" / "own").mkdir()
                (server.root / "ssh" / "own" / "host_key.pub").write_text(own + "\n")
            (server.tools / "sshd").write_text(self.SSHD)
            (server.tools / "sshd").chmod(0o755)
            owner_mcp.KNOWN_HOSTS.unlink(missing_ok=True)
            run = (lambda remote, stdin: self.as_root(server, remote, stdin)) if user == "root" else (
                lambda remote, stdin: self.through_sudo(server, remote, sh, stdin))
            with self.reached(server, user, run):
                network = owner_mcp.join_network(self.HOST, user, "" if user == "root" else "sudo -n -i -- ", None)
            lines = owner_mcp.KNOWN_HOSTS.read_text().splitlines() if owner_mcp.KNOWN_HOSTS.exists() else []
            if lines != [f"{self.HOST}@{server.ADDRESS} {' '.join(own.split()[:2])} port=2222"]:
                issues.append(f"{who}: the network step kept {lines}")
            if (network["address"], network["with_key"], network["keys_kept"], network["out"]) != (
                    server.ADDRESS, False, True, server.ADDRESS):
                issues.append(f"{who}: the network step gave {network}")
        self.assertNoIssues(issues)
        # A host named "made" (an alias of ~/.ssh/config) keeps no key and drops no line of the servers that this Mac
        # made: its lines would start with "made@" too (the Door area's read of 28 November 2026). A bug here takes
        # each made@ key away, or writes a made@ line for a server that cloud_check never reached.
        made = f"made@203.0.113.9 {' '.join(own.split()[:2])}\n"
        owner_mcp.KNOWN_HOSTS.write_text(made)
        self.assertFalse(owner_mcp.pin(owner_mcp.MADE, "100.64.0.9", own))
        self.assertEqual(owner_mcp.KNOWN_HOSTS.read_text(), made)

    def test_the_network_step_sends_the_key_to_no_host_that_this_mac_did_not_make(self):
        """join_network checks made_here itself before the key goes, whoever calls it: the tools check before any SSH,
        but the kept keys can change between that check and the step (a cloud_remove of a second owner MCP server
        while an install runs), and a later caller can lack its own check (the Door area's read of 28 November 2026).
        A bug here sends the fleet's Tailscale auth key to a stranger's server."""
        server = self.server()
        server.give("tailscale")                    # there, but not up: the step would need the key
        owner_mcp.KNOWN_HOSTS.unlink(missing_ok=True)
        with self.reached(server, "root", lambda remote, stdin: self.as_root(server, remote, stdin)), \
                self.assertRaises(owner_mcp.Refused) as refused:
            owner_mcp.join_network(self.HOST, "root", "", str(server.keyfile))
        self.assertIn(f"{self.HOST} is not a server that this Mac made with cloud_step", str(refused.exception))
        self.assertEqual((server.given_key(), server.key_file()), (None, None))

    def test_a_mac_joins_as_the_user_that_ssh_reaches_and_never_as_root(self):
        """**add_machine runs a Mac's join line as the Mac user that will run its agents**, as a line in Terminal runs
        (UI-API.md, "Add server: the join line"). join.sh stops a Mac's line that runs as root, except the line of the
        Founderizer installer, which names that user in FLEET_MAC_USER, and MAC_JOIN plays that rule. Until 11 November
        2026 add_machine ran a Mac's line as root through sudo, as a Linux server's, so it joined no Mac. Now the user's
        login shell gets the hub's line whole in one `/bin/sh -c`; a user who is root, and a kind that is not the
        machine's, are refused before the hub makes a code; and `next` follows what the join did: a line that printed
        nothing did not join, and the vault that sudo could not install goes to Terminal on that Mac."""
        self.assertIn('stop "Run the line in Terminal as the Mac user that will run the agents, not as root."',
                      (HERE / "join.sh").read_text(), "MAC_JOIN plays the rule of join.sh")
        line, issues = self.join_lines()["mac"], []

        def mac_user(server, login):
            return lambda remote, stdin: self.as_mac_user(server, remote, login, stdin)

        for login in [shell for shell in ("/bin/zsh", "/bin/bash") if os.access(shell, os.X_OK)]:
            who, server = f"a Mac user whose login shell is {login}", self.server(mac=True)
            sent, made, answer = self.one(server, "dana", mac_user(server, login), "add_machine", {"kind": "mac"},
                                          "Darwin")
            if made != [{"kind": "mac"}] or [remote for remote, _ran in sent] != ["/bin/sh -c " + shlex.quote(line)]:
                issues.append(f"{who}: the join route got {made}, and add_machine sent "
                              f"{[remote for remote, _ran in sent]}, not the hub's line whole in one /bin/sh -c")
            if any(ran.logged("sudo gets") for _remote, ran in sent):
                issues.append(f"{who}: the line went through sudo")
            if (isinstance(answer, owner_mcp.Refused) or answer["join"]["exit"]
                    or "this machine is the server" not in answer["join"]["out"]
                    or not answer["next"].startswith("Read servers")):
                issues.append(f"{who}: add_machine did not join the Mac, or did not say so: "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer}")
            joined = server.folder / "home" / ".fleet" / "joined"
            if (joined.read_text() if joined.exists() else None) != f"dana {StandInServer.CODE}\n" or server.read(
                    "fleet-joined") is not None:
                issues.append(f"{who}: the join did not keep its code in the home of the Mac user, and only there")
        no_script = "curl: (7) Failed to connect to 100.80.1.2 port 8765 after 3 ms: Could not connect to server"
        for why, then in (("curl brings no script", "The join did not run"),
                          ("the vault is not installed", "Terminal")):
            server = self.server(mac=True)
            if why.startswith("curl"):
                (server.folder / "mac-user" / "curl").unlink()
                (server.folder / "mac-user" / "curl").write_text(f"#!/bin/sh\necho {shlex.quote(no_script)} >&2\n"
                                                                 "exit 7\n")
                (server.folder / "mac-user" / "curl").chmod(0o755)
            else:
                (server.files / "join.sh").write_text(self.MAC_JOIN.replace("echo READY\n", "echo \"Founderizer: this "
                                                      "Mac's vault was not installed: the lines above say why.\"\n"
                                                      "exit 1\n"))
            _sent, _made, answer = self.one(server, "dana", mac_user(server, "/bin/bash"), "add_machine",
                                            {"kind": "mac"}, "Darwin")
            if (isinstance(answer, owner_mcp.Refused) or then not in answer["next"]
                    or "add_agent on it" in answer["next"]):
                issues.append(f"when {why}: add_machine says "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer['next']!r}")
        for user, kind, system, said in (("root", "mac", "Darwin", "the Mac user that will run its agents"),
                                         ("dana", "linux", "Darwin", "kind mac"),
                                         ("deploy", "mac", "Linux", "kind linux")):
            server = self.server(mac=True)
            sent, made, answer = self.one(server, user, lambda remote, stdin: self.as_root(server, remote, stdin),
                                          "add_machine", {"kind": kind}, system)
            if not isinstance(answer, owner_mcp.Refused) or said not in str(answer) or made or sent:
                issues.append(f"{user}, with kind {kind} on {system}: add_machine made {made} and sent "
                              f"{[remote for remote, _ran in sent]}: "
                              f"{answer if isinstance(answer, owner_mcp.Refused) else answer['join']}")
        self.assertNoIssues(issues)

    def test_a_program_of_any_character_runs_through_sudo_as_it_runs_itself(self):
        """`through_sudo` keeps each character that root's login shell would change, and a "-" first, so that `/bin/sh`
        runs the program through `sudo -n -i` as it runs it itself: the same output, exit status and standard input."""
        programs = ['said=kept; printf "[%s]" "$said"', 'set -- one two; printf "%s|" "$1" "$2" "$#"',
                    'case $- in *c*) echo c ;; *) echo other ;; esac', 'x=1; echo one\necho "two $x"',
                    """x='a\\b'; printf '%s %s %s\\n' "$x" "c\\"d" 'e'"'"'f'""", 'x=100; printf "%s%%\\n" "$x"',
                    "x=in; echo `echo $x` $(echo out)", "x=ü; printf '%s\\n' \"naïve – $x\"",
                    '-v 2>/dev/null; x=1; echo "$x"', 'read line; echo "got $line"', 'x=3; exit "$x"',
                    'x=end; echo "$x"\n', 'x=whole; echo "${x} $(echo sub) $?"']
        server = self.server()
        given = server.folder / "given"
        given.write_text("hello\n")
        issues = []
        for sh in SHELLS:
            for program in programs:
                with open(given) as stdin:
                    itself = subprocess.run([sh, "-c", "--", program], capture_output=True, text=True, timeout=30,
                                            stdin=stdin, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
                ran = self.through_sudo(server, owner_mcp.as_root("sudo -n -i -- ", program), sh, given)
                if (ran.status, ran.out, ran.err) != (itself.returncode, itself.stdout, itself.stderr):
                    issues.append(f"{sh}: {program!r} gave {(ran.status, ran.out, ran.err)} through sudo, and "
                                  f"{(itself.returncode, itself.stdout, itself.stderr)} itself")
                if len(ran.logged("sudo gets")) != 1 or ran.logged("root runs") != ran.logged("sudo gets"):
                    issues.append(f"{sh}: {program!r}: sudo got {ran.logged('sudo gets')}, and root's login shell "
                                  f"ran {ran.logged('root runs')}")
        self.assertNoIssues(issues)
        self.assertEqual(owner_mcp.through_sudo("tail -n 40 /root/fleet-install.log"),
                         "tail -n 40 /root/fleet-install.log", "a program that arrives whole goes as it is")


class McpServers(WithServer):
    """The owner's own MCP servers through this server: ask whether one answers, save it, change it, remove it."""

    URL = {"title": "The CRM", "url": "https://admin.example.com/mcp", "auth": "oauth"}

    def setUp(self):
        super().setUp()
        # These tests read the tool's own flow. The hub's rule of a host or a program that the fleet does not know
        # (Door's rows A7 and A8) is test_mcp's: here a tool's hand counts as the owner's app.
        trusted = patch.object(hub, "BINDING_OWNER_HANDS", hub.BINDING_OWNER_HANDS + ("tool",))
        trusted.start()
        self.addCleanup(trusted.stop)

    def saved(self):
        return json.loads((self.kit / "team.json").read_text()).get("mcp") or {}

    def test_it_checks_a_command_server_against_a_machine_before_anything_is_saved(self):
        """The check writes nothing, and a machine that cannot answer is said to be unasked instead of green."""
        client = self.started()
        answer = client.call("check_mcp_server", name="notes", agent="studio",
                             server={"title": "Notes", "command": "notes-mcp"})
        self.assertEqual((answer["name"], answer["kind"], answer["checked"]), ("notes", "command", False))
        self.assertEqual([row["state"] for row in answer["machines"]], ["not_asked"])
        self.assertIn("has not checked in", answer["machines"][0]["says"])
        self.assertEqual(self.saved(), {})

    @staticmethod
    def team_base(client):
        """The SHA-256 of team.json in the client's own read, which a change of a record that is there goes with."""
        return client.call("fleet_read", page="team")["sha256"]

    def test_it_saves_a_server_changes_it_and_removes_it_from_the_fleet(self):
        client = self.started()
        with patch.object(hub, "BINDING_OWNER_HANDS", ("app", "device")), self.assertRaises(Refused) as refused:
            client.call("save_mcp_server", name="crm", server=self.URL)         # the hub's rule, in its own words
        self.assertIn("An MCP server at admin.example.com is new to this fleet", str(refused.exception))
        self.assertEqual(self.saved(), {})
        receipt = client.call("save_mcp_server", name="crm", server=self.URL)     # a new one: no base is needed
        self.assertEqual(receipt["name"], "crm")
        self.assertEqual(self.saved()["crm"]["url"], self.URL["url"])
        self.assertEqual(self.saved()["crm"]["title"], "The CRM")

        client.call("save_mcp_server", name="crm", server=dict(self.URL, title="The CRM, renamed"),
                    base_sha256=self.team_base(client))
        self.assertEqual(self.saved()["crm"]["title"], "The CRM, renamed")

        gone = client.call("save_mcp_server", name="crm", delete=True)
        self.assertTrue(gone["deleted"])
        self.assertEqual(self.saved(), {})

    def test_an_entry_the_hub_refuses_comes_back_in_the_hubs_own_words_and_saves_nothing(self):
        client = self.started()
        for server, says in (({"title": "Both", "url": "https://a.example.com/mcp", "command": "x"}, "not both"),
                             ({"title": "No place"}, "needs a url"),
                             ({"title": "Bad address", "url": "ftp://a.example.com"}, "must be an https address"),
                             # Python's url reader puts a backslash in the host, a runtime's reads it as a slash
                             ({"title": "Two hosts", "url": "https://mcp.stripe.com\\shop.example.com/mcp"},
                              "must be an https address"),
                             # a host in fullwidth letters, which IDNA reads as mcp.stripe.com
                             ({"title": "Wide", "url": "https://mcp.\uff53tripe.com/mcp"},
                              "must be an https address"),
                             ({"url": "https://a.example.com/mcp"}, "needs a title")):
            with self.assertRaises(Refused) as caught:
                client.call("save_mcp_server", name="crm", server=server)
            self.assertIn(says, str(caught.exception), server)
        with self.assertRaises(Refused) as caught:
            client.call("save_mcp_server", name="fleet", server=self.URL)
        self.assertIn("Fleet's own", str(caught.exception))
        self.assertEqual(self.saved(), {})

    def test_a_server_made_from_an_older_read_of_the_team_is_the_hubs_own_conflict(self):
        """It carries the SHA-256 of the team.json that the client read before it made the entry, so a change that
        arrived after that read is a 409 and never a silent overwrite of somebody else's entry. A base that the tool
        read itself at the time of the write held that change already (the review of 20 November 2026)."""
        client = self.started()
        client.call("save_mcp_server", name="crm", server=self.URL)
        read = self.team_base(client)
        client.call("save_mcp_server", name="crm", server=dict(self.URL, title="The CRM, renamed"), base_sha256=read)
        with self.assertRaises(Refused) as caught:
            client.call("save_mcp_server", name="crm", server=dict(self.URL, title="Made from the older read"),
                        base_sha256=read)
        self.assertIn("Your team settings have changed", str(caught.exception))
        self.assertEqual(self.saved()["crm"]["title"], "The CRM, renamed")


class Admin(WithServer):
    """The admin actions beside the ones FromNothing already walks: the shape of the team, the owner's words about an
    agent, the entries of team.json, his own knowledge, the people who may write to an agent, and a file."""

    def team_file(self):
        return json.loads((self.kit / "team.json").read_text())

    def test_it_writes_a_profile_as_the_owner_and_reads_the_agents_own_notes_without_writing_them(self):
        client = self.started()
        page = client.call("fleet_read", page="profiles")
        before = next(p for p in page["profiles"] if p["agent"] == "studio")
        sections = [dict(s, text="Careful, and quick.") if s["key"] == "character" else s
                    for s in before["sections"]]
        receipt = client.call("save_profile", agent="studio", sections=sections, base_sha256=before["sha256"])
        self.assertNotEqual(receipt.get("sha256"), before["sha256"])
        after = next(p for p in client.call("fleet_read", page="profiles")["profiles"] if p["agent"] == "studio")
        self.assertIn("Careful, and quick.", after["text"])

        notes = client.call("fleet_read", page="notes", agent="studio")
        self.assertEqual(notes["agent"], "studio")
        self.assertNotIn("save_notes", {t["name"] for t in owner_mcp.tools()})      # the agent's own, never written
        with self.assertRaises(Refused) as caught:
            client.call("fleet_read", page="notes", agent="nobody")
        self.assertIn("(404)", str(caught.exception))

    def test_a_profile_made_from_an_older_read_is_the_hubs_refusal_and_the_newer_words_stay(self):
        """The review of 20 November 2026: the tool read the base itself at the time of the write, so sections made
        from a read before the owner changed the profile in the app went over that change with no refusal. The base
        is the client's own read now, and the hub refuses sections made from an older one."""
        client = self.started()
        before = next(p for p in client.call("fleet_read", page="profiles")["profiles"] if p["agent"] == "studio")

        def edited(words):
            return [dict(s, text=words) if s["key"] == "character" else s for s in before["sections"]]
        client.call("save_profile", agent="studio", sections=edited("The newer words, from the app."),
                    base_sha256=before["sha256"])
        with self.assertRaises(Refused) as caught:
            client.call("save_profile", agent="studio", sections=edited("Made from the older read."),
                        base_sha256=before["sha256"])
        self.assertIn("the profile changed meanwhile; reload it", str(caught.exception))
        self.assertIn(owner_mcp.MOVED, str(caught.exception))
        after = next(p for p in client.call("fleet_read", page="profiles")["profiles"] if p["agent"] == "studio")
        self.assertIn("The newer words, from the app.", after["text"])
        self.assertNotIn("Made from the older read.", after["text"])

    def test_it_sets_the_reporting_lines_so_a_worker_reports_to_a_lead(self):
        client = self.started()
        team = client.call("fleet_read", page="team")
        lines = [{"agent": l["agent"], "role": l["agent"] == "lead" and "lead" or l["role"],
                  "reports_to": "lead" if l["agent"] == "vps" else l.get("reports_to")}
                 for l in team["lines"]]
        client.call("set_reporting_lines", lines=lines, base_sha256=team["sha256"])
        self.assertEqual(self.team_file()["agents"]["vps"]["reports_to"], "lead")
        self.assertEqual(self.team_file()["agents"]["lead"]["role"], "lead")

    def test_a_null_that_the_hub_takes_reaches_it(self):
        """A field whose schema takes null sends its null (the tool's `nulls`): a chat app account is removed with
        account null, and an agent's title is taken away with title null. Until 20 November 2026 the tools left every
        null out, so the hub refused the removal (account absent) and kept the title."""
        client = self.started()
        account = {"app": "discord", "label": "The bot", "agents": ["vps"], "unknown": "ignore", "enabled": True}
        client.call("save_chat_account", id="discord-vps", account=account)
        self.assertIn("discord-vps", self.team_file().get("chat_apps") or {})
        # the null reaches the hub: a removal of a chat account is the owner's own hand's (UI-API.md 1.395), and the
        # hub's own 409 says so; a null left out would be its 400 for an account that is no object
        with self.assertRaises(Refused) as caught:
            client.call("save_chat_account", id="discord-vps", account=None)
        self.assertIn("(409): Only the owner can remove a chat account or move it to another chat app.",
                      str(caught.exception))
        self.assertIn("discord-vps", self.team_file().get("chat_apps") or {})
        client.call("agent_settings", agent="vps", title="Night shift")
        self.assertEqual(self.team_file()["agents"]["vps"].get("title"), "Night shift")
        client.call("agent_settings", agent="vps", title=None)
        self.assertIsNone(self.team_file()["agents"]["vps"].get("title"))
        # a role's set taken away (Founderizer for Teams, design 3): the null reaches the hub, which has no Teams here
        # and so refuses it with teams_off; a null left out would be a write of nothing, refused with other words
        with self.assertRaises(Refused) as caught:
            client.call("save_role", name="peer", access=None)
        self.assertIn("Your team needs Founderizer Business to use this feature.", str(caught.exception))

    def test_a_whole_value_made_from_an_older_read_of_the_team_is_the_hubs_refusal_and_the_change_stays(self):
        """with_base's `whole` (the review of 20 November 2026): the reporting lines and an agent's lists go with the
        base of the client's own read, so lines or boxes made from a read before somebody else's change are the hub's
        409, and that change stays. A base that the tool read at the time of the write held that change already."""
        client = self.started()
        team = client.call("fleet_read", page="team")
        older = [{"agent": l["agent"], "role": l["role"], "reports_to": l.get("reports_to")} for l in team["lines"]]
        client.call("agent_settings", agent="vps", expertise=["sales"], base_sha256=team["sha256"])
        with self.assertRaises(Refused) as caught:
            client.call("agent_settings", agent="vps", expertise=["support"], base_sha256=team["sha256"])
        self.assertIn("Your team settings have changed. Refresh to see the latest settings.", str(caught.exception))
        self.assertEqual(self.team_file()["agents"]["vps"]["expertise"], ["sales"])

        newer = client.call("fleet_read", page="team")
        lines = [dict(l, reports_to="lead") if l["agent"] == "vps" else dict(l, role="lead") if l["agent"] == "lead"
                 else l for l in older]
        client.call("set_reporting_lines", lines=lines, base_sha256=newer["sha256"])
        with self.assertRaises(Refused) as caught:
            client.call("set_reporting_lines", lines=older, base_sha256=newer["sha256"])
        self.assertIn("Your team settings have changed. Refresh to see who reports to whom.", str(caught.exception))
        self.assertEqual(self.team_file()["agents"]["vps"]["reports_to"], "lead")

    def test_an_account_with_a_kind_and_an_agent_on_it_go_through_the_two_tools(self):
        """Lane 5H (owner API 1.186): save_account gives the hub kind, address and model, and add_agent gives it
        account with no runtime, so the hub's own rules and words decide (here a Mac, sentence 7 of round 2)."""
        client = self.started()
        client.call("save_account", account="spark", provider="own", title="Spark", kind="server",
                    address="http://127.0.0.1:11434", model="own/qwen3.8-max")
        self.assertEqual(self.team_file()["accounts"]["spark"],
                         {"provider": "own", "title": "Spark", "kind": "server", "address": "http://127.0.0.1:11434/v1",
                          "model": "own/qwen3.8-max"})
        self.joined("mini", kind="mac", source=NEW)
        with self.assertRaises(Refused) as caught:
            client.call("add_agent", server="mini", agent="scout", account="spark", role="worker")
        self.assertIn("mini is a Mac. An agent on Model server needs a Linux server: choose another one.",
                      str(caught.exception))
        self.assertNotIn("scout", self.team_file()["agents"])
        # A key's reference goes as `login` (no tool field is named like a value): the hub's own rule refuses one
        # that logins does not have, in its own words.
        with self.assertRaises(Refused) as caught:
            client.call("save_account", account="gemini", provider="google", title="Gemini", kind="key",
                        login="bws://5b0c1d2e-0000-4000-8000-000000000001")
        self.assertIn("account gemini: secret is the reference of an API key in logins", str(caught.exception))

    def test_it_writes_the_entries_of_team_json_and_the_owners_own_knowledge(self):
        client = self.started()
        client.call("save_account", account="openai-main", provider="openai", title="The main account")
        self.assertEqual(self.team_file()["accounts"]["openai-main"],
                         {"provider": "openai", "title": "The main account"})
        client.call("save_login", login="bws://" + ("a" * 8 + "-" + "b" * 4 + "-" + "4" + "c" * 3 + "-" +
                                                    "8" + "d" * 3 + "-" + "e" * 12), title="The CRM login")
        self.assertEqual(len(self.team_file()["logins"]), 1)
        client.call("machine_access", machine="mac-studio", ssh_user="alex", screen_sharing=True)
        self.assertEqual(self.team_file()["access"]["mac-studio"],
                         {"ssh_user": "alex", "ssh_port": 22, "screen_sharing": True})
        client.call("save_account", account="openai-main", delete=True)
        self.assertNotIn("openai-main", self.team_file().get("accounts") or {})

        # The receipt and the store are the proof here: this fixture's knowledge catalog is read from the test
        # process's own checkout and not from the kit, so the file is checked where the hub keeps it since R15, its
        # store, and never on the configuration ref.
        made = client.call("save_knowledge", title="The suppliers", text="Acme ships on Tuesdays.", source="owner")
        self.assertEqual((made["ok"], made["path"], made["scope"]), (True, "knowledge/owner/the-suppliers.md", "owner"))
        self.assertTrue(re.fullmatch(r"[0-9a-f]{40}", made["commit"]))
        self.assertIn("Acme ships on Tuesdays.", hub.owner_knowledge_bytes(made["path"]).decode())
        self.assertFalse((self.kit / made["path"]).exists())
        changed = client.call("save_knowledge", path=made["path"], text="Acme ships on Wednesdays.")
        self.assertEqual((changed["ok"], changed["path"]), (True, made["path"]))
        self.assertIn("Acme ships on Wednesdays.", hub.owner_knowledge_bytes(made["path"]).decode())
        client.call("save_knowledge", path=made["path"], delete=True)
        self.assertIsNone(hub.owner_knowledge_bytes(made["path"]))

    def test_it_adds_a_person_blocks_them_and_removes_them_and_gives_no_handle(self):
        """A chat handle binds a stranger's account to the person, so only the owner gives one (UI-API.md 1.395): the
        tool's add is the hub's 409, in its own words, and the person has no handle."""
        client = self.started()
        made = client.call("save_person", name="Ana Ruiz", role="customer", agents=["studio"])
        pid = made["person"]["id"]
        with self.assertRaises(Refused) as caught:
            client.call("person_handle", person=pid, app="whatsapp", handle="34600111222", name="Ana")
        self.assertIn("(409): Only the owner can add a person's chat username in Founderizer", str(caught.exception))
        people = client.call("fleet_read", page="people")
        person = next(p for p in people["people"] if p["id"] == pid)
        self.assertEqual((person["name"], person["role"]), ("Ana Ruiz", "customer"))
        self.assertEqual([a["agent"] for a in person["agents"]], ["studio"])
        self.assertEqual(person["handles"], [])
        client.call("save_person", id=pid, blocked=True)
        self.assertTrue(next(p for p in client.call("fleet_read", page="people")["people"]
                             if p["id"] == pid)["blocked"])
        client.call("save_person", id=pid, delete=True)
        self.assertEqual([p for p in client.call("fleet_read", page="people")["people"] if p["id"] == pid], [])

    def test_it_writes_a_role_and_a_setting(self):
        """AUTONOMY.md P1 and section 4: the roles a person holds and the fleet's settings, each one owner route and
        one tool here, refusals in the hub's own words."""
        client = self.started()
        roles = {r["name"]: r for r in client.call("fleet_read", page="roles")["roles"]}
        self.assertEqual(list(roles), ["customer", "peer", "manager"])
        made = client.call("save_role", name="supplier", prompt="A supplier of the shop.", tools=False, daily=10)
        self.assertEqual((made["role"]["tools"], made["role"]["daily"], "changed" in made), (False, 10, False))
        # null is the hub's "no limit", so it goes and is not left out (the reviews of 20 November 2026)
        self.assertEqual(client.call("save_role", name="supplier", daily=None)["role"]["daily"], None)
        self.assertEqual(client.call("save_role", name="supplier", tools=True)["role"]["daily"], None)
        with self.assertRaises(Refused) as caught:
            client.call("save_role", name="supplier", daily=5)
        self.assertIn("(400): a role with tools has no daily limit", str(caught.exception))
        self.assertEqual(client.call("save_role", name="supplier", rename="vendor")["role"]["name"], "vendor")
        self.assertTrue(client.call("save_role", name="vendor", delete=True)["deleted"])
        self.assertEqual([r["name"] for r in client.call("fleet_read", page="roles")["roles"]],
                         ["customer", "peer", "manager"])

        self.assertEqual(client.call("fleet_read", page="settings")["settings"]["contacts.v2"]["value"], False)
        self.assertEqual(client.call("save_settings", settings={"contacts.v2": True})["changed"], ["contacts.v2"])
        self.assertEqual(self.team_file()["settings"], {"contacts.v2": True})
        self.assertTrue(client.call("fleet_read", page="settings")["settings"]["contacts.v2"]["value"])
        with self.assertRaises(Refused) as caught:
            client.call("save_settings", settings={"contacts.v2": "on"})
        self.assertIn("(400): contacts.v2: Choose Yes or No.", str(caught.exception))
        client.call("save_settings", settings={"contacts.v2": None})
        self.assertNotIn("settings", self.team_file())

    def test_a_file_goes_to_the_hub_comes_back_whole_and_is_kept(self):
        client = self.started()
        source = client.home / "Desktop" / "note.txt"       # attach_file reads only the owner's places (A26)
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(b"One page of notes.\n")
        sent = client.call("attach_file", path=str(source))
        self.assertEqual((sent["name"], sent["size"]), ("note.txt", 19))
        self.assertEqual(sent["sha256"], hashlib.sha256(b"One page of notes.\n").hexdigest())

        back = client.home / "Documents" / "came-back.txt"     # a place of the owner's for a file
        got = client.call("read_attachment", attachment=sent["id"], path=str(back))
        self.assertEqual(back.read_bytes(), b"One page of notes.\n")
        self.assertEqual(got["sha256"], sent["sha256"])
        self.assertTrue(client.call("keep_attachment", attachment=sent["id"], keep=True)["kept"])
        # a code file goes up as text under its own name (owner API 1.361), with no mime and with text/plain: before,
        # the hub refused the first and kept the second as "check.py.txt"
        code = source.parent / "check.py"
        code.write_bytes(b"print('hello')\n")
        for mime in ({}, {"mime": "text/plain"}):
            sent = client.call("attach_file", path=str(code), **mime)
            self.assertEqual((sent["name"], sent["mime"]), ("check.py", "text/plain"), mime)

    def test_the_hand_on_each_switch_the_app_has(self):
        """The small controls: Pause all, a conversation, the manager session, and a reload the hub refuses."""
        client = self.started()
        self.assertTrue(client.call("pause_chat_apps", paused=True)["paused"])
        self.assertFalse(client.call("pause_chat_apps", paused=False)["paused"])
        self.assertEqual(client.call("start_manager_session", agent="manager")["state"], "requested")
        with self.assertRaises(Refused) as caught:
            client.call("start_manager_session", agent="studio")
        self.assertIn("Only the manager can keep a session running between tasks.", str(caught.exception))
        with self.assertRaises(Refused) as caught:
            client.call("reload_team", revision="not-a-revision")
        self.assertIn("Choose a valid saved version.", str(caught.exception))


class Boundary(WithServer):
    """OWNER-MCP-BOUNDARY.md. This server carries the owner's whole authority, so the one thing it must never become
    is a tool the manager can grant to an agent. Nothing refuses it by name, and nothing should: what makes a grant
    of it inert is the hub's address gate, and above all the one line of validate_team that keeps an agent off the
    owner's machine. That line is asserted here, beside the server it protects, because nothing else tied the two
    together and a later change could have taken it out with every check still passing."""

    # A command server takes no args (plan 0.2), and no interpreter is a command (lifecycle.MCP_RUNNERS, 15 November
    # 2026), so the stand-in is a launcher program of this server, as a person would put one on the PATH.
    ADMIN = {"title": "Founderizer admin", "command": "founderizer-admin"}

    def setUp(self):
        super().setUp()
        # These tests read the tool's own flow. The hub's rule of a host or a program that the fleet does not know
        # (Door's rows A7 and A8) is test_mcp's: here a tool's hand counts as the owner's app.
        trusted = patch.object(hub, "BINDING_OWNER_HANDS", hub.BINDING_OWNER_HANDS + ("tool",))
        trusted.start()
        self.addCleanup(trusted.stop)

    def live(self):
        """The team.json the hub has now, which validates as it stands: then one changed field is the whole cause of
        a refusal below."""
        team = json.loads(json.dumps(hub.TEAM))
        hub.validate_team(team)
        return team

    def test_no_agent_can_be_put_on_the_owners_address_or_on_an_owner_devices_address(self):
        """The invariant the whole boundary rests on. An agent that reached the owner's address would hold the owner's
        authority outright: ui_allowed knows the owner by the address alone."""
        team = self.live()
        team["addresses"]["mac-studio"] = team["addresses"]["owner"]
        with self.assertRaises(ValueError) as caught:
            hub.validate_team(team)
        self.assertIn("Agent studio would use the owner’s address.", str(caught.exception))

        # The owner's phones are trusted by their own address too (device_allowed), so the same invariant holds
        # there. The hub refuses that collision from the device's side, which comes first in validate_team: no
        # device may take a machine's address at all, the owner's machine included. The agent-side refusal
        # ("would be on an owner device's address") is the second guard on the one invariant.
        for machine in ("mac-studio", "owner"):
            team = self.live()
            team["owner_devices"] = {"phone": {"label": "The owner's phone",
                                               "address": team["addresses"][machine]}}
            with self.assertRaises(ValueError) as caught:
                hub.validate_team(team)
            self.assertIn("uses the same address as a computer", str(caught.exception), machine)

    def test_no_agent_gets_the_hubs_own_public_address_as_a_server(self):
        """The connected apps (the build specification of the MCP address): the hub's own MCP address is the owner's,
        at the level of the owner's code. An agent that held it as a server could connect itself."""
        names = dict(hub.TAILNET_NAMES)
        self.addCleanup(lambda: (hub.TAILNET_NAMES.clear(), hub.TAILNET_NAMES.update(names)))
        hub.TAILNET_NAMES["names"] = ("hub-1.tail0000.ts.net", "hub-1")
        for url in ("https://hub-1.tail0000.ts.net/mcp", "https://HUB-1.tail0000.ts.net./mcp",
                    "https://hub-1.tail0000.ts.net/other", "https://hub-1.tail0000.ts.net:443/mcp",
                    "HTTPS://hub-1.tail0000.ts.net/mcp?x=1"):
            with self.subTest(url=url):
                team = self.live()
                team["mcp"] = {"x": {"title": "X", "url": url}}
                with self.assertRaisesRegex(ValueError, "is reserved for the owner. Agents can’t use it"):
                    hub.validate_team(team)
        # The owner's own MCP server on the hub machine is no connected app: another port, the short name, or http on
        # the hub's own loopback (lifecycle.mcp_address takes http only there)
        for url in ("https://mcp.example.com/mcp", "https://hub-1:9000/mcp", "https://hub-1/mcp",
                    "https://hub-1.tail0000.ts.net:9000/mcp", "https://hub-1.tail0000.ts.net:8443/mcp",
                    "http://127.0.0.1:9000/mcp"):
            with self.subTest(url=url):
                team = self.live()
                team["mcp"] = {"x": {"title": "X", "url": url}}
                hub.validate_team(team)

    def test_a_connected_apps_token_is_no_credential_of_the_hubs_own_port(self):
        """A connection's access token, replayed on the hub's own port: the owner's Mac takes no bearer token, a phone
        takes only its own key, any other address is no owner, and an agent's MCP route takes only a session
        credential. So the token never reaches an owner route."""
        token, sha = "example-connected-app-token-0123456789", None
        connection = hub.ins("INSERT INTO capp_connections(client,name,redirect_host,level,resource,created) "
                             "VALUES('c','Claude','claude.ai','act','https://hub-1.tail0000.ts.net/mcp',?)", (hub.now(),))
        hub.ins("INSERT INTO capp_tokens(sha256,connection,kind,created,expires) VALUES(?,?,'access',?,?)",
                (hashlib.sha256(token.encode()).hexdigest(), connection, hub.now(), hub.now() + 3600))
        bearer = {"Content-Type": "application/json", "X-Fleet-Client": "test", "Authorization": "Bearer " + token}
        code, answer = self.request("/ui/mobile", headers=bearer, source=OWNER)
        self.assertEqual((code, answer.get("auth")), (403, "key_not_expected"))
        hub.TEAM["owner_devices"] = {"iphone": {"label": "iPhone", "address": "127.0.0.6"}}
        made = hub.new_device_code("iphone")
        hub.enroll_device("iphone", made["code"])
        code, answer = self.request("/ui/mobile", headers=bearer, source="127.0.0.6")
        self.assertEqual((code, answer.get("auth")), (403, "device_key_mismatch"))
        code, answer = self.request("/ui/mobile", headers=bearer, source="127.0.0.10")
        self.assertEqual(code, 403)
        code, answer = self.request("/mcp/studio", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                                    headers=bearer, source=STUDIO)
        self.assertEqual((code, answer.get("auth")), (403, "credential_invalid"))

    def test_the_owners_own_computer_cannot_join_the_fleet_as_a_machine(self):
        """The other half of it: the owner's Mac never becomes a machine that an agent could be placed on."""
        with self.assertRaises(hub.Refusal) as caught:
            hub.join_server(OWNER, {"code": "AAAA-BBBB-CCCC", "key_sha256": "0" * 64, "kind": "mac",
                                    "user": "owner", "ssh_port": None})
        self.assertIn("your own computer", str(caught.exception))

    def test_grant_access_does_not_refuse_this_server_by_name_and_is_not_asked_to(self):
        """Deliberately asserts that the hole exists. An MCP server is a grantable kind, and grant_check knows one
        server from another no better than it knows one repository from another. If this ever starts refusing, the
        mechanism has been swapped for a blocklist of one file name, which renaming the file walks round: read
        OWNER-MCP-BOUNDARY.md section 4 before making that change."""
        client = self.started()
        client.call("save_mcp_server", name="founderizer", server=self.ADMIN)
        client.call("share_resource", resource="tool:founderizer", max="use")
        self.assertEqual(hub.resource_pool().get("tool:founderizer", {}).get("max"), "use")
        self.assertIsNone(hub.grant_check("studio", "tool:founderizer", "use"),
                          "grant_check refuses this server now: see OWNER-MCP-BOUNDARY.md section 4")
        client.call("grant_access", resource="tool:founderizer", agent="studio", level="use")
        self.assertIn("founderizer", hub.agents()["studio"].get("tools") or [])

    def test_the_grant_it_makes_is_inert_because_the_authority_is_the_address(self):
        """What the agent that holds it actually gets: a program that starts and every owner route refused. The
        granted tools are the dangerous ones on purpose."""
        client = self.started()
        client.call("save_mcp_server", name="founderizer", server=self.ADMIN)
        hub.TEAM["addresses"]["owner"] = NEW          # this process is now at an address that names no owner
        for name, args in (("grant_access", {"resource": "repo:acme/web", "agent": "studio", "level": "write"}),
                           ("share_resource", {"resource": "repo:acme/web", "max": "write"}),
                           ("fleet_read", {"page": "resources"}),
                           ("save_mcp_server", {"name": "founderizer", "delete": True})):
            with self.assertRaises(Refused) as caught:
                client.call(name, **args)
            self.assertIn("isn't the computer assigned to owner", str(caught.exception), name)
            self.assertIn("the Mac whose address is", str(caught.exception), name)
        self.assertEqual(hub.agents()["studio"].get("repos") or {}, {})


class SecretGive(WithServer):
    """**A give of a secret that would reach no server is not sent** (`owner_mcp.secret_reaches`), against the real
    owner API of hub.py. The page of the vault is the hub's own (`vault_view`), from a status of the central vault
    that the test gives the hub as its timer keeps one (`hub.CENTRAL`). The team's page is the hub's own too. A copy
    on a machine is a real row of the hub's `deposits`, and a secret that an agent made a real row of its `jobs`. A
    give that is sent is the hub's own grant, read back from team.json. Only four tests answer the route of the
    vault's page themselves: a hub with no such page, a read that it refuses, no answer, and a generation that moved
    two times. `routes` has each request of the three routes in its order, and `pages` each page of the vault that
    the hub gave.

    The team is the one of `test_servers`, with a catalog of three secrets and with one worker more, on the hub's own
    machine: the workers vps and lead on the machine vps, studio on mac-studio, and aide beside the manager on hub.
    Each of the three machines has a vault that takes deliveries: an agent with broker access whose helper reports its
    broker, a store key in `vault_stores`, and that same key as the machine's pin in the central vault."""

    REF = "bws://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"          # an API key of the catalog
    LOGIN = "bws://bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee"        # a login of the catalog
    MADE = "bws://cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee"         # a login of the catalog, which an agent made
    ABSENT = "bws://dddddddd-bbbb-4ccc-8ddd-eeeeeeeeeeee"       # no secret of the catalog
    KEYS = {"vps": "age1" + "q" * 58, "mac-studio": "age1" + "r" * 58, "hub": "age1" + "s" * 58}    # the store keys
    OTHER = "age1" + "t" * 58
    BROKERS = {"vps": "vps", "lead": "vps", "studio": "mac-studio", "aide": "hub"}       # each agent's machine
    ONE = ["ui_vault", "ui_secret_grant"]                       # a give that the page of the vault settles
    TWO = ["ui_vault", "ui_team", "ui_secret_grant"]            # and one that needs the team too
    ROUTED = ("ui_vault", "ui_team", "ui_secret_grant")         # the routes whose requests go into `routes`

    def setUp(self):
        catalog = {self.REF: {"title": "SHOP_API_KEY", "kind": "api_key", "env": "SHOP_API_KEY"},
                   self.LOGIN: {"title": "shop.example.com · ops", "kind": "login"},
                   self.MADE: {"title": "mail.example.com · ops", "kind": "login"}}
        agents = dict(test_servers.TEAM["agents"],
                      aide={"role": "worker", "runtime": "codex", "machine": "hub", "can": ["shell", "web"]})
        agents = {name: dict(a, vault="broker", vault_recipient=self.KEYS[self.BROKERS[name]])
                  if name in self.BROKERS else a for name, a in agents.items()}
        with patch.dict(test_servers.TEAM, {"logins": catalog, "vault_stores": dict(self.KEYS), "agents": agents}):
            super().setUp()
        for agent, machine in self.BROKERS.items():         # each one's key, and its helper's report of the broker
            hub.q("INSERT INTO agent_keys(agent,sha256,created,source) VALUES(?,?,?,?)",
                  (agent, hashlib.sha256(agent.encode()).hexdigest(), hub.now(), "test"))
            row = hub.q1("SELECT data FROM machine_status WHERE agent=?", (agent,))
            data = dict(json.loads(row["data"]) if row else {}, features=["secret_deposits", "secret_withdrawals"],
                        security={"vault": {"broker_recipient": self.KEYS[machine], "callers": True, "deposits": True,
                                            "withdrawals": True, "replaces": True, "broker_read_at": hub.now(),
                                            "mode": "broker"}})
            hub.q("INSERT INTO machine_status(agent,data,reported) VALUES(?,?,?) ON CONFLICT(agent) DO UPDATE SET "
                  "data=excluded.data, reported=excluded.reported", (agent, json.dumps(data), hub.now()))
        self.routes, self.pages = [], []
        for name in self.ROUTED:
            self.route(name)
        view = hub.vault_view
        self.patched(hub, "vault_view", lambda *args, **kw: self.pages.append(view(*args, **kw)) or self.pages[-1])
        state = patch.dict(hub.CENTRAL, hub.CENTRAL_START, clear=True)      # no central vault, until `central`
        state.start()
        self.addCleanup(state.stop)

    def patched(self, where, name, value):
        change = patch.object(where, name, value)
        change.start()
        self.addCleanup(change.stop)

    def route(self, name, instead=None):
        """Each request of this route goes into `routes`, and then the hub's own handler answers it, or `instead`."""
        real = getattr(hub.Handler, name)

        def seen(handler, *args):
            self.routes.append(name)
            return instead(handler) if instead else real(handler, *args)
        self.patched(hub.Handler, name, seen)

    def central(self, pool=(), grants=(), pins=None, **changes):
        """The hub's last good reading of the central vault, as `hub.central_read` keeps it: the owner pinned each
        machine's own store key (or `pins`), and signed what `pool` and `grants` say."""
        pins = self.KEYS if pins is None else pins
        status = dict({"ok": True, "v": 2, "central": True, "fleet": hub.fleet_id(), "owner_keys": 1,
                       "pins": {machine: {"recipient": key, "at": 1} for machine, key in pins.items()},
                       "recovery": None, "grants": list(grants), "pool": list(pool), "items": 3}, **changes)
        with hub.CENTRAL_LOCK:
            hub.CENTRAL.update(status=status, read_at=hub.now(), tried_at=hub.now(), error=None)

    def signed(self, agent, machine):
        """One grant of the secret that the owner signed, as the central vault's status lists it."""
        return {"login": self.REF, "agent": agent, "machine": machine}

    def holds(self, machine, agent):
        """The hub's own record that this machine's vault took a copy of the secret, sealed to its pinned key."""
        hub.q("INSERT INTO deposits(login,machine,agent,recipient,sha256,ciphertext,request_id,created,finished,ok) "
              "VALUES(?,?,?,?,?,NULL,?,?,?,1)",
              (self.REF, machine, agent, self.KEYS[machine], "0" * 64, str(uuid.uuid4()), hub.now(), hub.now()))

    def machine(self, name):
        """One machine's entry of the newest page of the vault that the hub gave."""
        return next(m for m in self.pages[-1]["machines"] if m["machine"] == name)

    def given(self, agent):
        """The secrets that the fleet's list gives this agent now, from team.json as the hub committed it."""
        return self.origin_team()["agents"][agent].get("secrets") or {}

    def give(self, client, agent="vps", level="use", ref=None):
        return client.call("grant_access", resource="secret:" + (ref or self.REF), agent=agent, level=level)

    def sent(self, client, routes, agent="vps", level="use", ref=None):
        """The give goes after exactly these requests, and the hub's own grant is in the fleet's list."""
        self.routes.clear()
        self.assertTrue(self.give(client, agent=agent, level=level, ref=ref)["changed"])
        self.assertEqual(self.routes, routes)
        self.assertEqual(self.given(agent).get((ref or self.REF).lower()), level)

    def refused(self, client, agent="vps", level="use", ref=None):
        """The give is refused in the one fixed sentence, which names no secret and no agent, after the two reads, and
        no command reached the hub: its list did not change."""
        before = self.count("ui_controls"), self.given(agent)
        self.routes.clear()
        with self.assertRaises(Refused) as caught:
            self.give(client, agent=agent, level=level, ref=ref)
        self.assertEqual(str(caught.exception), owner_mcp.GRANT_NOT_SIGNED)
        self.assertNotIn("bws://", str(caught.exception))
        self.assertEqual(self.routes, ["ui_vault", "ui_team"])
        self.assertEqual((self.count("ui_controls"), self.given(agent)), before)

    # ---- step 1: the page of the vault cannot judge, so the give goes as before, after that one read
    def test_a_hub_with_no_page_of_the_vault_gets_the_give_as_before(self):
        self.route("ui_vault", lambda handler: handler.json(404, {"error": "not found"}))
        self.sent(self.started(), self.ONE)

    def test_a_fleet_with_no_central_vault_gets_the_give_as_before(self):
        with hub.CENTRAL_LOCK:              # what hub.central_read keeps when no socket of a central vault is there
            hub.CENTRAL.update(tried_at=hub.now(), error="no central vault answers on this hub")
        self.sent(self.started(), self.ONE, level="read")
        self.assertEqual((self.pages[-1]["central"], self.pages[-1]["error"]),
                         (None, "no central vault answers on this hub"))

    def test_a_vault_with_no_good_reading_gets_the_give(self):
        client = self.started()
        self.central(ok=False)
        self.sent(client, self.ONE, agent="vps")
        self.assertIs(self.pages[-1]["central"]["ok"], False)
        # The hub's newest read failed: the page still has the last good status, which shows nothing signed.
        self.central()
        with hub.CENTRAL_LOCK:
            hub.CENTRAL.update(error="the central vault did not answer in 5 seconds")
        self.sent(client, self.ONE, agent="lead")
        page = self.pages[-1]
        self.assertEqual((page["central"]["ok"], page["central"]["pool"], page["central"]["grants"], page["error"]),
                         (True, [], [], "the central vault did not answer in 5 seconds"))

    def test_a_hub_that_does_not_answer_the_read_of_the_vault_stops_the_give(self):
        self.central()
        self.route("ui_vault", lambda handler: setattr(handler, "close_connection", True))      # no answer at all
        with self.assertRaises(Refused) as caught:
            self.give(self.started())
        self.assertRegex(str(caught.exception), r"\AThe (call to the hub at \S+ was lost|hub at \S+ did not answer)")
        self.assertEqual((self.routes, self.given("vps"), self.count("ui_controls")), (["ui_vault"], {}, 0))

    def test_a_generation_that_moved_two_times_at_the_read_of_the_vault_stops_the_give(self):
        self.central()
        self.route("ui_vault", lambda handler: handler.json(409, {"error": "hub generation changed; refresh state"}))
        with self.assertRaises(Refused) as caught:
            self.give(self.started())
        self.assertEqual(str(caught.exception),
                         "The hub refused a read of the vault (409): hub generation changed; refresh state")
        self.assertEqual((self.routes, self.given("vps"), self.count("ui_controls")),
                         (["ui_vault", "ui_vault"], {}, 0))

    # ---- step 2: the pool
    def test_a_secret_of_the_pool_is_given_with_no_read_of_the_team(self):
        self.central(pool=[self.REF])
        self.sent(self.started(), self.ONE, ref="bws://" + self.REF[6:].upper())    # compared in lower case
        self.assertEqual(self.pages[-1]["central"]["pool"], [self.REF])

    # ---- step 3: what the team's page says, each in the state that refuses a give of REF to a worker
    def test_a_secret_that_the_catalog_does_not_have_and_a_level_that_does_not_fit_get_the_hubs_own_words(self):
        self.central()
        client = self.started()
        for ref, level, words in ((self.ABSENT, "use", "no such secret"),
                                  (self.LOGIN, "read", "only an API key can be read"),
                                  ("bws://no-reference", "use", "Choose a saved login from Secrets."),
                                  (self.REF, "write", "grant must be use, read or null")):
            self.routes.clear()
            with self.assertRaises(Refused) as caught:
                self.give(client, ref=ref, level=level)
            self.assertIn(words, str(caught.exception), ref)
            self.assertNotIn("central vault", str(caught.exception), ref)
            self.assertEqual(self.routes, self.TWO, ref)
        self.assertEqual(self.given("vps"), {})
        self.refused(client, ref=self.LOGIN)        # a login of the catalog at `use` is judged, and refused

    def test_a_secret_that_an_agent_made_is_not_judged(self):
        self.central()
        hub.ins("INSERT INTO jobs(agent,task,kind,login,created,finished,ok) VALUES('lead',1,'create',?,?,?,1)",
                (self.MADE, hub.now(), hub.now()))          # as the hub keeps a create_login that ended well
        made = self.request("/ui/team?db=test-generation", source=OWNER)[1]["created_logins"]
        self.assertEqual([(m["login"], m["agent"], m["state"]) for m in made], [(self.MADE, "lead", "created")])
        client = self.started()
        self.sent(client, self.TWO, agent="vps", ref=self.MADE)     # on the maker's server
        self.sent(client, self.TWO, agent="studio", ref=self.MADE)  # and on another one: it is not judged at all
        self.assertEqual((self.pages[-1]["central"]["pool"], self.pages[-1]["held"]["vps"]), ([], []))
        self.refused(client, agent="vps", ref=self.LOGIN)           # a login that no agent made is judged

    def test_a_give_to_an_agent_that_the_list_does_not_have_gets_the_hubs_own_answer(self):
        self.central()
        client = self.started()
        for agent, words in (("ghost", "Couldn't find this agent."), ("door", "this fleet has no door")):
            self.routes.clear()
            with self.assertRaises(Refused) as caught:
                self.give(client, agent=agent)
            self.assertIn(words, str(caught.exception), agent)
            self.assertEqual(self.routes, self.TWO, agent)

    def test_a_give_to_the_manager_is_not_judged_also_on_a_server_with_a_worker(self):
        self.central()
        client = self.started()
        self.sent(client, self.TWO, agent="manager")
        self.assertEqual((hub.TEAM["agents"]["manager"]["machine"], hub.TEAM["agents"]["aide"]["machine"]),
                         ("hub", "hub"))
        self.assertEqual(self.machine("hub")["missing"], [])        # the manager's server takes deliveries
        self.refused(client, agent="aide")                          # and the worker beside the manager is judged

    def test_a_server_that_takes_no_deliveries_now_is_not_judged(self):
        client = self.started()
        self.central(pins={machine: key for machine, key in self.KEYS.items() if machine != "vps"})
        self.sent(client, self.TWO, agent="vps")                    # the owner's pin of vps is not there
        self.assertEqual(self.machine("vps")["missing"], ["not_pinned"])
        self.central(pins=dict(self.KEYS, **{"mac-studio": self.OTHER}))
        self.sent(client, self.TWO, agent="studio")                 # the pin is another key than its vault's
        self.assertEqual(self.machine("mac-studio")["missing"], ["pin_mismatch"])
        self.assertEqual(self.machine("vps")["missing"], [])
        self.refused(client, agent="lead")                          # vps has its pin again, so it is judged

    # ---- steps 4 and 5: what the owner signed for the machine, and what its vault holds already
    def test_a_grant_signed_for_another_agent_of_the_same_machine_is_enough(self):
        self.central(grants=[self.signed("lead", "vps")])
        self.sent(self.started(), self.TWO, agent="vps")
        self.assertEqual(self.pages[-1]["central"]["grants"], [self.signed("lead", "vps")])

    def test_a_grant_signed_only_for_another_machine_is_refused(self):
        self.central(grants=[self.signed("studio", "mac-studio"), self.signed("vps", "mac-studio")])
        client = self.started()
        self.refused(client, agent="vps")
        self.sent(client, self.TWO, agent="studio")         # and it is enough for the machine that it names

    def test_a_copy_that_the_machines_vault_holds_is_enough(self):
        self.central()
        self.holds("vps", "lead")
        self.sent(self.started(), self.TWO, agent="vps")
        self.assertEqual(self.pages[-1]["held"], {"hub": [], "mac-studio": [], "vps": [self.REF]})

    def test_a_copy_only_in_the_vault_of_another_machine_is_refused(self):
        self.central()
        self.holds("mac-studio", "studio")
        self.refused(self.started(), agent="vps")
        self.assertEqual(self.pages[-1]["held"], {"hub": [], "mac-studio": [self.REF], "vps": []})

    # ---- step 6, and what the rule never touches
    def test_a_give_that_the_reading_shows_as_never_delivered_is_refused_and_nothing_reaches_the_hub(self):
        """A worker on a server that takes deliveries, a secret of the catalog that no agent made, nothing signed and
        no copy: the one give that is refused, at each level."""
        self.central()
        client = self.started()
        for level in ("use", "read"):
            self.refused(client, agent="vps", level=level)
        page = self.pages[-1]
        self.assertEqual((page["central"]["pool"], page["central"]["grants"], page["held"]["vps"], page["error"],
                          self.machine("vps")["missing"]), ([], [], [], None, []))
        team = self.request("/ui/team?db=test-generation", source=OWNER)[1]
        self.assertEqual((team["logins"][self.REF]["kind"], team["created_logins"]), ("api_key", []))
        self.assertEqual([(line["role"], line["machine"]) for line in team["lines"] if line["agent"] == "vps"],
                         [("worker", "vps")])
        self.assertEqual(self.count("ui_controls"), 0)

    def test_a_take_back_goes_with_no_read_in_the_state_that_refuses_a_give(self):
        self.central()
        # The grant is in the list by the hub's own route, which takes it from each process of the owner's computer:
        # the program's check is no gate (OWNER-MCP-BOUNDARY.md section 7).
        status, receipt = self.owner("/ui/secrets/grant", login=self.REF, agent="vps", grant="use")
        self.assertEqual((status, receipt.get("changed"), self.given("vps")), (200, True, {self.REF: "use"}))
        client = self.started()
        self.refused(client, agent="lead")
        self.routes.clear()
        self.pages.clear()
        self.assertTrue(self.give(client, agent="vps", level=None)["changed"])
        self.assertEqual((self.routes, self.pages, self.given("vps")), (["ui_secret_grant"], [], {}))

    def test_a_give_of_a_repository_a_tool_and_a_google_service_reads_no_page_of_the_vault(self):
        self.central()                      # the state that refuses a give of a secret
        client = self.started()
        for resource, level in (("repo:acme/web", "write"), ("tool:github", "use"),
                                ("gmail:ada@example.com", "read"), ("drive:ada@example.com", "read")):
            self.routes.clear()
            try:
                client.call("grant_access", resource=resource, agent="vps", level=level)
            except Refused:
                pass                        # the hub's own words for a tool or an account that it does not have
            self.assertEqual(self.routes[:1], ["ui_team"], resource)
            self.assertNotIn("ui_vault", self.routes, resource)
        self.assertEqual(self.pages, [])
        self.assertEqual(self.origin_team()["agents"]["vps"]["repos"], {"acme/web": "write"})


class ShareStanding(SecretGive):
    """**A standing for a secret from which no give could reach a server is not sent** (`owner_mcp.standing_reaches`),
    against the real owner API of hub.py, on the fleet of `SecretGive` (whose own tests do not run here again: the
    suite takes the tests of each class's own body). A standing that is sent is the hub's own entry of team.json
    "resources", read back from the commit. `routes` has each request of the vault's page, the team's page and
    `POST /ui/resources`, in its order."""

    ROUTED = ("ui_vault", "ui_team", "ui_resource")
    JUDGED = ["ui_vault", "ui_team", "ui_resource"]     # a standing for a secret: the vault's page, the team, the command
    UNJUDGED = ["ui_team", "ui_resource"]               # an end, and a standing of another kind

    def share(self, client, ref=None, most="use", resource=None):
        return client.call("share_resource", resource=resource or "secret:" + (ref or self.REF), max=most)

    def standing(self):
        """team.json "resources", as the hub committed it."""
        return self.origin_team().get("resources") or {}

    def sent(self, client, routes, most="use", ref=None, resource=None):
        """The standing goes after exactly these requests, and the hub's own entry is in team.json."""
        self.routes.clear()
        rid = resource or "secret:" + (ref or self.REF)
        self.assertTrue(self.share(client, ref=ref, most=most, resource=resource)["changed"])
        self.assertEqual(self.routes, routes)
        self.assertEqual(self.standing().get(rid.strip().lower()), {"max": most, "to": "workers"})

    def refused(self, client, most="use", ref=None, resource=None):
        """The standing is refused in the one fixed sentence, which names no secret, after the two reads, and no command
        reached the hub: team.json did not change."""
        before = self.count("ui_controls"), self.standing()
        self.routes.clear()
        with self.assertRaises(Refused) as caught:
            self.share(client, ref=ref, most=most, resource=resource)
        self.assertEqual(str(caught.exception), owner_mcp.SHARE_NOT_SIGNED)
        self.assertNotIn("bws://", str(caught.exception))
        self.assertEqual(self.routes, ["ui_vault", "ui_team"])
        self.assertEqual((self.count("ui_controls"), self.standing()), before)

    # ---- step 1: the page of the vault cannot judge, so the standing goes as before, after that one read more
    def test_a_hub_with_no_page_of_the_vault_gets_the_standing(self):
        self.route("ui_vault", lambda handler: handler.json(404, {"error": "not found"}))
        self.sent(self.started(), self.JUDGED)

    # ---- step 2: the pool, with the resource as the hub reads it
    def test_a_secret_of_the_pool_gets_the_standing(self):
        self.central(pool=[self.REF])
        self.sent(self.started(), self.JUDGED, resource="  Secret:bws://" + self.REF[6:].upper() + " ")
        self.assertEqual(self.pages[-1]["central"]["pool"], [self.REF])
        self.assertEqual(self.standing(), {"secret:" + self.REF: {"max": "use", "to": "workers"}})

    # ---- step 3: what the team's page says, each in the state that refuses a standing of REF
    def test_a_secret_that_the_catalog_does_not_have_and_a_max_that_does_not_fit_get_the_hubs_own_words(self):
        self.central()
        client = self.started()
        for ref, most, words in ((self.ABSENT, "use", "listed as a secret"),
                                 (self.REF, "write", "choose one of these maximum access levels: use, read"),
                                 (self.REF, 7, "choose one of these maximum access levels: use, read"),
                                 (self.REF, "", "choose one of these maximum access levels: use, read")):
            self.routes.clear()
            with self.assertRaises(Refused) as caught:
                self.share(client, ref=ref, most=most)
            self.assertIn(words, str(caught.exception), (ref, most))
            self.assertNotIn("central vault", str(caught.exception), (ref, most))
            self.assertEqual(self.routes, self.JUDGED, (ref, most))
        self.assertEqual(self.standing(), {})
        self.refused(client, ref=self.LOGIN, most="read")       # a login of the catalog is judged at each level

    def test_a_secret_that_an_agent_made_is_not_judged(self):
        self.central()
        hub.ins("INSERT INTO jobs(agent,task,kind,login,created,finished,ok) VALUES('lead',1,'create',?,?,?,1)",
                (self.MADE, hub.now(), hub.now()))          # as the hub keeps a create_login that ended well
        made = self.request("/ui/team?db=test-generation", source=OWNER)[1]["created_logins"]
        self.assertEqual([(m["login"], m["agent"], m["state"]) for m in made], [(self.MADE, "lead", "created")])
        client = self.started()
        self.sent(client, self.JUDGED, ref=self.MADE)
        self.assertEqual((self.pages[-1]["central"]["pool"], self.pages[-1]["held"]["vps"]), ([], []))
        self.refused(client, ref=self.LOGIN)                # a login that no agent made is judged

    # ---- steps 4, 5 and 6: what the owner signed for any server, what any server's vault holds, and a server that
    # takes no deliveries now
    def test_a_grant_signed_for_any_server_is_enough(self):
        self.central(grants=[self.signed("studio", "mac-studio")])
        self.sent(self.started(), self.JUDGED)
        self.assertEqual(self.pages[-1]["central"]["grants"], [self.signed("studio", "mac-studio")])

    def test_a_grant_signed_only_for_the_door_does_not_count(self):
        """The door is no server that an agent works on: its grant stands under the hub's own name for it, and no
        give of the manager reaches it."""
        self.assertEqual(owner_mcp.DOOR_MACHINE, hub.DOOR_PIN)
        self.central(grants=[self.signed("door", hub.DOOR_PIN)])
        client = self.started()
        self.refused(client)
        self.central(grants=[self.signed("door", hub.DOOR_PIN), self.signed("studio", "mac-studio")])
        self.sent(client, self.JUDGED)      # and a grant for a server beside it is enough

    def test_a_copy_in_the_vault_of_any_server_is_enough(self):
        self.central()
        self.holds("mac-studio", "studio")
        self.sent(self.started(), self.JUDGED, most="read")
        self.assertEqual(self.pages[-1]["held"], {"hub": [], "mac-studio": [self.REF], "vps": []})

    def test_a_server_that_takes_no_deliveries_now_is_not_judged(self):
        self.central(pins={machine: key for machine, key in self.KEYS.items() if machine != "vps"})
        client = self.started()
        self.sent(client, self.JUDGED)                      # the owner's pin of vps is not there
        self.assertEqual(self.machine("vps")["missing"], ["not_pinned"])
        self.central()
        self.refused(client, ref=self.LOGIN)                # every server takes deliveries again, so it is judged

    # ---- step 7, and what the rule never touches
    def test_a_standing_that_the_reading_shows_as_useless_is_refused_and_nothing_reaches_the_hub(self):
        """A secret of the catalog that no agent made, nothing signed, no copy, and every server takes deliveries:
        the one standing that is refused, at each level, and also for a resource with spaces and capitals."""
        self.central()
        client = self.started()
        for most in ("use", "read"):
            self.refused(client, most=most)
        self.refused(client, resource=" SECRET:" + self.REF.upper() + "  ")
        page = self.pages[-1]
        self.assertEqual((page["central"]["pool"], page["central"]["grants"], page["error"],
                          [m["missing"] for m in page["machines"]], page["held"]),
                         ([], [], None, [[], [], []], {"hub": [], "mac-studio": [], "vps": []}))
        team = self.request("/ui/team?db=test-generation", source=OWNER)[1]
        self.assertEqual((team["logins"][self.REF]["kind"], team["created_logins"]), ("api_key", []))
        self.assertNotIn("resources", self.origin_team())
        self.assertEqual(self.count("ui_controls"), 0)

    def test_taking_the_entry_back_goes_with_no_read_of_the_vault_in_the_state_that_refuses_a_standing(self):
        self.central()
        # The standing is in team.json by the hub's own route, which takes it from each process of the owner's
        # computer: the program's check is no gate (OWNER-MCP-BOUNDARY.md section 7).
        status, receipt = self.owner("/ui/resources", resource="secret:" + self.REF,
                                     policy={"max": "use", "to": "workers"}, base_sha256=self.team_sha())
        self.assertEqual((status, receipt.get("changed")), (200, True), receipt)
        client = self.started()
        self.refused(client, ref=self.LOGIN)
        self.routes.clear()
        self.pages.clear()
        self.assertTrue(self.share(client, most=None)["changed"])
        # null: only the owner gives it again, which the hub keeps as their "Only you" under the default (pool_default)
        self.assertEqual((self.routes, self.pages, self.standing()),
                         (self.UNJUDGED, [], {"secret:" + self.REF: {"owner": True}}))

    def test_a_standing_for_a_repository_a_tool_and_a_google_service_reads_no_page_of_the_vault(self):
        self.central()                      # the state that refuses a standing for a secret
        client = self.started()
        for resource, most in (("repo:acme/web", "write"), ("tool:github", "use"),
                               ("gmail:ada@example.com", "read"), ("drive:ada@example.com", "read")):
            self.routes.clear()
            try:
                self.share(client, resource=resource, most=most)
            except Refused:
                pass                        # the hub's own words for a tool that it does not have
            self.assertEqual(self.routes, self.UNJUDGED, resource)
        self.assertEqual(self.pages, [])
        self.assertEqual(self.standing()["repo:acme/web"], {"max": "write", "to": "workers"})


class ShareStandingNoWorker(ShareStanding):
    """The fleet of a customer's first day (`fresh_fleet`: one manager, no worker and no lead), with the catalog of
    `SecretGive`: the page of the vault lists no server, so with nothing signed a standing for a secret is refused.
    The real check on the test network runs on such a fleet."""

    def setUp(self):
        super().setUp()
        team = self.fresh_fleet()
        team["logins"] = {self.REF: {"title": "SHOP_API_KEY", "kind": "api_key", "env": "SHOP_API_KEY"}}
        (self.kit / "team.json").write_text(json.dumps(team, indent=2) + "\n")
        test_servers.git("commit", "-q", "-am", "the catalog", cwd=self.kit)
        test_servers.git("push", "-q", "origin", "HEAD", cwd=self.kit)
        hub._revision_cache.update(at=0.0, value=None)
        hub.TEAM = team

    def test_a_fleet_with_no_worker_and_no_lead_and_nothing_signed_is_refused(self):
        self.central()
        client = self.started()
        self.refused(client)
        self.assertEqual((self.pages[-1]["machines"], self.pages[-1]["held"]), ([], {}))
        self.assertEqual([a.get("role") for a in self.origin_team()["agents"].values()], ["manager"])
        self.central(pool=[self.REF])       # once the owner signed it into the pool, it goes
        self.sent(client, self.JUDGED)


class VaultReading(unittest.TestCase):
    """`owner_mcp.vault_reading` and `lower_reference`, with no hub: the hub's page of the vault is data, so a page
    that does not say what the rule reads is no reading (None, and the give is sent), never an error of Python."""

    PAGE = {"db": "g1", "fleet": "0123456789abcdef", "read_at": 1.0, "error": None, "program": None, "hub": None,
            "central": {"ok": True, "central": True, "pool": ["bws://AA"],
                        "grants": [{"login": "bws://BB", "agent": "worker-1", "machine": "web-1"}]},
            "machines": [{"machine": "web-1", "carrier": "worker-1", "missing": []},
                         {"machine": "web-2", "carrier": None, "missing": ["not_pinned"]}],
            "held": {"web-1": ["bws://CC"], "web-2": []}}

    def test_a_page_of_the_shape_gives_what_the_rule_reads_with_each_reference_in_lower_case(self):
        self.assertEqual(owner_mcp.vault_reading(json.loads(json.dumps(self.PAGE))),
                         (["bws://aa"], [("bws://bb", "web-1")], [("web-1", True), ("web-2", False)],
                          {"web-1": ["bws://cc"], "web-2": []}))
        # Only A to Z change: Python's own lower() would make the last letter here a final sigma.
        greek = "\N{GREEK CAPITAL LETTER ALPHA}\N{GREEK CAPITAL LETTER SIGMA}"
        self.assertEqual(owner_mcp.lower_reference("bws://AbC-" + greek), "bws://abc-" + greek)
        self.assertEqual(greek.lower(), "\N{GREEK SMALL LETTER ALPHA}\N{GREEK SMALL LETTER FINAL SIGMA}")

    def test_a_page_that_does_not_say_it_is_no_reading(self):
        def page(**changes):
            return dict(self.PAGE, **changes)

        def central(**changes):
            return page(central=dict(self.PAGE["central"], **changes))
        cases = {
            "no answer in JSON": None, "a list": [self.PAGE], "a text": "central",
            "no central": {k: v for k, v in self.PAGE.items() if k != "central"},
            "central null": page(central=None), "central a text": page(central="ok"),
            "ok false": central(ok=False), "ok 1": central(ok=1), "ok a text": central(ok="true"),
            "the hub's newest read of the vault failed": page(error="the central vault does not answer"),
            "an error that is no text": page(error=False),
            "no ok": page(central={k: v for k, v in self.PAGE["central"].items() if k != "ok"}),
            "no pool": page(central={k: v for k, v in self.PAGE["central"].items() if k != "pool"}),
            "a pool that is a text": central(pool="bws://aa"), "a reference that is a number": central(pool=[7]),
            "no grants": page(central={k: v for k, v in self.PAGE["central"].items() if k != "grants"}),
            "grants an object": central(grants={}), "a grant that is a text": central(grants=["bws://bb"]),
            "a grant with no machine": central(grants=[{"login": "bws://bb", "agent": "worker-1"}]),
            "a grant whose machine is null": central(grants=[{"login": "bws://bb", "machine": None}]),
            "a grant whose login is a number": central(grants=[{"login": 7, "machine": "web-1"}]),
            "no machines": {k: v for k, v in self.PAGE.items() if k != "machines"},
            "machines an object": page(machines={"web-1": {}}), "a machine that is a text": page(machines=["web-1"]),
            "a machine with no name": page(machines=[{"carrier": None, "missing": []}]),
            "a machine with no list of what it lacks": page(machines=[{"machine": "web-1"}]),
            "a machine whose list of what it lacks is a text": page(machines=[{"machine": "web-1", "missing": ""}]),
            "a machine whose list of what it lacks is null": page(machines=[{"machine": "web-1", "missing": None}]),
            "no held": {k: v for k, v in self.PAGE.items() if k != "held"}, "held a list": page(held=[]),
            "copies that are a text": page(held={"web-1": "bws://cc"}),
            "a copy that is a number": page(held={"web-1": [7]}),
        }
        for what, value in cases.items():
            self.assertIsNone(owner_mcp.vault_reading(value), what)


# ---- the parity check of the two programs (plan 3.3): owner_mcp.py and the program inside the Founderizer app

PARITY_FIXTURE = HERE / "app" / "Tests" / "FleetOwnerAPITests" / "Fixtures" / "owner-parity.json"
PARITY_SHA = "0123456789" * 4             # a whole commit id of an example
PARITY_REMAKE = "python3 test_owner_mcp.py --parity-fixture"
PARITY_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
PARITY_TEAM = {"sha256": "team-sha-1", "lines": [
    {"agent": "manager", "repos": {}, "tools": [], "google": {}},
    {"agent": "worker-1", "repos": {"acme/web": "read"}, "tools": ["github"],
     "google": {"gmail": {"account": "ada@example.com", "level": "read"}}},
    {"agent": "worker-2", "repos": {"acme/web": "write", "acme/api": "deploy"}, "tools": ["github", "linear"],
     "google": {"drive": {"account": "ada@example.com", "level": "write"}}}]}
PARITY_PROFILES = {"profiles": [{"agent": "worker-1", "sha256": "profile-sha-1", "sections": []},
                                {"agent": "ops lead", "sha256": "profile-sha-2", "sections": []}]}
PARITY_FILE = b"hello attachment\n"
def hub_zip(names, zip64=False, comment=b"", extra=b"", link=None):
    """A copy of these members as a hub writes one (hub.py backup_bundle: deflate, the date of 1980, no ZIP64, no
    comment, no extra field), with no time of now in it, so a fixture made twice is the same. The other words make it
    differ: zip64 (ZIP64's end records, which zipfile writes for so few members only under a limit of 1), a comment of
    the end record, an extra field of each member, link: the member of that name a symbolic link (its mode)."""
    out = io.BytesIO()
    with patch.object(zipfile, "ZIP_FILECOUNT_LIMIT", 1 if zip64 else zipfile.ZIP_FILECOUNT_LIMIT), \
            warnings.catch_warnings():
        warnings.simplefilter("ignore")             # zipfile warns of a name that comes twice
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, allowZip64=zip64) as z:
            for name in names:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type, info.extra = zipfile.ZIP_DEFLATED, extra
                if name == link:
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                z.writestr(info, b"/etc/hosts" if name == link else b"example bytes of " + name.encode())
            z.comment = comment
    return out.getvalue()


def changed(body, old, new):
    """The bytes of a copy with each `old` made `new` (the same length): a name in its member and its directory."""
    assert len(old) == len(new) and old in body
    return body.replace(old, new)


def flagged(body):
    """The copy with its first member marked as encrypted, in its local head and in its directory alike."""
    for sign, place in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        at = body.index(sign) + place
        body = body[:at] + bytes([body[at] | 1]) + body[at + 1:]
    return body


_CORE = ["fleet.json", "RESTORE.md", "fleet.sqlite3"]   # the members of each copy that a hub writes
PARITY_COPY = hub_zip(_CORE)
_HUB = hub_zip(_CORE + ["config/team.json", "config/knowledge/a/notes.md", "config/skills/ab/cd/SKILL.md",
                        "vault/central.json"])
# The tests' own temporary folders are a place where read_attachment and take_backup write: the shipped program
# writes only in the owner's folders (WRITE_FOLDERS), and only the tests widen this setting. As it is named, which is
# the form of a test's paths, as attach_file reads the path that it is given; write_refused also reads it resolved.
owner_mcp.WRITE_ROOTS_EXTRA = (tempfile.gettempdir(),)
# A home of the tests' own, empty, for each test that does not give one: the file tools read the home's links and its
# Library (owner_mcp.home_links, write_refused), and no test reads this Mac's own home for them.
owner_mcp.HOME_FOR_TESTS = tempfile.mkdtemp(prefix="owner-mcp-home-")
__import__("atexit").register(shutil.rmtree, owner_mcp.HOME_FOR_TESTS, True)
# The stand-in disk of the parity cases (VOLUMES_FOR_TESTS): a local disk on its own device, so that a case of a
# disk's folders is refused by their rule and not because the disk is not there.
PARITY_DISK = ("/Volumes/ExampleDisk", 1 << 62)
# The full case fold of the spelling compare (`case_spelling`, Swift's `caseSpelling`): one table for both programs,
# in the parity fixture's "case_spelling" (the Door area's SHOULD 6 on round 17).
PARITY_CASE_FOLDS = (("CONFIGURACI\u00d3N", "configuraci\u00f3n"), ("\u00c4RGER", "\u00e4rger"),
                     ("\u03a3\u039f\u03a6\u039f\u03a3", "\u03c3\u03bf\u03c6\u03bf\u03c3"), ("STRA\u1e9eE", "strasse"),
                     ("\u0130STANBUL", "i\u0307stanbul"), ("\u01c5", "\u01c6"), ("\ufb01le", "file"),
                     ("\uff26\uff55\uff4c\uff4c", "\uff46\uff55\uff4c\uff4c"), ("Pref\u200cerences", "preferences"),
                     ("Fish-\u00d3", "fish-\u00f3"))
# Copies that take_backup refuses, with the words of each, and copies that it keeps (both programs: the parity cases).
# A key's name in any case and in any folder (lifecycle.COPY_KEY_NAMES), also behind "." or ".." or from the root, says
# COPY_WITH_KEY; a name that is not plain says COPY_NOT_HUBS; any other name is kept (the validation of 26 November).
PARITY_KEYED = {"a member of the access key": hub_zip(_CORE + ["owner-access.key"]),
                "the access key in a folder in capitals": hub_zip(_CORE + ["copy/OWNER-ACCESS.KEY"]),
                "the access key by a backslash path": hub_zip(_CORE + ["copy\\Owner-Access.Key"]),
                "the access key in mixed case": hub_zip(_CORE + ["Owner-Access.Key"]),
                "the access key after a dot part": hub_zip(_CORE + ["./owner-access.key"]),
                "the access key after a parent's part": hub_zip(_CORE + ["a/../owner-access.key"]),
                "the access key from the root and a drive": hub_zip(_CORE + ["/C:/owner-access.key"]),
                "the access key in a folder of notes": hub_zip(_CORE + ["notes/owner-access.key"]),
                "a skill's file named owner-access.key": hub_zip(_CORE + ["config/skills/ab/cd/owner-access.key"]),
                "the public half in a folder in capitals": hub_zip(_CORE + ["a/OWNER-ACCESS.PUB"]),
                # Windows drops a name's last dots when it writes the file (the Door area's read of 390dae8ee)
                "the access key with a dot after it": hub_zip(_CORE + ["owner-access.key."]),
                "the public half with dots after it": hub_zip(_CORE + ["a/Owner-Access.Pub..."])}
PARITY_NOT_HUBS = {"a name with a drive's colon": hub_zip(_CORE + ["C:owner-access.key"]),
                   "a parent's part after the key's name": hub_zip(_CORE + ["owner-access.key/../x"]),
                   "a name from the root": hub_zip(_CORE + ["/notes.txt"]),
                   "an empty part": hub_zip(_CORE + ["a//notes.txt"]),
                   "a dot part": hub_zip(_CORE + ["./notes.txt"]),
                   "a space in a name": hub_zip(_CORE + ["my notes.txt"]),
                   # above visible ASCII: a Kelvin sign that a Mac's file system folds to "k" (the Vault area's read of
                   # 462bd384d), and DEL
                   "the key's name with a Kelvin sign": hub_zip(_CORE + ["owner-access.\u212aey"]),
                   "a DEL in a name": hub_zip(_CORE + ["notes\x7f.txt"]),
                   "a backslash in a name": hub_zip(_CORE + ["a\\notes.txt"]),
                   "a parent's part in a config path": hub_zip(_CORE + ["config/knowledge/../x.md"]),
                   "a member twice": hub_zip(_CORE + ["fleet.json"]),
                   "a NUL in a name": changed(hub_zip(_CORE + ["vault/central.json"]), b"vault/central.json",
                                              b"vault/central.jso\x00"),
                   "ZIP64's end records": hub_zip(_CORE, zip64=True),
                   "bytes before the zip": b"a hub's own bytes\n" + _HUB,
                   "bytes between its directory and its end": _HUB[:-22] + b"\0\0\0\0" + _HUB[-22:],
                   "a comment that looks like an end": hub_zip(_CORE, comment=b"PK\x05\x06"),
                   "an extra field in both heads": hub_zip(_CORE, extra=b"up\x05\x00\x01abcd"),
                   "a member marked as encrypted": flagged(_HUB),
                   "no records": hub_zip(["fleet.json", "RESTORE.md"]),
                   "no member at all": hub_zip([]),
                   "no zip": b"PK\x03\x04 a stand-in that is no zip\n"}
_START = struct.unpack("<I", _HUB[-6:-2])[0]          # where the directory begins


def raw_zip(members, local_extra=b""):
    """A zip made byte by byte, as zipfile would write it but for what each member says: (name, packed bytes, CRC-32,
    size, method, flags). So a member can say more packed bytes than its stream has. local_extra: an extra field in
    the first member's local head alone."""
    body, table = b"", b""
    for name, packed, check, whole, method, flags in members:
        name, extra = name.encode(), local_extra if not body else b""
        head = struct.pack("<HHHHHIIIHH", 20, flags, method, 0, 0x21, check, len(packed), whole, len(name), 0)
        table += b"PK\x01\x02" + struct.pack("<H", 20) + head + struct.pack("<HHHII", 0, 0, 0, 0, len(body)) + name
        body += b"PK\x03\x04" + head[:-2] + struct.pack("<H", len(extra)) + name + extra + packed
    return body + table + b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, len(members), len(members), len(table),
                                                       len(body), 0)


def stored_deflate(data):
    """A raw deflate stream of stored blocks: the same bytes on every computer, as no zlib packs them its own way."""
    pack = zlib.compressobj(0, zlib.DEFLATED, -15)
    return pack.compress(data) + pack.flush()


def gzip_and_zip(zipped):
    """One gzip of `zipped` in one stored block, whose end record's comment is the gzip's own tail (CRC-32 and size):
    a file that gunzip reads as a gzip and zipfile or unzip reads, from its end, as that zip."""
    body = zipped[:-2] + struct.pack("<H", 8)
    assert len(body) < 65536 and body[-22:-18] == b"PK\x05\x06"
    return (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff\x01" + struct.pack("<HH", len(body), len(body) ^ 0xFFFF) + body
            + struct.pack("<II", zlib.crc32(body), len(body)))


def deflated(data):
    pack = zlib.compressobj(6, zlib.DEFLATED, -15)
    return pack.compress(data) + pack.flush()


def folder_zip(members, method=zipfile.ZIP_DEFLATED):
    """A zip of a folder as Finder's Compress makes one (each member deflated, under the folder's name), with no time of
    now in it: `members` maps each name to its bytes."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, body in members.items():
            z.writestr(zipfile.ZipInfo(name, date_time=(2026, 11, 28, 0, 0, 0)), body, compress_type=method)
    return out.getvalue()


def broken_record(body, at_most=None):
    """A zip whose central directory does not read: its first central record with a wrong signature, or (at_most) the
    end record's length of the directory cut to that many bytes, so the first record's name runs past its end."""
    if at_most is None:
        return body.replace(b"PK\x01\x02", b"PK\x01\x09", 1)
    end = body.rindex(b"PK\x05\x06")
    return body[:end + 12] + struct.pack("<I", at_most) + body[end + 16:]


def hidden_member():
    """The bytes of a whole local member of the access key, as a reader of local members reads one."""
    key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nexample\n-----END OPENSSH PRIVATE KEY-----\n"
    return (b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0x21, zlib.crc32(key), len(key), len(key), 16, 0)
            + b"owner-access.key" + key)


def hidden_after_deflate():
    """A member whose packed size runs on after its deflate stream ends, with a whole member of the access key in that
    room: a reader that reads a stream to its end and then the next member (Finder's ditto) writes owner-access.key."""
    key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nexample\n-----END OPENSSH PRIVATE KEY-----\n"
    inner = (b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, 0, 0, 0, 0x21, zlib.crc32(key), len(key), len(key), 16, 0)
             + b"owner-access.key" + key)
    records = b"example records of a fleet"
    return raw_zip([(n, deflated(d), zlib.crc32(d), len(d), 8, 0) for n, d in (("fleet.json", b"{}"),
                                                                              ("RESTORE.md", b"notes"))]
                   + [("fleet.sqlite3", deflated(records) + inner, zlib.crc32(records), len(records), 8, 0)])


def junk_after(count, records=b"example records of a fleet", after=None):
    """The copy made byte by byte with `count` bytes after the end of its records' stream, inside its packed size, or the
    bytes `after` there."""
    return raw_zip([(n, deflated(d), zlib.crc32(d), len(d), 8, 0) for n, d in (("fleet.json", b"{}"),
                                                                              ("RESTORE.md", b"notes"))]
                   + [("fleet.sqlite3", deflated(records) + (after if after is not None else b"J" * count),
                       zlib.crc32(records), len(records), 8, 0)])


def honest_raw(**change):
    """The same copy with nothing after its streams: raw_zip itself writes a copy that the check keeps. change: one
    field of the first member made other (method, flags, a stored body), or local_extra."""
    members = [[n, deflated(d), zlib.crc32(d), len(d), 8, 0] for n, d in (("fleet.json", b"{}"), ("RESTORE.md", b"notes"),
                                                                         ("fleet.sqlite3", b"example records of a fleet"))]
    if "flags" in change:
        members[0][5] = change["flags"]
    if change.get("stored"):
        members[0][1], members[0][4] = b"{}", 0
    if change.get("broken"):                    # a final block of type 3, which no deflate stream has
        members[0][1] = b"\x07\x00\x00\x00"
    if change.get("crc"):                       # a CRC that is wrong in both heads alike
        members[0][2] ^= 1
    if change.get("stored_deflate"):            # stored by its method, but its bytes inflate to its size and CRC
        members[0][4] = 0
    if "whole" in change:
        members[0][3] = change["whole"]
    return raw_zip([tuple(m) for m in members], local_extra=change.get("local_extra", b""))


def local_field(body, place, value):
    """The copy with one field of its first member's local head made `value` (its directory as it was)."""
    at = body.index(b"PK\x03\x04") + place
    return body[:at] + value + body[at + len(value):]


def rebuilt(body, extra=b"", gap=b""):
    """The copy with `extra` as an extra field of its first member in the directory alone, or with `gap` between its
    first two members, the offsets of the directory and of its end made to fit, so each other rule still holds."""
    count, length, start = struct.unpack("<HII", body[-12:-2])
    directory, entries, at = body[start:start + length], [], 0
    for _ in range(count):
        name_size, extra_size, note = struct.unpack("<HHH", directory[at + 28:at + 34])
        size = 46 + name_size + extra_size + note
        entries.append(bytearray(directory[at:at + size]))
        at += size
    first_end = struct.unpack("<I", entries[1][42:46])[0]
    if extra:
        name_size = struct.unpack("<H", entries[0][28:30])[0]
        entries[0][30:32] = struct.pack("<H", len(extra))
        entries[0][46 + name_size:46 + name_size] = extra
    for entry in entries[1:]:
        entry[42:46] = struct.pack("<I", struct.unpack("<I", entry[42:46])[0] + len(gap))
    members = body[:first_end] + gap + body[first_end:start]
    table = b"".join(entries)
    end = bytearray(body[-22:])
    end[12:20] = struct.pack("<II", len(table), start + len(gap))
    return members + table + bytes(end)


PARITY_NOT_HUBS.update({
    # a reader of the local members, not of the directory, would find these
    "bytes hidden before its directory": _HUB[:_START] + b"JUNKJUNK" + _HUB[_START:-6] + struct.pack("<I", _START + 8)
                                         + _HUB[-2:],
    "a local name that is not its directory's": _HUB.replace(b"fleet.json", b"fleet.jsoX", 1),
    "bytes hidden between two members": rebuilt(_HUB, gap=b"JUNKJUNK"),
    "an extra field in its directory alone": rebuilt(_HUB, extra=b"up\x05\x00\x01abcd"),
    "a member hidden after the end of a deflate stream": hidden_after_deflate(),
    "a member that is a link": hub_zip(_CORE + ["config/skills/ab/cd/owner-access.key"],
                                       link="config/skills/ab/cd/owner-access.key"),
    # each rule of a member, alone
    "a data descriptor in both heads": honest_raw(flags=8),
    # flags that the hub's restore never reads (hub.ZIP_FLAGS_UNREAD), the same in both heads, so only the mask refuses
    "a member marked as patched data": honest_raw(flags=0x20),
    "a member marked as strongly encrypted": honest_raw(flags=0x40),
    "a stored member": honest_raw(stored=True),
    "an extra field in the local head alone": honest_raw(local_extra=b"up\x05\x00\x01abcd"),
    "a local CRC that is not its directory's": local_field(honest_raw(), 14, b"\0\0\0\0"),
    "a local size that is not its directory's": local_field(honest_raw(), 22, b"\x09\0\0\0"),
    "a local method that is not its directory's": local_field(honest_raw(), 8, b"\0\0"),
    "a broken deflate stream": honest_raw(broken=True),
    # two rules that no other case holds (the Door area's reader of HubCopyForm's parity test, 28 November 2026)
    "a copy whose CRC is wrong in both heads": honest_raw(crc=True),
    "a stored member whose bytes are a deflate stream of its stated size and CRC": honest_raw(stored_deflate=True),
    "one byte after a stream's end": junk_after(1),
    "forty bytes after a stream's end": junk_after(40),
    # Apple's decoder takes in what comes after an end in the same call: an end inside a large part, with more room
    # after it than the last bytes that go in one at a time, and a stream of much output, pin how it is read
    "a stream's end with 200,000 bytes after it": junk_after(200_000),
    "a stream of 4 MiB of output with bytes after its end": junk_after(30, records=b"\0" * (4 << 20)),
    "16 MiB of zeros with bytes after their end": junk_after(30, records=b"records" + b"\0" * (16 << 20)),
    # Door's reader of 43ab1e08a: a zero run in the window where the decoder still held output at its last call, with
    # 300 bytes after its end that begin with a whole member of the access key (ditto wrote it there)
    "4,290,000 zeros and a member of the access key after their end": junk_after(0, records=b"\0" * 4_290_000,
                                                                                after=hidden_member().ljust(300, b"\0")),
    "a member that states 4 GiB": honest_raw(whole=0xFFFFFFFF)})
PARITY_KEPT_RAW = honest_raw()
PARITY_KEPT = {"each member that a hub writes": _HUB, "the copy made byte by byte": PARITY_KEPT_RAW,
               # a flag that a restore reads (a name in UTF-8): the mask refuses no more than it must
               "a member marked as named in UTF-8": honest_raw(flags=0x800),
               # records whose free pages at their end are zeros: a long run that the decoder holds back (Vault's reader)
               "records that end in 16 MiB of zeros": junk_after(0, records=b"records" + b"\0" * (16 << 20)),
               "8 MiB of zeros and nothing after them": junk_after(0, records=b"\0" * (8 << 20)),
               # the hub releases before the app: a member that only a later hub writes is kept
               "a member that a later hub adds": hub_zip(_CORE + ["later/member.json", "notes.txt"])}
PARITY_RID = "6F1C2A3B-0000-4000-8000-00000000000A"
# stop_chat's message, and the permanent stop_uid of its press (DECISIONS.md 2.1.3): canonical UUIDs, fixed
PARITY_STOP_MESSAGE = "00000000-0000-4000-8000-0000000000aa"
PARITY_STOP_UID = "00000000-0000-4000-8000-0000000000bb"


def parity_stop_receipt(state, req, db=None):
    """The hub's 11-key receipt of a press of stop_chat (DECISIONS.md 2.1.3) for its POST, with the generation that it
    was sent with (or `db`, a masked one); None for every other request. Its request_id is the request's when the
    case gave its own (PARITY_RID), and null for one that the program made (masked, as the hub's filter can mask it:
    Rule A2), so that the fixture holds no id of chance."""
    if req["method"] != "POST":
        return None
    body = json.loads(req["body"] or b"{}")
    if body.get("db") != state["db"]:
        return parity_json(409, {"error": "hub generation changed; refresh state before sending",
                                 "code": "hub_changed_sending"})
    rid = body["request_id"] if body.get("request_id") == PARITY_RID.lower() else None
    return parity_json(200, {"ok": True, "request_id": rid, "client": "founderizer-mcp/1/x",
                             "replayed": False, "db": db or body["db"], "stop_uid": PARITY_STOP_UID,
                             "stop": {"state": "requested", "message": body["message"]}, "changed": True,
                             "closed_older": [], "closed_older_count": 0, "closed_older_truncated": False})
PARITY_SECRET = "bws://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"       # an API key of the catalog
PARITY_LOGIN = "bws://bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee"        # a login of the catalog
PARITY_MADE = "bws://cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee"         # a login of the catalog, which an agent made
PARITY_ABSENT = "bws://dddddddd-bbbb-4ccc-8ddd-eeeeeeeeeeee"       # no secret of the catalog
# The team's page of a hub with a central vault (hub.py ui_team), with the parts that grant_access reads for a give of
# a secret: the catalog (`logins`), the logins that agents made (`created_logins`: one whose job has no reference yet,
# and one that names PARITY_MADE, in upper case), and each agent's role and machine. web-1 has two workers and web-2
# has a lead; the manager is on a server of its own; worker-4 has no machine, worker-5 is on a server that the vault's
# page does not list, and worker-6 has no role.
PARITY_SERVERS = {
    "sha256": "team-sha-1",
    "logins": {PARITY_SECRET: {"title": "SHOP_API_KEY", "kind": "api_key", "env": "SHOP_API_KEY"},
               PARITY_LOGIN: {"title": "shop.example.com ops", "kind": "login"},
               PARITY_MADE: {"title": "mail.example.com ops", "kind": "login"}},
    "created_logins": [{"login": None, "agent": "worker-2", "state": "waiting"},
                       {"login": "bws://" + PARITY_MADE[6:].upper(), "agent": "worker-2", "state": "created"}],
    "lines": [{"agent": "manager", "role": "manager", "machine": "hub-1"},
              {"agent": "worker-1", "role": "worker", "machine": "web-1"},
              {"agent": "worker-2", "role": "worker", "machine": "web-1"},
              {"agent": "worker-3", "role": "lead", "machine": "web-2"},
              {"agent": "worker-4", "role": "worker"},
              {"agent": "worker-5", "role": "worker", "machine": "web-3"},
              {"agent": "worker-6", "machine": "web-1"}]}
# The one read whose 404 "not found" is no refusal: grant_access takes a hub with no page of the vault as a fleet whose
# reading cannot judge the give, and sends the grant. So the program inside the app adds no sentence of an older hub
# for it (`parity_older`).
PARITY_NO_REFUSAL = ("/ui/vault",)


def app_keyed_copy():
    """The app's copy with the fleet's access key, in the form that the app writes it (FleetRestore.swift's
    `ZipArchive.add`: a hub's copy and one more member, its name in UTF-8, flag 0x800, stored, method 0), not a hub's
    form with a key member (the Vault area's NIT 7 on 56ee74e3e)."""
    out = io.BytesIO(_HUB)
    with zipfile.ZipFile(out, "a") as copy:
        member = zipfile.ZipInfo("owner-access.key", (2026, 11, 28, 0, 0, 0))
        member.compress_type = zipfile.ZIP_STORED
        copy.writestr(member, hidden_member()[46:])
    data = bytearray(out.getvalue())        # zipfile writes the flag 0x800 only for a name that is not ASCII
    for head, flag, size_name in ((b"PK\x03\x04", 6, 26), (b"PK\x01\x02", 8, 28)):
        at = data.find(head)
        while at >= 0:
            name = at + size_name + (4 if head == b"PK\x03\x04" else 18)
            if data[name:name + 16] == b"owner-access.key":
                data[at + flag:at + flag + 2] = (0x800).to_bytes(2, "little")
            at = data.find(head, at + 4)
    return bytes(data)


APP_KEYED = app_keyed_copy()
PGP_KEY = b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nexample\n-----END PGP PRIVATE KEY BLOCK-----\n"


def two_directories():
    """A zip of the folder of copies (the app's keyed copy, deflated) after bytes that hold, at the place that its end
    record states, the directory of an ordinary file: a reader that takes the directory at the stated place reads a
    note, and unzip, which skips the bytes before the zip, reads the keyed copy (the Vault area's nit c)."""
    real = folder_zip({"Backups/founderizer-1.zip": APP_KEYED})
    end = real.rindex(b"PK\x05\x06")
    length, offset = struct.unpack("<II", real[end + 12:end + 20])
    note = raw_zip([("notes.txt", b"hello\n", zlib.crc32(b"hello\n"), 6, 0, 0)])
    head, table = note[:note.index(b"PK\x01\x02")], note[note.index(b"PK\x01\x02"):note.rindex(b"PK\x05\x06")]
    assert len(head) <= offset and len(table) <= length
    decoy = head + bytes(offset - len(head)) + table
    return decoy + bytes(offset + length - len(decoy)) + real


def comment_decoy():
    """A zip of the folder of copies (the app's keyed copy, deflated) whose end record states a directory in its own
    comment, one of an ordinary file whose member is in the comment too, while zipfile and unzip read the directory
    just before the end record, the keyed copy's (the Door area's SHOULD 4 on b4296c17f)."""
    real = folder_zip({"Backups/founderizer-1.zip": APP_KEYED})
    end = real.rindex(b"PK\x05\x06")
    count, length = struct.unpack("<HI", real[end + 10:end + 16])
    note = raw_zip([("notes.txt", b"hello\n", zlib.crc32(b"hello\n"), 6, 0, 0)])
    local, record = note[:note.index(b"PK\x01\x02")], note[note.index(b"PK\x01\x02"):note.rindex(b"PK\x05\x06")]
    record = record[:42] + struct.pack("<I", end + 22) + record[46:]          # its member at the comment's start
    comment = local + record + bytes(length - len(record))
    return real[:end] + b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, count, count, length, end + 22 + len(local),
                                                      len(comment)) + comment


def raised_offsets(body, by):
    """The zip with its end record's offset of the directory and each central record's offset of its local head raised
    by `by` bytes: past the file's end, while zipfile and unzip read the directory just before the end record and
    take each member at its offset less `by` (the Door area's SHOULD 4 on 998985ddf)."""
    end = body.rindex(b"PK\x05\x06")
    count, length, offset = struct.unpack("<HII", body[end + 10:end + 20])
    directory = bytearray(body[offset:offset + length])
    at = 0
    for _ in range(count):
        local = struct.unpack("<I", directory[at + 42:at + 46])[0]
        directory[at + 42:at + 46] = struct.pack("<I", local + by)
        at += 46 + sum(struct.unpack("<HHH", directory[at + 28:at + 34]))
    return body[:offset] + bytes(directory) + body[end:end + 16] + struct.pack("<I", offset + by) + body[end + 20:]


# Zips that attach_file reads to their members (both programs: the parity cases), by the words of each case: the first
# ones stay on this Mac, the last ones go.
ATTACH_ZIPS = {
    "a zip of the folder of copies with the app's keyed copy": folder_zip({"Backups/": b"",
                                                                           "Backups/founderizer-1.zip": APP_KEYED}),
    "a zip with a deflated zip that names the key": folder_zip({"a.zip": PARITY_KEYED["a member of the access key"]}),
    # the coordinator's validator: a key's name with spaces after it, which Windows drops (BK-S2), and a keyed copy with
    # bytes before it under a name that is no .zip, read in the later members by its last end record (BK-S1)
    "a zip with a member of the key's name and a space after it": folder_zip({"Backups/owner-access.key ": b"x"}),
    "a keyed copy with bytes before it, under a name that is no .zip": folder_zip({"c/copy.dat": b"MZ" * 9 + hub_zip(
        _CORE + ["owner-access.key"])}),
    # a .ZIP name in another case, with bytes before its zip, so that only the name rule reads it (both programs)
    "a keyed copy with bytes before it, under a .ZIP name": folder_zip({"c/INNER.ZIP": b"MZ" * 9 + hub_zip(
        _CORE + ["owner-access.key"])}),
    "a zip of a folder with a private key": folder_zip({"ssh/config": b"Host example\n",
                                                        "ssh/id": hidden_member()[46:]}),
    "a zip with a member of another method": raw_zip([("a.txt", b"BZh91AY", zlib.crc32(b"x"), 1, 12, 0)]),
    "a zip with a member that does not inflate": raw_zip([("a.txt", b"\x07\x00\x00", zlib.crc32(b"x"), 1, 8, 0)]),
    "a zip with a broken central record and a key's name": broken_record(PARITY_KEYED["a member of the access key"]),
    "a zip whose first name runs past its directory, a key's name": broken_record(
        hub_zip(["Owner-Access.Key"]), at_most=48),
    # the budget of 25 MiB inflated (the coordinator's order of 28 November 2026): a member that can hide a keyed copy
    # and does not fit stays; an ordinary file whose other members do not fit goes
    "a zip whose .zip member is past the budget": folder_zip({"Backups/big.zip": folder_zip(
        {"zeros.bin": bytes(owner_mcp.ATTACH_MAX)}, zipfile.ZIP_STORED)}),
    "a zip with a large XML member past the budget goes": folder_zip({"xl/worksheets/sheet1.xml": b"<row/>" * (
        owner_mcp.ATTACH_MAX // 6 + 1)}),
    # a member that makes more than it states is damaged, and one stated past the budget is skipped with no inflate
    # while the next is read (the Door area's read of fdbb6b276, MUST 2, for both programs)
    "a zip with a member that makes more than it states": raw_zip([("m.txt", stored_deflate(bytes(4096)), 0, 10, 8,
                                                                     0)]),
    "a zip with a member stated past the budget, before a private key": raw_zip([
        ("big.txt", stored_deflate(b""), 0, owner_mcp.ATTACH_MAX + 1, 8, 0),
        ("deploy_key", b"-----BEGIN RSA PRIVATE KEY-----\n", 0, 32, 0, 0)]),
    # a gzip whose stored bytes are a zip that reads from the file's end, its end record's comment the gzip's tail: a
    # reader of zips (zipfile, unzip) reads it, so the guard reads it as a zip too, past the gzip's head
    "a file that is a gzip and, by its end, a zip of the folder of copies": gzip_and_zip(folder_zip(
        {"Backups/founderizer-1.zip": APP_KEYED})),
    # a directory both at the place that the end record states and as far after it as the bytes before the zip: two
    # readers read two zips, so this Mac reads neither (the Vault area's nit c)
    "a zip with a decoy directory in the bytes before it": two_directories(),
    # zipfile and unzip find the last end record, also with bytes after it, and read the directory just before it
    # (the Door area's SHOULD 4 on b4296c17f)
    "a zip of the folder of copies with one byte after it": folder_zip(
        {"Backups/": b"", "Backups/founderizer-1.zip": APP_KEYED}) + b"x",
    "a zip of the folder of copies with zeros after it": folder_zip(
        {"Backups/": b"", "Backups/founderizer-1.zip": APP_KEYED}) + bytes(512),
    "a zip with a decoy directory in its comment": comment_decoy(),
    "a zip of the folder of copies with its offsets raised past its end": raised_offsets(folder_zip(
        {"Backups/": b"", "Backups/founderizer-1.zip": APP_KEYED}), 4096),
    # a record with bytes after it (loose) whose stated directory is past the file: unread when zipfile's place holds
    # a central record, and no zip when it holds none, as in the chance bytes of a photo (the Door area's read of
    # e78102e7c)
    "a loose zip of the folder of copies with its offsets raised past its end": raised_offsets(folder_zip(
        {"Backups/": b"", "Backups/founderizer-1.zip": APP_KEYED}), 4096) + b"x",
    "a photo with the chance bytes of a loose end record goes": b"\xff\xd8\xff\xe0" + bytes(2000) + b"PK\x05\x06"
        + struct.pack("<HHHHIIH", 0, 0, 1, 1, 46, 1 << 30, 0) + bytes(300) + b"\xff\xd9",
    # an end record's bytes in a member before the zip's own one: the last one in the tail is the zip's (a guard that
    # took the first would read none of its members)
    "a zip with an end record's bytes in a member before its own": folder_zip(
        {"a.bin": b"PK\x05\x06" + bytes(18), "Backups/founderizer-1.zip": APP_KEYED}, zipfile.ZIP_STORED),
    "a zip of ordinary files goes": folder_zip({"notes/": b"", "notes/a.txt": b"hello\n", "notes/b.md": b"# b\n"}),
    "a zip of a hub's copy with no key goes": folder_zip({"Backups/founderizer-1.zip": _HUB}),
    "a zip with bytes after its end goes": folder_zip({"notes/a.txt": b"hello\n"}) + b"\nmore bytes\n",
    "a zip with a broken central record goes": broken_record(hub_zip(["notes.txt"])),
    "a zip whose first name runs past its directory goes": broken_record(hub_zip(["notes.txt"]), at_most=48)}
# A tar of the folder of copies with a keyed copy (a tar keeps the zip's member names as they are), for attach_file's
# gzip case of both programs.
def tar_of(files):
    """A tar of these files {name: bytes}, with no time of now in it, so a fixture made twice is the same."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as packed:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 0
            packed.addfile(info, io.BytesIO(data))
    return out.getvalue()


def tar_named(name, form):
    """A tar of one file of four bytes under `name`, in the form `form` of tarfile (GNU: a long name in an L head; PAX:
    in an x head's path), with no time of now in it."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=form) as made:
        info = tarfile.TarInfo(name)
        info.size, info.mtime = 4, 0
        made.addfile(info, io.BytesIO(b"text"))
    return out.getvalue()


LONG_KEY_NAME = "a/" + "b" * 120 + "/owner-access.key"


def retyped(tar, kind):
    """The tar with its first head's kind changed to `kind`, and the head's sum made again."""
    head = bytearray(tar[:512])
    head[156:157], head[148:156] = kind, b" " * 8
    head[148:156] = b"%06o\0 " % sum(head)
    return bytes(head) + tar[512:]


def pax_sized(name):
    """A tar of one file whose pax head also gives its size, which replaces the size of the file's own head."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as made:
        info = tarfile.TarInfo(name)
        info.size, info.mtime, info.pax_headers = 4, 0, {"size": "4"}
        made.addfile(info, io.BytesIO(b"text"))
    return out.getvalue()


def gzip_of(data):
    """A gzip file of `data` that is the same on every computer: a fixed header (no time, OS 255) and stored deflate
    blocks, which no zlib version packs in its own way (gzip.compress takes the OS byte and the deflate of the zlib
    of the computer, so the fixture of a Mac and of Linux differed)."""
    packer = zlib.compressobj(0, zlib.DEFLATED, -15)
    return (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + packer.compress(data) + packer.flush()
            + struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF))


def cpio_of(files, form=b"070707", trailer=True):
    """A cpio of these files {name: bytes}, with no time of now in it: in the form odc (070707) of `ditto -c` and of
    Archive Utility's .cpgz, or newc (070701) or crc (070702), whose head with its name and each member are padded to
    4 bytes; with no member TRAILER!!! at its end where `trailer` is false."""
    out = b""
    for number, (name, data) in enumerate(list(files.items()) + [("TRAILER!!!", b"")] * trailer, 1):
        raw, mode = name.encode() + b"\0", 0o100644 if name != "TRAILER!!!" else 0
        if form == b"070707":
            out += b"070707" + b"%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (
                0, number, mode, 0, 0, 1, 0, 0, len(raw), len(data)) + raw + data
        else:
            head = form + b"%08X" * 13 % (number, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0) + raw
            out += head + bytes(-len(head) % 4) + data + bytes(-len(data) % 4)
    return out


def copies_cpio(form=b"070707"):
    """A cpio of a folder with Finder's zip of the folder of copies and a photo of 80 KiB of fixed bytes after it, so
    that no end record of the zip stands in the file's last 64 KiB and 22 bytes (the Door area's MUST 3 on
    998985ddf)."""
    return cpio_of({"Stuff/notes.txt": b"hi\n",
                    "Stuff/copies.zip": ATTACH_ZIPS["a zip of the folder of copies with the app's keyed copy"],
                    "Stuff/photo.jpg": bytes(80 << 10)}, form)


def fixed_gzip_of(data, damaged=False):
    """`fixed_gzip` of `data`, each run of 1,024 zeros or more as a run: small for a file of large runs."""
    parts, at = [], 0
    for run in re.finditer(rb"\0{1024,}", data):
        parts += [data[at:run.start()], run.end() - run.start()]
        at = run.end()
    return fixed_gzip(parts + [data[at:]], damaged)


def fixed_gzip(parts, damaged=False):
    """A gzip file of `parts` (each a number of zero bytes, or bytes) that is the same on every computer and small for
    a large stream: one deflate block of fixed codes (zeros as one literal and copies of 258 bytes at distance 1, other
    bytes as literals), no time, OS 255. `gzip_of` would be as large as the stream, and zlib's own deflate is not the
    same on every computer. `damaged`: its check (CRC-32) is wrong."""
    out, bits, count, crc, size = bytearray(), 0, 0, 0, 0

    def put(value, width, code=False):
        nonlocal bits, count
        if code:                                    # a code of Huffman goes in from its first bit
            value = int(format(value, f"0{width}b")[::-1], 2)
        bits |= value << count
        count += width
        while count >= 8:
            out.append(bits & 0xFF)
            bits, count = bits >> 8, count - 8

    def literal(byte):
        if byte < 144:
            put(0x30 + byte, 8, True)
        else:
            put(0x190 + byte - 144, 9, True)
    put(1, 1)                                       # the last block
    put(1, 2)                                       # of fixed codes
    for part in parts:
        if isinstance(part, int):
            if part:
                literal(0)
                for _ in range((part - 1) // 258):
                    put(0xC5, 8, True)              # the length 258 (code 285)
                    put(0, 5, True)                 # the distance 1
                for _ in range((part - 1) % 258):
                    literal(0)
            crc, size = zlib.crc32(bytes(part), crc), size + part
        else:
            for byte in part:
                literal(byte)
            crc, size = zlib.crc32(part, crc), size + len(part)
    put(0, 7, True)                                 # the end of the block
    if count:
        out.append(bits & 0xFF)
    return (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + bytes(out)
            + struct.pack("<II", crc ^ (1 if damaged else 0), size & 0xFFFFFFFF))


# A key of a Google service account as Google gives it, with example values: JSON, whose private key has "\\n" (a
# backslash and an n) in place of each line's end.
SERVICE_ACCOUNT_JSON = json.dumps({
    "type": "service_account", "project_id": "example-project",
    "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEexample\n-----END PRIVATE KEY-----\n",
    "client_email": "example@example-project.iam.gserviceaccount.com"}).encode()
# A private key's armour of 67 bytes, the longest that KEY_ARMOUR takes (40 letters and spaces between its words): a
# part of a large gzip keeps KEY_OVERLAP bytes of the one before, so this armour across an edge counts only with an
# overlap of 66 bytes or more (the Door area's SHOULD 3 on b4296c17f).
LONG_ARMOUR = b"-----BEGIN " + b"A" * 39 + b" PRIVATE KEY-----"
assert len(LONG_ARMOUR) == 67 and owner_mcp.KEY_ARMOUR.fullmatch(LONG_ARMOUR)
PARITY_TAR = tar_of({"Backups/founderizer-1.zip": hub_zip(_CORE + ["owner-access.key"])})
# A hub's copy whose database inflates past the budget: no member can hide a keyed copy, so read_attachment replaces it.
LARGE_HUB_COPY = folder_zip({"fleet.json": b"{}", "RESTORE.md": b"# Restore\n",
                             "fleet.sqlite3": b"SQLite format 3\0" + bytes(owner_mcp.ATTACH_MAX)})


def parity_state(db):
    return {"db": db, "time": 1763078400, "ui_features": sorted(set(owner_mcp.FEATURES.values()) |
                                                                set(owner_mcp.FIELD_FEATURES.values())),
            "manager_warning": None,
            "agents": [{"name": "manager", "role": "manager", "runtime": "claude", "active": True, "secret": "x"}],
            "tasks": [{"id": 1, "title": "Write the page", "state": "working", "owner": "worker-1"},
                      {"id": 2, "title": "Old", "state": "completed"}],
            "needs": [{"id": 5, "answered": False}, {"id": 6, "answered": True}],
            "goals": [{"id": 3, "title": "Launch", "state": "active"}],
            "responsibilities": [{"id": 4, "title": "Watch the site", "agent": "worker-1"}],
            "reports": list(range(1, 8))}


def parity_page(path, db):
    """The fields that api/owner_schema.py marks required in the stand-in hub's answer to a read with no facts of its
    own above, as hub.py gives them: each app decodes these answers as the generated models (the test
    `test_each_read_example_has_the_required_fields_of_its_model`). {} for a page that no case decodes."""
    parts = path.strip("/").split("/")[1:]
    fields = {
        ("chat-apps", "link"): {"state": None},
        ("chat-stops",): {"stop": {"state": "requested", "stop_uid": parts[-1]}, "closed_older": [],
                          "closed_older_count": 0, "closed_older_more": False, "next_after": None},
        ("commands",): {"request_id": parts[-1], "found": False, "state": "not_found"},
        ("costs",): {"from": 1762992000, "to": 1763078400, "unit": "list dollars", "agents": []},
        ("health",): {"ok": True, "time": 1763078400, "hub": {}, "helpers": [], "warnings": []},
        ("history",): {"more": False, "results": []},
        ("knowledge",): {"path": "a/b.md", "title": "B", "text": "Words."},
        ("machines",): {"machines": []},
        ("mobile", "chat"): {"agent": parts[-1], "items": [], "cursor": None},
        ("needs",): {"needs": [], "more": False, "next_before": None},
        ("responsibilities",): {"limits": {}, "responsibilities": []},
        ("standing",): {"standing": []},
        ("tasks",): {"tasks": [], "more": False, "next_before": None},
    }
    key = ("chat-apps", "link") if parts[0] == "chat-apps" and parts[-1] == "link" else \
        tuple(parts[:2]) if parts[0] == "mobile" else tuple(parts[:1])
    return dict({"db": db}, **fields[key]) if key in fields else {}


PARITY_REASON = "kpi-1 missing\nkpi-2 missing\n"       # the whole reason of run 4 of wake-up rule 2


def parity_one(state, req):
    """The hub's answers to three reads of one thing (SPEC-V34 3.A3, 3.A4.1 and 3.A4.4), with every key that the real
    routes give without clean_hidden: an agent that works on a message which the owner can stop (ui_team_agent_read), a
    Needs-you card (ui_needs_read) and a part of a run's reason (trigger_reason_slice). None for every other request."""
    query = {k: v[0] for k, v in urllib.parse.parse_qs(req["query"], keep_blank_values=True).items()}
    db, applied = state["db"], sorted(set(query) - {"db"})
    if req["method"] != "GET" or query.get("db") != db:
        return None
    if req["path"] == "/ui/team/agents/worker-1":
        busy = {"chats_waiting": 1, "checks": [], "desktop": None, "jobs": [], "open_tasks": []}
        waits = ["helper_without_runtime_switch", "access_not_equivalent", "settings_pending", "agent_busy"]
        other = waits[:2] + ["capability_not_supported", "account_required"] + waits[2:]
        switch = {"busy": busy, "missing": waits, "ready": False, "rules": [], "to": "claude"}
        targets = {to: dict(switch, to=to, missing=other, blockers=["linux_only"], requires_account=True)
                   for to in ("grok", "opencode")}
        return parity_json(200, {
            "db": db, "revision": "0123456789abcdef0123456789abcdef01234567", "sha256": PARITY_TEAM["sha256"],
            "agent": "worker-1", "line": {"agent": "worker-1", "role": "worker", "reports_to": "manager"},
            "settings": {
                "active": True, "model": "gpt-6.1-sol", "effort": None, "can": ["shell"], "settings_pending": True,
                "web_hosts": [], "boxes": {"offered": ["shell", "web"], "on": ["shell"], "idle": [],
                                           "stays_on": ["shell"]},
                "reported_model": None, "screen": None, "reported_screen_model": None, "title": "Support",
                "expertise": ["ops"], "account": None,
                "placement": {"machine": "web-1", "runtime": "codex", "address": "127.0.0.3",
                              "shared_with": ["worker-2"]},
                "vault": "none", "auth": {"key": False, "since": None},
                "vault_grant": {"ready": False, "missing": ["agent_without_key", "helper_without_broker_callers",
                                                            "no_vault_store"]},
                "vault_create": False, "vault_create_grant": {"ready": False, "missing": ["no_broker_access"]},
                "reviewer": False, "runtime_switch": switch,
                "switch_targets": dict(targets, claude=dict(switch, blockers=[], requires_account=False))},
            "open_tasks": 0, "partial": True, "masked": False, "chat_stop": PARITY_STOP_MESSAGE})
    if req["path"] == "/ui/needs/5":
        empty = ("add_device", "answer", "answered", "answered_by", "ask", "asked_questions", "awaits", "chose", "chosen",
                 "conversation", "details", "door_auto", "door_call", "door_fleet", "door_host", "door_script",
                 "door_script_sha256", "door_task", "door_task_id", "github_app", "github_key", "give",
                 "key_swap_server", "later_until", "next_talk_before", "pictures", "proposal", "question",
                 "recommended", "replaced_by", "run_command", "run_on", "run_output", "run_status", "secret", "steps",
                 "steps_chosen", "takeover_task", "task", "team_reason", "team_state", "todo")
        return parity_json(200, dict(
            dict.fromkeys(empty), db=db, applied=applied, id=5, card_sha256="d" * 64, title="Choose a plan",
            why="Two plans fit.", by="manager", kind="work", raised=1763078000.0, since=1763078000.0,
            options=["Yes", "No"], multi=False, clarify=True, voice=False, team=False, question_ids=[],
            details_is_door_script=False, door_script_masked=False, omitted_fields=[], versions_count=0,
            talk=[{"id": 1, "who": "manager", "text": "I am on it.", "ts": 1763078100.0, "hand": None,
                   "runtime": None}], talk_count=1, talk_more=False))
    if req["path"] == "/ui/triggers/2" and "run_id" in query:
        whole = PARITY_REASON
        if query["reason_sha256"] != hashlib.sha256(whole.encode()).hexdigest():
            return parity_json(409, {"error": "the run changed", "code": "run_changed"})
        start = int(query.get("char_offset", 0))
        text = whole[start:start + int(query.get("char_limit", 8000))]
        end = start + len(text)
        return parity_json(200, {
            "db": db, "trigger_id": 2, "run_id": int(query["run_id"]), "reason_sha256": query["reason_sha256"],
            "char_offset": start, "chars_returned": len(text), "total_chars": len(whole),
            "next_char_offset": end if end < len(whole) else None, "more": end < len(whole), "text": text,
            "applied": applied})
    return None


def parity_json(status, value):
    return status, {"Content-Type": "application/json"}, json.dumps(value).encode()


def parity_answer(state, req):
    """The stand-in hub's own answer, from the fixed facts above. A case can answer a request itself first."""
    method, path, query = req["method"], req["path"], urllib.parse.parse_qs(req["query"], keep_blank_values=True)
    db = state["db"]
    stale = parity_json(409, {"error": "hub generation changed; refresh state"})
    if method == "POST":
        if path == "/ui/attachments":
            if query.get("db") != [db]:
                return parity_json(409, {"error": "hub generation changed; refresh state before sending"})
            rid = req["headers"].get("x-fleet-request-id", "")
            if not PARITY_UUID.fullmatch(rid):
                return parity_json(400, {"error": "X-Fleet-Request-Id must be a UUID"})
            return parity_json(200, {"ok": True, "replayed": False, "id": 11, "name": req["headers"].get("x-fleet-name"),
                                     "mime": req["headers"].get("content-type"), "size": len(req["body"]),
                                     "sha256": hashlib.sha256(req["body"]).hexdigest()})
        body = json.loads(req["body"] or b"{}")
        if body.get("db") != db:
            return stale
        if path == "/ui/backups/confirm":
            return parity_json(200, {"ok": True, "backup": {"sha256": body.get("sha256"), "bytes": body.get("bytes")}})
        if path == "/ui/company":           # the hub's two values (owner API 1.349): the name, and a value of the logo
            png = body.get("png")
            return parity_json(200, {"ok": True, "replayed": False, "name": body.get("name"),
                                     "logo": hashlib.sha256(png.encode()).hexdigest()[:16] if png else None})
        return parity_json(200, {"ok": True, "route": path})
    if path == "/ui/state" and query.get("head") == ["1"]:
        # Owner API 1.256: the read of the generation and the features asks for the head, which holds no list.
        head = parity_state(db)
        return parity_json(200, {"db": db, "time": head["time"], "ui_features": head["ui_features"], "head": True})
    if path == "/ui/state":
        # Owner API 1.254: a read that asks for the window of the tasks gets the ended tasks that it leaves out as a
        # number, which fleet_overview adds to its finished tasks; the whole snapshot (fleet_read state) has none.
        older = {"older_tasks": {"before": 100, "block": 100, "mark": "100.3", "tasks": 40}} \
            if query.get("tasks") == ["window"] else {}
        return parity_json(200, dict(parity_state(db), **older))
    if query.get("db") != [db]:
        return stale
    parts = path.strip("/").split("/")
    if path.startswith("/ui/notes/"):               # memory_paging: a page of the notes, with its cursor
        paged = {"total_versions": 3, "next_before_revision": None} if "limit" in query or "before_revision" in query \
            else {}
        return parity_json(200, dict({"db": db, "agent": "a b", "text": "Notes.", "revision": 3, "versions": []},
                                     **paged))
    if path.startswith("/ui/memory/"):
        paged = {"next_before": None} if {"limit", "before_id", "q"} & set(query) else {}
        return parity_json(200, dict({"db": db, "agent": "a b", "total": 0, "lessons": []}, **paged))
    if path == "/ui/team":
        return parity_json(200, dict(PARITY_TEAM, db=db))
    if path == "/ui/profiles":
        return parity_json(200, dict(PARITY_PROFILES, db=db))
    if len(parts) == 3 and parts[1] in ("goals", "responsibilities", "triggers"):
        thing = {"goals": "goal", "responsibilities": "responsibility", "triggers": "trigger"}[parts[1]]
        lists = {"goal": ("spends", "history"), "responsibility": ("cases", "history"),
                 "trigger": ("upcoming", "runs", "history")}[thing]
        return parity_json(200, dict({"db": db, thing: {"id": int(parts[2]), "revision": 12}},
                                     **{name: [] for name in lists}))
    if path == "/ui/attachments/3":
        return 200, {"Content-Type": "text/plain; charset=utf-8", "X-Fleet-SHA256": hashlib.sha256(PARITY_FILE).hexdigest(),
                     "Content-Disposition": 'attachment; filename="notes.txt"'}, PARITY_FILE
    if path == "/ui/attachments/4":                 # no digest and no name
        return 200, {"Content-Type": "text/plain"}, PARITY_FILE
    if path == "/ui/attachments/5":
        return 200, {"Content-Type": "text/plain", "X-Fleet-SHA256": "0" * 64}, PARITY_FILE
    if parts[:2] == ["ui", "attachments"]:
        return parity_json(404, {"error": "no such attachment"})
    if path == "/ui/backup":
        return 200, {"Content-Type": "application/zip", "X-Fleet-DB": db,
                     "X-Fleet-Backup-SHA256": hashlib.sha256(PARITY_COPY).hexdigest(),
                     "Content-Disposition": 'attachment; filename="founderizer-fleet-20261114T000000Z.zip"'}, PARITY_COPY
    return parity_json(200, dict({"page": path}, **parity_page(path, db)))


# Release B of the owner MCP (SPEC-V34 3.A1.3, 3.B): the nine reads that take mcp_pack=2 on a hub with
# owner_mcp_queries, by their route.
PARITY_B_ROUTES = re.compile(r"/ui/(briefing|tasks|knowledge/list|resources|machines|servers|history|"
                             r"tasks/[0-9]+/events|mobile/chat/[^/]+)")
PARITY_B_FEATURES = ("owner_mcp_briefing", "owner_mcp_queries")


def parity_release_b(data=None, features=PARITY_B_FEATURES, applied=True, refuse=None):
    """A stand-in hub of Release B: its head lists `features`, its team's lines are PARITY_TEAM's, and each of the nine
    reads answers `data` with `applied` (each word of the request but db, as hub.py names them) unless `applied` is
    False. `refuse`: a word whose presence the hub answers with 400 "unknown parameter <word>" (a hub that went back).
    Every other request gets the stand-in hub's own answer."""
    def run(state, req):
        query = urllib.parse.parse_qs(req["query"], keep_blank_values=True)
        db = state["db"]
        if req["path"] == "/ui/state" and query.get("head") == ["1"]:
            head = parity_state(db)
            return parity_json(200, {"db": db, "time": head["time"], "head": True,
                                     "ui_features": sorted(set(head["ui_features"]) | set(features))})
        if req["method"] != "GET" or query.get("db") != [db]:
            return None
        if req["path"] == "/ui/team/lines" and "owner_mcp_briefing" in features:
            return parity_json(200, {"db": db, "sha256": PARITY_TEAM["sha256"], "masked": False,
                                     "lines": [{"agent": line["agent"]} for line in PARITY_TEAM["lines"]]})
        if not PARITY_B_ROUTES.fullmatch(req["path"]):
            return None
        if refuse and refuse in query:
            return parity_json(400, {"error": f"unknown parameter {refuse}"})
        answer = dict({"db": db}, **(data(query) if callable(data) else data or {}))
        if applied:
            answer["applied"] = sorted(set(query) - {"db"})
        return parity_json(200, answer)
    return run


def parity_vault(pool=(), grants=(), held=None, machines=("web-1", "web-2"), missing=None, **central):
    """`GET /ui/vault` of a hub with a central vault (hub.py vault_view), with the parts that grant_access reads: what
    the owner signed (`pool`, `grants`), each machine with a worker or a lead and what keeps deliveries from it
    (`missing`, by its name; nothing for a machine that takes them), and what each machine's vault holds."""
    return {"fleet": "0123456789abcdef", "read_at": PARITY_NOW, "error": None, "program": None, "hub": None,
            "central": dict({"ok": True, "central": True, "pool": list(pool), "grants": list(grants)}, **central),
            "machines": [{"machine": name, "missing": list((missing or {}).get(name, ()))} for name in machines],
            "held": dict({name: [] for name in machines}, **(held or {}))}


def parity_sample(name, schema):
    """One value of a property, from its schema alone: the same arguments every time."""
    if "enum" in schema:
        return schema["enum"][0]
    if name == "sha":                   # repo_ref's whole commit id
        return PARITY_SHA
    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next(k for k in kind if k != "null")
    if kind == "object":
        props = schema.get("properties") or {}
        return {k: parity_sample(k, v) for k, v in sorted(props.items())} if props else {"key": "value"}
    if kind == "array":
        return [parity_sample(name, schema.get("items") or {"type": "string"})]
    return {"string": f"{name}-1", "integer": 7, "boolean": True, "number": 1.5}.get(kind, f"{name}-1")


def png_chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def company_png(red=1, extra=b"", after=b"", size=64):
    """A PNG of `size` x `size` RGBA pixels, each clear but the first, whose red is `red`: a logo as a picture program
    writes one, which save_company sends as it is. `extra`: chunks before the data; `after`: bytes after IEND."""
    rows = bytearray(size * (1 + size * 4))
    rows[1], rows[4] = red, 255
    return owner_mcp.PNG_SIGNATURE + png_chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)) + extra + \
        png_chunk(b"IDAT", zlib.compress(bytes(rows))) + png_chunk(b"IEND", b"") + after


def company_sips(width, height, record, fail=()):
    """A stand-in for owner_mcp.sips_run, with sips's answers for a picture of `width` x `height`: `-g` gives its size,
    and each `-z` writes a BMP of 24 bits, of one colour, of the frame that it asks for. Each command is recorded as
    ("-g", the file that it read) or ("-z", the file that it read, the frame); a `-z` into a square of a side in
    `fail` fails, as sips fails with a file that it cannot draw."""
    def run(argv):
        if argv[0] == "-g":
            record.append(("-g", argv[-1]))
            words = f"{argv[-1]}\n  pixelWidth: {width}\n  pixelHeight: {height}\n"
            return subprocess.CompletedProcess(argv, 0, words.encode(), b"")
        at, out = argv.index("-z"), argv.index("--out")
        frame = (int(argv[at + 2]), int(argv[at + 1]))
        record.append(("-z", argv[out - 1], frame))
        if max(frame) in fail:
            return subprocess.CompletedProcess(argv, 1, b"", b"Error: Unable to render destination image")
        stride = (frame[0] * 3 + 3) // 4 * 4
        rows = (bytes((60, 30, 200)) * frame[0] + bytes(stride - frame[0] * 3)) * frame[1]
        header = struct.pack("<IiiHHIIiiII", 40, frame[0], frame[1], 1, 24, 0, len(rows), 2835, 2835, 0, 0)
        pathlib.Path(argv[out + 1]).write_bytes(b"BM" + struct.pack("<IHHI", 54 + len(rows), 0, 0, 54) + header + rows)
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    return run


def parity_cases():
    """The fixed script: each tool that both programs have, once with arguments from its schema, and the cases of the
    shared part and the nine writes. `answer(state, request)` answers a request before the stand-in hub's own."""
    cases = []

    def case(name, tool, arguments=None, answer=None, files=None, folders=(), links=None, app_lists=False,
             programs=None):
        """`links`: a symbolic link of the work folder, by its path there, to a path there (made absolute).
        `app_lists`: the one place where the two programs read the hub differently. Before an answer with a choice
        of 0 or 1 the program inside the app reads the item of the state, to see whether it is a door card
        (`AnswerDoor.press`), and that read gives it the generation too; this server, which hands no press to the
        app, reads only the head of the state for the generation (owner API 1.256). The fixture of such a case holds
        the app's read, the state with its lists, and the stand-in hub's answer to it (parity_fixture). Only for a
        case with no answer of its own: the stand-in's answer to that read is then the same at any moment.
        `programs`: a case of design 9's tools of a cloud, which call no hub but the cloud's own program
        (`parity_cloud_cases`)."""
        cases.append({"name": name, "tool": tool, "arguments": arguments or {}, "answer": answer,
                      "app_lists": app_lists, "programs": programs,
                      "setup": {"files": files or {}, "folders": list(folders), "links": links or {}}})

    # Every field from its schema, but a db (the stand-in hub's generation, so that a command bound to it goes) and
    # stop_chat's message (a UUID, as the hub takes it)
    given = {"db": "g1", "message": PARITY_STOP_MESSAGE}
    for t in owner_mcp.dump_tools()["tools"]:
        if t["kind"] in ("plain", "with_base", "with_revision"):
            props = t["inputSchema"]["properties"]
            case(f"{t['name']}: every field", t["name"],
                 {k: given.get(k) if k == "db" or (k == "message" and t["name"] == "stop_chat") else parity_sample(k, v)
                  for k, v in sorted(props.items()) if k != "request_id"})
    case("with_revision: no revision", "goal_state", {"id": 3, "action": "pause"},
         lambda s, r: parity_json(200, {"db": s["db"], "goal": {"id": 3}, "spends": [], "history": []})
         if r["path"] == "/ui/goals/3" else None)
    case("plain: the agent's own request id", "control_task", {"task": 7, "action": "pause", "request_id": PARITY_RID})
    case("plain: a part that the arguments do not give", "check_machine", {})
    case("plain: a part that is null", "check_machine", {"agent": None})
    case("plain: a part that is empty", "check_machine", {"agent": ""})
    case("plain: a part that is two dots", "check_machine", {"agent": ".."})
    case("plain: a part with / ? and %", "check_machine", {"agent": "a/b?c%d"})
    case("with_revision: no id", "duty_state", {"action": "pause"})
    case("with_base: a part that the arguments do not give", "activate_agent", {"active": True})
    # A field that replaces a whole value goes only with the client's own base; null is no base for team.json, and a
    # call with no such field reads the base, as before.
    case("with_base: a whole value with no base", "agent_settings", {"agent": "worker-1", "model": "m", "can": ["web"]})
    case("with_base: two whole values with a base of null", "agent_settings",
         {"agent": "worker-1", "expertise": ["sales"], "screen": {"model": None, "effort": None}, "base_sha256": None})
    case("with_base: no whole value and a base of null", "agent_settings",
         {"agent": "worker-1", "model": "m", "base_sha256": None})
    case("with_base: the whole lines with the client's base", "set_reporting_lines",
         {"lines": [{"agent": "manager", "role": "manager", "reports_to": None}], "base_sha256": "team-sha-0"})
    case("with_base: the whole lines with no base, on a tool with a feature", "set_reporting_lines",
         {"lines": [{"agent": "manager", "role": "manager", "reports_to": None}]})
    case("with_base: the client's base and a part that the arguments do not give", "rename_agent",
         {"name": "new-name", "base_sha256": "team-sha-0"})
    case("with_base: the client's base and a part that is two dots", "rename_agent",
         {"agent": "..", "name": "new-name", "base_sha256": "team-sha-0"})
    case("with_base: a new record with no base", "save_mcp_server", {"name": "crm", "server": {"title": "CRM"}})
    # A null that the hub takes goes as null; a null of a field whose schema takes none is left out.
    case("nulls: an agent's model and title back to the default", "agent_settings",
         {"agent": "worker-1", "model": None, "effort": None, "title": None, "account": None})
    case("nulls: a chat app account removed", "save_chat_account", {"id": "discord-worker-1", "account": None})
    case("nulls: a role with no daily limit", "save_role", {"name": "supplier", "daily": None})
    case("nulls: a role's set of access taken away", "save_role", {"name": "supplier", "access": None})
    case("nulls: a person's own note and limit taken away", "save_person", {"id": 3, "note": None, "daily": None})
    case("nulls: an agent that reports to the manager", "add_agent",
         {"server": "server-1", "agent": "scout", "runtime": "claude", "role": "worker", "reports_to": None})
    case("nulls: a null of a field that takes none is left out", "save_person",
         {"id": 3, "name": None, "blocked": None})
    # A request id that is not a UUID is refused before any request where owner_mcp.py makes none before its command.
    case("plain: a request id that is no UUID, on a tool with a feature", "check_releases", {"request_id": "not-one"})
    case("with_base: the client's base and a request id that is no UUID", "rename_agent",
         {"agent": "worker-1", "name": "new-name", "base_sha256": "team-sha-0", "request_id": "not-one"})
    # The four reads.
    case("fleet_overview", "fleet_overview")
    case("fleet_overview: a page refused", "fleet_overview", None,
         lambda s, r: parity_json(403, {"error": "is not owner's machine"}) if r["path"] == "/ui/servers" else None)
    # A word that the page does not read is refused before any request (PAGE_TAKES): lessons' before_revision,
    # trigger's after, and machines' agent and id; standing reads both of its words; owner_chat sends its time cursor whole (a since
    # that the program cut or dropped reads the wrong page), and takes no after.
    # memory_paging: notes sends limit=10 unless the call gives one (PAGE_RULES.defaults); lessons pages and searches
    for args in ({"page": "health"}, {"page": "notes", "agent": "a b", "limit": 5}, {"page": "notes", "agent": "a b"},
                 {"page": "notes", "agent": "a b", "before_revision": 7},
                 {"page": "lessons", "agent": "a b", "limit": 3, "before_id": 9, "q": "smoke check"},
                 {"page": "lessons", "agent": "a b", "before_revision": 2}, {"page": "lessons", "agent": "a b"},
                 {"page": "trigger", "id": 2, "after": 9}, {"page": "knowledge", "path": "a/b.md"},
                 {"page": "chat_link", "name": "wa 1"}, {"page": "goal"}, {"page": "nothing"},
                 {"page": "notes", "agent": "a/b"}, {"page": "machines", "agent": "worker-1", "id": 3},
                 {"page": "standing", "agent": "a b", "limit": 5}, {"page": "machines", "agent": None, "limit": 0},
                 {"page": "machines", "limit": False}, {"page": "chat_link", "name": "wa 1", "agent": "x"},
                 {"page": "events", "id": 5, "since": 100, "after": 2, "machine": None},
                 {"page": "owner_chat", "agent": "manager", "since": 1792134000.25},
                 {"page": "owner_chat", "agent": "manager", "after": 3}):
        case(f"fleet_read: {json.dumps(args, sort_keys=True)}", "fleet_read", args)
    # Release A's pages (SPEC-V34 3.A3, 3.A4, DECISIONS.md 2.1.3): a cursor or a slice goes only with the caller's
    # db, and with that db alone; a slice only with its digest, and a word of a slice only with the slice; whole
    # numbers in their bounds; a request_id and a stop_uid as UUIDs; the receipt of a command is read with the
    # client's label (X-Fleet-Client); a yes or a no goes as 1 or 0. The stand-in hub has no owner_mcp_briefing, so
    # no clean_hidden goes.
    for args in ({"page": "chat_stop", "stop_uid": PARITY_STOP_UID.upper(), "db": "g1", "limit": 5},
                 {"page": "chat_stop", "stop_uid": PARITY_STOP_UID},
                 {"page": "chat_stop", "stop_uid": "not-a-uuid", "db": "g1"},
                 {"page": "command", "request_id": PARITY_RID},
                 {"page": "command", "request_id": PARITY_RID, "db": "g0"},
                 {"page": "needs", "before": 3}, {"page": "needs", "before": 0, "db": "g1"},
                 {"page": "needs", "agent": "worker-1", "state": "open", "limit": 5},
                 {"page": "trigger", "id": 2, "run_id": 4, "db": "g1"},
                 {"page": "trigger", "id": 2, "char_offset": 10, "db": "g1"},
                 {"page": "trigger", "id": 2, "before": 0},
                 {"page": "trigger", "id": 2, "history_limit": 0, "include_runs": False, "compact_reasons": True},
                 {"page": "goal", "id": 3, "revision_only": True},
                 {"page": "goal", "id": 3, "revision_only": "yes"},
                 {"page": "task_detail", "id": 9223372036854775807, "holds_after": 9223372036854775808, "db": "g1"},
                 {"page": "profiles", "agent": "worker-1", "include_text": False},
                 {"page": "responsibilities", "summary": True, "limit": 2, "before": 7, "db": "g1"}):
        case(f"fleet_read: {json.dumps(args, sort_keys=True)}", "fleet_read", args)
    # Three reads of one thing that the hub answers (parity_one): each app decodes them as TeamAgent, Need and
    # TriggerReasonSlice.
    case("Release A: an agent with a message that the owner can stop", "fleet_read",
         {"page": "team_agent", "agent": "worker-1"}, parity_one)
    case("Release A: one Needs-you card", "fleet_read", {"page": "need", "id": 5}, parity_one)
    case("Release A: a part of the reason of a run", "fleet_read",
         {"page": "trigger", "id": 2, "run_id": 4, "char_offset": 6, "char_limit": 7, "db": "g1",
          "reason_sha256": hashlib.sha256(PARITY_REASON.encode()).hexdigest()}, parity_one)
    # Release B (SPEC-V34 3.A1.3, 3.A2.3, 3.B): each word is checked before any request (whole numbers up to 2^63-1, words
    # that go one at a time, a slice with its digest and the caller's db alone, a word of a slice only with it, a
    # cursor of its own section, the values that a word takes).
    for args in ({"page": "events", "id": 9223372036854775808}, {"page": "events", "id": 5, "after": -1},
                 {"page": "events", "id": 5, "tail": True, "after": 3}, {"page": "events", "id": 5, "char_offset": 3},
                 {"page": "events", "id": 5, "event_id": 9, "db": "g1"},
                 {"page": "events", "id": 5, "event_id": 9, "payload_sha256": "a" * 64, "db": "g1", "limit": 3},
                 {"page": "owner_chat", "agent": "worker-1", "since": 5, "before_cursor": "b"},
                 {"page": "owner_chat", "agent": "worker-1", "item_kind": "message"},
                 {"page": "owner_chat", "agent": "worker-1", "item_id": 3, "item_kind": "message",
                  "item_sha256": "a" * 64, "db": "g1"},
                 {"page": "owner_chat", "agent": "worker-1", "item_id": "x", "item_kind": "report",
                  "item_sha256": "a" * 64, "db": "g1"},
                 {"page": "resources", "after_id": "repo:a", "section": "repo_accounts", "db": "g1"},
                 {"page": "resources", "section": "all"}, {"page": "servers", "after_name": "a"},
                 {"page": "servers", "after_name": "a", "after_app": "b", "db": "g1"},
                 {"page": "tasks", "day": "today", "since": 5}, {"page": "tasks", "held": "yes"},
                 {"page": "tasks", "state": "open"}, {"page": "tasks", "before": 0, "db": "g1"},
                 {"page": "knowledge_list", "after_path": "a.md"}):
        case(f"fleet_read: {json.dumps(args, sort_keys=True)}", "fleet_read", args)
    for args in ({"refs": "TR-1", "query": "x"}, {"refs": ",".join(f"TR-{i}" for i in range(11))},
                 {"record_id": 4, "db": "g1"}, {"record_index": 0, "record_sha256": "a" * 64, "db": "g1"},
                 {"query": "x", "char_offset": 4}, {"ref_limit": 9223372036854775808}, {"include_tools": "yes"}):
        case(f"search_history: {json.dumps(args, sort_keys=True)}", "search_history", args)
    # On a hub of before Release B (no owner_mcp_queries), the two new pages go with no mcp_pack; a 404 "not found" of
    # such a page names the feature.
    case("fleet_read: tasks, a hub of before Release B", "fleet_read", {"page": "tasks", "agent": "worker-1"})
    case("fleet_read: tasks, a hub with no such route", "fleet_read", {"page": "knowledge_list"},
         lambda s, r: parity_json(404, {"error": "not found"}) if r["path"] == "/ui/knowledge/list" else None)
    # On a hub of Release B: mcp_pack=2 and clean_hidden=1 on the nine reads, held and resumable as true or false, a
    # cursor or a slice with the caller's db alone, a page with more is not complete, and a search leaves out tool
    # records unless the caller asks for them.
    release_b = parity_release_b
    case("Release B: fleet_overview", "fleet_overview", None,
         release_b({"agents": {"items": [{"name": "manager"}], "count": 1}}))
    for args, data in (
            ({"page": "tasks", "agent": "worker-1", "state": "working,input-required", "held": True,
              "resumable": False, "limit": 2}, {"tasks": [{"id": 9, "title": "Write"}], "more": True,
                                                "next_before": 9}),
            ({"page": "tasks", "before": 9, "db": "g1"}, {"tasks": [], "more": False}),
            ({"page": "knowledge_list", "prefix": "plans/", "query": "launch"},
             {"owner": [{"path": "plans/launch.md"}], "internal": [], "total_owner": 1, "total_internal": 0,
              "more": False}),
            ({"page": "resources", "section": "repo_accounts", "after_account": "acme", "limit": 5, "db": "g1"},
             {"sha256": "team-sha-1", "resources": [], "repo_accounts": [{"account": "acme-2"}],
              "repo_accounts_more": True}),
            ({"page": "machines", "agent": "worker-1", "limit": 1}, {"machines": [{"name": "web-1"}], "more": True,
                                                                    "next_after_name": "web-1"}),
            ({"page": "servers", "section": "apps", "after_app": "crm", "db": "g1"},
             {"time": 1763078400, "servers": [], "apps": []}),
            ({"page": "events", "id": 5, "after": 3}, {"task": 5, "events": [{"id": 4}]}),
            ({"page": "events", "id": 5, "tail": True, "limit": 2},
             {"task": 5, "events": [{"id": 8}, {"id": 9}], "more_before": True}),
            ({"page": "events", "id": 5, "event_id": 7, "payload_sha256": "a" * 64, "char_offset": 0,
              "char_limit": 100, "db": "g1"}, {"event_id": 7, "text": "part", "more": True}),
            ({"page": "owner_chat", "agent": "worker-1", "before_cursor": "c1", "limit": 3},
             {"agent": "worker-1", "items": [{"id": "m-1", "text_truncated": True}], "more_before": False}),
            ({"page": "owner_chat", "agent": "worker-1", "item_id": "m-1", "item_kind": "message",
              "item_sha256": "b" * 64, "char_offset": 10, "db": "g1"}, {"text": "rest", "more": False}),
            ({"page": "owner_chat", "agent": "worker-1", "item_id": 12, "item_kind": "report",
              "item_sha256": "b" * 64, "db": "g1"}, {"text": "report", "more": False})):
        case(f"Release B: fleet_read: {json.dumps(args, sort_keys=True)}", "fleet_read", args, release_b(data))
    for args in ({"query": "launch"}, {"query": "launch", "include_tools": True}, {"query": "x", "kind": "tool"},
                 {"query": "x", "exclude_kind": "memory"}, {"refs": "TR-1,CR-2"}, {"cursor": "abc", "db": "g1"},
                 {"record_id": 4, "record_sha256": "c" * 64, "char_offset": 2, "char_limit": 8, "db": "g1"},
                 {"ref": "TR-3", "record_index": 0, "record_sha256": "c" * 64, "db": "g1"}):
        case(f"Release B: search_history: {json.dumps(args, sort_keys=True)}", "search_history", args,
             release_b({"results": [], "more": False}))
    # A hub that went back: an answer without mcp_pack in applied, or a 400 to the adapter's own words, gives the page
    # of before whole; a caller's Release B word that the hub did not apply is refused.
    case("Release B: a hub that did not apply mcp_pack", "fleet_read", {"page": "machines"},
         release_b({"machines": [{"name": "web-1"}]}, applied=False))
    case("Release B: a hub that refuses mcp_pack", "fleet_read", {"page": "servers"},
         release_b({"time": 1763078400, "servers": [], "apps": []}, refuse="mcp_pack"))
    case("Release B: a word that the hub did not apply", "fleet_read", {"page": "machines", "agent": "worker-1"},
         release_b({"machines": []}, applied=False))
    case("Release B: the briefing of a hub that went back", "fleet_overview", None,
         release_b({"agents": {"items": [], "count": 0}}, refuse="mcp_pack"))
    # An agent's name in another case (SPEC-V34 3.B4.1): the configured agent from the team's lines; send_message
    # refuses a name that no configured agent has, with their names; a read refused for its agent adds the names.
    case("Release B: tasks of an agent in capitals", "fleet_read", {"page": "tasks", "agent": "Worker-1"},
         release_b({"tasks": [], "more": False}))
    case("Release B: see_costs of an agent in capitals", "see_costs", {"agent": "WORKER-2"})
    case("Release B: send_message to an agent in capitals", "send_message", {"text": "x", "recipient": "Worker-1"})
    case("Release B: send_message to no such agent", "send_message", {"text": "x", "recipient": "worker-9"})
    case("Release B: send_message with no recipient", "send_message", {"text": "x", "recipient": None})
    case("Release B: the owner's chat of no such agent", "fleet_read", {"page": "owner_chat", "agent": "ghost"},
         lambda s, r: parity_json(404, {"error": "no such agent"}) if r["path"] == "/ui/mobile/chat/ghost" else None)
    # stop_chat (DECISIONS.md 2.1): its message is a UUID; its own request_id goes only with db or from the journal;
    # the press goes with the generation that it was made on, never read again after a 409.
    receipt = parity_stop_receipt
    case("stop_chat: a press with no request_id", "stop_chat", {"agent": "worker-1", "message": PARITY_STOP_MESSAGE},
         lambda s, r: receipt(s, r))
    case("stop_chat: a press with its own request_id and db", "stop_chat",
         {"agent": "worker-1", "message": PARITY_STOP_MESSAGE, "request_id": PARITY_RID, "db": "g1"},
         lambda s, r: receipt(s, r))
    case("stop_chat: its own request_id with no db", "stop_chat",
         {"agent": "worker-1", "message": PARITY_STOP_MESSAGE, "request_id": PARITY_RID})
    case("stop_chat: a message that is no UUID", "stop_chat", {"agent": "worker-1", "message": "m-1"})
    case("stop_chat: a name that is no agent's", "stop_chat", {"agent": "Worker 1", "message": PARITY_STOP_MESSAGE})
    case("stop_chat: a request_id of false", "stop_chat",
         {"agent": "worker-1", "message": PARITY_STOP_MESSAGE, "request_id": False, "db": "g1"})
    case("stop_chat: no such agent", "stop_chat",
         {"agent": "worker-9", "message": PARITY_STOP_MESSAGE, "request_id": PARITY_RID, "db": "g1"},
         lambda s, r: parity_json(404, {"error": "no such agent", "code": "no_such_agent"})
         if r["method"] == "POST" else None)
    case("stop_chat: a generation that changed", "stop_chat",
         {"agent": "worker-1", "message": PARITY_STOP_MESSAGE, "db": "g0"})
    case("stop_chat: a receipt of another generation", "stop_chat",
         {"agent": "worker-1", "message": PARITY_STOP_MESSAGE, "request_id": PARITY_RID, "db": "g1"},
         lambda s, r: receipt(s, r, db="[Registered login removed]"))
    # A revision command with its own request_id (SPEC-V34 3.A2.3): with db, the read and the command go with that
    # db alone; without db and with no entry of the journal, nothing goes.
    case("trigger_state: its own request_id and db", "trigger_state",
         {"id": 2, "action": "pause", "request_id": PARITY_RID, "db": "g1"})
    case("goal_state: its own request_id with no db", "goal_state",
         {"id": 3, "action": "pause", "request_id": PARITY_RID})
    case("duty_state: a db of another generation", "duty_state", {"id": 4, "action": "pause", "db": "g0"})
    case("duty_state: a db that is empty", "duty_state", {"id": 4, "action": "pause", "db": ""})
    case("search_history", "search_history", {"agent": "worker-1", "query": "a b", "limit": 3})
    case("see_costs", "see_costs", {"from": "2026-11-01", "minimum": 3})
    # The shared part of a command.
    case("send_message", "send_message", {"text": "Launch the site.", "recipient": "manager"})
    case("send_message: the agent's own request id", "send_message", {"text": "Again.", "request_id": PARITY_RID})
    case("send_message: a request id that is no UUID", "send_message", {"text": "x", "request_id": "not-one"})
    case("send_message: with attachments", "send_message",
         {"text": "See this.", "attachments": [11], "replaces_request_id": PARITY_RID.lower()})

    def moved_once(state, req):
        if req["method"] == "POST" and state.setdefault("moved", 0) == 0:
            state["moved"], state["db"] = 1, "g2"
            return parity_json(409, {"error": "hub generation changed; refresh state"})
        return None
    case("send_message: a new generation, read again once", "send_message", {"text": "x"}, moved_once)
    case("send_message: a second new generation is given back", "send_message", {"text": "x"},
         lambda s, r: parity_json(409, {"error": "hub generation changed; refresh state"})
         if r["method"] == "POST" else None)
    case("send_message: team.json moved", "send_message", {"text": "x"},
         lambda s, r: parity_json(409, {"error": "team.json changed", "sha256": "team-sha-2"})
         if r["method"] == "POST" else None)
    case("send_message: the owner address", "send_message", {"text": "x"},
         lambda s, r: parity_json(403, {"error": "is not owner's machine"}) if r["method"] == "POST" else None)
    case("send_message: a hub in trouble", "send_message", {"text": "x"},
         lambda s, r: (502, {"Content-Type": "text/html"}, b"<html>Bad gateway</html>")
         if r["method"] == "POST" else None)
    case("send_message: no text", "send_message", {})
    # A branch handoff (repo_ref): its commit id is needed before any request; the hub's handoff comes back as it is,
    # and one of an older hub (null, or none: "every field" above) as not_checked.
    for tool, more in (("send_message", {"text": "Go on."}), ("steer_task", {"task": 7, "text": "Go on."})):
        ref = {"repo": "acme/web", "branch": "feat/x", "sha": PARITY_SHA}
        for words, bad in (("no sha", {k: v for k, v in ref.items() if k != "sha"}), ("a short sha", dict(ref, sha="0123456")),
                           ("a sha in capitals", dict(ref, sha="A" * 40)), ("a sha of null", dict(ref, sha=None)),
                           ("a sha and a new line", dict(ref, sha=PARITY_SHA + "\n")), ("a text", "feat/x")):
            case(f"{tool}: a handoff with {words}", tool, dict(more, repo_ref=bad))
        for state in ("in_branch", "not_in_branch", "not_on_github", "branch_missing", "not_checked", None):
            handoff = {"state": state, "words": f"The hub's own words: “{state}”."} if state else None
            case(f"{tool}: the hub's handoff {state}", tool, dict(more, repo_ref=ref),
                 lambda s, r, handoff=handoff: parity_json(200, {"ok": True, "handoff": handoff})
                 if r["method"] == "POST" else None)
    case("answer_needs_you: a choice", "answer_needs_you", {"need": 4, "choice": 1}, app_lists=True)
    case("answer_needs_you: choices", "answer_needs_you", {"need": 4.0, "choices": [0, 2]})
    case("answer_needs_you: words", "answer_needs_you", {"need": "5", "answer": "Yes, but later."})
    case("answer_needs_you: steps", "answer_needs_you", {"need": 6, "steps": [0, 2]})
    # Files go with words or alone, as in the app; beside a choice or choices they are refused before any request, and
    # an empty list is no file (Python's truth, which the program inside the app copies).
    case("answer_needs_you: words with files", "answer_needs_you",
         {"need": 5, "answer": "Here it is.", "attachments": [11, 12]})
    case("answer_needs_you: files alone", "answer_needs_you", {"need": 5, "attachments": [11]})
    case("answer_needs_you: a choice with a file", "answer_needs_you", {"need": 4, "choice": 0, "attachments": [11]})
    case("answer_needs_you: choices with a file", "answer_needs_you",
         {"need": 4, "choices": [0, 2], "attachments": [11]})
    case("answer_needs_you: a choice with an empty list", "answer_needs_you",
         {"need": 4, "choice": 1, "attachments": []}, app_lists=True)
    # A file id that is no list is a file too (truth, not form), a choice of null is no choice, and the refusal of a
    # file beside a choice comes before the refusal of a need that is no number.
    case("answer_needs_you: a choice with a file id that is no list", "answer_needs_you",
         {"need": 4, "choice": 0, "attachments": 11})
    case("answer_needs_you: words with files and a choice of null", "answer_needs_you",
         {"need": 5, "answer": "Here.", "choice": None, "attachments": [11]})
    case("answer_needs_you: a need that is no number, with a choice and a file", "answer_needs_you",
         {"need": "five", "choice": 0, "attachments": [11]})
    case("answer_needs_you: a need that is no number", "answer_needs_you", {"need": "five", "answer": "x"})
    case("decline_secret_request", "decline_secret_request", {"need": 6, "reason": "Not now."})
    case("decline_secret_request: no reason", "decline_secret_request", {"need": 6})
    # save_profile.
    sections = [{"key": "responsible", "title": "Responsible for", "text": "The site."}]
    read = "profile-sha-0"         # the client's own read, older than the stand-in hub's page
    case("save_profile", "save_profile", {"agent": "worker-1", "sections": sections, "base_sha256": read})
    case("save_profile: a name with a space", "save_profile",
         {"agent": " ops lead ", "sections": sections, "base_sha256": read})
    case("save_profile: an agent that does not exist", "save_profile",
         {"agent": "ghost", "sections": sections, "base_sha256": read})
    case("save_profile: no agent", "save_profile", {"sections": sections, "base_sha256": read})
    case("save_profile: a part that is two dots", "save_profile", {"agent": "..", "sections": sections})
    # The base is the client's read, and null is the base of an agent with no profile yet; with none, no request.
    case("save_profile: no base", "save_profile", {"agent": "worker-1", "sections": sections})
    case("save_profile: a base of null", "save_profile",
         {"agent": "worker-1", "sections": sections, "base_sha256": None})
    # grant_access, each kind.
    for name, args in (("repo", {"resource": "repo:acme/web", "agent": "worker-1", "level": "write"}),
                       ("repo, null ends a hold", {"resource": "repo:acme/web", "agent": "worker-2", "level": None}),
                       ("repo, a new holder", {"resource": "repo:acme/new", "agent": "manager", "level": "read"}),
                       ("tool", {"resource": "tool:github", "agent": "manager", "level": "use"}),
                       ("tool, null ends a hold", {"resource": "tool:github", "agent": "worker-2", "level": None}),
                       ("secret", {"resource": "secret:bws://0000-test", "agent": "worker-1", "level": "read"}),
                       ("secret, null", {"resource": "secret:bws://0000-test", "agent": "worker-1", "level": None}),
                       ("drive", {"resource": "drive:ada@example.com", "agent": "worker-1", "level": "write"}),
                       ("gmail", {"resource": "gmail:ada@example.com", "agent": "worker-2", "level": "send"}),
                       ("gmail, null", {"resource": "gmail:ada@example.com", "agent": "worker-1", "level": None}),
                       ("server is refused", {"resource": "server:web-1", "agent": "worker-1", "level": "fix"}),
                       ("a bad kind", {"resource": "disk:one", "agent": "worker-1", "level": "read"}),
                       ("no what", {"resource": "repo:", "agent": "worker-1", "level": "read"}),
                       ("no agent", {"resource": "repo:acme/web", "level": "read"}),
                       ("the agent's own request id", {"resource": "repo:acme/web", "agent": "worker-1",
                                                       "level": "read", "request_id": PARITY_RID})):
        case(f"grant_access: {name}", "grant_access", args)
    folders = {"sha256": "x", "resources": [{"id": "drive:ada@example.com", "kind": "drive", "folders": [
        {"id": "Abc-Folder_01", "holders": [{"agent": "worker-2", "level": "read"}]}]}]}
    case("grant_access: a folder of a Drive account", "grant_access",
         {"resource": "drive:Ada@example.com", "agent": "worker-1", "level": "write",
          "folder": "https://drive.google.com/drive/folders/Abc-Folder_01?usp=sharing"},
         lambda s, r: parity_json(200, folders) if r["path"] == "/ui/resources" else None)
    case("grant_access: a folder with another kind", "grant_access",
         {"resource": "gmail:ada@example.com", "agent": "worker-1", "level": "read", "folder": "Abc-Folder_01"})
    case("grant_access: a team read with no lines", "grant_access",
         {"resource": "repo:acme/web", "agent": "worker-1", "level": "read"},
         lambda s, r: parity_json(200, {"sha256": "x"}) if r["path"] == "/ui/team" else None)
    # grant_access, a give of a secret: each step of its rule (owner_mcp.secret_reaches). The cases above run on a
    # stand-in hub whose page of the vault has no `central`, so their grant goes as before, after one read. The
    # stand-in takes each grant that reaches it, so a give that is sent ends in its answer to the POST.
    give = {"resource": "secret:" + PARITY_SECRET, "agent": "worker-1", "level": "use"}

    def vault(team=PARITY_SERVERS, **page):
        """A hub with a central vault: its page of the vault (`parity_vault`), and its page of the team."""
        page = parity_vault(**page)
        return lambda s, r: parity_json(200, page) if r["path"] == "/ui/vault" else \
            parity_json(200, team) if r["path"] == "/ui/team" else None

    def vault_page(page):
        return lambda s, r: page if r["path"] == "/ui/vault" else None

    def team_without(key):
        return {k: v for k, v in PARITY_SERVERS.items() if k != key}

    def signed(agent, machine):
        return {"login": PARITY_SECRET, "agent": agent, "machine": machine}
    # Step 1: the page of the vault cannot judge the give, so it is sent after the one read.
    case("grant_access: a secret, a hub with no page of the vault", "grant_access", give,
         vault_page(parity_json(404, {"error": "not found"})))
    case("grant_access: a secret, a hub that refuses the read of the vault", "grant_access", give,
         vault_page(parity_json(403, {"error": "is not owner's machine"})))
    case("grant_access: a secret, a fleet with no central vault", "grant_access", give,
         vault_page(parity_json(200, dict(parity_vault(), central=None,
                                          error="no central vault answers on this hub"))))
    case("grant_access: a secret, a vault with no good reading", "grant_access", give, vault(ok=False))
    case("grant_access: a secret, a page whose newest read of the vault failed", "grant_access", give,
         vault_page(parity_json(200, dict(parity_vault(), error="the central vault does not answer"))))
    for what, page in (
            ("no object", parity_json(200, ["central"])),
            ("no JSON", (200, {"Content-Type": "text/html"}, b"<html>The vault</html>")),
            ("a pool that is a text", parity_json(200, dict(parity_vault(), central={
                "ok": True, "pool": PARITY_SECRET, "grants": []}))),
            ("a reference that is a number", parity_json(200, parity_vault(pool=[7]))),
            ("grants that are an object", parity_json(200, dict(parity_vault(), central={
                "ok": True, "pool": [], "grants": {PARITY_SECRET: "web-1"}}))),
            ("a grant with no machine", parity_json(200, parity_vault(
                grants=[{"login": PARITY_SECRET, "agent": "worker-1"}]))),
            ("machines that are an object", parity_json(200, dict(parity_vault(), machines={"web-1": {}}))),
            ("a machine with no name", parity_json(200, dict(parity_vault(), machines=[
                {"carrier": None, "missing": []}]))),
            ("a machine with no list of what it lacks", parity_json(200, dict(parity_vault(), machines=[
                {"machine": "web-1"}, {"machine": "web-2", "missing": []}]))),
            ("a machine whose list of what it lacks is a text", parity_json(200, dict(parity_vault(), machines=[
                {"machine": "web-1", "missing": "not_pinned"}, {"machine": "web-2", "missing": []}]))),
            ("no list of what the vaults hold", parity_json(200, dict(parity_vault(), held=None))),
            ("copies that are a text", parity_json(200, parity_vault(held={"web-1": PARITY_SECRET})))):
        case(f"grant_access: a secret, a page of the vault with {what}", "grant_access", give, vault_page(page))
    # Step 2: a secret of the pool goes with no read of the team. References are compared in lower case.
    case("grant_access: a secret of the pool", "grant_access", give, vault(pool=[PARITY_SECRET]))
    case("grant_access: a secret of the pool, with its reference in upper case", "grant_access",
         dict(give, resource="secret:bws://" + PARITY_SECRET[6:].upper()), vault(pool=[PARITY_SECRET]))
    case("grant_access: a secret of the pool, which the hub names in upper case", "grant_access", give,
         vault(pool=["bws://" + PARITY_SECRET[6:].upper()]))
    # Step 3a: the hub answers in its own words for a secret that its catalog does not have, and for a level that
    # does not fit the secret. A team's page with no catalog cannot judge, so the give is sent too.
    case("grant_access: a secret that the catalog does not have", "grant_access",
         dict(give, resource="secret:" + PARITY_ABSENT), vault())
    case("grant_access: a secret, a reference of a wrong form", "grant_access",
         dict(give, resource="secret:sealed:3"), vault())
    case("grant_access: a secret at read that is a login", "grant_access",
         dict(give, resource="secret:" + PARITY_LOGIN, level="read"), vault())
    case("grant_access: a secret at read whose entry has no kind", "grant_access", dict(give, level="read"),
         vault(team=dict(PARITY_SERVERS, logins={PARITY_SECRET: {"title": "SHOP_API_KEY"}})))
    for what, level in (("a word that is no level of a secret", "write"), ("an empty text", ""), ("a number", 7),
                        ("true", True)):
        case(f"grant_access: a secret, a level that is {what}", "grant_access", dict(give, level=level), vault())
    for what, team in (("no catalog", team_without("logins")),
                       ("a catalog that is a list", dict(PARITY_SERVERS, logins=[PARITY_SECRET])),
                       ("an entry of the catalog that is no object",
                        dict(PARITY_SERVERS, logins={PARITY_SECRET: "SHOP_API_KEY"})),
                       ("no object", ["lines"])):
        case(f"grant_access: a secret, a team's page with {what}", "grant_access", give, vault(team=team))
    # Step 3b: a secret that an agent made is not judged. A team's page with no list of them cannot judge.
    case("grant_access: a secret that an agent made", "grant_access",
         dict(give, resource="secret:" + PARITY_MADE), vault())
    for what, team in (("no list of the logins that agents made", team_without("created_logins")),
                       ("such a list that is an object", dict(PARITY_SERVERS, created_logins={})),
                       ("an entry of that list that is no object",
                        dict(PARITY_SERVERS, created_logins=[PARITY_LOGIN]))):
        case(f"grant_access: a secret, a team's page with {what}", "grant_access", give, vault(team=team))
    case("grant_access: a secret, entries of that list that name no reference", "grant_access", give,
         vault(team=dict(PARITY_SERVERS, created_logins=[{"login": 7}, {"agent": "worker-2"}, {"login": None}])))
    # Step 3c: the hub answers for an agent that its lines do not have, and it writes the grant for one with no
    # machine. The door is no agent of the lines.
    for what, agent in (("an agent that the list does not have", "ghost"), ("the door", "door"),
                        ("an agent with no server", "worker-4")):
        case(f"grant_access: a secret, {what}", "grant_access", dict(give, agent=agent), vault())
    case("grant_access: a secret, a server that is an empty text", "grant_access", give,
         vault(team=dict(PARITY_SERVERS, lines=[{"agent": "worker-1", "role": "worker", "machine": ""}])))
    # Step 3d: only a worker and a lead are judged.
    case("grant_access: a secret, the manager on a server of its own", "grant_access", dict(give, agent="manager"),
         vault())
    case("grant_access: a secret, the manager on a server that it shares with workers", "grant_access",
         dict(give, agent="manager"),
         vault(team=dict(PARITY_SERVERS, lines=[{"agent": "manager", "role": "manager", "machine": "web-1"},
                                                {"agent": "worker-1", "role": "worker", "machine": "web-1"}])))
    case("grant_access: a secret, an agent with no role", "grant_access", dict(give, agent="worker-6"), vault())
    case("grant_access: a secret, a role that is no text", "grant_access", give,
         vault(team=dict(PARITY_SERVERS, lines=[{"agent": "worker-1", "role": ["worker"], "machine": "web-1"}])))
    case("grant_access: a secret, a lead with nothing signed and no copy", "grant_access",
         dict(give, agent="worker-3"), vault())
    # Step 3e: a server that the vault's page does not list, and one that takes no deliveries now.
    case("grant_access: a secret, a worker on a server that the page of the vault does not list", "grant_access",
         dict(give, agent="worker-5"), vault())
    for what, lacks in (("without its pin", ["not_pinned"]), ("with another pin", ["pin_mismatch"]),
                        ("whose vault no agent can reach", ["no_broker_access", "not_pinned"])):
        case(f"grant_access: a secret, a server {what}", "grant_access", give, vault(missing={"web-1": lacks}))
    # Steps 4 and 5: a grant signed for the agent's server, and a copy that its vault holds.
    case("grant_access: a secret, a grant signed for another agent on the same server", "grant_access", give,
         vault(grants=[signed("worker-2", "web-1")]))
    case("grant_access: a secret, a grant signed only for another server", "grant_access", give,
         vault(grants=[signed("worker-3", "web-2"), signed("worker-1", "web-2")]))
    case("grant_access: a secret, a copy in the vault of the agent's server", "grant_access", give,
         vault(held={"web-1": ["bws://" + PARITY_SECRET[6:].upper()]}))
    case("grant_access: a secret, a copy only in the vault of another server", "grant_access", give,
         vault(held={"web-2": [PARITY_SECRET]}))
    # Step 6, and an end of a hold in the same state.
    case("grant_access: a secret, nothing signed and no copy", "grant_access", give, vault())
    case("grant_access: a secret at read, nothing signed and no copy", "grant_access", dict(give, level="read"),
         vault())
    case("grant_access: a secret that is a login, nothing signed and no copy", "grant_access",
         dict(give, resource="secret:" + PARITY_LOGIN), vault())
    case("grant_access: a secret, null in the state that refuses a give", "grant_access", dict(give, level=None),
         vault())
    # Text as Python reads it. Only A to Z are lowered, so a reference with a Greek capital sigma at its end is neither
    # of the two forms that a whole lower() can give it: the catalog has it as it is, and the pool has those two. And a
    # server's name is compared by code points: the team's name with one composed letter is not the vault's name with
    # that letter in two code points, so the page of the vault does not list the agent's server.
    sigma = "bws://\N{GREEK CAPITAL LETTER ALPHA}\N{GREEK CAPITAL LETTER SIGMA}"
    case("grant_access: a secret, a reference with letters that are not ASCII", "grant_access",
         dict(give, resource="secret:" + sigma),
         vault(team=dict(PARITY_SERVERS, logins={sigma: {"title": "A login", "kind": "login"}}),
               pool=["bws://\N{GREEK SMALL LETTER ALPHA}\N{GREEK SMALL LETTER FINAL SIGMA}",
                     "bws://\N{GREEK SMALL LETTER ALPHA}\N{GREEK SMALL LETTER SIGMA}"]))
    case("grant_access: a secret, a server's name in another Unicode form", "grant_access", give,
         vault(team=dict(PARITY_SERVERS, lines=[
             {"agent": "worker-1", "role": "worker", "machine": "caf\N{LATIN SMALL LETTER E WITH ACUTE}"}]),
               machines=("cafe\N{COMBINING ACUTE ACCENT}",)))
    # The two reads, when they fail: a new generation is read again once, a second one is the program's own error, and
    # a read of the team that is refused, or whose lines have another shape, stops the give in the words of that read.
    case("grant_access: a secret, a new generation at the read of the vault, read again once", "grant_access", give,
         lambda s, r: (s.update(db="g2", moved=1), parity_json(409, {"error": "hub generation changed; refresh "
                                                                              "state"}))[1]
         if r["path"] == "/ui/vault" and not s.get("moved") else None)
    case("grant_access: a secret, a second new generation at the read of the vault", "grant_access", give,
         vault_page(parity_json(409, {"error": "hub generation changed; refresh state"})))
    case("grant_access: a secret, a hub that refuses the read of the team", "grant_access", give,
         lambda s, r: parity_json(200, parity_vault()) if r["path"] == "/ui/vault" else
         parity_json(403, {"error": "is not owner's machine"}) if r["path"] == "/ui/team" else None)
    for what, team in (("no lines", team_without("lines")),
                       ("a server that is no text",
                        dict(PARITY_SERVERS, lines=[{"agent": "worker-1", "role": "worker", "machine": 7}]))):
        case(f"grant_access: a secret, a team read with {what}", "grant_access", give, vault(team=team))
    # share_resource.
    case("share_resource: with max", "share_resource", {"resource": "repo:acme/web", "max": "write"})
    case("share_resource: with max and to", "share_resource", {"resource": "tool:github", "max": "use", "to": "workers"})
    case("share_resource: without max", "share_resource", {"resource": "repo:acme/web"})
    # share_resource, a standing for a secret: each step of its rule (owner_mcp.standing_reaches). A standing that is
    # judged makes two reads (the vault's page, the team, whose one read also gives the command its base) and the
    # command; the stand-in takes each command that reaches it.
    share = {"resource": "secret:" + PARITY_SECRET, "max": "use"}
    # Step 1: the page of the vault cannot judge the standing, so it is sent.
    case("share_resource: a secret, a hub with no page of the vault", "share_resource", share,
         vault_page(parity_json(404, {"error": "not found"})))
    case("share_resource: a secret, a hub that refuses the read of the vault", "share_resource", share,
         vault_page(parity_json(403, {"error": "is not owner's machine"})))
    case("share_resource: a secret, a fleet with no central vault", "share_resource", share,
         vault_page(parity_json(200, dict(parity_vault(), central=None, error="no central vault answers on this hub"))))
    case("share_resource: a secret, a vault with no good reading", "share_resource", share, vault(ok=False))
    case("share_resource: a secret, a page whose newest read of the vault failed", "share_resource", share,
         vault_page(parity_json(200, dict(parity_vault(), error="the central vault does not answer"))))
    case("share_resource: a secret, a page of the vault with no object", "share_resource", share,
         vault_page(parity_json(200, ["central"])))
    # Step 2: the pool. The resource is read as the hub reads it: with spaces around it and in capitals.
    case("share_resource: a secret of the pool", "share_resource", share, vault(pool=[PARITY_SECRET]))
    case("share_resource: a secret of the pool, a resource with spaces and capitals", "share_resource",
         dict(share, resource=" \tSECRET:bws://" + PARITY_SECRET[6:].upper() + " "), vault(pool=[PARITY_SECRET]))
    case("share_resource: a secret of the pool, which the hub names in upper case", "share_resource", share,
         vault(pool=["bws://" + PARITY_SECRET[6:].upper()]))
    # Step 3a: the hub answers in its own words.
    case("share_resource: a secret that the catalog does not have", "share_resource",
         dict(share, resource="secret:" + PARITY_ABSENT), vault())
    case("share_resource: a secret with no reference", "share_resource", dict(share, resource="secret:"), vault())
    for what, most in (("a word that is no level of a secret", "write"), ("an empty text", ""), ("a number", 7),
                       ("true", True), ("a list", ["use"])):
        case(f"share_resource: a secret, a max that is {what}", "share_resource", dict(share, max=most), vault())
    for what, team in (("no catalog", team_without("logins")),
                       ("a catalog that is a list", dict(PARITY_SERVERS, logins=[PARITY_SECRET])),
                       ("an entry of the catalog that is no object",
                        dict(PARITY_SERVERS, logins={PARITY_SECRET: "SHOP_API_KEY"}))):
        case(f"share_resource: a secret, a team's page with {what}", "share_resource", share, vault(team=team))
    # Step 3b: a secret that an agent made is not judged, and a team's page with no list of them cannot judge.
    case("share_resource: a secret that an agent made", "share_resource",
         dict(share, resource="secret:" + PARITY_MADE), vault())
    for what, team in (("no list of the logins that agents made", team_without("created_logins")),
                       ("such a list that is an object", dict(PARITY_SERVERS, created_logins={})),
                       ("an entry of that list that is no object",
                        dict(PARITY_SERVERS, created_logins=[PARITY_LOGIN]))):
        case(f"share_resource: a secret, a team's page with {what}", "share_resource", share, vault(team=team))
    # Steps 4, 5 and 6: for any server.
    case("share_resource: a secret, a grant signed for any server", "share_resource", share,
         vault(grants=[signed("worker-3", "web-2")]))
    case("share_resource: a secret, a grant signed only for the door", "share_resource", share,
         vault(grants=[signed("door", "door")]))
    case("share_resource: a secret, a grant for the door and one for a server", "share_resource", share,
         vault(grants=[signed("door", "door"), signed("worker-3", "web-2")]))
    case("share_resource: a secret, a copy in the vault of any server", "share_resource", share,
         vault(held={"web-2": ["bws://" + PARITY_SECRET[6:].upper()]}))
    for what, lacks in (("without its pin", ["not_pinned"]), ("with another pin", ["pin_mismatch"])):
        case(f"share_resource: a secret, a server {what}", "share_resource", share, vault(missing={"web-2": lacks}))
    # Step 7: refused. A fleet with no worker and no lead has no server in the page of the vault.
    case("share_resource: a secret, nothing signed and no copy", "share_resource", share, vault())
    case("share_resource: a secret at read, nothing signed and no copy", "share_resource", dict(share, max="read"),
         vault())
    case("share_resource: a secret that is a login, nothing signed and no copy", "share_resource",
         dict(share, resource="secret:" + PARITY_LOGIN), vault())
    case("share_resource: a secret, a resource with spaces and capitals, nothing signed", "share_resource",
         dict(share, resource=" Secret:BWS://" + PARITY_SECRET[6:].upper()), vault())
    case("share_resource: a secret, a fleet with no worker and no lead", "share_resource", share, vault(machines=()))
    case("share_resource: a secret, entries of the list of made logins that name no reference", "share_resource",
         share, vault(team=dict(PARITY_SERVERS, created_logins=[{"login": 7}, {"agent": "worker-2"}])))
    # What the rule never touches, in the state that refuses a standing: taking the entry back, another kind, and a
    # resource that is no text.
    case("share_resource: a secret, no max in the state that refuses a standing", "share_resource",
         {"resource": share["resource"]}, vault())
    case("share_resource: a secret, null max in the state that refuses a standing", "share_resource",
         dict(share, max=None), vault())
    for resource, most in (("repo:acme/web", "write"), ("tool:github", "use"), ("drive:ada@example.com", "read"),
                           ("gmail:ada@example.com", "read"), ("secrets:" + PARITY_SECRET, "use")):
        case(f"share_resource: {resource.partition(':')[0]} in the state that refuses a standing", "share_resource",
             {"resource": resource, "max": most}, vault())
    case("share_resource: a resource that is no text", "share_resource", {"resource": 7, "max": "use"}, vault())
    # The two reads, when they fail, and a team's page with no base.
    case("share_resource: a secret, a new generation at the read of the vault, read again once", "share_resource",
         share, lambda s, r: (s.update(db="g2", moved=1), parity_json(409, {"error": "hub generation changed; "
                                                                                     "refresh state"}))[1]
         if r["path"] == "/ui/vault" and not s.get("moved") else None)
    case("share_resource: a secret, a second new generation at the read of the vault", "share_resource", share,
         vault_page(parity_json(409, {"error": "hub generation changed; refresh state"})))
    case("share_resource: a secret, a hub that refuses the read of the team", "share_resource", share,
         lambda s, r: parity_json(200, parity_vault()) if r["path"] == "/ui/vault" else
         parity_json(403, {"error": "is not owner's machine"}) if r["path"] == "/ui/team" else None)
    case("share_resource: a secret of the pool, a team's page with no base", "share_resource", share,
         vault(pool=[PARITY_SECRET], team=team_without("sha256")))
    # attach_file.
    files = {"note.txt": "hello\n", "a.png": "png", "b.PNG": "png", "c.jpg": "jpg", "d.jpeg": "jpeg", "e.gif": "gif",
             "f.pdf": "pdf", "g.md": "# md\n", "h.csv": "a,b\n", "i.json": "{}", "j.zip": "zip", "k.qqq": "qqq",
             "noext": "x", ".png": "hidden", "résumé 日本.txt": "name"}
    for name in files:
        case(f"attach_file: {name}", "attach_file", {"path": f"<tmp>/{name}"}, files=files)
    case("attach_file: a media type given", "attach_file", {"path": "<tmp>/k.qqq", "mime": " text/plain "}, files=files)
    case("attach_file: the agent's own request id", "attach_file", {"path": "<tmp>/note.txt", "request_id": PARITY_RID},
         files=files)
    case("attach_file: a request id that is no UUID", "attach_file", {"path": "<tmp>/note.txt", "request_id": "nope"},
         files=files)
    case("attach_file: a new generation, read again once", "attach_file", {"path": "<tmp>/note.txt"},
         lambda s, r: (s.update(db="g2", moved=1), parity_json(409, {"error": "hub generation changed; refresh state "
                                                                              "before sending"}))[1]
         if r["method"] == "POST" and not s.get("moved") else None, files=files)
    case("attach_file: a file that is not there", "attach_file", {"path": "<tmp>/missing.txt"})
    case("attach_file: a folder", "attach_file", {"path": "<tmp>/dl"}, folders=["dl"])
    case("attach_file: too large", "attach_file", {"path": "<tmp>/big.bin"},
         files={"big.bin": {"sparse": owner_mcp.ATTACH_MAX + 1}})
    case("attach_file: no path", "attach_file", {"path": "  "})
    # attach_file never sends a key to the hub (the supervisor's order of 28 November 2026): by its name, by a link's
    # end, by its bytes; the folders of the home are in CopyWithAccessKey and OwnerNamedFileTests. Base64, so that the
    # fixture holds no key's armour as text.
    armour = {"base64": base64.b64encode(hidden_member()[46:]).decode()}
    case("attach_file: the fleet's access key by its name", "attach_file", {"path": "<tmp>/keys/OWNER-ACCESS.KEY"},
         files={"keys/OWNER-ACCESS.KEY": "x"})
    case("attach_file: a Keychain export", "attach_file", {"path": "<tmp>/login.p12"}, files={"login.p12": "x"})
    case("attach_file: a private key's armour", "attach_file", {"path": "<tmp>/notes.txt"}, files={"notes.txt": armour})
    case("attach_file: the app's copy with the key", "attach_file", {"path": "<tmp>/latest.zip"},
         files={"latest.zip": {"base64": base64.b64encode(APP_KEYED).decode()}})
    case("attach_file: a link to a key's name", "attach_file", {"path": "<tmp>/mine.txt"},
         files={"keys/owner-access.pub": "ssh-ed25519 AAAA example"}, links={"mine.txt": "keys/owner-access.pub"})
    case("attach_file: a zip with a deflated key member", "attach_file", {"path": "<tmp>/keyed.zip"},
         files={"keyed.zip": {"base64": base64.b64encode(PARITY_KEYED["a member of the access key"]).decode()}})
    case("attach_file: a hub's copy with no key goes", "attach_file", {"path": "<tmp>/copy.zip"},
         files={"copy.zip": {"base64": base64.b64encode(_HUB).decode()}})
    case("attach_file: a public key's armour goes", "attach_file", {"path": "<tmp>/public.pem"},
         files={"public.pem": "-----BEGIN PUBLIC KEY-----\nexample\n-----END PUBLIC KEY-----\n"})
    for name in ("login.keychain", "cert.PFX", "server.ppk", "release.JKS", "app.keystore"):
        case(f"attach_file: a key file by its ending, {name}", "attach_file", {"path": f"<tmp>/{name}"},
             files={name: "x"})
    case("attach_file: a PGP private key's armour", "attach_file", {"path": "<tmp>/secret.asc"},
         files={"secret.asc": {"base64": base64.b64encode(PGP_KEY).decode()}})
    # A zip is read to its members, a zip in it included (the Door area's read of f5f7928e6: Finder's Compress of the
    # folder of copies holds the app's keyed copy deflated, with no key's name and no armour in its bytes).
    for words, body in ATTACH_ZIPS.items():
        case(f"attach_file: {words}", "attach_file", {"path": "<tmp>/sent.zip"},
             files={"sent.zip": {"base64": base64.b64encode(body).decode()}})
    for words, body in (("a tar.gz of the folder of copies", gzip_of(PARITY_TAR)),
                        ("a cut gzip file", gzip_of(b"hello world\n" * 99)[:-12]),
                        ("two gzip members, the second a tar of the folder of copies",
                         gzip_of(b"hi") + gzip_of(PARITY_TAR)),
                        ("a tar.gz of ordinary files", gzip_of(tar_of({"notes/a.txt": b"hello\n"}))),
                        # Archive Utility's .cpgz of a folder with Finder's zip of the folder of copies and a photo
                        # after it (the Door area's MUST 2 on b4296c17f and MUST 3 on 998985ddf), also of newc and crc
                        ("a .cpgz of a folder with a zip of the folder of copies", fixed_gzip_of(copies_cpio())),
                        ("a .cpgz of newc of the same", fixed_gzip_of(copies_cpio(b"070701"))),
                        ("a .cpgz of crc of the same", fixed_gzip_of(copies_cpio(b"070702"))),
                        # a large stream, in the gzip of fixed codes that is the same on every computer: the longest
                        # armour across the edge of two parts, and a stream damaged after an armour (the Door area's
                        # SHOULD 3 and nit 5)
                        ("a large gzip with the longest armour across the edge of two parts",
                         fixed_gzip([owner_mcp.ATTACH_MAX + 1 + (1 << 20) - 66, LONG_ARMOUR, 9])),
                        ("a large gzip damaged after a key's armour",
                         fixed_gzip([owner_mcp.ATTACH_MAX + 9, LONG_ARMOUR], damaged=True))):
        case(f"attach_file: {words}", "attach_file", {"path": "<tmp>/sent.tar.gz"},
             files={"sent.tar.gz": {"base64": base64.b64encode(body).decode()}})
    # A plain tar, by its heads (the Vault area's read of 058ab0406, S5)
    for words, body in (("a tar of the folder of copies", PARITY_TAR),
                        ("a tar with a long name of GNU of the key", tar_named(LONG_KEY_NAME, tarfile.GNU_FORMAT)),
                        ("a tar with a long name of pax of the key", tar_named(LONG_KEY_NAME, tarfile.PAX_FORMAT)),
                        ("a tar with a size of pax", pax_sized("notes/a.txt")),
                        ("a tar with a folder that has bytes", retyped(tar_of({"copies/x": b"PK\x03\x04"}), b"5")),
                        ("a cpio with the key's name", b"070707" + bytes(70) + b"Backups/x/owner-access.key\0"),
                        ("a cpio of ordinary files", cpio_of({"notes/a.txt": b"hello\n"})),
                        ("a cpio of newc of ordinary files", cpio_of({"notes/a.txt": b"hello\n"}, b"070701")),
                        ("a cpio of crc of ordinary files", cpio_of({"notes/a.txt": b"hello\n"}, b"070702")),
                        ("a cpio cut short", cpio_of({"notes/a.txt": b"hello\n"})[:-30]),
                        ("a cpio whose head does not read", b"070707" + bytes(70) + b"notes/a.txt\0hello\n"),
                        ("a cpio of a Java key store", cpio_of({"release.jks": b"k"})),
                        ("a cpio with a zip of the folder of copies", copies_cpio()),
                        ("a cpio that ends with no trailer", cpio_of({"notes/a.txt": b"hello\n"}, trailer=False)),
                        ("a tar of ordinary files", tar_of({"notes/a.txt": b"hello\n"})),
                        # the packings that this Mac does not unpack, by their heads, and a .tgz in a tar one level
                        # down, in the gzip of fixed codes, which shows no name (Vault's read of rounds 13 and 14)
                        ("a .tar.bz2 of the folder of copies", bz2.compress(PARITY_TAR)),
                        ("the head of a .tar.xz of the folder of copies", b"\xfd7zXZ\x00" + PARITY_TAR),
                        ("the head of a .7z of the folder of copies", b"7z\xbc\xaf\x27\x1c" + PARITY_TAR),
                        ("a tar with a .tgz of the folder of copies",
                         tar_of({"b/copies.tgz": fixed_gzip_of(PARITY_TAR)})),
                        ("a .tgz in a .tgz in a tar", tar_of({"a.tgz": fixed_gzip_of(tar_of({
                            "b.tgz": fixed_gzip_of(PARITY_TAR)}))})),
                        ("a tar with a .tgz past the file's budget", tar_of({"big.tgz": fixed_gzip_of(
                            bytes(owner_mcp.ATTACH_MAX + 1))})),
                        ("a tar with an ordinary .gz photo", tar_of({"p/photo.jpg.gz": fixed_gzip_of(
                            b"\xff\xd8\xff\xe0" + bytes(5000))})),
                        # zstd, lzip and UDIF (Vault's V8), lz4 and LZMA alone by their heads, a member by its name,
                        # and a .tgz and a disk image in a zip (the Door area's SHOULD 4 on round 15)
                        ("the head of a .zst", b"\x28\xb5\x2f\xfd" + bytes(24)),
                        ("the head of a .lz", b"LZIP\x01" + bytes(24)),
                        ("a UDIF disk image by its trailer", bytes(4096) + b"koly" + bytes(508)),
                        ("the head of an .lz4", b"\x04\x22\x4d\x18" + bytes(24)),
                        ("the head of an .lzma", b"\x5d\x00\x00\x80\x00" + bytes(24)),
                        ("a tar with a .dmg member by its name", tar_of({"b/disk.dmg": b"plain"})),
                        ("a zip with a .tgz of the folder of copies", folder_zip({"b/copies.tgz": fixed_gzip_of(
                            PARITY_TAR)})),
                        ("a zip with a disk image under another name", folder_zip({"b/disk.bin": bytes(4096) + b"koly"
                                                                                  + bytes(508)}))):
        case(f"attach_file: {words}", "attach_file", {"path": "<tmp>/sent.tar"},
             files={"sent.tar": {"base64": base64.b64encode(body).decode()}})
    # attach_file reads a file only in the owner's places (the Door area's finding A26, its SHOULD 4, 5 and 7): by the
    # path as the agent gave it, before it looks for a file there, and by the real path of the open file, before it
    # reads a byte. The files of the home are made through the work folder ("../home"), which both runners take.
    case("attach_file: a link out of a place", "attach_file", {"path": "<tmp>/mine.txt"},
         files={"../home/notes/a.txt": "notes\n"}, links={"mine.txt": "../home/notes/a.txt"})
    case("attach_file: a file of the home outside the places", "attach_file", {"path": "~/notes/a.txt"},
         files={"../home/notes/a.txt": "notes\n"})
    case("attach_file: a link with a dot folder in its own path", "attach_file", {"path": "<tmp>/.aws/credentials"},
         files={"notes.txt": "notes\n"}, folders=[".aws"], links={".aws/credentials": "notes.txt"})
    # a Library folder only after a Users/<name> pair (another home), and the owner's own and a Unity project's go (the
    # coordinator's BK12-S1); a key of a Google service account in JSON (Vault)
    case("attach_file: another home's Library folder in a place", "attach_file",
         {"path": "<tmp>/old-mac/Users/someone/Library/a.plist"}, files={"old-mac/Users/someone/Library/a.plist": "x"})
    case("attach_file: the owner's own Library folder in ~/Documents goes", "attach_file",
         {"path": "~/Documents/Library/x.txt"}, files={"../home/Documents/Library/x.txt": "notes\n"})
    case("attach_file: a Unity project's Library folder goes", "attach_file",
         {"path": "~/Documents/Game/Library/x.txt"}, files={"../home/Documents/Game/Library/x.txt": "notes\n"})
    # a Mac's Library, by its next name: Finder's copy of a home in ~/Documents/<name> (the Door area's MUST 2 on
    # 998985ddf); a Unity project's Library goes
    for words, name in (("Firefox's logins", "Application Support/Firefox/Profiles/x/logins.json"),
                        ("Safari's cookies", "Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"),
                        ("Messages' chats", "Messages/chat.db")):
        case(f"attach_file: {words} in a copy of a home", "attach_file",
             {"path": f"~/Documents/old-home/Library/{name}"},
             files={f"../home/Documents/old-home/Library/{name}": "x"})
    case("attach_file: a Unity project's package in its Library goes", "attach_file",
         {"path": "~/Documents/Game/Library/PackageCache/x.txt"},
         files={"../home/Documents/Game/Library/PackageCache/x.txt": "notes\n"})
    # the other children of a Mac's Library by the next name, and a dot name after a code point that the disk leaves
    # out of a name (the coordinator's mutant of round 15)
    for child in ("LaunchAgents", "Keychains", "Cookies", "Safari", "Mail", "Accounts", "Group Containers",
                  "LaunchDaemons"):
        case(f"attach_file: Library/{child} in a copy of a home", "attach_file",
             {"path": f"~/Documents/old-home/Library/{child}/a"})
    case("attach_file: a dot folder after a code point that the disk leaves out", "attach_file",
         {"path": "~/Documents/\u200c.ssh/id_ed25519"})
    # a Mac's Library by what it holds (the coordinator's BK14-M1, the Door area's MUST B on e78102e7c): a copy of a
    # home whose next name after Library is none of the twelve, "Library 2" and "Library (old)", a renamed copy that
    # holds Preferences and Application Support, three children; a project's Sources and a Unity project's go
    for words, name, beside in (
            ("Thunderbird's logins in a copy of a home", "old-home/Library/Thunderbird/Profiles/x/logins.json",
             ["old-home/Library/Preferences/com.example.plist"]),
            ("WebKit's data in a copy of a home", "old-home/Library/WebKit/x/data.db",
             ["old-home/Library/Preferences/com.example.plist"]),
            ("a folder named Library 2 with Application Support", "Library 2/Firefox/places.sqlite",
             ["Library 2/Application Support/keep"]),
            ("a folder named Library (old) with Preferences", "Library (old)/Thunderbird/x.db",
             ["Library (old)/Preferences/keep"]),
            ("a renamed copy with Preferences and Application Support", "settings-copy/Thunderbird/x.db",
             ["settings-copy/Preferences/keep", "settings-copy/Application Support/keep"]),
            ("a folder with four of a Library's children, Preferences among them", "stuff/notes.txt",
             ["stuff/Cookies/keep", "stuff/Safari/keep", "stuff/Mail/keep", "stuff/Preferences/keep"]),
            ("a project's Sources with Accounts, Messages and Preferences goes", "Proj/Sources/Accounts/a.swift",
             ["Proj/Sources/Messages/b.swift", "Proj/Sources/Preferences/c.swift"]),
            ("a project's Sources with Accounts, Messages and Mail goes", "Proj/Sources/Accounts/a.swift",
             ["Proj/Sources/Messages/b.swift", "Proj/Sources/Mail/c.swift"]),
            ("an iOS backup in a folder of ~/Documents", "phone/x/Manifest.db", ["phone/x/Status.plist"]),
            ("Messages' chats in a folder of ~/Documents", "chats/chat.db", ["chats/Attachments/a.jpg"]),
            ("Mail's V10 in a folder of ~/Documents", "mail-copy/V10/MailData/x", []),
            ("Hugging Face's token beside its hub", "hf/token", ["hf/hub/keep"]),
            ("a project's Sources with Preferences and Accounts goes", "App/Sources/Preferences/View.swift",
             ["App/Sources/Accounts/Login.swift"]),
            ("a Unity project's ScriptAssemblies goes", "Game/Library/ScriptAssemblies/Game.dll",
             ["Game/Library/PackageCache/keep"])):
        case(f"attach_file: {words}", "attach_file", {"path": f"~/Documents/{name}"},
             files={f"../home/Documents/{one}": "x\n" for one in [name] + beside})
    # a place that a link of the home's own settings leads to, by a file link and a folder link, for a read and a
    # write (the Door area's MUST 1 on 998985ddf)
    case("attach_file: the target of a file link of the home's settings", "attach_file",
         {"path": "<tmp>/dotfiles/zshrc"}, files={"dotfiles/zshrc": "x"}, links={"../home/.zshrc": "dotfiles/zshrc"})
    case("attach_file: a file in a folder that a link of the home leads to", "attach_file",
         {"path": "<tmp>/aws/credentials"}, files={"aws/credentials": "x"}, links={"../home/.aws": "aws"})
    # the links of the home's settings by a walk (the Door area's MUST A and C on e78102e7c, Vault's read of rounds
    # 13 and 14): MobileSync's Backup at depth in ~/Library, ~/.aws/credentials in a real ~/.aws
    case("attach_file: a file that MobileSync's Backup leads to", "attach_file", {"path": "<tmp>/backup/Manifest.db"},
         files={"backup/Manifest.db": "x", "../home/Library/Application Support/MobileSync/keep.txt": "x"},
         links={"../home/Library/Application Support/MobileSync/Backup": "backup"})
    case("attach_file: the target of ~/.aws/credentials in a real ~/.aws", "attach_file",
         {"path": "<tmp>/secrets/aws"}, files={"secrets/aws": "x", "../home/.aws/config": "x"},
         links={"../home/.aws/credentials": "secrets/aws"})
    case("attach_file: a service account's key in JSON", "attach_file",
         {"path": "~/Downloads/example-project-123456.json"},
         files={"../home/Downloads/example-project-123456.json": {
             "base64": base64.b64encode(SERVICE_ACCOUNT_JSON).decode()}})
    case("attach_file: a .pkg by its name, whatever its bytes", "attach_file", {"path": "<tmp>/Installer.pkg"},
         files={"Installer.pkg": "plain text\n"})
    # a browser's store of cookies by its name (the Door area's SHOULD 7 on round 17); a recipe named Cookies goes
    case("attach_file: Safari's Cookies.binarycookies", "attach_file", {"path": "<tmp>/Cookies.binarycookies"},
         files={"Cookies.binarycookies": "cook"})
    case("attach_file: a browser's Cookies database", "attach_file", {"path": "<tmp>/old/Cookies"},
         files={"old/Cookies": {"base64": base64.b64encode(owner_mcp.SQLITE_HEAD + bytes(84)).decode()}})
    case("attach_file: a recipe named Cookies goes", "attach_file", {"path": "<tmp>/recipes/Cookies"},
         files={"recipes/Cookies": "Two cups of flour\n"})
    case("attach_file: a disk's Users folder at depth", "attach_file",
         {"path": "/Volumes/ExampleDisk/old-mac/Users/someone/notes.txt"})
    case("attach_file: a file of iCloud Drive goes", "attach_file",
         {"path": "~/Library/Mobile Documents/com~apple~CloudDocs/a.txt"},
         files={"../home/Library/Mobile Documents/com~apple~CloudDocs/a.txt": "notes\n"})
    case("attach_file: the hub refuses the type", "attach_file", {"path": "<tmp>/k.qqq"},
         lambda s, r: parity_json(415, {"error": "this type cannot be attached"}) if r["method"] == "POST" else None,
         files=files)
    # save_company (owner API 1.349). No case makes a picture, which needs macOS's sips here and the system's picture
    # code there: those have tests of their own (test_teams_company.Picture with no sips, test_teams_company_sips with
    # it, OwnerCompanyTests).
    company = {"logo.png": {"base64": base64.b64encode(company_png()).decode()}}
    case("save_company: a name", "save_company", {"name": "Example Labs"})
    case("save_company: no name", "save_company", {"name": None})
    case("save_company: a logo that is a PNG of 64 x 64 already", "save_company", {"logo_file": "<tmp>/logo.png"},
         files=company)
    case("save_company: the name and the logo, with the agent's own request id", "save_company",
         {"name": " Example Labs ", "logo_file": "<tmp>/logo.png", "request_id": PARITY_RID}, files=company)
    case("save_company: no logo", "save_company", {"logo_file": None, "name": "Example Labs"})
    case("save_company: nothing", "save_company", {})
    case("save_company: a file that is not there", "save_company", {"logo_file": "<tmp>/missing.png"})
    case("save_company: a folder", "save_company", {"logo_file": "<tmp>/dl"}, folders=["dl"])
    case("save_company: a path that is no text", "save_company", {"logo_file": 7})
    case("save_company: an empty path", "save_company", {"logo_file": "  "})
    case("save_company: a NUL in the path", "save_company", {"logo_file": "<tmp>/logo.png\u0000x"}, files=company)
    case("save_company: a file too large", "save_company", {"logo_file": "<tmp>/big.bin"},
         files={"big.bin": {"sparse": owner_mcp.ATTACH_MAX + 1}})
    case("save_company: a request id that is no UUID", "save_company", {"name": "x", "request_id": "nope"})
    case("save_company: a hub of an older release", "save_company", {"name": "Example Labs"},
         lambda s, r: parity_json(404, {"error": "not found"}) if r["method"] == "POST" else None)
    case("save_company: a fleet with no Teams", "save_company", {"name": "Example Labs"},
         lambda s, r: parity_json(409, {"error": "This needs Founderizer Business, which this fleet does not have.",
                                        "code": "teams_off"}) if r["method"] == "POST" else None)
    case("save_company: a new generation, read again once", "save_company", {"logo_file": "<tmp>/logo.png"},
         lambda s, r: (s.update(db="g2", moved=1), parity_json(409, {"error": "hub generation changed; refresh "
                                                                              "state"}))[1]
         if r["method"] == "POST" and not s.get("moved") else None, files=company)
    # read_attachment.
    case("read_attachment: into a file", "read_attachment", {"attachment": 3, "path": "<tmp>/out/a.txt"})
    case("read_attachment: into a folder", "read_attachment", {"attachment": 3, "path": "<tmp>/dl/"}, folders=["dl"])
    case("read_attachment: into a folder, no name", "read_attachment", {"attachment": 4, "path": "<tmp>/dl"},
         folders=["dl"])
    case("read_attachment: under the home", "read_attachment", {"attachment": 3, "path": "~/Downloads/./a.txt"})
    case("read_attachment: in a dot folder of ~/Documents", "read_attachment",
         {"attachment": 3, "path": "~/Documents/.config/a.txt"})
    case("read_attachment: in another folder of the home", "read_attachment", {"attachment": 3, "path": "~/dl/a.txt"})
    case("read_attachment: into ~/.ssh", "read_attachment", {"attachment": 3, "path": "~/.ssh/authorized_keys"})
    case("read_attachment: into ~/Library/LaunchAgents", "read_attachment",
         {"attachment": 3, "path": "~/Library/LaunchAgents/a.plist"})
    case("take_backup: into the tool's own folder", "take_backup", {"path": "~/.founderizer/copy.zip"})
    # by the path as the agent gave it, before a link is followed: a dot folder that is a link into a place, by a file's
    # path and by a folder's (the Door area's MUST 1 on b4296c17f; each link names an empty folder, which both runners
    # list alike)
    case("read_attachment: into ~/.ssh that is a link into a place", "read_attachment",
         {"attachment": 3, "path": "~/.ssh/authorized_keys"}, folders=["keys"], links={"../home/.ssh": "keys"})
    case("read_attachment: a dot folder that is a link into a place", "read_attachment",
         {"attachment": 3, "path": "<tmp>/.config/git/config"}, folders=["dotfiles"], links={".config": "dotfiles"})
    case("read_attachment: a dot folder that is a link into a place, as a folder", "read_attachment",
         {"attachment": 3, "path": "<tmp>/.config"}, folders=["dotfiles"], links={".config": "dotfiles"})
    case("take_backup: a dot folder that is a link into a place", "take_backup", {"path": "<tmp>/.config/copy.zip"},
         folders=["dotfiles"], links={".config": "dotfiles"})
    case("take_backup: into ~/Library/LaunchAgents that is a link into a place", "take_backup",
         {"path": "~/Library/LaunchAgents/com.example.plist"}, files={"../home/Library/keep.txt": "x"},
         folders=["agents"], links={"../home/Library/LaunchAgents": "agents"})
    case("read_attachment: the target of a file link of the home's settings", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dotfiles/zshrc"}, files={"dotfiles/zshrc": "x"},
         links={"../home/.zshrc": "dotfiles/zshrc"})
    case("read_attachment: a folder that a link of ~/.config leads to", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dotfiles/fish/conf.d/x.fish"}, files={"../home/.config/keep": "x"},
         folders=["dotfiles/fish"], links={"../home/.config/fish": "dotfiles/fish"})
    # ~/Library/LaunchAgents as a link, by its target's real path; fish's conf.d at depth 2; Sublime Text's
    # Packages/User into iCloud Drive at depth 4; the git work tree of a target; ~/Documents in OneDrive's folder of
    # ~/Library/CloudStorage, which goes (the Door area's MUST C, SHOULD 2 and its read on e78102e7c; Vault's cases)
    case("read_attachment: into the target of ~/Library/LaunchAgents by its real path", "read_attachment",
         {"attachment": 3, "path": "<tmp>/agents/com.example.x.plist"}, files={"../home/Library/keep.txt": "x"},
         folders=["agents"], links={"../home/Library/LaunchAgents": "agents"})
    case("read_attachment: into the target of ~/.config/fish/conf.d", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dotfiles/fish/conf.d/x.fish"}, files={"../home/.config/fish/keep": "x"},
         folders=["dotfiles/fish/conf.d"], links={"../home/.config/fish/conf.d": "dotfiles/fish/conf.d"})
    case("read_attachment: into iCloud Drive that Sublime Text's Packages/User leads to", "read_attachment",
         {"attachment": 3, "path": "~/Library/Mobile Documents/com~apple~CloudDocs/Sublime/User/a.sublime-settings"},
         files={"../home/Library/Mobile Documents/com~apple~CloudDocs/Sublime/User/keep": "x",
                "../home/Library/Application Support/Sublime Text/Packages/keep": "x"},
         links={"../home/Library/Application Support/Sublime Text/Packages/User":
                "../home/Library/Mobile Documents/com~apple~CloudDocs/Sublime/User"})
    case("read_attachment: into the git work tree of a link's target", "read_attachment",
         {"attachment": 3, "path": "<tmp>/zsh-config/zsh/aliases.zsh"},
         files={"zsh-config/zshrc": "x", "zsh-config/.git/HEAD": "ref: refs/heads/main\n"},
         links={"../home/.zshrc": "zsh-config/zshrc"})
    case("read_attachment: into ~/Documents in OneDrive's folder of ~/Library/CloudStorage", "read_attachment",
         {"attachment": 3, "path": "~/Documents/notes.txt"},
         files={"../home/Library/CloudStorage/OneDrive-Example/Documents/keep.txt": "x"},
         links={"../home/Documents": "../home/Library/CloudStorage/OneDrive-Example/Documents"})
    # a link to a whole place counts as no link only as iCloud's Desktop and Documents or a cloud provider makes it,
    # ~/Documents of the home itself, and a daemon's container is read by its entries only; ~/.config that leads to
    # all of ~/Documents still counts (the Door area's ruling on round 15)
    case("read_attachment: into ~/Documents that iCloud's Desktop and Documents keep", "read_attachment",
         {"attachment": 3, "path": "~/Documents/notes.txt"},
         files={"../home/Library/Mobile Documents/com~apple~CloudDocs/Documents/keep.txt": "x"},
         links={"../home/Documents": "../home/Library/Mobile Documents/com~apple~CloudDocs/Documents"})
    case("read_attachment: into ~/Downloads that a daemon's container links to", "read_attachment",
         {"attachment": 3, "path": "~/Downloads/notes.txt"},
         files={"../home/Downloads/keep.txt": "x", "../home/Library/Daemon Containers/0A1B2C3D/Data/keep": "x"},
         links={"../home/Library/Daemon Containers/0A1B2C3D/Data/Downloads": "../home/Downloads"})
    case("read_attachment: into ~/Documents/git/config where ~/.config leads to all of ~/Documents",
         "read_attachment", {"attachment": 3, "path": "~/Documents/git/config"},
         files={"../home/Documents/git/config": "[core]\n"}, links={"../home/.config": "../home/Documents"})
    case("attach_file: ~/Documents/git/config where ~/.config leads to all of ~/Documents", "attach_file",
         {"path": "~/Documents/git/config"}, files={"../home/Documents/git/config": "[core]\n"},
         links={"../home/.config": "../home/Documents"})
    # a folder that a short link reaches first is walked again with more levels (Vault's MEDIUM 1 on round 16), and a
    # link in the Trash is not walked (its LOW 4)
    case("read_attachment: into Sublime Text's target where ~/.lib leads to ~/Library", "read_attachment",
         {"attachment": 3, "path": "<tmp>/sublime/a.sublime-settings"},
         files={"../home/Library/Application Support/Sublime Text/Packages/keep": "x"}, folders=["sublime"],
         links={"../home/.lib": "../home/Library",
                "../home/Library/Application Support/Sublime Text/Packages/User": "sublime"})
    case("read_attachment: into ~/Documents with a link to it in the Trash", "read_attachment",
         {"attachment": 3, "path": "~/Documents/notes.txt"},
         files={"../home/.Trash/keep": "x", "../home/Documents/keep.txt": "x"},
         links={"../home/.Trash/docs": "../home/Documents"})
    case("read_attachment: Mackup's settings in iCloud Drive", "read_attachment",
         {"attachment": 3, "path": "~/Library/Mobile Documents/com~apple~CloudDocs/Mackup/Library/Application Support/"
                                   "Code/User/settings.json"})
    # the dot folders as links into a place, by a folder's path too, and ~/Documents as a link into iCloud Drive, which
    # goes (the Door area's SHOULD 6 on 998985ddf)
    case("read_attachment: into ~/.founderizer that is a link into a place", "read_attachment",
         {"attachment": 3, "path": "~/.founderizer/known_hosts"}, folders=["keys"],
         links={"../home/.founderizer": "keys"})
    case("take_backup: into ~/.founderizer that is a link into a place, as a folder", "take_backup",
         {"path": "~/.founderizer"}, folders=["keys"], links={"../home/.founderizer": "keys"})
    case("read_attachment: into ~/.ssh that is a link into a place, as a folder", "read_attachment",
         {"attachment": 3, "path": "~/.ssh"}, folders=["keys"], links={"../home/.ssh": "keys"})
    case("take_backup: into ~/Library/LaunchAgents that is a link into a place, as a folder", "take_backup",
         {"path": "~/Library/LaunchAgents"}, files={"../home/Library/keep.txt": "x"}, folders=["agents"],
         links={"../home/Library/LaunchAgents": "agents"})
    case("read_attachment: into ~/Documents that is a link into iCloud Drive goes", "read_attachment",
         {"attachment": 3, "path": "~/Documents/a.txt"},
         files={"../home/Library/Mobile Documents/com~apple~CloudDocs/Documents/keep.txt": "x"},
         links={"../home/Documents": "../home/Library/Mobile Documents/com~apple~CloudDocs/Documents"})
    # a disk's own Library and System, also with the ligature st, and another home's on it, also with a letter that
    # the disk folds to ASCII, on the stand-in disk PARITY_DISK, so that each folder's own rule refuses (the
    # coordinator's BK12-S1, the Door area's nit 3 and its SHOULD 6 on 998985ddf)
    # the folder where the app keeps its copies of this fleet, by the real path that the app writes for the owner tools
    # (COPIES_FILE; "<real-tmp>" is the work folder's real path, and the file is left out of the files after the call):
    # no write there by its path, through a link, in another case, as the folder, or on a disk that is not plugged in;
    # that file itself takes none; and a file there that is no path or is a link refuses each write
    note = "../home/" + owner_mcp.COPIES_FILE
    case("read_attachment: into the folder of the app's copies", "read_attachment",
         {"attachment": 3, "path": "<tmp>/copies/a.txt"}, files={note: "<real-tmp>/copies\n"}, folders=["copies"])
    case("take_backup: into the folder of the app's copies, as a folder", "take_backup", {"path": "<tmp>/copies"},
         files={note: "<real-tmp>/copies\n"}, folders=["copies"])
    case("read_attachment: into the folder of the app's copies through a link", "read_attachment",
         {"attachment": 3, "path": "<tmp>/to-copies/a.txt"}, files={note: "<real-tmp>/copies\n"}, folders=["copies"],
         links={"to-copies": "copies"})
    case("take_backup: into the folder of the app's copies in another case", "take_backup",
         {"path": "<tmp>/COPIES/c.zip"}, files={note: "<real-tmp>/copies\n"}, folders=["copies"])
    case("take_backup: into the folder of the app's copies on a disk that is not plugged in", "take_backup",
         {"path": "<tmp>/gone/copies/c.zip"}, files={note: "<real-tmp>/gone/copies\n"})
    case("read_attachment: the file where the app names its folder of copies", "read_attachment",
         {"attachment": 3, "path": "~/" + owner_mcp.COPIES_FILE}, files={note: "<real-tmp>/copies\n"})
    case("read_attachment: the app's file of its folder of copies holds no path", "read_attachment",
         {"attachment": 3, "path": "<tmp>/a.txt"}, files={note: "copies\n"})
    case("take_backup: the app's file of its folder of copies is a link", "take_backup", {"path": "<tmp>/c.zip"},
         files={"line": "/nowhere/copies\n", note.rsplit("/", 1)[0] + "/keep": "x"}, links={note: "line"})
    case("read_attachment: a disk's System folder with the ligature st", "read_attachment",
         {"attachment": 3, "path": "/Volumes/ExampleDisk/Sy\ufb06em/x.txt"})
    case("read_attachment: a disk's own Library folder", "read_attachment",
         {"attachment": 3, "path": "/Volumes/ExampleDisk/Library/x.txt"})
    case("read_attachment: another home's Library folder on a disk", "read_attachment",
         {"attachment": 3, "path": "/Volumes/ExampleDisk/Users/someone/Library/x.txt"})
    case("read_attachment: a disk's Users folder with a long s", "read_attachment",
         {"attachment": 3, "path": "/Volumes/ExampleDisk/old-mac/U\u017fers/someone/a.txt"})
    case("read_attachment: a digest that does not match", "read_attachment", {"attachment": 5, "path": "<tmp>/x.txt"})
    case("read_attachment: not there", "read_attachment", {"attachment": 9, "path": "<tmp>/x.txt"})
    case("read_attachment: no number", "read_attachment", {"attachment": 0, "path": "<tmp>/x.txt"})
    case("read_attachment: a number as text", "read_attachment", {"attachment": "3", "path": "<tmp>/x.txt"})
    case("read_attachment: no path", "read_attachment", {"attachment": 3})
    case("read_attachment: a place that cannot be written", "read_attachment",
         {"attachment": 3, "path": "<tmp>/note.txt/sub/a.txt"}, files={"note.txt": "a file, not a folder"})
    case("read_attachment: a new generation", "read_attachment", {"attachment": 3, "path": "<tmp>/a.txt"},
         lambda s, r: (s.update(db="g2", moved=1), parity_json(409, {"error": "hub generation changed; refresh "
                                                                              "state"}))[1]
         if r["path"] == "/ui/attachments/3" and not s.get("moved") else None)
    # take_backup.
    case("take_backup: into a folder", "take_backup", {"path": "<tmp>/copies"}, folders=["copies"])
    case("take_backup: into a file", "take_backup", {"path": "<tmp>/copies/one.zip", "request_id": PARITY_RID})
    case("take_backup: a digest that does not match", "take_backup", {"path": "<tmp>/c.zip"},
         lambda s, r: (200, {"Content-Type": "application/zip", "X-Fleet-Backup-SHA256": "0" * 64}, PARITY_COPY)
         if r["path"] == "/ui/backup" else None)
    case("take_backup: copies turned off", "take_backup", {"path": "<tmp>/c.zip"},
         lambda s, r: parity_json(403, {"error": "owner backups are turned off on this hub"})
         if r["path"] == "/ui/backup" else None)
    case("take_backup: the confirmation refused", "take_backup", {"path": "<tmp>/c.zip"},
         lambda s, r: parity_json(400, {"error": "the copy is not the one this hub served last"})
         if r["method"] == "POST" else None)
    case("take_backup: a place that cannot be written", "take_backup", {"path": "<tmp>/note.txt/c.zip"},
         files={"note.txt": "a file"})
    case("take_backup: no path", "take_backup", {})
    # A copy that is not in a hub's own form, above all one with a member of the fleet's access key, is kept by neither
    # program, and nothing is confirmed.
    for words, body in list(PARITY_KEYED.items()) + list(PARITY_NOT_HUBS.items()) + list(PARITY_KEPT.items()):
        case(f"take_backup: a copy with {words}", "take_backup", {"path": "<tmp>/c.zip"},
             lambda s, r, body=body: (200, {"Content-Type": "application/zip",
                                            "X-Fleet-Backup-SHA256": hashlib.sha256(body).hexdigest()}, body)
             if r["path"] == "/ui/backup" else None)
    # The hub's name of a file counts only as one file name in the folder that the agent named (F1).
    names = {"a parent's part": "../../.zshrc", "a whole path": "/Library/LaunchAgents/a.plist",
             "a dot": ".", "two dots": "..", "nothing": "", "a folder in it": "dl2/a.txt",
             "a control character": "a\x01b.txt", "a NUL": "safe.txt\x00../../x", "a DEL": "a\x7fb.txt",
             "a plain name": "kept name.txt", "a dot file": ".zshenv",
             "a composed letter": "été.txt", "a decomposed letter": "été.txt",
             "a backslash": "a\\b.txt", "a NUL first": "\x00x.txt", "a C1 control character": "\u0085x.txt",
             "no quotes": None}
    for what, name in names.items():
        disposition = {"Content-Disposition": "attachment; filename=plain-name.txt" if name is None
                       else f'attachment; filename="{name}"'}
        case(f"read_attachment: the hub names {what}", "read_attachment", {"attachment": 3, "path": "<tmp>/dl"},
             lambda s, r, d=disposition: (200, dict({"Content-Type": "text/plain"}, **d), PARITY_FILE)
             if r["path"] == "/ui/attachments/3" else None, folders=["dl"])
        case(f"take_backup: the hub names {what}", "take_backup", {"path": "<tmp>/copies"},
             lambda s, r, d=disposition: (200, dict({"Content-Type": "application/zip"}, **d), PARITY_COPY)
             if r["path"] == "/ui/backup" else None, folders=["copies"])
    # A file whose name the hub gave is made new and only new, and follows no link (K1).
    notes = {"Content-Disposition": 'attachment; filename="notes.txt"'}
    case("read_attachment: the hub's name is there already as a file", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl"}, files={"dl/notes.txt": "the owner's own notes"})
    case("read_attachment: the hub's name is there already as a link to a file outside", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl"}, files={"outside/target.txt": "keep me"},
         folders=["dl"], links={"dl/notes.txt": "outside/target.txt"})
    case("read_attachment: the hub's name is there already as a folder", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl"}, folders=["dl/notes.txt"])
    case("read_attachment: the agent's own file is replaced", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/notes.txt"}, files={"dl/notes.txt": "the old text"})
    # ... but not the app's copy with the fleet's access key, and not a link (the Door area's read of 56ee74e3e)
    case("read_attachment: a file with the access key stays", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/notes.zip"},
         files={"dl/notes.zip": {"base64": base64.b64encode(APP_KEYED).decode()}})
    case("read_attachment: a zip of the folder of copies with the app's keyed copy stays", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/copies.zip"},
         files={"dl/copies.zip": {"base64": base64.b64encode(ATTACH_ZIPS[
             "a zip of the folder of copies with the app's keyed copy"]).decode()}})
    # a key that is no zip is not replaced either: by its name, or by a private key's text (the validator's BK-M1)
    case("read_attachment: a file of the access key's name stays", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/owner-access.key"}, files={"dl/owner-access.key": "a key\n"})
    case("read_attachment: a private key's file stays", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/id_ed25519"},
         files={"dl/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n"})
    case("read_attachment: a new file of the access key's name is written", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/new/owner-access.key"})
    case("read_attachment: a Keychain's file stays", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/login.keychain-db"}, files={"dl/login.keychain-db": "x"})
    # the app's restore reads a copy by its last end record, also with bytes after it (FleetRestore's ZipArchive)
    case("read_attachment: the app's copy with bytes after its end stays", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/notes.zip"},
         files={"dl/notes.zip": {"base64": base64.b64encode(APP_KEYED + b"\nmore bytes\n").decode()}})
    case("read_attachment: a hub's copy with a database past the budget is replaced", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/notes.zip"},
         files={"dl/notes.zip": {"base64": base64.b64encode(LARGE_HUB_COPY).decode()}})
    case("read_attachment: a copy of a hub's own form is replaced", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/notes.zip"},
         files={"dl/notes.zip": {"base64": base64.b64encode(_HUB).decode()}})
    case("read_attachment: a link at the name stays", "read_attachment",
         {"attachment": 3, "path": "<tmp>/dl/notes.txt"}, files={"outside/target.txt": "keep me"}, folders=["dl"],
         links={"dl/notes.txt": "outside/target.txt"})
    case("take_backup: the hub's name is there already, so no confirmation", "take_backup",
         {"path": "<tmp>/copies"},
         lambda s, r: (200, dict({"Content-Type": "application/zip"}, **notes), PARITY_COPY)
         if r["path"] == "/ui/backup" else None, files={"copies/notes.txt": "an old copy"})
    # A file that the agent named is replaced only when it holds no key of the fleet: an empty file, a hub's copy.
    case("take_backup: the agent's own copy of a hub's form is replaced", "take_backup",
         {"path": "<tmp>/copies/one.zip"}, files={"copies/one.zip": {"base64": base64.b64encode(_HUB).decode()}})
    case("take_backup: the agent's own empty file is replaced", "take_backup", {"path": "<tmp>/copies/one.zip"},
         files={"copies/one.zip": ""})
    case("take_backup: a file with the access key stays", "take_backup", {"path": "<tmp>/copies/one.zip"},
         files={"copies/one.zip": {"base64": base64.b64encode(APP_KEYED).decode()}})
    case("take_backup: a text file stays", "take_backup", {"path": "<tmp>/copies/one.zip"},
         files={"copies/one.zip": "an old copy"})
    case("take_backup: another zip stays", "take_backup", {"path": "<tmp>/copies/one.zip"},
         files={"copies/one.zip": {"base64": base64.b64encode(PARITY_NOT_HUBS["bytes before the zip"]).decode()}})
    case("take_backup: a link to a hub's copy stays", "take_backup", {"path": "<tmp>/copies/one.zip"},
         files={"outside/c.zip": {"base64": base64.b64encode(_HUB).decode()}}, folders=["copies"],
         links={"copies/one.zip": "outside/c.zip"})
    # A root as the folder (K3): the name "tmp" is there in "/", so nothing is written into it.
    for root in ("/", "//", "///"):
        case(f"read_attachment: the folder {root}", "read_attachment", {"attachment": 3, "path": root},
             lambda s, r: (200, {"Content-Type": "text/plain", "Content-Disposition": 'attachment; filename="tmp"'},
                           PARITY_FILE) if r["path"] == "/ui/attachments/3" else None)
    # int() as Python strips (K4).
    case("duty_state: an id with U+001C", "duty_state", {"id": "\u001c5", "action": "pause"})
    case("answer_needs_you: a need with U+001F", "answer_needs_you", {"need": "5\u001f", "answer": "x"})
    case("answer_needs_you: a need in spaces", "answer_needs_you", {"need": " 5 ", "answer": "x"})
    case("answer_needs_you: a need in Unicode spaces", "answer_needs_you", {"need": "\u20035\u0085", "answer": "x"})
    # A NUL in a local path (K5).
    case("attach_file: a NUL in the path", "attach_file", {"path": "<tmp>/note.txt\u0000x"}, files=files)
    case("read_attachment: a NUL in the path", "read_attachment", {"attachment": 3, "path": "<tmp>/a\u0000x"})
    case("take_backup: a NUL in the path", "take_backup", {"path": "<tmp>/a\u0000x"})
    # A NUL is the first check on a path, before "~" is expanded (L1).
    case("attach_file: a NUL in a user's home", "attach_file", {"path": "~root\u0000x/y"})
    case("attach_file: a NUL after ~", "attach_file", {"path": "~\u0000x"})
    case("read_attachment: a NUL after ~", "read_attachment", {"attachment": 3, "path": "~\u0000x/a.txt"})
    case("take_backup: a NUL in a user's home", "take_backup", {"path": "~root\u0000x"})
    # One rule for a whole number in both programs (L2).
    for what, value in (("300 letters", "a" * 300), ("a lone surrogate", "\ud800"), ("an underscore", "1_000"),
                        ("an Arabic-Indic digit", "٥"), ("3.0", 3.0), ("3.7", 3.7), ("true", True),
                        ("30 digits", 123456789012345678901234567890), ("spaces", " 5 "), ("U+001C", "\u001c5"),
                        ("a plus", "+5"), ("minus zero", "-0"), ("a list", [5]), ("2^63", 9223372036854775808),
                        ("1e19", 1e19), ("an empty text", ""), ("spaces alone", "  ")):
        case(f"answer_needs_you: a need of {what}", "answer_needs_you", {"need": value, "answer": "x"})
    for what, value in (("3.7", 3.7), ("a lone surrogate", "\ud800"), ("an Arabic-Indic digit", "٥"),
                        ("3.0", 3.0)):
        case(f"decline_secret_request: a need of {what}", "decline_secret_request", {"need": value})
        case(f"goal_state: an id of {what}", "goal_state", {"id": value, "action": "pause"})
    # Text as Python reads it: by code points, not by characters (F5).
    case("grant_access: a combining mark after the colon", "grant_access",
         {"resource": "repo:́x", "agent": "worker-1", "level": "read"})
    case("save_profile: Unicode spaces around the name", "save_profile",
         {"agent": "\u3000ops lead\u0085", "sections": sections, "base_sha256": "profile-sha-0"})
    case("attach_file: a media type with Unicode spaces", "attach_file",
         {"path": "<tmp>/note.txt", "mime": "\u2003text/plain\u3000"}, files=files)
    # A read of the team of another shape: nothing is sent (F6).
    for what, team, kind in (("an element that is no object", {"sha256": "x", "lines": ["worker-1"]}, "repo"),
                             ("an agent that is no text", {"sha256": "x", "lines": [{"agent": 7}]}, "repo"),
                             ("repos a list", {"sha256": "x", "lines": [{"agent": "worker-1", "repos": ["acme/web"]}]},
                              "repo"),
                             ("tools a text", {"sha256": "x", "lines": [{"agent": "worker-1", "tools": "github"}]},
                              "tool"),
                             ("google a list", {"sha256": "x", "lines": [{"agent": "worker-1", "google": ["x"]}]},
                              "gmail"),
                             ("a service with no level", {"sha256": "x", "lines": [
                                 {"agent": "worker-1", "google": {"gmail": {"account": "ada@example.com"}}}]}, "gmail"),
                             ("lines missing", {"sha256": "x"}, "tool")):
        resource = {"repo": "repo:acme/web", "tool": "tool:github", "gmail": "gmail:ada@example.com"}[kind]
        case(f"grant_access: a team read with {what}", "grant_access",
             {"resource": resource, "agent": "worker-1", "level": "read"},
             lambda s, r, t=team: parity_json(200, t) if r["path"] == "/ui/team" else None)
    # The sentence that a hub older than the app gets (G2): only for what hub.py answers to a route or a field that it
    # does not know, and not for another 404.
    case("send_message: the hub does not know the route", "send_message", {"text": "x"},
         lambda s, r: parity_json(404, {"error": "not found"}) if r["method"] == "POST" else None)
    case("check_machine: the hub does not know a field", "check_machine", {"agent": "worker-1"},
         lambda s, r: parity_json(400, {"error": "unknown field foo"}) if r["method"] == "POST" else None)
    case("fleet_overview: the hub does not know a page", "fleet_overview", None,
         lambda s, r: parity_json(404, {"error": "not found"}) if r["path"] == "/ui/servers" else None)
    case("take_backup: the hub has no such route", "take_backup", {"path": "<tmp>/c.zip"},
         lambda s, r: parity_json(404, {"error": "no such route here"}) if r["path"] == "/ui/backup" else None)
    parity_cloud_cases(case)
    return cases


PARITY_KEY = "<tmp>/id_ed25519.pub"


def parity_cloud_cases(case):
    """**The cases of design 9's three tools of a cloud** (piece B2): the same calls of the two programs against the
    same stand-in program of each cloud (`Cloud.STAND_IN`, with `Cloud.cloud_rules`), which answers by the commands
    before it. `before`: the calls that make the cloud's state first, whose commands the fixture does not keep. Each
    cloud has a `proved` date in these cases, but where a case says not."""
    key = {"id_ed25519.pub": Cloud.KEY + " admin@example.invalid\n"}
    for cloud, recipe in owner_mcp.CLOUD_RECIPES["clouds"].items():
        account, place = Cloud.WHERE[cloud]
        base = {"cloud": cloud, "name": Cloud.NAME, "account": account, "place": place}
        rules = Cloud.cloud_rules(cloud)
        journey = []
        for step in recipe["steps"]:
            if step["kind"] in ("make", "check", "close"):
                more = {"server": {"ssh_public_key_file": PARITY_KEY},
                        "open_ssh": {"ssh_from": "203.0.113.9"}}.get(step["id"], {})
                journey.append(("cloud_step", dict(base, step=step["id"], **more)))
        journey += [("cloud_remove", dict(base, step=removal["id"])) for removal in recipe["removals"]]

        def cloud_case(name, tool, args, before=(), rules=rules, proved=True, missing=False):
            case(f"{cloud}: {name}", tool, args, files=key,
                 programs={"rules": rules, "before": [list(b) for b in before], "proved": proved, "missing": missing})
        cloud_case("the recipe", "cloud_look", {"cloud": cloud})
        cloud_case("a look before anything", "cloud_look", base)
        for at, (tool, args) in enumerate(journey):
            cloud_case(f"{tool} {args['step']}", tool, args, before=journey[:at])
            cloud_case(f"{tool} {args['step']} again", tool, args, before=journey[:at + 1])
        opened = [j for j in journey if j[0] == "cloud_step" and j[1]["step"] in ("group", "firewall", "server",
                                                                                   "open_ssh")]
        cloud_case("a look with SSH open", "cloud_look", base, before=opened)
        cloud_case("an unproved cloud", "cloud_look", base, proved=False)
        cloud_case("no program", "cloud_look", base, missing=True)
        signed_out = {"aws": {"exit": 253, "err": "Unable to locate credentials."},
                      "azure": {"exit": 1, "err": "ERROR: Please run 'az login' to setup account."},
                      "google": {"out": []}}[cloud]
        reads = {"aws": "sts get-caller-identity", "azure": "account show", "google": "auth list"}
        cloud_case("signed out", "cloud_step", dict(base, step=journey[0][1]["step"]),
                   rules=[dict(signed_out, has=[reads[cloud]])] + rules)
        cloud_case("a value with a space", "cloud_step", dict(base, step="open_ssh", ssh_from="203.0.113.9 x"))
        cloud_case("a range for ssh_from", "cloud_step", dict(base, step="open_ssh", ssh_from="203.0.113.0/24"))
        if cloud in ("aws", "azure"):
            other = {"aws": {"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:user/x"},
                     "azure": {"id": "99999999-1111-2222-3333-444444444444", "user": {"name": "x"}}}[cloud]
            cloud_case("another account", "cloud_step", dict(base, step=journey[0][1]["step"]),
                       rules=Cloud.cloud_rules(cloud, identity=other))
    aws = {"cloud": "aws", "name": Cloud.NAME, "account": Cloud.WHERE["aws"][0], "place": Cloud.WHERE["aws"][1]}
    role = {"Reservations": [{"Instances": [{"State": {"Name": "running"}, "PublicIpAddress": "198.51.100.30",
                                             "IamInstanceProfile": {"Arn": "arn:aws:iam::123456789012:x/web"}}]}]}
    case("aws: a server that exists", "cloud_look", {"cloud": "aws", "instance": "i-0123456789abcdef0",
                                                     "account": aws["account"], "place": aws["place"]},
         programs={"rules": [{"has": ["--instance-ids i-0123456789abcdef0"], "out": role}] + Cloud.cloud_rules("aws"),
                   "before": [], "proved": True, "missing": False})
    group = {"GroupId": "sg-0a1b2c3d4e5f67890", "GroupName": f"founderizer-{Cloud.NAME}",
             "Tags": [{"Key": "founderizer-server", "Value": Cloud.NAME}]}
    # A key that the agent does not hold, and no ~/.ssh: the step server refuses it before any program of the cloud.
    case("aws: a key that is not a key of this computer", "cloud_step",
         dict(aws, step="server", ssh_public_key_file=PARITY_KEY), files={"id_ed25519.pub": Cloud.KEY + "\n"},
         programs={"rules": [{"has": ["ssh-add -L"], "out": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEFub3RoZXJLZXk "
                                                           "other@example.invalid\n"}] + Cloud.cloud_rules("aws"),
                   "before": [], "proved": True, "missing": False})
    # No file at that path, as when only ~/.ssh/id_ed25519 is there: the words give the step that writes the .pub
    case("aws: a key file that is not there", "cloud_step", dict(aws, step="server", ssh_public_key_file=PARITY_KEY),
         programs={"rules": Cloud.cloud_rules("aws"), "before": [], "proved": True, "missing": False})
    # A folder, a file of two lines, a file that this computer cannot read and a private key: the same words in both
    # programs, which give an agent no fact of the path (the Door area's read of bind-tools round 9, SHOULD 5)
    for name, path, more in (("a key file that is a folder", "<tmp>/keys", {"folders": ["keys"]}),
                             ("a key file of two lines", "<tmp>/two.pub",
                              {"files": {"two.pub": Cloud.KEY + "\n" + Cloud.KEY + "\n"}}),
                             ("a key file that this computer cannot read", PARITY_KEY,
                              {"files": {"id_ed25519.pub": {"text": Cloud.KEY + "\n", "mode": 0}}}),
                             ("a private key", "<tmp>/id_ed25519",
                              {"files": {"id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n"}})):
        case(f"aws: {name}", "cloud_step", dict(aws, step="server", ssh_public_key_file=path),
             programs={"rules": Cloud.cloud_rules("aws"), "before": [], "proved": True, "missing": False}, **more)
    case("aws: a read that fails after run-instances", "cloud_step",
         dict(aws, step="server", ssh_public_key_file=PARITY_KEY), files={"id_ed25519.pub": Cloud.KEY + "\n"},
         programs={"rules": Cloud.cloud_rules("aws", groups=[group], made={"exit": 254, "err": "Throttling"}),
                   "before": [], "proved": True, "missing": False})
    case("aws: an instance of the name with another token", "cloud_remove", dict(aws, step="server"),
         programs={"rules": Cloud.cloud_rules("aws", reservations=[{"Instances": [{
             "InstanceId": "i-0fedcba987654321f", "ClientToken": "someone-else", "State": {"Name": "running"}}]}]),
             "before": [], "proved": True, "missing": False})
    goog = {"cloud": "google", "name": Cloud.NAME, "account": Cloud.WHERE["google"][0],
            "place": Cloud.WHERE["google"][1]}
    opened = [["cloud_step", dict(goog, step="firewall")],
              ["cloud_step", dict(goog, step="server", ssh_public_key_file=PARITY_KEY)],
              ["cloud_step", dict(goog, step="open_ssh", ssh_from="203.0.113.9")]]
    for at, (tool, step) in enumerate((("cloud_remove", "server"), ("cloud_step", "close_ssh"),
                                       ("cloud_remove", "firewall"))):
        chain = [["cloud_remove", dict(goog, step="server")], ["cloud_step", dict(goog, step="close_ssh")]][:at]
        case(f"google: the removal with SSH open, {tool} {step}", tool, dict(goog, step=step),
             files={"id_ed25519.pub": Cloud.KEY + "\n"},
             programs={"rules": Cloud.cloud_rules("google"), "before": opened + chain, "proved": True,
                       "missing": False})
    parity_cloud_paths(case, aws, goog)
    azure = {"cloud": "azure", "name": Cloud.NAME, "account": Cloud.WHERE["azure"][0],
             "place": Cloud.WHERE["azure"][1]}
    case("azure: a group that still shows after its delete", "cloud_remove", dict(azure, step="group"),
         programs={"rules": Cloud.cloud_rules("azure", group_stays=True),
                   "before": [["cloud_step", dict(azure, step="group")], ["cloud_step", dict(azure, step="firewall")]],
                   "proved": True, "missing": False})


class ParityHub:
    """A stand-in hub on 127.0.0.1 that records each request and answers it with `answer(index, request)`."""

    def __init__(self):
        import http.server
        hub_self = self
        self.requests, self.answer = [], None

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def handle_one(self):
                path, _, query = self.path.partition("?")
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                req = {"method": self.command, "path": path, "query": query, "body": body,
                       "headers": {k.lower(): v for k, v in self.headers.items()}}
                hub_self.requests.append(req)
                status, headers, data = hub_self.answer(len(hub_self.requests) - 1, req)
                # A header goes out as the UTF-8 bytes of its text, which http.server writes as Latin-1: a header of
                # the hub can hold any bytes, and a reader reads them as it reads them. The fixture keeps the text
                # that a reader of Latin-1 gets.
                headers = {k: v.encode("utf-8").decode("latin-1") for k, v in headers.items()}
                req["answer"] = (status, headers, data)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            do_GET = do_POST = handle_one

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        # a short poll: tearDown's shutdown() waits for the loop's next look, which was up to 0.5 s in each test
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def parity_requests(requests, given):
    """The requests as the two programs are compared: method, path, the parsed query, the headers that carry meaning,
    and the parsed body, with each request id that this program made named by its order (`<rid1>`)."""
    given = str(given).lower() if given else None
    ids = {}

    def rid(value):
        if not isinstance(value, str) or value == given or not PARITY_UUID.fullmatch(value):
            return value
        return ids.setdefault(value, f"<rid{len(ids) + 1}>")
    out = []
    for req in requests:
        headers = req["headers"]
        kind = (headers.get("content-type") or "").split(";")[0].strip()
        body = None
        if req["body"]:
            if kind == "application/json":
                body = json.loads(req["body"])
                if isinstance(body, dict) and "request_id" in body:
                    body["request_id"] = rid(body["request_id"])
            else:
                body = {"bytes": len(req["body"]), "sha256": hashlib.sha256(req["body"]).hexdigest()}
        out.append({"method": req["method"], "path": req["path"],
                    "query": urllib.parse.parse_qs(req["query"], keep_blank_values=True),
                    "headers": {"content-type": headers.get("content-type"),
                                "x-fleet-request-id": rid(headers.get("x-fleet-request-id")),
                                "x-fleet-name": headers.get("x-fleet-name"),
                                "x-fleet-client": "x-fleet-client" in headers,
                                "authorization": "authorization" in headers, "origin": "origin" in headers},
                    "body": body})
    return out


# The clock of both programs in the parity check, so that take_backup's fallback name is the same with no placeholder
# (the Swift test gives the same time to OwnerContext.now).
PARITY_NOW = 1763078400
# The files of a home that the comparison leaves out, each by its name: the lock, and each program's own label.
PARITY_OWN = (".founderizer/lock", ".founderizer/client", ".founderizer/cli-client", owner_mcp.COPIES_FILE,
              ".founderizer/" + owner_mcp.JOURNAL_FILE, ".founderizer/" + owner_mcp.JOURNAL_LOCK)


def parity_places(value, places):
    """Each local folder and the hub's address in a value, as its placeholder."""
    if isinstance(value, str):
        for real, mark in places:
            value = value.replace(real, mark)
        return value
    if isinstance(value, list):
        return [parity_places(v, places) for v in value]
    if isinstance(value, dict):
        return {k: parity_places(v, places) for k, v in value.items()}
    return value


def parity_older(answer):
    """True for an answer that hub.py gives to a route or a field that it does not know (`Parity` holds these words to
    hub.py): 404 "not found" of its dispatch, and 400 "unknown field ..." of a route's `only`. The program inside the
    app adds one sentence to such a refusal (`OwnerHub.olderHub`), and only to such a one."""
    status, _headers, data = answer
    try:
        error = (json.loads(data) or {}).get("error") or ""
    except (ValueError, AttributeError):
        return False
    if not isinstance(error, str):                  # an error that is no text is no such answer
        return False
    return (status == 404 and error == "not found") or (status == 400 and error.startswith("unknown field "))


def parity_after(work, home, places):
    """Every file (with its SHA-256) and every folder under the two folders after the call, setup ones included, and
    each own file of a program in the home left out by its name (PARITY_OWN)."""
    files, folders = {}, []
    for root, mark in ((work, "<tmp>"), (home, "<home>")):
        for f in sorted(root.rglob("*")):
            rel = f.relative_to(root).as_posix()
            if mark == "<home>" and rel in PARITY_OWN:
                continue
            if f.is_dir():
                folders.append(parity_places(f"{mark}/{rel}", places))
            elif f.is_file():
                files[parity_places(f"{mark}/{rel}", places)] = hashlib.sha256(f.read_bytes()).hexdigest()
    return {"files": files, "folders": sorted(folders)}


def parity_cloud_paths(case, aws, goog):
    """More cases of design 9's tools, one for each path of the code that the journeys of `parity_cloud_cases` do not
    walk (the second read of piece B2): a subnet, a profile, a size, a disk and a hub, the floor of memory, a memory
    that is no whole number, a change that fails, reads that fail after close_ssh and after a removal, an answer that
    is not JSON, two answers, an ended client token, no default VPC, close_ssh after the firewall is gone, Azure's
    restriction of a place and of a zone, a foreign resource and an unmarked group at Azure, an unmarked rule and
    instance at Google Cloud, and a server that exists at Azure and at Google Cloud."""
    key = {"id_ed25519.pub": Cloud.KEY + " admin@example.invalid\n"}
    azure = {"cloud": "azure", "name": Cloud.NAME, "account": Cloud.WHERE["azure"][0],
             "place": Cloud.WHERE["azure"][1]}
    group = {"GroupId": "sg-0a1b2c3d4e5f67890", "GroupName": f"founderizer-{Cloud.NAME}",
             "Tags": [{"Key": "founderizer-server", "Value": Cloud.NAME}]}

    def one(name, tool, args, rules, before=()):
        case(name, tool, args, files=key,
             programs={"rules": rules, "before": [list(b) for b in before], "proved": True, "missing": False})

    def steps(base, ids, **more):
        fields = {"server": {"ssh_public_key_file": PARITY_KEY}, "open_ssh": {"ssh_from": "203.0.113.9"}}
        return [("cloud_step", dict(base, step=i, **fields.get(i, {}), **more)) for i in ids]
    # AWS
    sub = {"subnet": "subnet-0a1b2c3d4e5f67890"}
    no_vpc = Cloud.cloud_rules("aws", vpcs={"Vpcs": []})
    one("aws: firewall in a subnet", "cloud_step", dict(aws, step="firewall", **sub), no_vpc)
    one("aws: server in a subnet", "cloud_step", dict(aws, step="server", ssh_public_key_file=PARITY_KEY, **sub),
        no_vpc, steps(aws, ["firewall"], **sub))
    one("aws: removal of a firewall in a subnet", "cloud_remove", dict(aws, step="firewall", **sub), no_vpc,
        steps(aws, ["firewall", "server"], **sub) + [("cloud_remove", dict(aws, step="server", **sub))])
    one("aws: no default VPC", "cloud_step", dict(aws, step="firewall"), no_vpc)
    hub = {"profile": "admin", "size": "t4g.small", "disk_gb": 40, "use": "hub"}
    one("aws: a profile, a size, a disk and a hub", "cloud_step",
        dict(aws, step="server", ssh_public_key_file=PARITY_KEY, **hub), Cloud.cloud_rules("aws"),
        steps(aws, ["firewall"], profile="admin"))
    one("aws: the floor of memory", "cloud_step", dict(aws, step="server", ssh_public_key_file=PARITY_KEY),
        Cloud.cloud_rules("aws", groups=[group], memory=1024))
    one("aws: a memory that is no whole number", "cloud_step",
        dict(aws, step="server", ssh_public_key_file=PARITY_KEY),
        Cloud.cloud_rules("aws", groups=[group], memory="2048"))
    one("aws: a change that fails", "cloud_step", dict(aws, step="firewall"),
        [{"has": ["create-security-group"], "exit": 254, "err": "An error occurred (UnauthorizedOperation)"}] +
        Cloud.cloud_rules("aws"))
    one("aws: a read that fails after close_ssh", "cloud_step", dict(aws, step="close_ssh"),
        [{"has": ["describe-security-group-rules"], "after": ["revoke-security-group-ingress"], "exit": 254,
          "err": "Throttling"}] + Cloud.cloud_rules("aws"), steps(aws, ["firewall", "server", "open_ssh"]))
    one("aws: a read that fails after a removal", "cloud_remove", dict(aws, step="server"),
        [{"has": ["describe-instances"], "after": ["terminate-instances"], "exit": 254, "err": "Throttling"}] +
        Cloud.cloud_rules("aws"), steps(aws, ["firewall", "server"]))
    one("aws: an answer that is not JSON", "cloud_step", dict(aws, step="firewall"),
        [{"has": ["describe-vpcs"], "out": "<html>Bad gateway</html>"}] + Cloud.cloud_rules("aws"))
    two = [{"Instances": [{"InstanceId": f"i-0a1b2c3d4e5f6789{n}", "ClientToken": f"founderizer-{Cloud.NAME}"}]}
           for n in (0, 1)]
    one("aws: two instances of the name", "cloud_look", aws, Cloud.cloud_rules("aws", reservations=two))
    one("aws: an ended client token", "cloud_step", dict(aws, step="server", ssh_public_key_file=PARITY_KEY),
        [{"has": ["run-instances"], "out": {"Instances": [{"InstanceId": "i-0a1b2c3d4e5f67890",
                                                           "State": {"Name": "terminated"}}]}}] +
        Cloud.cloud_rules("aws", groups=[group]))
    one("aws: close_ssh after the firewall is gone", "cloud_step", dict(aws, step="close_ssh"),
        Cloud.cloud_rules("aws"), steps(aws, ["firewall", "server", "open_ssh"]) +
        [("cloud_remove", dict(aws, step="server")), ("cloud_remove", dict(aws, step="firewall"))])
    # Azure
    for kind, stops in (("Location", "a place"), ("Zone", "a zone")):
        one(f"azure: a restriction of {stops}", "cloud_step",
            dict(azure, step="server", ssh_public_key_file=PARITY_KEY),
            Cloud.cloud_rules("azure", restrictions=[{"type": kind, "reasonCode": "NotAvailableForSubscription"}]),
            steps(azure, ["group", "firewall"]))
    base = f"/subscriptions/{Cloud.WHERE['azure'][0]}/resourceGroups/founderizer-{Cloud.NAME}"
    one("azure: a foreign resource in the group", "cloud_remove", dict(azure, step="group"),
        Cloud.cloud_rules("azure", group_now={"id": base, "tags": {"founderizer-server": Cloud.NAME}},
                          resources=[{"name": f"{Cloud.NAME}-nsg"}, {"name": "billing-db"}]))
    one("azure: a group with no mark", "cloud_step", dict(azure, step="group"),
        Cloud.cloud_rules("azure", group_now={"id": base, "tags": {}}))
    vm = "/subscriptions/00000000-1111-2222-3333-444444444444/resourceGroups/apps/providers/Microsoft.Compute/" \
         "virtualMachines/web-1"
    one("azure: a server that exists", "cloud_look", {"cloud": "azure", "instance": vm, "account": azure["account"]},
        [{"has": ["vm show --ids"], "out": {"powerState": "VM running", "publicIps": "198.51.100.40",
                                            "osProfile": {"adminUsername": "web"},
                                            "identity": {"type": "SystemAssigned"},
                                            "hardwareProfile": {"vmSize": "Standard_B2s"}}}] +
        Cloud.cloud_rules("azure"))
    # Google Cloud
    gsub = {"subnet": "servers"}
    one("google: firewall in a subnet", "cloud_step", dict(goog, step="firewall", **gsub), Cloud.cloud_rules("google"))
    one("google: server in a subnet", "cloud_step", dict(goog, step="server", ssh_public_key_file=PARITY_KEY, **gsub),
        Cloud.cloud_rules("google"), steps(goog, ["firewall"], **gsub))
    other = {"name": f"founderizer-{Cloud.NAME}-closed", "description": "the network team's rule"}
    one("google: a rule with no mark", "cloud_step", dict(goog, step="firewall"),
        Cloud.cloud_rules("google", rules_now=[other]))
    one("google: an instance with no mark", "cloud_remove", dict(goog, step="server"),
        Cloud.cloud_rules("google", instance_now={"name": Cloud.NAME, "labels": {}}))
    one("google: a server that exists", "cloud_look", {"cloud": "google", "instance": "web-1",
                                                       "account": goog["account"], "place": goog["place"]},
        [{"has": ["instances describe web-1"], "out": {
            "status": "RUNNING", "machineType": "https://www.googleapis.com/compute/v1/projects/p/zones/z/machineTypes/"
                                                "e2-medium",
            "networkInterfaces": [{"networkIP": "10.0.0.4", "accessConfigs": [{"natIP": "198.51.100.41"}]}],
            "serviceAccounts": [{"email": "web@example-project-1.iam.gserviceaccount.com"}]}}] +
        Cloud.cloud_rules("google"))


# The folder of the files of one cloud command

# The folder of the files of one cloud command (`CloudRun.change`: user data, a key file), as both programs make it in
# the folder of temporary files: in the fixture it is <files>, for the Swift test makes its own.
PARITY_CALL_FILES = re.compile(r"(?:/[^/\s\"']+)*/founderizer-cloud-[^/\s\"']+")


def parity_cloud_placed(value):
    """Each folder of the files of a cloud command in a value, as <files>."""
    if isinstance(value, str):
        return PARITY_CALL_FILES.sub("<files>", value)
    if isinstance(value, list):
        return [parity_cloud_placed(v) for v in value]
    if isinstance(value, dict):
        return {parity_cloud_placed(k): parity_cloud_placed(v) for k, v in value.items()}
    return value


@contextlib.contextmanager
def parity_programs(programs, scratch, work):
    """**The cloud's programs of one case of design 9** (`parity_cloud_cases`): a folder `bin` of the scratch with the
    stand-in of each program and the case's rules, on the PATH alone; each cloud with a `proved` date unless the case
    says not; the words of the program inside the app (`CLOUD_AS_APP`); and the calls of `before` run first. It gives
    a function that reads the commands of the case's own call, each with the files that it named and the answer that
    it got. A case with no `programs` gets None and changes nothing."""
    if not programs:
        yield None
        return
    folder = scratch / "bin"
    folder.mkdir()
    if not programs["missing"]:
        # and the programs that check that a public key is this computer's (`own_key`): their commands and answers
        # are in the fixture too, so both programs get the same answers from them
        for program in ("aws", "az", "gcloud") + Cloud.KEY_PROGRAMS:
            (folder / program).write_text(f"#!{sys.executable}\n" + Cloud.STAND_IN)
            (folder / program).chmod(0o755)
    (folder / "rules.json").write_text(json.dumps(programs["rules"] + [Cloud.AGENT]))
    recipes = json.loads(json.dumps(owner_mcp.CLOUD_RECIPES))
    for recipe in recipes["clouds"].values():
        recipe["proved"] = "2026-12-01" if programs["proved"] else None
    log = folder / "calls.jsonl"
    lines = (lambda: log.read_text().splitlines() if log.exists() else [])
    with patch.dict(os.environ, {"PATH": str(folder)}), patch.object(owner_mcp, "CLOUD_RECIPES", recipes), \
            patch.object(owner_mcp, "CLOUD_AS_APP", True):
        for tool, args in programs["before"]:
            owner_mcp.call_tool(tool, json.loads(json.dumps(args).replace("<tmp>", str(work))))
        mark = len(lines())
        yield lambda: [json.loads(line) for line in lines()[mark:]]


@contextlib.contextmanager
def trace_catalog_requests():
    """Only a request built from the changed descriptor carries its operation ID to the transport."""
    ops = owner_mcp.OPERATIONS
    tagged = {key: dict(op, path="/catalog/" + key + op["path"]) for key, op in ops.items()}
    call, tool = owner_mcp.call, owner_mcp.call_tool
    seen, active = {}, None

    def send(method, path, *args, **kwargs):
        match = re.fullmatch(r"/catalog/(\w+)(/ui/.*)", path)
        assert match, (active, "request bypassed the catalog", method, path)
        key, original = match.groups()
        allowed = owner_mcp.TOOL_ENTRIES[active]["operations"]
        assert key in allowed or key == "head", (active, key, allowed)
        assert method == ops[key]["method"], (active, method, key)
        seen.setdefault(active, set()).add(key)
        return call(method, original, *args, **kwargs)

    def invoke(name, args):
        nonlocal active
        active = name
        return tool(name, args)

    with patch.dict(ops, tagged), patch.dict(owner_mcp.TOOLS), patch.object(owner_mcp, "call", send), \
            patch.object(owner_mcp, "call_tool", invoke):
        yield seen


def python_only_requests(folder):
    """Run the four Python-only HTTP adapters with a local transport and a stand-in consent callback."""
    home = pathlib.Path(folder)
    responses = {"/ui/state": {"db": "g"}, "/ui/servers/join": {"line": "join"},
                 "/ui/google/connect": {"state": "test", "url": owner_mcp.GOOGLE_CONSENT + "test"},
                 "/ui/google/finish": {"email": "test@example.com"}}

    def send(method, path, *args, **kwargs):
        return owner_mcp.Answer(200, responses[path.split("?")[0]], b"", {})

    # use_hub takes only a number of the fleet's private network for which this Mac holds an owner key, where this
    # Mac's Tailscale shows an online peer and a read with that key answers (bind-tools): the key is a file of this
    # home, and the peer and the key's read are stand-ins, so no request leaves the catalog's transport
    keys = home / owner_mcp.OWNER_KEYS
    keys.mkdir(mode=0o700)
    (keys / "100.64.0.9_8765").write_text("k" * 43 + "\n")
    (keys / "100.64.0.9_8765").chmod(0o600)
    with patch.object(owner_mcp, "call", send), patch.object(owner_mcp, "HOME", home), \
            patch.object(owner_mcp, "CLIENT_FILE", home / "client"), patch.object(owner_mcp, "HUB_FILE", home / "hub"), \
            patch.dict(owner_mcp.GENERATION, db=None), patch.object(owner_mcp, "on_a_mac", return_value=True), \
            patch.object(owner_mcp, "tailnet_peer", return_value=None), \
            patch.object(owner_mcp, "knows_owner_key", return_value=True), \
            patch.object(owner_mcp, "open_in_browser"), patch.object(owner_mcp, "GoogleLoopback") as loop, \
            trace_catalog_requests() as seen:
        loop.return_value.done.is_set.return_value = False
        loop.return_value.redirect_uri = "http://127.0.0.1/callback"
        loop.return_value.code.return_value = "test"
        owner_mcp.TOOLS.update({t["name"]: t for t in owner_mcp.tools()})
        for name, args in [("use_hub", {"address": "100.64.0.9"}), ("which_hub", {}),
                           ("add_machine", {"kind": "linux"}), ("connect_google", {"service": "drive"})]:
            result, failed = owner_mcp.call_tool(name, args)
            assert not failed, (name, result)
        return {name: sorted(keys) for name, keys in seen.items()}


def parity_fixture():
    with trace_catalog_requests() as seen:
        fixture = shared_parity_fixture()
    with tempfile.TemporaryDirectory() as folder:
        seen.update(python_only_requests(folder))
    fixture["catalog_execution"] = {name: sorted(keys) for name, keys in seen.items()}
    return fixture


def shared_parity_fixture():
    """Run each case on owner_mcp.py against the stand-in hub, and give the fixture that the Swift test replays."""
    owner_mcp.TOOLS.update({t["name"]: t for t in owner_mcp.tools()})
    hub_ = ParityHub()
    out = []
    try:
        for c in parity_cases():
            scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-parity-"))
            work, home = scratch / "work", scratch / "home"
            work.mkdir()
            home.mkdir()
            try:
                for folder in c["setup"]["folders"]:
                    (work / folder).mkdir(parents=True, exist_ok=True)
                for name, content in c["setup"]["files"].items():
                    (work / name).parent.mkdir(parents=True, exist_ok=True)
                    if isinstance(content, dict) and "base64" in content:      # a file that is no text: a picture
                        (work / name).write_bytes(base64.b64decode(content["base64"]))
                    elif isinstance(content, dict) and "mode" in content:     # a file of text with a mode of its own
                        (work / name).write_text(content["text"], encoding="utf-8")
                        os.chmod(work / name, content["mode"])
                    elif isinstance(content, dict):
                        with open(work / name, "wb") as f:
                            f.truncate(content["sparse"])
                    else:                   # "<real-tmp>": the work folder's real path (the app's copies file)
                        (work / name).write_text(content.replace("<real-tmp>", os.path.realpath(work)),
                                                 encoding="utf-8")
                for name, target in c["setup"]["links"].items():
                    os.symlink(work / target, work / name)
                state = {"db": "g1"}
                hub_.requests = []
                hub_.answer = lambda _i, req, c=c, state=state: (c["answer"] and c["answer"](state, req)) or \
                    parity_answer(state, req)
                places = [(str(work), "<tmp>"), (str(home), "<home>"), (str(scratch / "bin"), "<bin>"),
                          (hub_.base, "<hub>")]
                args = json.loads(json.dumps(c["arguments"]).replace("<tmp>", str(work)))
                owner_mcp.GENERATION["db"] = None
                with patch.dict(os.environ, {"FOUNDERIZER_HUB": hub_.base, "HOME": str(home)}), \
                        patch.object(owner_mcp, "HOME", home / ".founderizer"), \
                        patch.object(owner_mcp, "CLIENT_FILE", home / ".founderizer" / "client"), \
                        patch.object(owner_mcp, "HUB_FILE", home / ".founderizer" / "hub"), \
                        patch.object(owner_mcp.time, "time", lambda: float(PARITY_NOW)), \
                        patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", (str(work),)), \
                        patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                        patch.object(owner_mcp, "VOLUMES_FOR_TESTS", dict([PARITY_DISK])), \
                        parity_programs(c["programs"], scratch, work) as commands:
                    text, bad = owner_mcp.call_tool(c["tool"], args)
                    called = commands() if commands else None
                for name, content in c["setup"]["files"].items():      # each file can be read after the call
                    if isinstance(content, dict) and "mode" in content:
                        os.chmod(work / name, 0o600)
                older = sum(parity_older(req["answer"]) for req in hub_.requests
                            if req["path"] not in PARITY_NO_REFUSAL)
                if bad and "\n" + owner_mcp.OLDER_HUB in text:
                    # save_company says the sentence of an older hub itself, as the program inside the app says it
                    # for each such answer (OwnerHub.olderHub): as many times, and the Swift test takes it out of both
                    assert text.count("\n" + owner_mcp.OLDER_HUB) == older, (c["name"], text)
                    text = text.replace("\n" + owner_mcp.OLDER_HUB, "")
                owner_mcp.GENERATION["db"] = None
                if c["app_lists"]:
                    # the app's read in place of this server's read of the head, with the hub's answer to it (case())
                    assert c["answer"] is None, c["name"]
                    first = hub_.requests[0]
                    words = first["query"].split("&")
                    assert first["path"] == owner_mcp.STATE_ROUTE and "head=1" in words, (c["name"], first["query"])
                    first["query"] = "&".join(word for word in words if word != "head=1")
                    assert first["path"] + "?" + first["query"] == owner_mcp.STATE_READ, first["query"]
                    status, headers, data = hub_.answer(0, first)
                    first["answer"] = (status, {k: v.encode("utf-8").decode("latin-1") for k, v in headers.items()},
                                       data)
                answers = []
                for req in hub_.requests:
                    status, headers, data = req["answer"]
                    try:
                        body = {"text": data.decode("utf-8")}
                    except UnicodeDecodeError:
                        body = {"base64": __import__("base64").b64encode(data).decode()}
                    answers.append(dict(body, status=status, headers=headers))
                one = {"name": c["name"], "tool": c["tool"], "arguments": c["arguments"], "setup": c["setup"],
                       "answers": answers,
                       "requests": parity_requests(hub_.requests, c["arguments"].get("request_id")),
                       "outcome": parity_cloud_placed({"refusal": parity_places(text, places)} if bad else
                                                      {"result": parity_places(json.loads(text), places)}),
                       "older_hub": older,
                       "after": parity_after(work, home, places)}
                if called is not None:      # design 9's tools of a cloud: each command, its files and its answer
                    one["cloud"] = {"proved": c["programs"]["proved"], "missing": c["programs"]["missing"],
                                    "commands": [parity_cloud_placed(parity_places(
                                        {"argv": x["argv"], "files": x["files"], "exit": x["answer"]["exit"],
                                         "out": x["answer"]["out"], "error": x["answer"]["err"]}, places))
                                        for x in called]}
                out.append(one)
            finally:
                shutil.rmtree(scratch, True)
    finally:
        hub_.close()
    return {"about": "The parity check of owner_mcp.py and the program inside the Founderizer app (OWNER-MCP.md, "
                     "\"The program inside the app\"): each case's arguments, the stand-in hub's answers in order, "
                     "the requests that owner_mcp.py made and its outcome. In the two cases of an answer with a "
                     "choice of 0 or 1 the first request is the app's program's read of the state with its lists, "
                     "where owner_mcp.py reads the head. The Swift test OwnerParityTests replays it. Remake it "
                     "with: " + PARITY_REMAKE,
            "now": PARITY_NOW, "cases": out, "case_spelling": [list(pair) for pair in PARITY_CASE_FOLDS]}


def parity_text():
    return json.dumps(parity_fixture(), indent=1, sort_keys=True) + "\n"


class CopyWithAccessKey(unittest.TestCase):
    """take_backup keeps only a copy in the one form that a hub writes, of its members (the Door area's finding of 25
    November 2026; the Vault area's read of 15477930f): the owner's way back after a lost Mac reads the member of the
    fleet's access key from a copy, and a reader that differs from the restore's, unzip's or the app's could read a
    member that a looser check did not see. A bug here keeps such a copy and tells the hub that it is kept, or refuses
    a hub's real copy."""

    def fault(self, body):
        folder = pathlib.Path(tempfile.mkdtemp(prefix="copy-shape-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        (folder / "c.zip").write_bytes(body)
        return owner_mcp.copy_fault(str(folder / "c.zip"))

    def test_the_forms_that_count(self):
        for words, body in PARITY_KEYED.items():
            with self.subTest(words):
                self.assertEqual(self.fault(body), owner_mcp.COPY_WITH_KEY)
        for words, body in PARITY_NOT_HUBS.items():
            with self.subTest(words):
                self.assertEqual(self.fault(body), owner_mcp.COPY_NOT_HUBS)
        for words, body in list(PARITY_KEPT.items()) + [("the parity copy", PARITY_COPY)]:
            with self.subTest(words):
                self.assertIsNone(self.fault(body))

    def test_take_backup_refuses_a_zip64_copy(self):
        """take_backup never asks for Zip64 (test_take_backup_never_asks_for_zip64), so a correct hub never sends it a
        copy with Zip64's records. One that does all the same (a bug of the hub, or a proxy that adds X-Fleet-Zip64)
        sends a copy that the app on this Mac may not restore, so take_backup refuses it as COPY_NOT_HUBS, keeps
        nothing and tells the hub nothing, before one byte is inflated: copy_fault reads no Zip64. Here: records of 2
        GiB and 1 MiB of zeros, as the hub's backup_packed writes them (force_zip64 at the start of a member that
        passes ZIP64_LIMIT). The bug that it catches: a Zip64 copy kept and confirmed, or a small copy that states
        sizes of up to 64 GiB inflated. About 20 s: it deflates the records once."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="copy-zip64-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        size, piece, out = (1 << 31) + (1 << 20), b"\0" * (8 << 20), io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for name in _CORE:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                with z.open(info, "w", force_zip64=name == "fleet.sqlite3") as entry:
                    if name != "fleet.sqlite3":
                        entry.write(b"example bytes")
                        continue
                    for _ in range(size // len(piece)):
                        entry.write(piece)
                    entry.write(b"\0" * (size % len(piece)))
        body, said, inflated = out.getvalue(), [], []
        made = zipfile.ZipFile(io.BytesIO(body))
        self.assertEqual(made.getinfo("fleet.sqlite3").file_size, size)
        self.assertIn(b"\x01\x00\x10\x00", body[made.start_dir:])   # Zip64's extra field in the central entry

        class Answer:
            headers = {"X-Fleet-Backup-SHA256": hashlib.sha256(body).hexdigest()}

        def get(path, what, into=None):
            into.write(body)
            return Answer()
        with patch.object(owner_mcp, "get", get), \
                patch.object(owner_mcp, "command", lambda *a, **k: said.append(a) or {"ok": True}), \
                patch.object(owner_mcp, "inflates_whole", lambda *a: inflated.append(a[1:]) or True), \
                self.assertRaises(owner_mcp.Refused) as refused:
            owner_mcp.take_backup({"path": str(folder)})
        self.assertEqual(str(refused.exception), owner_mcp.COPY_NOT_HUBS)
        self.assertEqual((said, inflated, list(folder.iterdir())), ([], [], []))

    def test_its_names_and_limits_are_the_hubs(self):
        """The names and limits of a copy are the hub's own (a hub's real copy passes in the test of take_backup
        above): the three members of each copy, the key's two names that no file of the fleet takes, and the bounds;
        and the app's program holds the same text."""
        import lifecycle
        self.assertEqual(set(owner_mcp.COPY_NEEDED), {hub.BACKUP_MANIFEST, "RESTORE.md", hub.BACKUP_DB})
        self.assertEqual(owner_mcp.COPY_KEY_NAMES, lifecycle.COPY_KEY_NAMES)
        self.assertEqual((owner_mcp.COPY_ENTRIES_MAX, owner_mcp.COPY_DIRECTORY_MAX),
                         (hub.BACKUP_ENTRIES_MAX, hub.BACKUP_DIRECTORY_MAX))
        # every name that the hub's copy writes now is a plain one, which a check of its names keeps
        for name in (hub.BACKUP_MANIFEST, "RESTORE.md", hub.BACKUP_DB, hub.BACKUP_DB_PACKED, hub.CENTRAL_MEMBER,
                     hub.BACKUP_CONFIG + "team.json"):
            self.assertTrue(owner_mcp.copy_member(name.encode()), name)
        source = HERE / "app/Sources/FleetOwnerAPI/OwnerWrites.swift"
        if not source.exists():
            self.skipTest("the apps' folder app/ is not in this tree (the published repository has none)")
        swift = source.read_text()
        self.assertIn("static let keyNames = [" + ", ".join(f'"{n}"' for n in owner_mcp.COPY_KEY_NAMES) + "]", swift)
        self.assertIn("static let needed = [" + ", ".join(f'"{n}"' for n in owner_mcp.COPY_NEEDED) + "]", swift)
        self.assertIn(f"static let entriesMost = {owner_mcp.COPY_ENTRIES_MAX:_}", swift)
        self.assertIn(f"static let directoryMost = 4 * 1024 * 1024", swift)
        # the app's program asks for Zip64 copies and reads them, so its bound is not COPY_UNPACK_MAX: this program
        # reads no Zip64 (test_take_backup_refuses_a_zip64_copy)
        self.assertIn("static let unpackMost = 64 * 1024 * 1024 * 1024", swift)
        # Apple's decoder takes in bytes after a stream's end that come in the same call: 64 bytes one at a time find
        # each such end (the Vault area's reader of 1e27407be); 1, 2 or 8 do not
        self.assertIn("static let tailBytes = 64\n", swift)

    def test_take_backup_never_asks_for_zip64(self):
        """A copy that take_backup keeps is one that the owner restores with the Founderizer app, and this program
        comes with the hub's checkout, not with the app: the app on the Mac can be of a release whose restore does not
        read Zip64. So no read of it asks the hub for a Zip64 copy (X-Fleet-Zip64: 1), in any tree. A bug here gets a
        copy of records over 2 GiB that the hub counts as kept and an older app refuses as "not a copy of a fleet":
        without the header the hub sends a packed copy, which has no Zip64 (Felix's reader B, T-7364 and T-7426)."""
        asked = []

        def call(method, path, **kw):
            asked.append(kw.get("extra") or {})
            return types.SimpleNamespace(status=200, error=None, data=None)
        with patch.object(owner_mcp, "generation", lambda fresh=False: 1), patch.object(owner_mcp, "call", call):
            owner_mcp.answered("/ui/backup", into=object())
            owner_mcp.answered("/ui/backup", transfer=1)
            owner_mcp.answered("/ui/state")
        self.assertEqual([owner_mcp.COPY_ZIP64 in e for e in asked], [False, False, False])

    def test_a_copy_that_states_more_than_a_restore_unpacks_is_never_inflated(self):
        """A hub could state 4 GiB of each member in a small copy: the sum of the stated sizes is held to what a
        restore unpacks before one byte is inflated, so such a copy costs no time. A bug here inflates it first."""
        def never(*_args):
            raise AssertionError("a member was inflated")
        with patch.object(owner_mcp, "inflates_whole", never):
            self.assertEqual(self.fault(PARITY_NOT_HUBS["a member that states 4 GiB"]), owner_mcp.COPY_NOT_HUBS)
        self.assertEqual(owner_mcp.COPY_UNPACK_MAX, hub.RESTORE_UNPACK + 2 * hub.BACKUP_MANIFEST_MAX)

    def test_such_a_copy_is_neither_kept_nor_confirmed(self):
        folder = pathlib.Path(tempfile.mkdtemp(prefix="keyed-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        body, said = PARITY_KEYED["the access key in a folder in capitals"], []

        class Answer:
            headers = {"X-Fleet-Backup-SHA256": hashlib.sha256(body).hexdigest()}

        def get(path, what, into=None):
            into.write(body)
            return Answer()
        with patch.object(owner_mcp, "get", get), \
                patch.object(owner_mcp, "command", lambda *a, **k: said.append(a) or {"ok": True}), \
                self.assertRaises(owner_mcp.Refused) as refused:
            owner_mcp.take_backup({"path": str(folder)})
        self.assertEqual(str(refused.exception), owner_mcp.COPY_WITH_KEY)
        self.assertEqual((said, list(folder.iterdir())), ([], []))

    def test_a_file_that_the_agent_names_is_replaced_only_when_it_holds_no_key(self):
        """A copy from take_backup has no access key, and the owner's way back after a lost Mac reads the key from a
        copy that the app keeps: so take_backup into a file that the agent names replaces only a file with no key, and
        only while the name holds the file that it checked (Hub core's finding of 28 November 2026; the Door area's
        read of 56ee74e3e). A bug here replaces the app's copy with the key (also one that comes to the name while the
        copy comes), follows a link to its file, waits on a pipe, takes a file that does not read for one with no key,
        or refuses to replace an empty file or a copy of the hub's own form. The check comes before the download, so a
        refused path asks the hub for nothing."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="named-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        body, said, asked = PARITY_COPY, [], []
        place, outside = folder / "one.zip", folder / "outside.zip"
        outside.write_bytes(_HUB)
        during = {}                                     # what comes to the name while the copy comes

        class Answer:
            headers = {"X-Fleet-Backup-SHA256": hashlib.sha256(body).hexdigest()}

        def get(path, what, into=None):
            asked.append(path)
            into.write(body)
            if during:
                during.pop("now")()
            return Answer()
        real_open = os.open

        def unreadable(path, flags, *rest):             # mode 000, as root would read it all the same
            if str(path) == str(place):
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
            return real_open(path, flags, *rest)
        kept = {"the access key": (PARITY_KEYED["a member of the access key"], owner_mcp.COPY_REPLACES),
                "the app's copy with the key": (APP_KEYED, owner_mcp.COPY_REPLACES),
                "a text file": (b"an old copy\n", owner_mcp.COPY_REPLACES),
                "another zip": (PARITY_NOT_HUBS["bytes before the zip"], owner_mcp.COPY_REPLACES),
                "a link to a hub's copy": ("link", owner_mcp.NOT_A_FILE),
                "a file that does not read": (b"", f"{place} could not be read on this Mac: "
                                                   f"{os.strerror(errno.EACCES)}, {owner_mcp.COPY_UNREAD}")}
        with patch.object(owner_mcp, "get", get), \
                patch.object(owner_mcp, "command", lambda *a, **k: said.append(a) or {"ok": True}):
            for words, (old, refusal) in kept.items():
                with self.subTest(words):
                    if old == "link":
                        place.symlink_to(outside)
                    else:
                        place.write_bytes(old)
                    with patch.object(owner_mcp.os, "open", unreadable) if words.endswith("not read") else \
                            contextlib.nullcontext(), self.assertRaises(owner_mcp.Refused) as refused:
                        owner_mcp.take_backup({"path": str(place)})
                    self.assertEqual(str(refused.exception), refusal)
                    if old == "link":
                        self.assertEqual((place.is_symlink(), outside.read_bytes()), (True, _HUB))
                    else:
                        self.assertEqual(place.read_bytes(), old)
                    self.assertEqual((said, asked), ([], []))
                    self.assertEqual(sorted(p.name for p in folder.iterdir()), ["one.zip", "outside.zip"])
                    place.unlink()
            # a pipe: refused, and the call does not wait for a writer (else the test opens one, and fails)
            os.mkfifo(place)
            pipe = []
            check = threading.Thread(target=lambda: pipe.append(self.refusal(place)), daemon=True)
            check.start()
            check.join(10)
            if check.is_alive():
                os.close(os.open(place, os.O_WRONLY | os.O_NONBLOCK))
                check.join(10)
                self.fail("take_backup waited on a pipe")
            self.assertEqual((pipe, said, asked), ([owner_mcp.NOT_A_FILE], [], []))
            place.unlink()
            # a file that comes to the name, or takes the place of the file checked, while the copy comes
            app_copy = PARITY_KEYED["a member of the access key"]
            changes = {"came": None, "took the place of an empty file": b"", "was written in place": b""}
            for words, old in changes.items():
                with self.subTest(words):
                    if old is not None:
                        place.write_bytes(old)
                    during["now"] = (lambda: place.write_bytes(app_copy)) if words.endswith("in place") else \
                        (lambda: ((folder / "app.zip").write_bytes(app_copy), os.replace(folder / "app.zip", place)))
                    with self.assertRaises(owner_mcp.Refused) as refused:
                        owner_mcp.take_backup({"path": str(place)})
                    self.assertEqual((str(refused.exception), place.read_bytes(), said),
                                     (owner_mcp.COPY_CHANGED, app_copy, []))
                    self.assertEqual(sorted(p.name for p in folder.iterdir()), ["one.zip", "outside.zip"])
                    place.unlink()
            for words, old in {"an empty file": b"", "a copy of a hub's own form": _HUB}.items():
                with self.subTest(words):
                    place.write_bytes(old)
                    self.assertEqual(owner_mcp.take_backup({"path": str(place)})["path"], str(place))
                    self.assertEqual(place.read_bytes(), body)
                    place.unlink()
        self.assertEqual(len(said), 2)

    def test_attach_file_keeps_a_key_on_this_mac(self):
        """attach_file never sends a key to the hub: the app's copy with the fleet's access key (root on every server,
        which no hub may hold), the key files by their names, a file in a folder where this Mac keeps keys, also
        through a link, and a private key's armour in any file (the supervisor's order of 28 November 2026, after the
        Vault area's read of 56ee74e3e: "send my latest backup to the DevOps agent" sent the keyed copy). A bug here
        sends one of them (a Keychain's file, a .pfx or a .ppk, a PGP key, a host key of the system's folder, a file of
        ~/.ssh behind a public key's name, a zip of the folder of copies), or keeps on this Mac an ordinary file, a
        zip of them, a hub's copy with no key or a public key, also the one of ~/.ssh that the owner sends on purpose.
        The folders of the home are here; the parity cases hold the names and the bytes to the app's program. A file of
        the home's dot folders and of its Library, also through a link, is refused by the rule of places first, before
        a byte of it is read (the Door area's SHOULD 3 on b4296c17f and SHOULD 5 on 998985ddf), and the rule of key
        folders still holds it, as a second wall."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="attach-key-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, work, sent = scratch / "home", scratch / "work", []
        for folder in (home / ".ssh", home / ".founderizer", home / "Library" / "Keychains", work):
            folder.mkdir(parents=True)
        system = scratch / "private" / "etc" / "ssh"       # the system's folder, by a link as macOS's /etc is
        system.mkdir(parents=True)
        (scratch / "etc").symlink_to(scratch / "private" / "etc")
        files = {home / ".ssh" / "config": b"Host example\n", home / ".founderizer" / "client": b"a label\n",
                 home / "Library" / "Keychains" / "notes.txt": b"x\n", work / "OWNER-ACCESS.KEY.": b"x\n",
                 work / "login.Keychain-DB": b"x\n", work / "mine.P12": b"x\n", work / "login.keychain": b"x\n",
                 work / "cert.PFX": b"x\n", work / "server.ppk": b"x\n",
                 work / "putty.txt": b"PuTTY-User-Key-File-3: ssh-ed25519\n",
                 work / "notes.txt": hidden_member()[46:], work / "secret.asc": PGP_KEY,
                 work / "rsa.txt": b"-----BEGIN RSA PRIVATE KEY-----\nexample\n",
                 work / "latest.zip": APP_KEYED, work / "deflated.zip": PARITY_KEYED["a member of the access key"],
                 work / "copies.zip": ATTACH_ZIPS["a zip of the folder of copies with the app's keyed copy"],
                 system / "ssh_host_ed25519_key": b"x\n", home / ".ssh" / "id_ed25519": b"x\n",
                 home / ".ssh" / "armoured.pub": hidden_member()[46:]}
        for place, body in files.items():
            place.write_bytes(body)
        (work / "ssh-config").symlink_to(home / ".ssh" / "config")
        (work / "keys").symlink_to(home / ".ssh")
        (work / "id.pub").symlink_to(home / ".ssh" / "id_ed25519")        # a public key's name, a private key's file
        kept = [place for place in sorted(files) if home not in place.parents]
        by_place = [place for place in sorted(files) if home in place.parents]
        by_place += [work / "ssh-config", work / "keys" / "config", work / "id.pub"]
        goes = {work / "plain.txt": b"my private key is elsewhere\n", work / "copy.zip": _HUB,
                work / "public.pem": b"-----BEGIN PUBLIC KEY-----\nexample\n-----END PUBLIC KEY-----\n",
                work / "notes.zip": ATTACH_ZIPS["a zip of ordinary files goes"]}
        (home / ".ssh" / "id_ed25519.pub").write_bytes(b"ssh-ed25519 AAAA example\n")
        for place, body in goes.items():
            place.write_bytes(body)

        def call(method, path, **_):
            sent.append((method, path.split("?")[0]))
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"attachment": 1}, b"", {})
        owner_mcp.GENERATION["db"] = None
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "KEY_SYSTEM_FOLDERS", (str(scratch / "etc" / "ssh"),)), \
                patch.object(owner_mcp, "call", call):
            for place in kept:
                with self.subTest(str(place.relative_to(scratch))), self.assertRaises(owner_mcp.Refused) as refused:
                    owner_mcp.attach_file({"path": str(place)})
                self.assertEqual(str(refused.exception), f"{place} {owner_mcp.KEY_STAYS}")
            for place in by_place:
                with self.subTest(str(place.relative_to(scratch))), self.assertRaises(owner_mcp.Refused) as refused:
                    owner_mcp.attach_file({"path": str(place)})
                self.assertEqual(str(refused.exception), f"{place} {owner_mcp.NO_READ_HERE}")
                self.assertEqual(owner_mcp.holds_key(place, os.fsencode(os.path.realpath(place)), place.read_bytes()),
                                 owner_mcp.HOLDS_KEY, str(place))
            self.assertEqual(sent, [])
            for place in goes:
                with self.subTest(place.name):
                    self.assertEqual(owner_mcp.attach_file({"path": str(place)})["path"], str(place))
            # the public key of ~/.ssh holds no key, but it lies in a dot folder, where attach_file reads nothing (A26)
            public = home / ".ssh" / "id_ed25519.pub"
            with self.assertRaises(owner_mcp.Refused) as refused:
                owner_mcp.attach_file({"path": str(public)})
            self.assertEqual(str(refused.exception), f"{public} {owner_mcp.NO_READ_HERE}")
            self.assertIsNone(owner_mcp.holds_key(public, os.fsencode(os.path.realpath(public)), public.read_bytes()))
        owner_mcp.GENERATION["db"] = None
        self.assertEqual(sent.count(("POST", "/ui/attachments")), len(goes))

    def test_attach_file_keeps_a_service_accounts_key_in_json_on_this_mac(self):
        """attach_file refuses a key of a Google service account as Google gives it, a JSON file in ~/Downloads whose
        private key stands with "\\n" (a backslash and an n) after its armour's head, not a line's end (Vault, a
        condition of the Door area's on a later route for keys). A bug here: an armour rule that needs a real line's
        end after the head misses the JSON form, and the key goes to the hub."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="attach-json-key-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, sent = scratch / "home", []
        (home / "Downloads").mkdir(parents=True)
        place = home / "Downloads" / "example-project-123456.json"
        place.write_bytes(SERVICE_ACCOUNT_JSON)
        self.assertNotIn(b"KEY-----\n", SERVICE_ACCOUNT_JSON)

        def call(method, path, **_):
            sent.append((method, path.split("?")[0]))
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"attachment": 1}, b"", {})
        owner_mcp.GENERATION["db"] = None
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()), \
                patch.object(owner_mcp, "call", call), self.assertRaises(owner_mcp.Refused) as refused:
            owner_mcp.attach_file({"path": str(place)})
        owner_mcp.GENERATION["db"] = None
        self.assertEqual((str(refused.exception), sent), (f"{place} {owner_mcp.KEY_STAYS}", []))

    def test_attach_file_reads_only_the_owners_places(self):
        """**attach_file reads a file only in ~/Downloads, ~/Desktop, ~/Documents, iCloud Drive's folder or an external
        disk, with no name inside them that starts with a dot (also after a code point that the disk leaves out of a
        name) and no Library of another home (after Users/<name>)**,
        by the path as the agent gave it, then with its links resolved, and by the real path of the file that it
        opened, before it reads a byte, and only a file with one name (the Door area's finding A26, the read side of
        A24, its SHOULD 3, 4 and 5 and nit 4; the Vault area's nit b; the coordinator's BK12-S1). A bug here lets a
        steered session with only the owner tools send ~/.ssh/founderizer_ed25519 (root on the hub and every server),
        ~/.config/hcloud/cli.toml, a project's .env or ~/.founderizer's files to the hub, where send_message hands it to
        an agent with a shell; or ~/.aws/credentials that is a link into ~/Documents, a hard link of it there, another
        Mac's home copied into ~/Documents; or tells by its refusal that a file outside the places holds a key, how
        large it is or that it is not there; or refuses the owner's own Library folder or a Unity project's."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="attach-places-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, sent = scratch / "home", []
        files = {".ssh/founderizer_ed25519": b"x\n", ".founderizer/hub": b"http://100.64.0.9:8765\n",
                 ".config/hcloud/cli.toml": b'token = "example"\n', "dev/project/notes.txt": b"notes\n",
                 "Documents/.env": b"TOKEN=example\n", "Documents/a.pdf": b"%PDF-1.7\n",
                 "Desktop/shot.png": b"\x89PNG\r\n", "Downloads/x.txt": b"hello\n",
                 "Library/Mobile Documents/com~apple~CloudDocs/y.txt": b"hello\n",
                 "Documents/aws.txt": b"[default]\naws_secret_access_key = example\n", ".aws/config": b"[default]\n",
                 "Documents/old-mac/Users/u/Library/LaunchAgents/a.plist": b"<plist/>\n",
                 "Documents/Library/x.txt": b"mine\n", "Documents/Game/Library/x.txt": b"a Unity project's\n",
                 # Finder's copy of a home in ~/Documents/<name>: a Mac's Library, by its next name (the Door area's
                 # MUST 2 on 998985ddf), also with ß for ss and a code point that HFS+ leaves out (its nits)
                 "Documents/old-home/Library/Application Support/Firefox/Profiles/x/logins.json": b"{}\n",
                 "Documents/old-home/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies":
                     b"cook\n",
                 "Documents/old-home/Library/Messages/chat.db": b"SQLite format 3\0",
                 "Documents/Game/Library/PackageCache/x.txt": b"a Unity package\n",
                 "Documents/Library/Books/a.epub": b"a book\n"}
        for name, body in files.items():
            (home / name).parent.mkdir(parents=True, exist_ok=True)
            (home / name).write_bytes(body)
        (home / "Documents" / "config").symlink_to(home / ".config" / "hcloud" / "cli.toml")
        (home / ".aws" / "credentials").symlink_to(home / "Documents" / "aws.txt")     # refused by its own name
        os.link(home / ".aws" / "config", home / "Documents" / "aws-config.txt")       # one file with two names
        # links out of the places to a file past the limit and to a key of ~/.ssh: their refusal tells neither
        with open(home / ".config" / "big.bin", "wb") as big:
            big.truncate(owner_mcp.ATTACH_MAX + 1)
        (home / "Documents" / "big.bin").symlink_to(home / ".config" / "big.bin")
        (home / "Documents" / "id").symlink_to(home / ".ssh" / "founderizer_ed25519")
        (home / "Documents" / "gone").symlink_to(home / ".config" / "gone.txt")        # a link to no file outside
        refused = (".ssh/founderizer_ed25519", ".founderizer/hub", ".config/hcloud/cli.toml", "dev/project/notes.txt",
                   "Documents/.env", "Documents/config", ".aws/credentials", "Documents/aws-config.txt",
                   "Documents/old-mac/Users/u/Library/LaunchAgents/a.plist", "Documents/old-mac/USERS/u/LIBRARY/x.txt",
                   "Documents/old-mac/U\u017fers/u/Library/x.txt", "Documents/big.bin", "Documents/id",
                   "Documents/gone", "Documents/old-home/Library/Application Support/Firefox/Profiles/x/logins.json",
                   "Documents/old-home/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
                   "Documents/old-home/Library/Messages/chat.db", "Documents/old-home/Library/Me\u00dfages/chat.db",
                   "Documents/old-home/Library/Pref\u200cerences/com.example.plist", "Documents/\u200c.ssh/id_ed25519")

        def call(method, path, **_):
            sent.append((method, path.split("?")[0]))
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"attachment": 1}, b"", {})
        owner_mcp.GENERATION["db"] = None
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()), \
                patch.object(owner_mcp, "call", call):
            for name in refused:
                with self.subTest(name), self.assertRaises(owner_mcp.Refused) as said:
                    owner_mcp.attach_file({"path": str(home / name)})
                self.assertEqual(str(said.exception), f"{home / name} {owner_mcp.NO_READ_HERE}")
            self.assertEqual(sent, [])
            for name in ("Documents/a.pdf", "Desktop/shot.png", "Downloads/x.txt",
                         "Library/Mobile Documents/com~apple~CloudDocs/y.txt", "Documents/Library/x.txt",
                         "Documents/Game/Library/x.txt", "Documents/Game/Library/PackageCache/x.txt",
                         "Documents/Library/Books/a.epub"):
                with self.subTest(name):
                    owner_mcp.attach_file({"path": str(home / name)})
        owner_mcp.GENERATION["db"] = None
        self.assertEqual(sent.count(("POST", "/ui/attachments")), 8)

    def test_the_places_take_the_home_of_the_users_record_and_not_HOME(self):
        """The places where the file tools read and write take the home of the user's record (pwd, as the program
        inside the app takes OwnerChannel.userHome), not $HOME (the Door area's MUST 1). A bug here lets a process of
        the agent's that sets HOME to a folder of its own, with a Documents folder in it, send or write a file in any
        folder."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="home-record-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        fake, sent = scratch / "fake-home", []
        (fake / "Documents").mkdir(parents=True)
        (fake / "Documents" / "a.txt").write_bytes(b"hello\n")

        def call(method, path, **_):
            sent.append((method, path.split("?")[0]))
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"attachment": 1}, b"", {})
        owner_mcp.GENERATION["db"] = None
        with patch.dict(os.environ, {"HOME": str(fake)}), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()), \
                patch.object(owner_mcp, "HOME_FOR_TESTS", None), \
                patch.object(owner_mcp, "call", call):
            self.assertEqual(owner_mcp.user_home(), owner_mcp.pwd.getpwuid(os.getuid()).pw_dir)
            for path in (str(fake / "Documents" / "a.txt"), "~/Documents/a.txt"):
                with self.subTest(path=path), self.assertRaises(owner_mcp.Refused) as said:
                    owner_mcp.attach_file({"path": path})
                self.assertEqual(str(said.exception), f"{fake / 'Documents' / 'a.txt'} {owner_mcp.NO_READ_HERE}")
            self.assertIsNotNone(owner_mcp.write_refused(fake / "Documents" / "b.txt"))
        owner_mcp.GENERATION["db"] = None
        self.assertEqual(sent, [])

    def test_read_attachment_and_take_backup_write_no_file_where_the_owner_tools_keep_anchors(self):
        """**read_attachment and take_backup write a file only in ~/Downloads, ~/Desktop, ~/Documents, iCloud Drive's
        folder or on an external disk, with no name inside them that starts with a dot and no Library of another home
        (after Users/<name>; on a disk, no Users or Backups.backupdb either)**, with the links of each part resolved
        and in any case (also the letters that the disk folds to ASCII), refuse before the hub is asked, and leave no
        executable bit on a file that they replace (the Door area's rulings of 28 November 2026, its SHOULD 5 and nit
        3; the coordinator's BK12-S1). A bug here lets a text file from a chat or a stranger's hub write a made@ line
        into ~/.founderizer/known_hosts (the auth key then goes to a stranger's server), a stranger's private key into
        ~/.ssh, an owner key, a program in a folder of the PATH, a preference, a shell's start file or a program that
        launchd starts, also in another Mac's home on a disk or in ~/Documents, or in a Time Machine copy; or it
        refuses the owner's own Library folder in ~/Documents or a Unity project's."""
        home = pathlib.Path(tempfile.mkdtemp(prefix="write-never-"))
        self.addCleanup(shutil.rmtree, str(home), True)
        for folder in (home / ".ssh", home / "Library" / "LaunchAgents", home / "Documents"):
            folder.mkdir(parents=True)
        (home / "Documents" / "keys").symlink_to(home / ".ssh")
        asked, body = [], b"made@203.0.113.9 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEV4YW1wbGU\n"

        def get(path, what, transfer=None, into=None):
            asked.append(path)
            return owner_mcp.Answer(200, None, body, {"X-Fleet-SHA256": hashlib.sha256(body).hexdigest()})
        never = ("~/.ssh/authorized_keys", "~/.founderizer/known_hosts", "~/.founderizer/owner-keys/100.64.0.9_8765",
                 "~/.zshrc", "~/Library/LaunchAgents/a.plist", "~/.SSH/id_ed25519", "~/library/launchagents/b.plist",
                 "~/Documents/keys/id_ed25519", "~/.config", "~/Library/Preferences/com.example.plist",
                 "~/Downloads/.hidden/a.txt", "~/Library/Mobile Documents/iCloud~com~example~app/a.txt",
                 "~/notes/a.txt", f"{tempfile.gettempdir()}/a.txt", "~/Downloads/new/../a.txt",
                 "~/Documents/old-mac/Users/u/Library/LaunchAgents/a.plist", "~/Desktop/a/users/u/LIBRARY/b.plist",
                 # Mackup's settings in iCloud Drive, a Mac's Library by its next name (the Door area's MUST 2)
                 "~/Library/Mobile Documents/com~apple~CloudDocs/Mackup/Library/Application Support/Code/User/a.json")
        with patch.dict(os.environ, {"HOME": str(home)}), patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "get", get), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()):
            for path in never:
                for tool, args in (("read_attachment", {"attachment": 3, "path": path}), ("take_backup", {"path": path})):
                    with self.subTest(tool=tool, path=path), self.assertRaises(owner_mcp.Refused) as refused:
                        getattr(owner_mcp, tool)(args)
                    self.assertEqual(str(refused.exception), f"{os.path.expanduser(path)} {owner_mcp.NO_WRITE_HERE}")
            self.assertEqual(asked, [])
            self.assertEqual(sorted(p.name for p in home.rglob("*") if p.is_file()), [])
            for path in ("~/Documents/a.txt", "~/Downloads/b.txt", "~/Desktop/c.txt",
                         "~/Library/Mobile Documents/com~apple~CloudDocs/d.txt", "~/Documents/Library/e.txt",
                         "~/Documents/Game/Library/f.txt", "~/Documents/Game/Library/PackageCache/g.txt"):
                self.assertEqual(owner_mcp.read_attachment({"attachment": 3, "path": path})["bytes"], len(body), path)
            # a file that was a program there is no program after the write
            tool = home / "Documents" / "run.sh"
            tool.write_bytes(b"#!/bin/sh\n")
            tool.chmod(0o755)
            owner_mcp.read_attachment({"attachment": 3, "path": "~/Documents/run.sh"})
            self.assertEqual((tool.read_bytes(), stat.S_IMODE(tool.stat().st_mode) & 0o111), (body, 0))
        self.assertEqual((home / "Documents" / "a.txt").read_bytes(), body)
        # a home on an external disk (Door's MUST 1): the /Volumes rule never takes a place inside the home
        disk, share = "/Volumes/ExampleDisk", "/Volumes/ExampleShare"
        # another Mac's disk, a Recovery volume and a share of the network (the Vault area's read of 058ab0406, S4): a
        # system folder of a disk, a volume on the system's own device or on /Volumes's, and a disk that is no disk of
        # this Mac (statfs: MNT_LOCAL off, or MNT_DONTBROWSE on) take no file
        devices = {disk: 2, "/Volumes/SameAsSystem": 1, "/Volumes/SameAsVolumes": 3, share: 4}
        with patch.object(owner_mcp, "HOME_FOR_TESTS", f"{disk}/Users/u"), \
                patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()), \
                patch.object(owner_mcp, "device_of", lambda path: next(
                    (n for d, n in devices.items() if str(path).startswith(d)), 3 if str(path) == "/Volumes" else 1)), \
                patch.object(owner_mcp, "local_disk", lambda path: not str(path).startswith(share)):
            for place, refused in ((f"{disk}/Users/u/Library/LaunchAgents/a.plist", True),
                                   (f"{disk}/Users/u/bin/ssh", True), (f"{disk}/Users/u/Documents/a.txt", False),
                                   (f"{disk}/Backups/a.zip", False), (f"{disk}/a.zip", False), (disk, False),
                                   (f"{disk}/Users/bob/Library/LaunchAgents/x.plist", True),
                                   (f"{disk}/Library/LaunchDaemons/x.plist", True), (f"{disk}/USR/local/bin/x", True),
                                   (f"{disk}/private/etc/x", True), ("/Volumes/SameAsSystem/a.zip", True),
                                   ("/Volumes/SameAsVolumes/a.zip", True), (f"{share}/Backups/a.zip", True),
                                   # another Mac's home and a Time Machine copy deeper in the disk (the Door area's
                                   # SHOULD 5), also in the letters that the disk folds to ASCII (its nit 3), and an
                                   # ordinary deep folder and a Library of a project, which go (BK12-S1)
                                   (f"{disk}/old-mac/Users/u/Documents/a.txt", True),
                                   (f"{disk}/old-mac/U\u017fers/u/Documents/a.txt", True),
                                   (f"{disk}/Users/u/Library/x", True),
                                   (f"{disk}/Backups.backupdb/mac/2026-11-28-120000/Macintosh HD/a.txt", True),
                                   (f"{disk}/Bac\u212aups.backupdb/mac/a.txt", True),
                                   (f"{disk}/Game/Library/x", False), (f"{disk}/Backups/old-mac/notes/a.txt", False),
                                   # the only ligature in a rule's name: st, in System (the Door area's SHOULD 6)
                                   (f"{disk}/Sy\ufb06em/Library/x", True), (f"{disk}/Sy\ufb06em2/x", False)):
                with self.subTest(place=place):
                    self.assertEqual(owner_mcp.write_refused(place) is not None, refused)
            # a home elsewhere on the disk, where no system folder's rule stands in for the home's (BK9-S1)
            with patch.object(owner_mcp, "HOME_FOR_TESTS", f"{disk}/Homes/u"):
                for place, refused in ((f"{disk}/Homes/u/Library/LaunchAgents/a.plist", True),
                                       (f"{disk}/Homes/u/bin/ssh", True), (f"{disk}/Homes/u/Documents/a.txt", False),
                                       (f"{disk}/Homes/x/a.zip", False)):
                    with self.subTest(home="Homes", place=place):
                        self.assertEqual(owner_mcp.write_refused(place) is not None, refused)

    def test_the_homes_library_takes_no_file_whatever_the_roots_are(self):
        """A real path inside ~/Library other than iCloud Drive's folder takes no file, also where ~/Desktop is a link
        to the home, so that its resolved form, a root, holds ~/Library (the Door area's SHOULD 5 on 998985ddf). A bug
        here writes a font that the system loads, or a file of a Library folder that no other rule names, through the
        link."""
        home = pathlib.Path(tempfile.mkdtemp(prefix="library-wall-"))
        self.addCleanup(shutil.rmtree, str(home), True)
        for folder in ("Library/Fonts", "Library/Mobile Documents/com~apple~CloudDocs"):
            (home / folder).mkdir(parents=True)
        (home / "Desktop").symlink_to(home)
        body = b"x\n"

        def get(path, what, transfer=None, into=None):
            return owner_mcp.Answer(200, None, body, {"X-Fleet-SHA256": hashlib.sha256(body).hexdigest()})
        with patch.dict(os.environ, {"HOME": str(home)}), patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "get", get), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()):
            for path in ("~/Desktop/Library/Fonts/x.ttf", "~/Desktop/Library"):
                with self.subTest(path=path), self.assertRaises(owner_mcp.Refused) as refused:
                    owner_mcp.read_attachment({"attachment": 3, "path": path})
                self.assertEqual(str(refused.exception), f"{os.path.expanduser(path)} {owner_mcp.NO_WRITE_HERE}")
            self.assertEqual(list((home / "Library" / "Fonts").iterdir()), [])
            cloud = "~/Desktop/Library/Mobile Documents/com~apple~CloudDocs/a.txt"     # iCloud Drive still goes
            owner_mcp.read_attachment({"attachment": 3, "path": cloud})
        self.assertEqual((home / "Library" / "Mobile Documents" / "com~apple~CloudDocs" / "a.txt").read_bytes(), body)

    def test_the_file_tools_take_no_place_that_a_link_of_the_homes_settings_leads_to(self):
        """attach_file, read_attachment and take_backup refuse a real path that a link of the home's own settings leads
        to or lies in, with the link in the words: the home's dot entries (~/.config, ~/.zshrc, ~/.aws), the entries of
        ~/.ssh and of ~/Library/LaunchAgents, by a file's path and by a folder's; and a folder of them that does not
        list refuses each call (the Door area's MUST 1 on 998985ddf). A bug here judges only the names of the path, so
        ~/Documents/dotfiles/git/config replaces git's config (core.fsmonitor runs code at the next git status), a new
        file in fish's conf.d runs at the next shell, ~/.zshrc's target is replaced, and ~/Documents/aws/credentials or
        the target of ~/.ssh/config goes to the hub."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="home-links-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, asked, sent, body = scratch / "home", [], [], b"x\n"
        docs = home / "Documents"
        for folder in ("dotfiles/git", "dotfiles/fish/conf.d", "aws", "agents", "other", home / ".ssh",
                       home / "Library" / "LaunchAgents"):
            (docs / folder).mkdir(parents=True)
        for name in ("dotfiles/git/config", "zshrc", "aws/credentials", "ssh-config", "agents/com.example.plist",
                     "notes.txt"):
            (docs / name).write_bytes(b"[core]\n")
        for link, target in ((".config", "dotfiles"), (".zshrc", "zshrc"), (".aws", "aws"),
                             (".ssh/config", "ssh-config"), ("Library/LaunchAgents/com.example.plist",
                                                             "agents/com.example.plist")):
            (home / link).symlink_to(docs / target)

        def get(path, what, transfer=None, into=None):
            asked.append(path)
            return owner_mcp.Answer(200, None, body, {"X-Fleet-SHA256": hashlib.sha256(body).hexdigest()})

        def call(method, path, **_):
            sent.append((method, path.split("?")[0]))
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"attachment": 1}, b"", {})
        refused = {("read_attachment", "~/Documents/dotfiles/git/config"): "~/.config",
                   ("read_attachment", "~/Documents/dotfiles/fish/conf.d"): "~/.config",
                   ("take_backup", "~/Documents/zshrc"): "~/.zshrc",
                   ("take_backup", "~/Documents/agents/com.example.plist"): "~/Library/LaunchAgents/com.example.plist",
                   ("attach_file", "~/Documents/aws/credentials"): "~/.aws",
                   ("attach_file", "~/Documents/ssh-config"): "~/.ssh/config"}
        owner_mcp.GENERATION["db"] = None
        with patch.dict(os.environ, {"HOME": str(home)}), patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()), patch.object(owner_mcp, "get", get), \
                patch.object(owner_mcp, "call", call):
            for (tool, path), link in refused.items():
                args = {"path": path, "attachment": 3} if tool == "read_attachment" else {"path": path}
                with self.subTest(tool=tool, path=path), self.assertRaises(owner_mcp.Refused) as said:
                    getattr(owner_mcp, tool)(args)
                self.assertEqual(str(said.exception),
                                 f"{os.path.expanduser(path)} {owner_mcp.LINK_LEADS.format(link=link)}")
            self.assertEqual((asked, sent), ([], []))
            self.assertEqual(sorted(p.name for p in (docs / "dotfiles" / "fish" / "conf.d").iterdir()), [])
            self.assertEqual((docs / "dotfiles" / "git" / "config").read_bytes(), b"[core]\n")
            owner_mcp.read_attachment({"attachment": 3, "path": "~/Documents/other/a.txt"})
            owner_mcp.attach_file({"path": "~/Documents/notes.txt"})
            # a folder of them that does not list: each call is refused, with the folder in the words
            (home / ".ssh").chmod(0)
            self.addCleanup((home / ".ssh").chmod, 0o700)
            with self.assertRaises(owner_mcp.Refused) as said:
                owner_mcp.attach_file({"path": "~/Documents/notes.txt"})
            self.assertEqual(str(said.exception),
                             f"{docs / 'notes.txt'} {owner_mcp.LINKS_UNREAD.format(folder='~/.ssh')}")
        owner_mcp.GENERATION["db"] = None
        self.assertEqual(sent.count(("POST", "/ui/attachments")), 1)

    def test_read_attachment_and_take_backup_take_no_dot_folder_that_links_into_a_place(self):
        """read_attachment and take_backup judge the path as the agent gave it before they follow a link, as
        attach_file does (the Door area's MUST 1 on b4296c17f, which the coordinator's validator saw write a key line
        into ~/.ssh/authorized_keys): ~/.ssh, ~/.founderizer, ~/Library/LaunchAgents and ~/.config that are links into
        ~/Documents take no file, by a file's path or by a folder's, while ~/Documents/a.txt still goes where
        ~/Documents is itself a link into iCloud Drive (Desktop and Documents in iCloud). A bug here checks only the
        real path, so the hub's file replaces SSH's keys, the owner tools' known hosts, a program that launchd starts or
        git's config (core.fsmonitor runs code at the next git status)."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="write-by-name-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, asked, body = scratch / "home", [], b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEV4YW1wbGU stranger\n"
        cloud = home / "Library" / "Mobile Documents" / "com~apple~CloudDocs"
        for folder in ("ssh", "founderizer", "agents", "dotfiles/git"):
            (cloud / "Documents" / folder).mkdir(parents=True)
        (home / "Documents").symlink_to(cloud / "Documents")            # Desktop and Documents in iCloud
        for name, target in ((".ssh", "ssh"), (".founderizer", "founderizer"), ("Library/LaunchAgents", "agents"),
                             (".config", "dotfiles")):
            (home / name).symlink_to(home / "Documents" / target)

        def get(path, what, transfer=None, into=None):
            asked.append(path)
            return owner_mcp.Answer(200, None, body, {"X-Fleet-SHA256": hashlib.sha256(body).hexdigest()})
        never = ("~/.ssh/authorized_keys", "~/.ssh", "~/.founderizer/known_hosts", "~/.founderizer",
                 "~/Library/LaunchAgents/com.example.plist", "~/Library/LaunchAgents", "~/.config/git/config",
                 "~/.config/fish/conf.d/x.fish")
        with patch.dict(os.environ, {"HOME": str(home)}), patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "get", get), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()):
            for path in never:
                for tool, args in (("read_attachment", {"attachment": 3, "path": path}),
                                   ("take_backup", {"path": path})):
                    with self.subTest(tool=tool, path=path), self.assertRaises(owner_mcp.Refused) as refused:
                        getattr(owner_mcp, tool)(args)
                    self.assertEqual(str(refused.exception), f"{os.path.expanduser(path)} {owner_mcp.NO_WRITE_HERE}")
            self.assertEqual((asked, sorted(p.name for p in cloud.rglob("*") if p.is_file())), ([], []))
            self.assertEqual(owner_mcp.read_attachment({"attachment": 3, "path": "~/Documents/a.txt"})["bytes"],
                             len(body))
        self.assertEqual((cloud / "Documents" / "a.txt").read_bytes(), body)

    def test_read_attachment_and_take_backup_write_nothing_in_the_folder_of_the_apps_copies(self):
        """read_attachment and take_backup write no file in the folder where the Founderizer app keeps its copies of
        this fleet, which the app names in ~/Library/Application Support/Founderizer/copies-folder (the coordinator's
        word of 28 November 2026): not by its path, in another case, through a link, as the folder itself, by a path of
        that file that goes through a link (by what the folder is), nor on a disk that is not plugged in (by its path),
        and the hub is not asked; the check of the open folder refuses it too; that file itself takes no write; a file
        there that this tool cannot take refuses each write; with none, the writes go; and a folder of copies on
        another disk is not read for a write elsewhere. A bug here lets the hub's file take the place of one of the
        app's copies with the fleet's access key, or lets a link, a folder or a broken line there open the writes."""
        scratch = pathlib.Path(os.path.realpath(tempfile.mkdtemp(prefix="write-copies-")))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, work, asked, body = scratch / "home", scratch / "work", [], b"a file\n"
        copies, note = work / "copies", home / owner_mcp.COPIES_FILE
        copies.mkdir(parents=True)
        note.parent.mkdir(parents=True)
        (work / "to-copies").symlink_to(copies)

        def get(path, what, transfer=None, into=None):
            asked.append(path)
            return owner_mcp.Answer(200, None, body, {"X-Fleet-SHA256": hashlib.sha256(body).hexdigest()})

        def said(tool, path):
            try:
                getattr(owner_mcp, tool)({"attachment": 3, "path": str(path)} if tool == "read_attachment" else
                                         {"path": str(path)})
            except owner_mcp.Refused as refused:
                return str(refused)
            return None
        tools = ("read_attachment", "take_backup")
        with patch.dict(os.environ, {"HOME": str(home)}), patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "get", get), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", (str(work),)):
            # no file of the app's: no folder is kept free, and both tools write there or ask the hub
            self.assertIsNone(said("read_attachment", copies / "a.txt"))
            said("take_backup", copies / "c.zip")
            self.assertEqual(asked, ["/ui/attachments/3", "/ui/backup"])
            (copies / "a.txt").unlink()
            asked.clear()
            inside = [copies / "b.txt", pathlib.Path(str(copies).upper()) / "B.TXT", work / "to-copies" / "b.txt",
                      copies, work / "copies" / "new" / "b.txt"]
            for line, places in ((str(copies), inside), (str(work / "to-copies"), [copies / "b.txt", copies]),
                                 (str(work / "gone" / "copies"), [work / "gone" / "copies" / "b.txt"])):
                note.write_text(line + "\n")
                for tool in tools:
                    for place in places:
                        with self.subTest(line=line, tool=tool, place=place):
                            self.assertEqual(said(tool, place), f"{place} {owner_mcp.COPIES_INSIDE}")
            if sys.platform == "darwin":              # a disk of the Mac keeps no case: Ó is ó, by what the folder is
                (work / "Cópias").mkdir()
                note.write_text(str(work / "Cópias") + "\n")
                place = work / "CÓPIAS" / "b.txt"
                self.assertEqual(said("read_attachment", place), f"{place} {owner_mcp.COPIES_INSIDE}")
            note.write_text(str(copies) + "\n")
            with self.assertRaises(owner_mcp.Refused) as refused:     # the write's own check of the open folder
                owner_mcp.write_here(work / "to-copies" / "b.txt", body)
            self.assertEqual(str(refused.exception), f"{work / 'to-copies' / 'b.txt'} {owner_mcp.COPIES_INSIDE}")
            self.assertEqual((asked, sorted(p.name for p in copies.rglob("*"))), ([], []))
            for tool in tools:                        # the app's file itself, behind the wall of ~/Library
                self.assertEqual(said(tool, "~/" + owner_mcp.COPIES_FILE), f"{note} {owner_mcp.NO_WRITE_HERE}")
            self.assertEqual(note.read_text(), str(copies) + "\n")
            self.assertIsNone(said("read_attachment", work / "a.txt"))
            # a file there that this tool cannot take refuses each write, also one outside the folder
            broken = {"a link": owner_mcp.COPIES_LINK, "a folder": owner_mcp.COPIES_NOT_FILE,
                      "a FIFO": owner_mcp.COPIES_NOT_FILE, "large": owner_mcp.COPIES_LARGE}
            lines = (b"copies\n", b"/a\n/b\n", b"/a", b"/a\0b\n", b"/\xff\n", b"\n", b"//\n\n")
            for kind in list(broken) + list(lines):
                note.unlink() if note.is_symlink() or note.is_file() or note.is_fifo() else note.rmdir()
                if kind == "a link":
                    (work / "line").write_text(str(copies) + "\n")
                    note.symlink_to(work / "line")
                elif kind == "a folder":
                    note.mkdir()
                elif kind == "a FIFO":
                    os.mkfifo(note)
                elif kind == "large":
                    note.write_bytes(b"/" + b"a" * owner_mcp.COPIES_FILE_MOST + b"\n")
                else:
                    note.write_bytes(kind)
                why = broken.get(kind, owner_mcp.COPIES_NOT_PATH)
                for tool in tools:
                    with self.subTest(kind=kind, tool=tool):
                        self.assertEqual(said(tool, work / "a.txt"),
                                         f"{work / 'a.txt'} {owner_mcp.COPIES_UNREAD.format(why=why)}")
            note.unlink()
            note.write_text(str(copies) + "\n")
            with self.assertRaises(owner_mcp.Refused) as refused:
                owner_mcp.copies_folder("x", user=os.getuid() + 1)
            self.assertEqual(str(refused.exception),
                             f"x {owner_mcp.COPIES_UNREAD.format(why=owner_mcp.COPIES_NOT_OWN)}")
            self.assertEqual(asked, ["/ui/attachments/3"])
            # a folder of copies on another disk is not read for a write on this Mac's own disk
            note.write_text("/Volumes/ExampleDisk/Copies\n")
            seen, real_identity = [], owner_mcp.identity
            with patch.object(owner_mcp, "identity", lambda path: seen.append(path) or real_identity(path)):
                self.assertIsNone(owner_mcp.copies_refused("x", os.fsencode(work / "b.txt")))
                self.assertEqual(owner_mcp.copies_refused("x", b"/Volumes/exampledisk/copies/b.txt"),
                                 f"x {owner_mcp.COPIES_INSIDE}")
            self.assertEqual(seen, [])

    def test_the_file_tools_leave_no_descriptor_open(self):
        """A walk of the home's links, a refused write, a write that goes, a refused read and a refused copy leave as
        many descriptors open as before (the coordinator's read of round 18's ship run). A bug here leaks a folder's or
        a file's descriptor on a path that raises or returns early, so that after enough calls the process opens no
        file, starts no program and makes no request. 40 rounds against a margin of 20 find one descriptor a round."""
        scratch = pathlib.Path(os.path.realpath(tempfile.mkdtemp(prefix="descriptors-")))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, body = scratch / "home", b"a file\n"
        for folder in ("Documents/dotfiles/git", "Documents/plain", ".ssh"):
            (home / folder).mkdir(parents=True)
        (home / ".config").symlink_to(home / "Documents" / "dotfiles")
        (home / "Documents" / "plain" / "a.txt").write_bytes(body)
        os.mkfifo(home / "Documents" / "pipe")

        def get(path, what, transfer=None, into=None):
            return owner_mcp.Answer(200, None, body, {"X-Fleet-SHA256": hashlib.sha256(body).hexdigest()})

        def one_round():
            owner_mcp.home_links(home / "Documents" / "x.txt")
            for tool, args in (("read_attachment", {"attachment": 3, "path": str(home / ".ssh" / "authorized_keys")}),
                               ("read_attachment", {"attachment": 3,
                                                    "path": str(home / "Documents" / "dotfiles" / "git" / "config")}),
                               ("read_attachment", {"attachment": 3, "path": str(home / "Documents" / "pipe")}),
                               ("attach_file", {"path": str(home / "Documents" / "dotfiles" / "git" / "x")}),
                               ("attach_file", {"path": str(home / "Documents" / "pipe")}),
                               ("take_backup", {"path": str(home / "Documents" / "c.zip")})):
                with contextlib.suppress(owner_mcp.Refused):
                    getattr(owner_mcp, tool)(args)
            owner_mcp.read_attachment({"attachment": 3, "path": str(home / "Documents" / "plain" / "b.txt")})
        with patch.dict(os.environ, {"HOME": str(home)}), patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "get", get), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()):
            one_round()
            before = len(os.listdir("/dev/fd"))
            for _ in range(40):
                one_round()
            self.assertLess(len(os.listdir("/dev/fd")) - before, 20)

    def test_attach_file_judges_the_file_that_it_opened(self):
        """attach_file judges the place and the name of the file that it opened and reads, from that open file (the
        Door area's read of f5f7928e6): a link that names an ordinary file at the checks of the path, a key of ~/.ssh
        at the open, and the ordinary file again just after it, sends nothing. A bug here judges the path again after
        the open (its real path), so the key's bytes go to the hub under the place of the other file."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="attach-opened-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, work, sent = scratch / "home", scratch / "work", []
        (home / ".ssh").mkdir(parents=True)
        work.mkdir()
        (home / ".ssh" / "config").write_bytes(b"Host example\n")
        (work / "plain.txt").write_bytes(b"an ordinary file\n")
        link = work / "mine.txt"
        link.symlink_to(work / "plain.txt")
        real_open = os.open

        def opened(path, flags, *rest):                 # the link names the key for the open alone
            if str(path) == str(link):
                link.unlink()
                link.symlink_to(home / ".ssh" / "config")
            handle = real_open(path, flags, *rest)
            if str(path) == str(link):
                link.unlink()
                link.symlink_to(work / "plain.txt")
            return handle

        def call(method, path, **_):
            sent.append((method, path.split("?")[0]))
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"attachment": 1}, b"", {})
        owner_mcp.GENERATION["db"] = None
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "call", call), patch.object(owner_mcp.os, "open", opened), \
                self.assertRaises(owner_mcp.Refused) as refused:
            owner_mcp.attach_file({"path": str(link)})
        owner_mcp.GENERATION["db"] = None
        # the open file lies in a dot folder of the home: the rule of places refuses it, before its bytes are read
        self.assertEqual((str(refused.exception), sent), (f"{link} {owner_mcp.NO_READ_HERE}", []))
        self.assertEqual(os.readlink(link), str(work / "plain.txt"))

    @contextlib.contextmanager
    def file_tools(self, home, body=b"x\n"):
        """The file tools on the places of `home` alone, with a stand-in hub that serves `body` and takes attach_file's
        upload: the list of the hub's calls."""
        sent = []

        def get(path, what, transfer=None, into=None):
            sent.append(("GET", path))
            return owner_mcp.Answer(200, None, body, {"X-Fleet-SHA256": hashlib.sha256(body).hexdigest()})

        def call(method, path, **_):
            sent.append((method, path.split("?")[0]))
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"attachment": 1}, b"", {})
        owner_mcp.GENERATION["db"] = None
        try:
            with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                    patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()), patch.object(owner_mcp, "get", get), \
                    patch.object(owner_mcp, "call", call):
                yield sent
        finally:
            owner_mcp.GENERATION["db"] = None

    @staticmethod
    def said(tool, place):
        """The words of the refusal of the file tool `tool` for `place`, or None when it went."""
        args = {"path": str(place), "attachment": 3} if tool == "read_attachment" else {"path": str(place)}
        try:
            getattr(owner_mcp, tool)(args)
        except owner_mcp.Refused as refused:
            return str(refused)
        return None

    @staticmethod
    @contextlib.contextmanager
    def listing_says(disk, kind_of=lambda name, kind: kind, broken=()):
        """Each folder of the walk of the links lies on the file system `disk` (`owner_mcp.file_system`; or
        `disk(folder)`), whose listing calls an entry `kind_of(name, its true kind)`: "file", "folder", "link", or None
        for an unknown kind. Gives the names that the walk asked by their lstat. The listing of ~/.local/share breaks
        off with the first of `broken`."""
        real, asked = os.scandir, []

        class Entry:
            def __init__(self, entry):
                kind = "link" if entry.is_symlink() else "folder" if entry.is_dir() else "file"
                self.name, self.entry, self.kind = entry.name, entry, kind_of(os.fsdecode(entry.name), kind)

            def is_file(self, *, follow_symlinks=True):
                return self.kind == "file"

            def is_dir(self, *, follow_symlinks=True):
                return self.kind == "folder"

            def is_symlink(self):
                return self.kind == "link"

            def stat(self, *, follow_symlinks=True):
                asked.append(os.fsdecode(self.name))
                return self.entry.stat(follow_symlinks=follow_symlinks)

        class Listing:
            def __init__(self, folder):
                self.folder = owner_mcp.opened_path(folder, "") if isinstance(folder, int) else folder
                self.listing = real(folder)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.listing.close()

            def __iter__(self):
                for entry in self.listing:
                    yield Entry(entry)
                    if broken and self.folder.endswith(b"/.local/share"):
                        raise broken[0]

        def name_of(handle):
            return disk(owner_mcp.opened_path(handle, "")) if callable(disk) else disk
        with patch.object(owner_mcp.os, "scandir", Listing), patch.object(owner_mcp, "file_system", name_of):
            yield asked

    def test_a_folder_of_a_place_is_a_macs_library_by_what_it_holds(self):
        """attach_file, read_attachment and take_backup take no file below a folder of a place that is a Mac's Library
        by what it holds right under it, whatever the next name of the path (the coordinator's BK14-M1, the Door area's
        MUST B on e78102e7c): a name that starts with Library ("Library 2", "Library (old)") with Preferences or
        Application Support in it, both of those under any name, or four of a Library's own children with Preferences or
        Application Support among them (the Door area's SHOULD 5 on round 15 and its answer on round 16); a folder that
        does not list counts as one. A store of a Library is one wherever it is: an iOS backup (Manifest.db with
        Status.plist), Messages (chat.db with Attachments), Mail's V<n> with MailData (its SHOULD 1), Hugging Face's
        token beside its hub, or stored_tokens (its nit on round 16). A project's Sources/Preferences beside
        Sources/Accounts, or with Accounts, Messages and Mail, or with Accounts, Messages and Preferences, a Unity
        project's Library and a folder of books named Library go. A bug here sends Thunderbird's logins.json or WebKit's
        data from a copy of a home in ~/Documents, whose next name after Library is none of the twelve, or writes the
        hub's file there."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="library-form-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, body = scratch / "home", b"x\n"
        docs = home / "Documents"
        for name in ("old-home/Library/Thunderbird/Profiles/x/logins.json", "old-home/Library/WebKit/x/data.db",
                     "old-home/Library/Preferences/com.example.plist", "Library 2/Firefox/places.sqlite",
                     "Library 2/Application Support/keep", "Library (old)/Thunderbird/x.db",
                     "Library (old)/Preferences/keep", "settings-copy/Thunderbird/x.db",
                     "settings-copy/Preferences/keep", "settings-copy/Application Support/keep", "stuff/notes.txt",
                     "stuff/Cookies/keep", "stuff/Safari/keep", "stuff/Mail/keep", "stuff/Preferences/keep",
                     "Proj2/Sources/Accounts/a", "Proj2/Sources/Messages/b", "Proj2/Sources/Preferences/c",
                     "Proj/Sources/Accounts/a",
                     "Proj/Sources/Messages/b", "Proj/Sources/Mail/c", "phone/x/Manifest.db", "phone/x/Status.plist",
                     "chats/chat.db", "chats/Attachments/a.jpg", "mail-copy/V10/MailData/x", "hf/token",
                     "hf/hub/keep", "hf2/stored_tokens",
                     "App/Sources/Preferences/View.swift",
                     "App/Sources/Accounts/Login.swift", "Game/Library/ScriptAssemblies/Game.dll",
                     "Game/Library/PackageCache/keep", "Library/Books/a.epub", "shut/Library/x.txt"):
            (docs / name).parent.mkdir(parents=True, exist_ok=True)
            (docs / name).write_bytes(body)
        (docs / "shut").chmod(0)                        # a folder that does not list (this runs as no root)
        self.addCleanup((docs / "shut").chmod, 0o700)
        with self.file_tools(home, body) as sent:
            for name in ("old-home/Library/Thunderbird/Profiles/x/logins.json", "old-home/Library/WebKit/x/data.db",
                         "Library 2/Firefox/places.sqlite", "Library (old)/Thunderbird/x.db",
                         "settings-copy/Thunderbird/x.db", "stuff/notes.txt", "shut/Library/x.txt",
                         "phone/x/Manifest.db", "chats/chat.db", "mail-copy/V10/MailData/x", "hf/token",
                         "hf2/stored_tokens"):
                with self.subTest(name):
                    self.assertEqual(self.said("attach_file", docs / name), f"{docs / name} {owner_mcp.NO_READ_HERE}")
            for tool, name in (("read_attachment", "old-home/Library/WebKit/x/new.db"),
                               ("take_backup", "settings-copy/copy.zip")):
                with self.subTest(name):
                    self.assertEqual(self.said(tool, docs / name), f"{docs / name} {owner_mcp.NO_WRITE_HERE}")
            self.assertEqual(sent, [])
            for name in ("App/Sources/Preferences/View.swift", "Game/Library/ScriptAssemblies/Game.dll",
                         "Library/Books/a.epub", "Proj/Sources/Accounts/a", "Proj2/Sources/Accounts/a"):
                with self.subTest(name):
                    self.assertIsNone(self.said("attach_file", docs / name))
            self.assertIsNone(self.said("read_attachment", docs / "App" / "Sources" / "Accounts" / "x.txt"))
        self.assertEqual(sent.count(("POST", "/ui/attachments")), 5)
        self.assertEqual((docs / "App" / "Sources" / "Accounts" / "x.txt").read_bytes(), body)

    def test_the_links_of_the_homes_settings_are_found_by_a_walk(self):
        """The file tools find the links of the home's settings by a walk of lstat alone (the Door area's MUST A and C
        on e78102e7c, and Vault's read of rounds 13 and 14): each dot folder of the home to two levels (rcm's and
        dotbot's ~/.config/nvim/init.lua, fish's conf.d, ~/.aws/credentials in a real ~/.aws), ~/Library to four
        (VS Code's Code/User, Sublime Text's Packages/User), a folder that the walk lists as a link itself
        (~/Library/LaunchAgents), Messages, and MobileSync's Backup by a direct lstat in a folder that does not list.
        Each refuses a real path in its target, by the target's own path, with the link in the words; a deeper folder
        that does not list is passed. A bug here reads only the first level, so the hub's file lands in a folder that
        launchd, fish, VS Code or Sublime Text reads as settings, or an iPhone's backup, Messages' chats or AWS's keys
        go to the hub."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-walk-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, body = scratch / "home", b"x\n"
        docs, support = home / "Documents", home / "Library" / "Application Support"
        cloud = home / "Library" / "Mobile Documents" / "com~apple~CloudDocs"
        for folder in (docs / "agents", docs / "iphone-backup", docs / "messages",
                       docs / "dotfiles" / "fish" / "conf.d", docs / "dotfiles" / "nvim", docs / "secrets",
                       docs / "other", cloud / "vscode", cloud / "Sublime" / "User", support / "MobileSync",
                       support / "Code",
                       support / "Sublime Text" / "Packages", home / ".aws", home / ".config" / "fish",
                       home / ".config" / "nvim"):
            folder.mkdir(parents=True, exist_ok=True)
        for name in ("iphone-backup/Manifest.db", "messages/chat.db", "dotfiles/nvim/init.lua", "secrets/aws",
                     "notes.txt"):
            (docs / name).write_bytes(body)
        (home / ".aws" / "config").write_bytes(b"[default]\n")
        for link, target in ((home / "Library" / "LaunchAgents", docs / "agents"),
                             (support / "MobileSync" / "Backup", docs / "iphone-backup"),
                             (home / "Library" / "Messages", docs / "messages"),
                             (support / "Code" / "User", cloud / "vscode"),
                             (support / "Sublime Text" / "Packages" / "User", cloud / "Sublime" / "User"),
                             (home / ".config" / "fish" / "conf.d", docs / "dotfiles" / "fish" / "conf.d"),
                             (home / ".config" / "nvim" / "init.lua", docs / "dotfiles" / "nvim" / "init.lua"),
                             (home / ".aws" / "credentials", docs / "secrets" / "aws")):
            link.symlink_to(target)
        (support / "MobileSync").chmod(0o100)          # lstat of an entry goes, a list does not (this runs as no root)
        self.addCleanup((support / "MobileSync").chmod, 0o700)
        refused = {("read_attachment", docs / "agents" / "com.example.x.plist"): "~/Library/LaunchAgents",
                   ("read_attachment", cloud / "vscode" / "settings.json"): "~/Library/Application Support/Code/User",
                   ("read_attachment", cloud / "Sublime" / "User" / "Preferences.sublime-settings"):
                       "~/Library/Application Support/Sublime Text/Packages/User",
                   ("read_attachment", docs / "dotfiles" / "fish" / "conf.d" / "x.fish"): "~/.config/fish/conf.d",
                   ("attach_file", docs / "iphone-backup" / "Manifest.db"):
                       "~/Library/Application Support/MobileSync/Backup",
                   ("attach_file", docs / "messages" / "chat.db"): "~/Library/Messages",
                   ("attach_file", docs / "dotfiles" / "nvim" / "init.lua"): "~/.config/nvim/init.lua",
                   ("attach_file", docs / "secrets" / "aws"): "~/.aws/credentials"}
        with self.file_tools(home, body) as sent:
            for (tool, place), link in refused.items():
                with self.subTest(place=str(place)):
                    self.assertEqual(self.said(tool, place), f"{place} {owner_mcp.LINK_LEADS.format(link=link)}")
            self.assertEqual(sent, [])
            self.assertIsNone(self.said("read_attachment", docs / "other" / "a.txt"))
            self.assertIsNone(self.said("attach_file", docs / "notes.txt"))
        self.assertEqual(sent.count(("POST", "/ui/attachments")), 1)
        self.assertEqual([list(folder.iterdir()) for folder in (docs / "agents", cloud / "vscode")], [[], []])

    def test_only_icloud_and_a_cloud_folder_make_a_link_to_a_whole_place_no_link(self):
        """A link to a whole place of the owner's counts as no link of the home's settings only where iCloud's Desktop
        and Documents or a cloud provider's backup of folders makes it: ~/Desktop and ~/Documents of the home itself,
        into iCloud Drive or into ~/Library/CloudStorage, which the walk does not read, so a file of ~/Documents goes;
        and a system daemon's container, whose Desktop and Downloads links the walk does not reach (read by its entries
        only). Each other link to a whole place still counts, and no walked link needs an exception (the Door area's
        ruling and the coordinator's on round 15): ~/.config (and ~/.ssh) that leads to all of ~/Documents makes
        ~/Documents take and send no file through these tools, as ~/.gnupg to ~/Documents, ~/.config to iCloud Drive's
        root and ~/Library/LaunchAgents to ~/Desktop do (Vault's V3). A bug here takes such a target for the owner's
        own place, so the hub's file replaces git's config in ~/Documents/git/config, fish's start file or SSH's
        authorized_keys, or gh's token goes to the hub, or a plist that launchd runs lands in ~/Desktop; or it refuses
        every file of a Mac whose ~/Documents iCloud or OneDrive keeps, or every file of ~/Desktop and ~/Downloads of
        a Mac with daemons' containers."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-to-a-place-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        for name, cloud in (("icloud", "Library/Mobile Documents/com~apple~CloudDocs"),
                            ("onedrive", "Library/CloudStorage/OneDrive-Example")):
            home = scratch / name
            for folder in ("Desktop", "Documents"):
                (home / cloud / folder).mkdir(parents=True)
                (home / folder).symlink_to(home / cloud / folder)
            daemon = home / "Library" / "Daemon Containers" / "0A1B2C3D" / "Data"
            (home / "Downloads").mkdir()
            daemon.mkdir(parents=True)
            for folder in ("Desktop", "Downloads"):
                (daemon / folder).symlink_to(home / folder)
            with self.subTest(name), self.file_tools(home) as sent:
                self.assertEqual(owner_mcp.home_links(home / "Documents" / "a.txt"), [])
                for folder in ("Documents", "Desktop", "Downloads"):
                    self.assertIsNone(self.said("read_attachment", home / folder / "a.txt"))
                self.assertIsNone(self.said("attach_file", home / "Documents" / "a.txt"))
            self.assertEqual(sent.count(("POST", "/ui/attachments")), 1)
            self.assertEqual((home / cloud / "Documents" / "a.txt").read_bytes(), b"x\n")
        # each other link to a whole place counts: ~/.config and ~/.ssh to all of ~/Documents (git's config, fish's
        # start file, SSH's authorized_keys, gh's token: the coordinator's probe), ~/.gnupg to ~/Documents, ~/.config
        # to iCloud Drive's root, ~/Library/LaunchAgents to ~/Desktop (Vault's V3)
        cloud = "Library/Mobile Documents/com~apple~CloudDocs"
        for name, links, refused in (
                ("config", {".config": "Documents", ".ssh": "Documents"},
                 [("read_attachment", "Documents/git/config", "~/.config"),
                  ("attach_file", "Documents/git/config", "~/.config"),
                  ("read_attachment", "Documents/fish/config.fish", "~/.config"),
                  ("read_attachment", "Documents/authorized_keys", "~/.config"),
                  ("attach_file", "Documents/gh/hosts.yml", "~/.config")]),
                ("gnupg", {".gnupg": "Documents"}, [("read_attachment", "Documents/gpg.conf", "~/.gnupg")]),
                ("icloud-config", {".config": cloud}, [("read_attachment", cloud + "/git/config", "~/.config")]),
                ("agents", {"Library/LaunchAgents": "Desktop"},
                 [("read_attachment", "Desktop/com.example.x.plist", "~/Library/LaunchAgents")])):
            home = scratch / name
            for folder in ("Documents/git", "Documents/gh", "Desktop", cloud + "/git", "Library"):
                (home / folder).mkdir(parents=True, exist_ok=True)
            for file in ("Documents/git/config", "Documents/gh/hosts.yml"):
                (home / file).write_bytes(b"[core]\n" if file.endswith("config") else b"oauth_token: gho_example\n")
            for link, target in links.items():
                (home / link).symlink_to(home / target)
            with self.file_tools(home) as sent:
                for tool, place, link in refused:
                    with self.subTest(name=name, tool=tool, place=place):
                        self.assertEqual(self.said(tool, home / place),
                                         f"{home / place} {owner_mcp.LINK_LEADS.format(link=link)}")
            self.assertEqual(((home / "Documents" / "git" / "config").read_bytes(), sent), (b"[core]\n", []))
            self.assertEqual(sorted(p.name for p in (home / "Documents").iterdir()), ["gh", "git"])

    def test_the_walk_of_the_links_refuses_what_it_cannot_read_whole(self):
        """The walk of the links of the home's settings refuses a call, with words, past its most folders and links
        (LINKS_TOO_MANY) or seconds (LINKS_TOO_SLOW), so a home too large to read is no home with no link, and when a
        folder of LINK_STRICT does not list (~/Library/Preferences, ~/.config), while a deeper folder that does not list
        is passed (the Door area's ruling on its MUST A for e78102e7c). A bug here sends or writes a file with the links
        half read, or refuses each call of a Mac where one folder of an app's own settings is closed to this process;
        or the refusal at a limit does not say which of the two it is, or names a deeper folder than the home's own."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-budget-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        for folder in ("Documents", ".local/share", ".config/git", "Library/Preferences", "Library/LaunchAgents",
                       ".vim", ".zsh"):
            (home / folder).mkdir(parents=True)
        (home / "Documents" / "a.txt").write_bytes(b"x\n")
        place = home / "Documents" / "a.txt"
        with self.file_tools(home) as sent:
            with patch.object(owner_mcp, "LINK_WALK_MOST", 3):
                self.assertEqual(self.said("attach_file", place),        # at ~/.local/share
                                 f"{place} {owner_mcp.LINKS_TOO_MANY.format(folder='~/.local')}")
            for disk, stopped in ((b"apfs", "~/.config"), (b"smbfs", "~")):     # a share: at its first entry's lstat
                with self.subTest(disk), self.listing_says(disk), patch.object(owner_mcp, "LINK_WALK_SECONDS", -1):
                    self.assertEqual(self.said("read_attachment", place),
                                     f"{place} {owner_mcp.LINKS_TOO_SLOW.format(folder=stopped)}")
            (home / ".local" / "share").chmod(0)       # deeper: passed (this runs as no root)
            self.addCleanup((home / ".local" / "share").chmod, 0o700)
            self.assertIsNone(self.said("attach_file", place))
            # each folder of LINK_STRICT, the home itself too (no read, its folders still open to this process)
            for strict in ("Library/Preferences", ".config", "Library/LaunchAgents", "Library", ""):
                (home / strict).chmod(0o300)
                self.addCleanup((home / strict).chmod, 0o700)
                with self.subTest(strict):
                    self.assertEqual(self.said("attach_file", place),
                                     f"{place} {owner_mcp.LINKS_UNREAD.format(folder=('~/' + strict).rstrip('/'))}")
                (home / strict).chmod(0o700)
            # a strict folder in another case (~/.CONFIG): strict by `name_fold` (the coordinator's mutant on round 16)
            other = scratch / "upper"
            (other / ".CONFIG").mkdir(parents=True)
            (other / "Documents").mkdir()
            (other / "Documents" / "a.txt").write_bytes(b"x\n")
            (other / ".CONFIG").chmod(0o300)
            self.addCleanup((other / ".CONFIG").chmod, 0o700)
            with patch.object(owner_mcp, "HOME_FOR_TESTS", str(other)):
                self.assertEqual(self.said("attach_file", other / "Documents" / "a.txt"),
                                 f"{other / 'Documents' / 'a.txt'} {owner_mcp.LINKS_UNREAD.format(folder='~/.CONFIG')}")
        self.assertEqual(sent.count(("POST", "/ui/attachments")), 1)
        # the words of the two limits say the limits that the walk has
        self.assertIn(f" {owner_mcp.LINK_WALK_MOST:,} folders and links", owner_mcp.LINKS_TOO_MANY)
        self.assertIn(f" {owner_mcp.LINK_WALK_SECONDS} seconds ", owner_mcp.LINKS_TOO_SLOW)

    def test_plain_files_do_not_use_up_the_walk(self):
        """A plain file (a pipe and a socket too) is passed by the listing alone and does not count, so a home whose
        settings hold more of them than LINK_WALK_MOST is still read whole, and a link among them still refuses its
        target; folders and links past the limit refuse. A bug here refuses each file of a Mac where a program keeps
        hundreds of thousands of files in ~/.codex or ~/.cache, or sends git's settings because their link lies among
        many files."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-files-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        docs, many = home / "Documents", home / ".codex" / "sessions"
        for folder in (docs / "dotfiles" / "git", many, home / ".config", home / "Library"):
            folder.mkdir(parents=True)
        for number in range(60):
            (many / f"f{number:02d}").write_bytes(b"")
            (home / ".config" / f"f{number:02d}").write_bytes(b"")
        os.mkfifo(many / "pipe")
        (docs / "a.txt").write_bytes(b"x\n")
        (docs / "dotfiles" / "git" / "config").write_bytes(b"[core]\n")
        (home / ".config" / "f30-git").symlink_to(docs / "dotfiles" / "git")
        settings = docs / "dotfiles" / "git" / "config"
        # ~/.codex, ~/.codex/sessions, ~/.config, its link and ~/Library: five, and 121 files
        with self.file_tools(home) as sent, patch.object(owner_mcp, "LINK_WALK_MOST", 5), \
                self.listing_says(b"apfs") as asked:
            self.assertIsNone(self.said("attach_file", docs / "a.txt"))
            self.assertIsNone(self.said("read_attachment", docs / "new.txt"))
            for tool in ("attach_file", "read_attachment"):
                self.assertEqual(self.said(tool, settings),
                                 f"{settings} {owner_mcp.LINK_LEADS.format(link='~/.config/f30-git')}")
            went = len(sent)
            for kind in ("folder", "link"):
                (many / kind).mkdir() if kind == "folder" else (home / ".codex" / "l").symlink_to(docs / "gone")
                with self.subTest(kind):            # a sixth: a folder of the last level is not read and does not count
                    self.assertEqual(self.said("attach_file", docs / "a.txt"), None if kind == "folder" else
                                     f"{docs / 'a.txt'} {owner_mcp.LINKS_TOO_MANY.format(folder='~/Library')}")
        self.assertEqual(len([one for one in sent[went:] if one[0] == "POST"]), 1)
        self.assertEqual(asked, [])                 # a Mac's own disk: no lstat of an entry whose kind the listing says

    def test_the_time_of_the_walk_ends_inside_one_folder(self):
        """The walk reads its time in the listing of a folder (every LINK_TIME_EVERY entries), at each folder that it
        does not go into and at each entry that it asks by its lstat, not only at the folders and links that it reads.
        A bug here lets one folder of a million plain files or of empty folders, or a slow share of the network, hold a
        call far past LINK_WALK_SECONDS."""
        for kind, disk in (("files", b"apfs"), ("folders", b"apfs"), ("files on a share", b"smbfs")):
            home = pathlib.Path(tempfile.mkdtemp(prefix="link-time-"))
            self.addCleanup(shutil.rmtree, str(home), True)
            (home / ".codex" / "sessions").mkdir(parents=True)
            for number in range(200 if kind == "files" else 30):
                one = home / ".codex" / "sessions" / f"n{number:03d}"
                one.mkdir() if kind == "folders" else one.write_bytes(b"")
            clock = iter(range(10 ** 6))                    # each look at the clock is a second later than the last
            with self.subTest(kind), patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                    self.listing_says(disk), \
                    patch.object(owner_mcp, "LINK_TIME_EVERY", 10 if kind == "files" else 1000), \
                    patch.object(owner_mcp.time, "monotonic", lambda: float(next(clock))):
                with self.assertRaises(owner_mcp.Refused) as refused:
                    owner_mcp.home_links("x")
                self.assertEqual(str(refused.exception), f"x {owner_mcp.LINKS_TOO_SLOW.format(folder='~/.codex')}")

    def test_the_walk_asks_an_entry_whose_kind_the_listing_does_not_say(self):
        """An entry of a listing whose kind is unknown (a disk that names no kinds, a whiteout) is read by its lstat, so
        a link there is found and a folder walked, while a plain file still does not count; and a listing that breaks
        off, by any error and also in a folder that is not of LINK_STRICT, refuses. A bug here takes such a link for a
        file and sends or writes the settings that it leads to."""
        home = pathlib.Path(os.path.realpath(tempfile.mkdtemp(prefix="link-kinds-")))
        self.addCleanup(shutil.rmtree, str(home), True)
        for folder in ("Documents/fish", "Documents/bin", ".config", ".local/share/app"):
            (home / folder).mkdir(parents=True)
        (home / ".config" / "fish").symlink_to(home / "Documents" / "fish")
        (home / ".local" / "share" / "app" / "bin").symlink_to(home / "Documents" / "bin")
        for number in range(9):
            (home / ".config" / f"f{number}").write_bytes(b"")
        broken = []                                         # what the listing of ~/.local/share raises
        place = home / "Documents" / "a.txt"
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), patch.object(owner_mcp, "LINK_WALK_MOST", 7), \
                self.listing_says(b"apfs", lambda name, kind: None, broken):
            self.assertEqual([(shown, target) for shown, target, *_ in owner_mcp.home_links(place)],
                             [("~/.config/fish", os.fsencode(home / "Documents" / "fish")),
                              ("~/.local/share/app/bin", os.fsencode(home / "Documents" / "bin"))])
            for code in (errno.EIO, errno.EACCES, errno.EPERM, errno.ENOENT, errno.ENOTDIR):
                broken[:] = [OSError(code, os.strerror(code))]
                with self.subTest(code=code), self.assertRaises(owner_mcp.Refused) as refused:
                    owner_mcp.home_links(place)
                self.assertEqual(str(refused.exception),
                                 f"{place} {owner_mcp.LINKS_UNREAD.format(folder='~/.local/share')}")

    def test_the_walk_believes_a_listing_only_on_a_macs_own_disk(self):
        """The walk takes an entry's kind from the listing only in a folder on APFS or HFS+ (LINK_KIND_DISKS). On any
        other file system, and where fstatfs does not answer, it asks each entry by its lstat: Apple's SMB client lists
        a link as a plain file, or as a folder. A bug here sends and replaces git's settings on a home on a share, where
        ~/.config leads to ~/Documents/dotfiles, or asks each plain file of a Mac's own disk again."""
        home = pathlib.Path(os.path.realpath(tempfile.mkdtemp(prefix="link-share-")))
        self.addCleanup(shutil.rmtree, str(home), True)
        for folder in ("Documents/dotfiles/git", "Documents/hooks", ".codex/sessions/folder", "Library"):
            (home / folder).mkdir(parents=True)
        for file in (".codex/sessions/f", "Documents/a.txt", "Documents/dotfiles/git/config", "Documents/hooks/run"):
            (home / file).write_bytes(b"x\n")
        (home / ".config").symlink_to(home / "Documents" / "dotfiles")
        (home / ".codex" / "sessions" / "hooks").symlink_to(home / "Documents" / "hooks")   # with no level left
        led = {"~/.config": home / "Documents" / "dotfiles" / "git" / "config",
               "~/.codex/sessions/hooks": home / "Documents" / "hooks" / "run"}
        for called in ("file", "folder"):                   # what the listing calls each link

            def says(name, kind):
                return called if kind == "link" and (called == "file" or name == "hooks") else kind
            for disk in (b"smbfs", b"nfs", b"macfuse", b"apfs2", b"APFS", b"", None):
                with self.subTest(called=called, disk=disk), self.file_tools(home) as sent, \
                        self.listing_says(disk, says) as asked, patch.object(owner_mcp, "LINK_WALK_MOST", 6):
                    # ~/.codex, ~/.codex/sessions, its link, ~/.config, its git and ~/Library: six, and no plain file
                    for link, place in led.items():
                        for tool in ("attach_file", "read_attachment"):
                            self.assertEqual(self.said(tool, place),
                                             f"{place} {owner_mcp.LINK_LEADS.format(link=link)}")
                    self.assertEqual(sent, [])
                    asked.clear()
                    self.assertEqual([link[0] for link in owner_mcp.home_links("x")], sorted(led))
                    self.assertEqual(sorted(asked), [".codex", ".config", "Documents", "Library", "config", "f",
                                                     "folder", "git", "hooks", "sessions"])
            for disk in owner_mcp.LINK_KIND_DISKS:          # believed as it stands, and no entry is asked again
                with self.subTest(called=called, disk=disk), self.listing_says(disk, says) as asked, \
                        patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)):
                    self.assertEqual([link[0] for link in owner_mcp.home_links("x")],
                                     [] if called == "file" else ["~/.config"])
                    self.assertEqual(asked, [])

            def one_share(folder):                          # a share that is mounted at a folder of a Mac's own disk
                return b"smbfs" if folder.endswith(b"/.codex/sessions") else b"apfs"
            with self.subTest(called=called, disk="mixed"), self.listing_says(one_share, says) as asked, \
                    patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)):
                self.assertEqual([link[0] for link in owner_mcp.home_links("x")],
                                 ["~/.codex/sessions/hooks"] + ([] if called == "file" else ["~/.config"]))
                self.assertEqual(sorted(asked), ["f", "folder", "hooks"])
        self.assertEqual(owner_mcp.LINK_KIND_DISKS, (b"apfs", b"hfs"))

    def test_the_file_system_of_an_open_folder(self):
        """`file_system` names the file system of an open folder from the system's own struct statfs, and none where
        fstatfs does not answer, on a system that is no Mac, and for a union mount, whose folders list the entries of
        the folder under it too. A bug here reads another field, so the walk believes no listing (a home of a million
        plain files is refused) or the listing of a share."""
        handle = os.open("/", os.O_RDONLY)
        self.addCleanup(os.close, handle)
        self.assertEqual(owner_mcp.file_system(handle), b"apfs" if sys.platform == "darwin" else None)
        self.assertIsNone(owner_mcp.file_system(-1))

        def disk(name, flags):
            def call(asked, found):
                self.assertEqual(asked, handle)
                found.raw = struct.pack("<64xII16s", flags, 0, name).ljust(len(found), b"/")
                return 0
            return call
        for name, flags, said in ((b"apfs", owner_mcp.MNT_LOCAL, b"apfs"), (b"smbfs", 0, b"smbfs"),
                                  (b"sixteen-letters-", 0, b"sixteen-letters-"),
                                  (b"hfs", owner_mcp.MNT_LOCAL | owner_mcp.MNT_UNION, None)):
            with self.subTest(name), patch.object(owner_mcp, "FSTATFS", [disk(name, flags)]), \
                    patch.object(owner_mcp.sys, "platform", "darwin"):
                self.assertEqual(owner_mcp.file_system(handle), said)

    def test_the_walk_reads_link_targets_and_deep_settings_and_no_volume(self):
        """The walk reads the target of a link to a folder as that folder (~/.config -> ~/Documents/cfg, and
        cfg/fish -> ~/Documents/fishshared: Vault's V1 on round 15), once for each folder (a loop ends); lists each
        name of LINK_SKIP, so a link there counts (~/.config/developer: Vault's V6); reads ~/.config, ~/.local and
        ~/.oh-my-zsh to four levels (the Door area's SHOULD 2) and ~/.cache's entries (its MUST 1: Hugging Face's
        cache moved to a disk with its token); never reads a target under /Volumes, /net or /Network (a stand-in here),
        which counts by its words; and never lists ~/Library/Calendars or Application Support/AddressBook, whose read
        asks the owner for a grant on his screen (its MUST 2). A bug here writes fish's start file in
        ~/Documents/fishshared, sends the token of /Volumes/T7/huggingface, or asks the owner for Contacts, Calendars or
        a disk at each call; or a link to /Volumes (~/.volumes) walks the disks there (the coordinator's BK16-S2); or
        the walk goes into another app's container (Containers, read by its entries only)."""
        scratch = pathlib.Path(os.path.realpath(tempfile.mkdtemp(prefix="link-deep-")))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, volumes = scratch / "home", scratch / "Volumes"
        docs = home / "Documents"
        for folder in (docs / "cfg", docs / "fishshared", docs / "devlink", docs / "omz", docs / "localbin",
                       home / ".oh-my-zsh" / "custom" / "plugins", home / ".local" / "share" / "app", home / ".cache",
                       home / "Library" / "Calendars" / "x",
                       home / "Library" / "Application Support" / "AddressBook" / "x",
                       home / "Library" / "Containers" / "com.example" / "Data", volumes / "T7" / "huggingface",
                       volumes / "T7" / "real", volumes / "Recovery" / "x"):
            folder.mkdir(parents=True, exist_ok=True)
        (volumes / "T7" / "huggingface" / "token").write_bytes(b"hf_example\n")
        (volumes / "T7" / "alias").symlink_to(volumes / "T7" / "real")
        for link, target in ((home / ".config", docs / "cfg"), (docs / "cfg" / "fish", docs / "fishshared"),
                             (docs / "cfg" / "loop", docs / "cfg"), (docs / "cfg" / "developer", docs / "devlink"),
                             (home / ".oh-my-zsh" / "custom" / "plugins" / "p", docs / "omz"),
                             (home / ".local" / "share" / "app" / "bin", docs / "localbin"),
                             (home / ".cache" / "huggingface", volumes / "T7" / "huggingface"),
                             (home / ".cache" / "alias", volumes / "T7" / "alias"), (home / ".volumes", volumes),
                             (home / "Library" / "Containers" / "com.example" / "Data" / "l", docs / "cfg"),
                             (volumes / "Recovery" / "l", docs / "cfg")):
            link.symlink_to(target)
        read, listed = [], []

        def watched(call):
            def one(path, *args, **kwargs):
                read.append(os.fsdecode(path) if isinstance(path, (str, bytes, os.PathLike)) else "")
                return call(path, *args, **kwargs)
            return one
        def watched_open(path, *args, **keys):
            listed.append(os.fsdecode(path))
            return real_open(path, *args, **keys)
        real_open, mounted = os.open, (str(volumes / "T7"),)    # T7 is a mounted disk; Recovery is a folder
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "VOLUME_ROOTS", owner_mcp.VOLUME_ROOTS + (os.fsencode(volumes),)), \
                patch.object(owner_mcp, "MOUNTS_FOR_TESTS", mounted), \
                patch.object(owner_mcp.os, "open", watched_open), \
                patch.object(owner_mcp.os, "lstat", watched(os.lstat)), \
                patch.object(owner_mcp.os, "stat", watched(os.stat)):
            links = {shown: target for shown, target, *_ in owner_mcp.home_links(docs / "a.txt")}
        self.assertEqual(sorted(links), ["~/.cache/alias", "~/.cache/huggingface", "~/.config", "~/.config/developer",
                                         "~/.config/fish", "~/.config/loop", "~/.local/share/app/bin",
                                         "~/.oh-my-zsh/custom/plugins/p", "~/.volumes"])
        self.assertIn(str(docs / "fishshared"), listed)     # the watch sees the folders that the walk opens to list
        self.assertEqual([path for path in listed if path == str(volumes) or path.startswith(str(volumes) + "/") or
                          "/Containers/com.example" in path], [])
        self.assertEqual((links["~/.cache/huggingface"], links["~/.cache/alias"]),
                         (os.fsencode(volumes / "T7" / "huggingface"), os.fsencode(volumes / "T7" / "alias")))
        self.assertEqual([path for path in read + listed if path.startswith(str(volumes / "T7")) or
                          "/Calendars/" in path + "/" or "/AddressBook/" in path + "/"], [])
        with self.file_tools(home) as sent, \
                patch.object(owner_mcp, "VOLUME_ROOTS", owner_mcp.VOLUME_ROOTS + (os.fsencode(volumes),)), \
                patch.object(owner_mcp, "MOUNTS_FOR_TESTS", mounted), \
                patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", (str(volumes),)):
            for tool, place, link in (
                    ("read_attachment", docs / "fishshared" / "conf.d.fish", "~/.config/fish"),
                    ("read_attachment", docs / "devlink" / "a", "~/.config/developer"),
                    ("read_attachment", docs / "omz" / "p.plugin.zsh", "~/.oh-my-zsh/custom/plugins/p"),
                    ("read_attachment", docs / "localbin" / "tool", "~/.local/share/app/bin"),
                    ("attach_file", volumes / "T7" / "huggingface" / "token", "~/.cache/huggingface")):
                with self.subTest(place=str(place)):
                    self.assertEqual(self.said(tool, place), f"{place} {owner_mcp.LINK_LEADS.format(link=link)}")
        self.assertEqual(sent, [])

    def test_the_walk_reaches_each_folder_with_its_most_levels(self):
        """A folder that a short link of the home reaches first (~/.lib -> ~/Library, ~/.appsupport -> ~/Library/
        Application Support) is walked again when ~/Library reaches it with more levels left, so the links of VS Code's
        Code/User and Sublime Text's Packages/User are still found (Vault's MEDIUM 1 on round 16). A bug here keeps
        each folder by its first visit, and the hub's file lands in both targets."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-levels-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        for short, target in ((".lib", "Library"), (".appsupport", "Library/Application Support")):
            home = scratch / short.strip(".")
            docs, support = home / "Documents", home / "Library" / "Application Support"
            for folder in (docs / "vscode", docs / "sublime", support / "Code", support / "Sublime Text" / "Packages"):
                folder.mkdir(parents=True)
            (support / "Code" / "User").symlink_to(docs / "vscode")
            (support / "Sublime Text" / "Packages" / "User").symlink_to(docs / "sublime")
            (home / short).symlink_to(home / target)
            with self.file_tools(home) as sent:
                for place in (docs / "vscode" / "settings.json", docs / "sublime" / "Preferences.sublime-settings"):
                    with self.subTest(short=short, place=place.name):
                        self.assertTrue((self.said("read_attachment", place) or "").startswith(
                            f"{place} is in a place that ~/"))
            self.assertEqual((sent, [list((docs / name).iterdir()) for name in ("vscode", "sublime")]), ([], [[], []]))

    def test_a_home_on_a_disk_and_links_through_volumes_are_judged(self):
        """A home on an external disk (/Volumes/<disk>/Users/x, a stand-in here) keeps its links read (Vault's MEDIUM 2
        and the Door area's MUST on round 16): ~/Library/LaunchAgents -> ~/Documents/agents refuses the plist there. A
        folder of /Volumes that the table of mounts does not list is read as any folder (/Volumes/Macintosh HD is a link
        to /: its SHOULD 1, Vault's LOW 3), so ~/.config through it to ~/Documents/dotfiles refuses git's config there;
        and a link to the home or above it (Wine's ~/.wine/dosdevices/z: -> /) is no link (its SHOULD 3, the
        coordinator's BK16-M1). A bug here writes the plist that launchd runs, or git's config, or refuses every
        file."""
        scratch = pathlib.Path(os.path.realpath(tempfile.mkdtemp(prefix="link-volume-home-")))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        volumes = scratch / "Volumes"
        home = volumes / "Disk" / "Users" / "someone"
        for folder in (home / "Documents" / "agents", home / "Documents" / "dotfiles", home / "Library",
                       home / ".wine" / "dosdevices", volumes / "Disk" / "dotfiles" / ".git"):
            folder.mkdir(parents=True)
        (volumes / "Disk" / "dotfiles" / "zshrc").write_bytes(b"source ~/dotfiles/zsh/aliases.zsh\n")
        (home / ".zshrc").symlink_to(volumes / "Disk" / "dotfiles" / "zshrc")   # on the home's own disk
        (home / "Library" / "LaunchAgents").symlink_to(home / "Documents" / "agents")
        (volumes / "HD").symlink_to("/")                # a link of /Volumes, as Macintosh HD is
        (home / ".config").symlink_to(volumes / "HD" / str(home / "Documents" / "dotfiles").lstrip("/"))
        (home / ".wine" / "dosdevices" / "z:").symlink_to("/")
        with self.file_tools(home) as sent, \
                patch.object(owner_mcp, "VOLUME_ROOTS", owner_mcp.VOLUME_ROOTS + (os.fsencode(volumes),)), \
                patch.object(owner_mcp, "MOUNTS_FOR_TESTS", (str(volumes / "Disk"),)):
            for place, link in ((home / "Documents" / "agents" / "com.example.x.plist", "~/Library/LaunchAgents"),
                                (home / "Documents" / "dotfiles" / "git" / "config", "~/.config")):
                with self.subTest(link):
                    self.assertEqual(self.said("read_attachment", place),
                                     f"{place} {owner_mcp.LINK_LEADS.format(link=link)}")
            self.assertIsNone(self.said("read_attachment", home / "Documents" / "notes.txt"))
            links = owner_mcp.home_links(home / "Documents" / "a.txt")
            # the disk that holds the home is the home's own: the zshrc's git tree there is found (the Door area's
            # SHOULD 8 on round 17)
            aliases = os.fsencode(volumes / "Disk" / "dotfiles" / "zsh" / "aliases.zsh")
            self.assertEqual(owner_mcp.link_refused("x", aliases, links),
                             f"x {owner_mcp.LINK_TREE.format(link='~/.zshrc')}")
        self.assertEqual(([link[0] for link in links], sent.count(("GET", "/ui/attachments/3"))),
                         (["~/.config", "~/.zshrc", "~/Library/LaunchAgents"], 1))

    def test_the_walk_reads_the_folders_where_programs_run_code_and_not_the_trash(self):
        """The walk lists, past ~/Library's four levels, iTerm2's AutoLaunch scripts, Sublime Text's packages,
        JetBrains' plugins and the profiles of VS Code and its forks (Cursor: Vault's LOW fix on round 17), and the
        packages of Neovim and Vim to */start/* and */opt/*, in their data and their settings (Vault's GAP and the Door
        area's SHOULD 2 on round 16, its SHOULD 1 and 2 on round 17: also a linked folder of them), ~/.emacs.d to four
        levels, and the Trash by its name alone (Vault's LOW 4). A bug here lets a link of iTerm2's AutoLaunch or of an
        nvim plugin lead the hub's file into code that runs, or refuses every file of ~/Documents for a link to it in
        the Trash."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-code-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        docs = home / "Documents"
        support = home / "Library" / "Application Support"
        for folder in (docs / "iterm", docs / "nvim", docs / "emacs", docs / "jet", docs / "cursor", home / ".Trash",
                       docs / "code" / "myplugin", home / ".config" / "nvim" / "pack" / "dev" / "start",
                       support / "Cursor" / "User" / "profiles" / "a1b2",
                       support / "iTerm2" / "Scripts" / "AutoLaunch" / "mine",
                       support / "JetBrains" / "IdeaIC2026.1" / "plugins" / "p",
                       home / ".local" / "share" / "nvim" / "site" / "pack" / "me" / "start",
                       home / ".emacs.d" / "straight" / "repos"):
            folder.mkdir(parents=True)
        for link, target in ((support / "iTerm2" / "Scripts" / "AutoLaunch" / "mine" / "run.py", docs / "iterm"),
                             (support / "JetBrains" / "IdeaIC2026.1" / "plugins" / "p" / "lib", docs / "jet"),
                             (home / ".local" / "share" / "nvim" / "site" / "pack" / "me" / "start" / "plug",
                              docs / "nvim"),
                             (home / ".emacs.d" / "straight" / "repos" / "x", docs / "emacs"),
                             (support / "Cursor" / "User" / "profiles" / "a1b2" / "settings.json", docs / "cursor"),
                             (home / ".config" / "nvim" / "pack" / "dev" / "start" / "myplugin",
                              docs / "code" / "myplugin"),
                             (home / ".Trash" / "docs", docs)):
            link.symlink_to(target)
        with self.file_tools(home):
            shown = sorted(link[0] for link in owner_mcp.home_links(docs / "a.txt"))
            self.assertIsNone(self.said("read_attachment", docs / "notes.txt"))
        self.assertEqual(shown, ["~/.config/nvim/pack/dev/start/myplugin", "~/.emacs.d/straight/repos/x",
                                 "~/.local/share/nvim/site/pack/me/start/plug",
                                 "~/Library/Application Support/Cursor/User/profiles/a1b2/settings.json",
                                 "~/Library/Application Support/JetBrains/IdeaIC2026.1/plugins/p/lib",
                                 "~/Library/Application Support/iTerm2/Scripts/AutoLaunch/mine/run.py"])
        # a folder of LINK_DEEPER that is itself a link (stow's AutoLaunch), walked with the same levels (the Door
        # area's SHOULD 2 on round 17)
        other = scratch / "stow"
        (other / "Library" / "Application Support" / "iTerm2" / "Scripts").mkdir(parents=True)
        (scratch / "dotfiles" / "AutoLaunch").mkdir(parents=True)
        (scratch / "dotfiles" / "AutoLaunch" / "run.py").symlink_to(docs / "iterm" / "run.py")
        (other / "Library" / "Application Support" / "iTerm2" / "Scripts" / "AutoLaunch").symlink_to(
            scratch / "dotfiles" / "AutoLaunch")
        with self.file_tools(other):
            shown = sorted(link[0] for link in owner_mcp.home_links(other / "a.txt"))
        self.assertEqual(shown, ["~/Library/Application Support/iTerm2/Scripts/AutoLaunch",
                                 "~/Library/Application Support/iTerm2/Scripts/AutoLaunch/run.py"])

    def test_a_browsers_cookie_store_stays_on_this_mac(self):
        """attach_file keeps a browser's store of cookies on this Mac by its name wherever it is: Safari's
        Cookies.binarycookies (and each *.binarycookies), the Cookies database of Chrome, Edge and Brave (SQLite) and
        its journal (the Door area's SHOULD 7 on round 17); a recipe named Cookies goes. A bug here sends a copy of
        ~/Library's cookies from ~/Documents, which signs in to the owner's web sites."""
        sqlite = owner_mcp.SQLITE_HEAD + bytes(84)
        for name, data, why in (("Cookies.binarycookies", b"cook", owner_mcp.HOLDS_COOKIES),
                                ("old.BinaryCookies", b"cook", owner_mcp.HOLDS_COOKIES),
                                ("Cookies", sqlite, owner_mcp.HOLDS_COOKIES),
                                ("Cookies-journal", b"\xd9\xd5\x05\xf9", owner_mcp.HOLDS_COOKIES),
                                ("Cookies", b"Two cups of flour\n", None)):
            with self.subTest(name):
                self.assertEqual(owner_mcp.holds_key(pathlib.Path("/nowhere") / name, os.fsencode("/nowhere/" + name),
                                                     data), why)
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="cookies-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        (home / "Documents" / "old").mkdir(parents=True)
        (home / "Documents" / "old" / "Cookies").write_bytes(sqlite)
        with self.file_tools(home) as sent:
            place = home / "Documents" / "old" / "Cookies"
            self.assertEqual(self.said("attach_file", place), f"{place} {owner_mcp.ATTACH_COOKIES}")
        self.assertEqual(sent, [])

    def test_the_walks_rules_of_names_chains_and_data_forms(self):
        """Three rules under the walk (the Door area's nits on round 17): a pattern of LINK_DEEPER with a "*" matches
        by its start and its end, with no overlap; a chain of more than LINK_CHAIN_MOST links is judged by its words
        (no identity, not walked); and a root's own folder in the form of the Data volume is that folder. A bug here
        lets a pattern match a name too short for it, walks a chain past its limit, or takes
        /System/Volumes/Data/Users/x for no part of /Users/x."""
        for pattern, name, matches in ((b"sublime text*", b"sublime text 3", True),
                                       (b"*-insiders", b"code-insiders", True), (b"a*z", b"az", True),
                                       (b"a*z", b"a", False), (b"ab*ba", b"aba", False), (b"code", b"code", True),
                                       (b"code", b"cod", False)):
            with self.subTest(pattern=pattern, name=name):
                self.assertEqual(owner_mcp.part_matches(pattern, name), matches)
        self.assertEqual((owner_mcp.part_under(b"/System/Volumes/Data/Users/x", b"/Users/x"),
                          owner_mcp.part_under(b"/Users/x", b"/System/Volumes/Data/Users/x/")), (b"", b""))
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-chain-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        (home / "Documents" / "c").mkdir(parents=True)
        (home / "Documents" / "c" / "l").symlink_to(home / "Documents" / "deep")
        last = home / "Documents" / "c"
        for number in range(owner_mcp.LINK_CHAIN_MOST + 1):
            link = scratch / f"chain{number}"
            link.symlink_to(last)
            last = link
        (home / ".chain").symlink_to(last)
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)):
            links = owner_mcp.home_links(home / "Documents" / "a.txt")
        self.assertEqual([(link[0], link[2]) for link in links], [("~/.chain", None)])

    def test_a_table_of_mounts_that_does_not_answer_refuses_the_call(self):
        """Where getfsstat does not answer, the call is refused with words (the Door area's SHOULD 4 on round 17), and
        on a Mac the real table holds / and only paths from the root. A bug here takes no table for a table with no
        disk and reads each disk of /Volumes, or takes /Volumes/Macintosh HD by its words."""
        with patch.object(owner_mcp, "mount_table", lambda: None), self.assertRaises(owner_mcp.Refused) as said:
            owner_mcp.mount_points("x")
        self.assertEqual(str(said.exception), f"x {owner_mcp.MOUNTS_UNREAD}")
        if sys.platform == "darwin":
            table = owner_mcp.mount_table()
            self.assertIn(b"/", table)
            self.assertTrue(all(path.startswith(b"/") for path in table))

    def test_the_key_folders_are_resolved_with_no_read_of_a_share(self):
        """attach_file's rule of the key folders resolves ~/.ssh, ~/Library/Keychains and ~/.founderizer as the walk
        resolves a link's target, so a ~/.ssh that leads onto /net is judged by its words and no part of the share is
        read (the coordinator's BK16-S1 on round 16). A bug here resolves it with realpath, and each call waits for the
        automounter."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="key-folders-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, read = scratch / "home", []
        home.mkdir()
        (home / ".ssh").symlink_to("/net/example-host/ssh")

        def watched(call):
            def one(path, *args, **kwargs):
                read.append(os.fsdecode(path) if isinstance(path, (str, bytes, os.PathLike)) else "")
                return call(path, *args, **kwargs)
            return one
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp.os, "lstat", watched(os.lstat)), \
                patch.object(owner_mcp.os, "stat", watched(os.stat)):
            why = owner_mcp.holds_key(pathlib.Path("/net/example-host/ssh/id"), b"/net/example-host/ssh/id", b"x\n")
        self.assertEqual((why, [path for path in read if path.startswith("/net/example-host")]),
                         (owner_mcp.HOLDS_KEY, []))

    def test_a_link_to_a_folder_that_is_not_there_is_found_by_its_spelling(self):
        """A link of the home's settings whose target is not there yet (no identity) is found by the spelling of a place
        as the file tools compare names (`name_fold`: NFC, and ASCII letters in lower case; Vault's V7 on round 15, the
        Door area's answer on round 16, Vault's LOW fix on round 17: the full case fold): a write to the NFD form of
        ~/Documents/Fish-Ó, to FISH-Ó or to fish-ó is refused where ~/.config/fish leads to ~/Documents/Fish-Ó. A bug
        here makes the folder by another spelling, and the link then leads to the hub's file."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-spelling-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        for folder in (home / ".config", home / "Documents"):
            folder.mkdir(parents=True)
        (home / ".config" / "fish").symlink_to(home / "Documents" / "Fish-Ó")
        with self.file_tools(home):
            for spelling in (unicodedata.normalize("NFD", "Fish-Ó"), "FISH-Ó", "fish-ó"):
                place = home / "Documents" / spelling / "config.fish"
                with self.subTest(spelling):
                    self.assertEqual(self.said("read_attachment", place),
                                     f"{place} {owner_mcp.LINK_LEADS.format(link='~/.config/fish')}")
        self.assertEqual(list((home / "Documents").iterdir()), [])

    def test_names_are_compared_by_one_fold_in_both_programs(self):
        """The file tools compare names by their text with one fold, the same in both programs (`name_fold`,
        `OwnerTools.nameFold`, with this table in OwnerNamedFileTests): NFC, ASCII letters in lower case, each other
        letter as it is, then the fold table of round 13 (the Door area's answer on round 16); and the spelling of a
        target that is not there yet with the full case fold (`case_spelling`, `caseSpelling`: Vault's LOW fix on
        round 17). A bug here folds a
        non-ASCII letter's case in one program (Swift's lowercased, Python's lower) and not in the other, so one
        program refuses a place that the other takes."""
        for name, fold in (("Cafe\u0301", "caf\u00e9"), ("\u00c9COLE", "\u00c9cole"), ("U\u017fers", "users"),
                           ("\u212Aeychains", "keychains"), ("Pref\u200cerences", "preferences"),
                           ("STRA\u00dfE", "strasse"), ("\u039f\u03a3", "\u039f\u03a3"), ("Library 2", "library 2"),
                           # every letter of the table, those that become ASCII and those that go
                           ("A\u017f\u212a\ufb00\ufb01\ufb02\ufb03\ufb04\ufb05\ufb06\u00df\u1e9eB",
                            "askfffiflffifflststssssb"),
                           ("a\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u206a\u206b\u206c\u206d\u206e"
                            "\u206f\ufeffZ", "az"),
                           # combining marks: put together, in their order, and right after a "/"
                           ("E\u0323\u0302/e\u0302\u0323", "\u1ec6/\u1ec7"), ("X/\u0301E/\u0338=", "x/\u0301e/\u0338="),
                           ("~/\u0301/Pac\u212aage\u017f", "~/\u0301/packages"),
                           # other scripts: composed, and no letter's case folded
                           ("\u0418\u0306/\u1112\u1161\u11ab/\u304b\u3099/\u65e5\u672c",
                            "\u0419/\ud55c/\u304c/\u65e5\u672c"),
                           ("\U0001f600 A", "\U0001f600 a")):
            with self.subTest(name):
                self.assertEqual(owner_mcp.name_fold(name.encode()), fold.encode())
                # the walk of the links folds the names of a path one by one: the same as one fold of the path
                self.assertEqual([owner_mcp.name_fold(part) for part in name.encode().split(b"/")],
                                 fold.encode().split(b"/"))
        # bytes that are no UTF-8 stay as they are here, beside a "/" too (each is U+FFFD in the program inside the app)
        self.assertEqual(owner_mcp.name_fold(b"Caf\xe9/\xc5/\xbfS\xff"), b"caf\xe9/\xc5/\xbfs\xff")
        # the spelling compare of a target that is not there yet: the full case fold, one table for both programs in
        # the parity fixture (PARITY_CASE_FOLDS, its "case_spelling": the Door area's SHOULD 6 on round 17)
        for name, fold in PARITY_CASE_FOLDS:
            with self.subTest(name):
                self.assertEqual(owner_mcp.case_spelling(name.encode()), fold.encode())

    def test_the_walk_knows_its_folders_in_each_letter_and_reads_the_home_once(self):
        """The walk knows a folder of LINK_DEEPER, LINK_SKIP and LINK_SHALLOW by the `name_fold` of each name as it goes
        down: in the letters of FOLDS (JetBrain\u017f, Cache\u017f), in another case (.CACHE), and below a name that
        starts with a combining mark. A bug here sends the settings that a link in the first leads to, or walks the
        others whole, or goes deeper than LINK_DEEPER_LEVELS. And it folds no path and resolves the home and the
        owner's places once, not again for each link: a home of 70,000 folders and links took the program inside the
        app past LINK_WALK_SECONDS."""
        home = pathlib.Path(os.path.realpath(tempfile.mkdtemp(prefix="link-names-")))
        self.addCleanup(shutil.rmtree, str(home), True)
        plugins = "Library/Application Support/JetBrain\u017f/\u0301Idea/PLUGIN\u017f"
        for folder in ("Documents/repo/.git", f"{plugins}/p/q", "Library/Cache\u017f/a", "Library/Other/a", ".CACHE/a"):
            (home / folder).mkdir(parents=True)
        for link in (f"{plugins}/p/lib", f"{plugins}/p/q/no", "Library/Cache\u017f/a/no", "Library/Other/a/yes",
                     ".CACHE/yes", ".CACHE/a/no"):
            (home / link).symlink_to(home / "Documents" / "repo")
        for number in range(20):
            (home / ".CACHE" / f"z{number:02d}").symlink_to(home / "Documents" / "repo")
        folds, reads, fold, real = [], [], owner_mcp.name_fold, os.path.realpath
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), \
                patch.object(owner_mcp, "name_fold", lambda name: folds.append(name) or fold(name)), \
                patch.object(owner_mcp.os.path, "realpath", lambda path: reads.append(path) or real(path)):
            links = owner_mcp.home_links(home / "Documents" / "a.txt")
        self.assertEqual([link[0] for link in links if "/z" not in link[0]],
                         ["~/.CACHE/yes", f"~/{plugins}/p/lib", "~/Library/Other/a/yes"])
        self.assertEqual([link[3] for link in links], [os.fsencode(home / "Documents" / "repo")] * 23)
        self.assertEqual([os.fsdecode(name) for name in folds if name.startswith(b"~")], list(owner_mcp.LINK_STRICT))
        self.assertEqual(sorted(reads), sorted([str(home)] + [str(home / root) for root in owner_mcp.WRITE_FOLDERS]))

    def test_no_file_is_written_in_the_git_work_tree_of_a_links_target(self):
        """read_attachment, take_backup and attach_file write and send no file in the git work tree that holds a target
        of a link of the home's settings (the nearest folder at or above it with .git; the Door area's SHOULD 2 on
        e78102e7c, and its SHOULD 3 on round 15 for reads), and a tree at or above a place (~/Documents with .git) is
        left out (its SHOULD 6); write_here and open_folder judge the open folder by the links themselves, with no
        check before them. A bug here lets the hub's file land in ~/Documents/zsh-config/zsh/, which ~/.zshrc (a link
        to ~/Documents/zsh-config/zshrc) sources at the next shell, or sends the secrets.zsh beside it, or one link
        of the settings blocks every file of a ~/Documents under git, or a write that skips the tool's first check
        lands in ~/Documents/agents, which ~/Library/LaunchAgents leads to."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-tree-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        docs, tree = home / "Documents", home / "Documents" / "zsh-config"
        for folder in (tree / ".git", docs / "agents", home / "Library"):
            folder.mkdir(parents=True)
        for name in ("zshrc", "README.md"):
            (tree / name).write_bytes(b"x\n")
        (home / ".zshrc").symlink_to(tree / "zshrc")
        (home / "Library" / "LaunchAgents").symlink_to(docs / "agents")
        with self.file_tools(home) as sent:
            for tool, place in (("read_attachment", tree / "zsh" / "aliases.zsh"), ("take_backup", tree / "copy.zip")):
                with self.subTest(tool):
                    self.assertEqual(self.said(tool, place), f"{place} {owner_mcp.LINK_TREE.format(link='~/.zshrc')}")
            with self.assertRaises(owner_mcp.Refused) as said:
                owner_mcp.open_folder(tree / "zsh", "aliases.zsh")
            self.assertEqual(str(said.exception),
                             f"{tree / 'zsh' / 'aliases.zsh'} {owner_mcp.LINK_TREE.format(link='~/.zshrc')}")
            with self.assertRaises(owner_mcp.Refused) as said:
                owner_mcp.write_here(docs / "agents" / "com.example.x.plist", b"<plist/>\n")
            self.assertEqual(str(said.exception), f"{docs / 'agents' / 'com.example.x.plist'} "
                                                  f"{owner_mcp.LINK_LEADS.format(link='~/Library/LaunchAgents')}")
            self.assertEqual(self.said("attach_file", tree / "README.md"),
                             f"{tree / 'README.md'} {owner_mcp.LINK_TREE.format(link='~/.zshrc')}")
        self.assertEqual(sent, [])
        self.assertEqual((sorted(p.name for p in tree.iterdir()), list((docs / "agents").iterdir())),
                         ([".git", "README.md", "zshrc"], []))
        # ~/Documents under git (and the dotfiles in it with no .git of their own): the tree is left out, and only
        # the target itself is refused
        shutil.rmtree(tree / ".git")
        (docs / ".git").mkdir()
        (docs / "other").mkdir()
        with self.file_tools(home) as sent:
            self.assertIsNone(self.said("read_attachment", docs / "other" / "a.txt"))
            self.assertIsNone(self.said("attach_file", tree / "README.md"))
            self.assertEqual(self.said("attach_file", tree / "zshrc"),
                             f"{tree / 'zshrc'} {owner_mcp.LINK_LEADS.format(link='~/.zshrc')}")
        self.assertEqual(sent.count(("POST", "/ui/attachments")), 1)

    def test_a_links_target_is_found_by_what_it_is_and_not_by_its_spelling(self):
        """A place that a link of the home's settings leads to is refused also under another spelling of its path that
        the disk takes as the same folder (NFD for NFC, as an APFS disk takes them), by its (st_dev, st_ino) (the Door
        area's SHOULD 1 on e78102e7c). A bug here compares only the bytes of the paths, so ~/Documents/Café in NFD
        takes the hub's file where ~/.config leads to ~/Documents/Café in NFC."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-identity-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        nfc, nfd = unicodedata.normalize("NFC", "Café"), unicodedata.normalize("NFD", "Café")
        (home / "Documents" / nfc).mkdir(parents=True)
        (home / ".config").symlink_to(home / "Documents" / nfc)
        original = owner_mcp.identity
        same, real = original, None
        if not (home / "Documents" / nfd).is_dir():     # a disk that keeps two names (the test server's): a second
            (home / "Documents" / nfd).mkdir()          # folder that the stand-in gives the first one's identity, as
            real = os.fsencode(home / "Documents" / nfd)    # an APFS disk gives one folder for both spellings

            def same(path):
                return original(home / "Documents" / nfc) if os.fsencode(path) == real else original(path)
        place = home / "Documents" / nfd / "config.fish"
        with self.file_tools(home), patch.object(owner_mcp, "identity", same):
            self.assertEqual(self.said("read_attachment", place),
                             f"{place} {owner_mcp.LINK_LEADS.format(link='~/.config')}")
        self.assertEqual(list((home / "Documents" / nfc).iterdir()), [])
        self.assertEqual(list((home / "Documents" / nfd).iterdir()), [])

    def test_a_link_into_an_automount_is_taken_by_its_words(self):
        """The walk takes a link of the home's settings into /net or /Network by its own words and does not resolve it
        (the Door area's nit on e78102e7c). A bug here resolves it, and each call of a file tool waits for the
        automounter to reach a share of the network."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-automount-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, resolved, real = scratch / "home", [], os.path.realpath
        home.mkdir()
        (home / ".shared").symlink_to("/net/example-host/share")

        def watched(path, *args, **kwargs):
            resolved.append(os.fsdecode(path))
            return real(path, *args, **kwargs)
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), patch.object(owner_mcp.os.path, "realpath", watched):
            links = owner_mcp.home_links(home / "Documents" / "a.txt")
        self.assertEqual([link[:2] for link in links], [("~/.shared", b"/net/example-host/share")])
        self.assertEqual([path for path in resolved if path.endswith(".shared")], [])

    def test_documents_in_a_cloud_folder_of_library_takes_files(self):
        """read_attachment writes into ~/Documents and attach_file reads from it where ~/Documents is a link into
        ~/Library/CloudStorage (OneDrive's, Dropbox's and Google Drive's folders, where they move ~/Desktop and
        ~/Documents), while the cloud folder's own files outside ~/Documents, a dot folder in it and ~/Library's other
        folders stay refused (the Door area's read of e78102e7c). A bug here refuses every file of such a Mac's
        ~/Documents, because its real path is in ~/Library, or takes a file into a cloud folder's own settings."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="cloud-storage-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, body = scratch / "home", b"x\n"
        onedrive = home / "Library" / "CloudStorage" / "OneDrive-Example"
        for folder in (onedrive / "Documents", home / "Library" / "Fonts"):
            folder.mkdir(parents=True)
        (home / "Documents").symlink_to(onedrive / "Documents")
        (onedrive / "Documents" / "a.pdf").write_bytes(b"%PDF-1.7\n")
        with self.file_tools(home, body) as sent:
            self.assertIsNone(self.said("read_attachment", home / "Documents" / "notes.txt"))
            self.assertIsNone(self.said("attach_file", home / "Documents" / "a.pdf"))
            for place in (onedrive / "x.txt", onedrive / "Documents" / ".hidden" / "x.txt",
                          home / "Library" / "Fonts" / "x.ttf"):
                with self.subTest(str(place)):
                    self.assertEqual(self.said("read_attachment", place), f"{place} {owner_mcp.NO_WRITE_HERE}")
        self.assertEqual(sent.count(("POST", "/ui/attachments")), 1)
        self.assertEqual(sorted(p.name for p in onedrive.rglob("*")), ["Documents", "a.pdf", "notes.txt"])

    def test_attach_file_judges_the_open_file_by_the_links_of_the_homes_settings(self):
        """attach_file judges the file that it opened by its real path against the links of the home's settings too,
        and not only the path before the open (the Door area's read of e78102e7c): a file of ~/Documents that becomes
        a link to the target of ~/.aws/credentials after the first check stays on this Mac. A bug here checks the links
        once, before the open, so a swap in that moment sends AWS's keys to the hub."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="link-at-open-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        docs = home / "Documents"
        for folder in (docs / "secrets", home / ".aws"):
            folder.mkdir(parents=True)
        (docs / "secrets" / "aws").write_bytes(b"[default]\naws_secret_access_key = example\n")
        (docs / "a.txt").write_bytes(b"x\n")
        (home / ".aws" / "credentials").symlink_to(docs / "secrets" / "aws")
        first, checks = owner_mcp.link_refused, []

        def swapped(*args):
            words = first(*args)
            if not checks:                              # after the first check: the place becomes a link
                (docs / "a.txt").unlink()
                (docs / "a.txt").symlink_to(docs / "secrets" / "aws")
            checks.append(words)
            return words
        with self.file_tools(home) as sent, patch.object(owner_mcp, "link_refused", swapped):
            self.assertEqual(self.said("attach_file", docs / "a.txt"),
                             f"{docs / 'a.txt'} {owner_mcp.LINK_LEADS.format(link='~/.aws/credentials')}")
        self.assertEqual((checks[0], len(checks), sent), (None, 2, []))

    def test_open_folder_judges_the_disk_of_the_open_folder(self):
        """open_folder judges a disk by the folder that it opened (open_disk), and not by what its path names or a
        test's stand-in for it (the Door area's nit 2 on b4296c17f; the coordinator's mutant of round 15): a folder
        that a test takes as an external disk's root, but which lies on this Mac's own disk, takes no file. A bug here
        passes no disk to write_refused, which then trusts what the path names, so a link that came in the place of
        the disk after the check moves the write onto the system's disk; or attach_file reads a file there by the same
        trust; or a disk that holds a copy of ~/Library at its root takes a file of Firefox's logins (the Door area's
        nit on round 15)."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="open-disk-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        disk, copy = scratch / "ExampleDisk", scratch / "CopyDisk"
        (disk / "notes").mkdir(parents=True)
        (disk / "notes" / "b.txt").write_bytes(b"x\n")
        for folder in ("Preferences", "Application Support/Firefox"):
            (copy / folder).mkdir(parents=True)
        stand_ins = {os.path.realpath(disk): 1 << 62, os.path.realpath(copy): 1 << 62}
        with patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()), patch.object(owner_mcp, "VOLUMES_FOR_TESTS", stand_ins):
            self.assertIsNone(owner_mcp.write_refused(disk / "notes" / "a.txt"))    # by its path: the stand-in disk
            with self.assertRaises(owner_mcp.Refused) as said:
                os.close(owner_mcp.open_folder(disk / "notes", "a.txt"))
            self.assertEqual(str(said.exception), f"{disk / 'notes' / 'a.txt'} {owner_mcp.NO_WRITE_HERE}")
            # attach_file judges the open file's disk the same way (its first check, by the path, takes the stand-in)
            sent = pathlib.Path(os.path.realpath(disk)) / "notes" / "b.txt"
            self.assertIsNone(owner_mcp.write_refused(sent, owner_mcp.given_path(sent)))
            with self.assertRaises(owner_mcp.Refused) as said:
                owner_mcp.attach_file({"path": str(sent)})
            self.assertEqual(str(said.exception), f"{sent} {owner_mcp.NO_READ_HERE}")
            # a disk's own root is judged by what it holds too (rsync -a ~/Library/ /Volumes/T7/: the Door area's nit)
            place = copy / "Application Support" / "Firefox" / "logins.json"
            self.assertEqual(owner_mcp.write_refused(place, libraries={}), f"{place} {owner_mcp.NO_WRITE_HERE}")

    def test_a_zip_whose_directory_does_not_read_holds_a_key_by_its_names_alone(self):
        """A zip whose directory the guard cannot read in full (past a copy's limits, ZIP64, a directory that is not
        there, a short read, a central record with a wrong signature or with a name past the directory's end) may be
        the app's copy at those limits, whose key member's name is never compressed: so it holds a key when its bytes
        hold owner-access.key or owner-access.pub in any case of ASCII, and else none (the Door area's read of
        f5f7928e6), also with bytes after its end record (ZIP64's marks: the Door area's nit on 998985ddf). A directory
        that the end record states past the place just before it, also past the file, is a part that this Mac cannot
        read: zipfile and unzip read the one just before it (the Door area's SHOULD 4 on 998985ddf). A bug here takes
        such a zip with a key's name for one with none, misses a name across two parts of the read, misses the end
        record of a zip with a comment, or refuses a file that only holds an end record's bytes and names no key, such
        as a PDF about zips."""
        def end(count, length, offset):
            return b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, count, count, length, offset, 0)
        named = b"a/OWNER-ACCESS.Pub\n"
        broken = {"more members than a hub writes": end(20001, 0, 0), "ZIP64": end(1, 0xFFFFFFFF, 0)}
        cases = [(f"{words}, a key's name", named + body, True) for words, body in broken.items()]
        cases += [(words, body, False) for words, body in broken.items()]
        for words, body in (("a directory that is not there", end(1, 46, 0)),
                            ("a directory that is not there, a key's name", named + end(1, 46, 0))):
            with self.subTest(words):
                self.assertEqual(owner_mcp.zip_holds_key(lambda count, at: body[at:at + count], len(body)),
                                 owner_mcp.HOLDS_UNREAD)
        cases += [("a wrong central signature, a key's name", broken_record(PARITY_KEYED["a member of the access "
                                                                                          "key"]), True),
                  ("a wrong central signature", broken_record(hub_zip(["notes.txt"])), False),
                  ("a name past the directory, a key's name", broken_record(hub_zip(["Owner-Access.Key"]), 48), True),
                  ("a name past the directory", broken_record(hub_zip(["notes.txt"]), 48), False),
                  ("a key's name across two parts of the read", b"x" * ((1 << 20) - 8) + b"owner-access.key" +
                   end(1, 0xFFFFFFFF, 0), True),
                  ("a comment after the end record", hub_zip(_CORE + ["owner-access.key"], comment=b"a note"), True),
                  ("an end record in a PDF that names the key", b"%PDF-1.7\nowner-access.key stays on the Mac\n" +
                   end(0xFFFF, 0xFFFFFFFF, 0) + b"\n%%EOF\n", True),
                  ("an end record in a PDF", b"%PDF-1.7\nthe end record of a zip\n" + end(0xFFFF, 0xFFFFFFFF, 0) +
                   b"\n%%EOF\n", False),
                  ("an empty zip", end(0, 0, 0), False),
                  ("no zip", b"no zip at all, only text that is long enough", False)]
        for words, body, holds in cases:
            with self.subTest(words):
                self.assertEqual(owner_mcp.zip_holds_key(lambda count, at: body[at:at + count], len(body)),
                                 owner_mcp.HOLDS_KEY if holds else None)
        # a directory past 64 MiB inside the file is not read into memory (the Vault area's read of 058ab0406): a file
        # of zeros with that end record, read without the 64 MiB
        size, last = (64 << 20) + 23, end(1, (64 << 20) + 1, 0)

        def zeros(count, at):
            got = bytearray(max(0, min(count, size - at)))
            for place, byte in enumerate(last, size - 22 - at):
                if 0 <= place < len(got):
                    got[place] = byte
            return bytes(got)
        self.assertEqual(owner_mcp.zip_holds_key(zeros, size), owner_mcp.HOLDS_UNREAD)
        # a short read: the file got shorter than its size while it was read
        body = named + end(1, 0, 0)
        self.assertEqual(owner_mcp.zip_holds_key(lambda count, at: body[at:at + count], len(body) + 9),
                         owner_mcp.HOLDS_KEY)
        body = b"a file that got shorter, " + end(1, 0, 0)
        self.assertIsNone(owner_mcp.zip_holds_key(lambda count, at: body[at:at + count], len(body) + 9))
        # a short read of the directory alone, after a whole read of the end: the file changed between the two
        body = hub_zip(_CORE + ["owner-access.key"])
        length, offset = struct.unpack("<II", body[-10:-2])
        self.assertEqual(owner_mcp.zip_holds_key(
            lambda count, at: body[at:at + count - (count == length and at == offset)], len(body)), owner_mcp.HOLDS_KEY)

    def test_a_zip_in_a_zip_is_read_to_its_members(self):
        """Finder's Compress of the folder of copies makes a zip whose deflated member is the app's copy with the
        fleet's access key: no member of the key's name and no armour show in its bytes, so a guard of names alone sends
        it to the hub (the Door area's read of f5f7928e6). The guard reads, with 25 MiB inflated in all for one file,
        first each member that can hide a keyed copy (a ".zip" name, or first bytes of a zip), whole and as a zip, two
        levels in all; then the other members for a private key's armour while the budget lasts, and an ordinary file
        whose members inflate past the budget goes (the coordinator's order of 28 November 2026). A bug here sends such
        a zip (also under a name that is no ".zip", or after a member past the budget, or with bytes before it under a
        ".ZIP" name), a zip of a folder with a key, a zip whose member it cannot read (encrypted, of another method, a
        broken or cut stream, a local head that is not there) or with two directories for two readers (the Vault area's
        nit c, and a decoy in the comment), or with bytes after it, which zipfile and unzip still read (the Door area's
        SHOULD 4 on b4296c17f), or one whose members that can hide a copy do not fit in
        the budget, one by one or together; or it refuses a zip of ordinary files, of a hub's copy with no key or with a
        large database, a spreadsheet or document whose XML inflates past the budget, also in a zip, a zip that
        inflates to the budget exactly, or a photo whose bytes hold a loose end record by chance (the Door area's read
        of e78102e7c)."""
        most, stored = owner_mcp.ATTACH_MAX, zipfile.ZIP_STORED
        keyed = hub_zip(_CORE + ["owner-access.key"])       # deflated members: only the key's name in the directory
        stays = {words: body for words, body in ATTACH_ZIPS.items() if not words.endswith(" goes")}
        stays.update({
            "a stored zip of the folder of copies": folder_zip({"c/founderizer-1.zip": APP_KEYED}, stored),
            "the app's copy under a name that is no .zip": folder_zip({"c/copy.dat": APP_KEYED}),
            "the app's copy after a member past the budget": folder_zip({"a.xml": bytes(most + 1),
                                                                         "c/founderizer-1.zip": APP_KEYED}),
            "a zip of a folder with a PGP key": folder_zip({"keys/secret.asc": PGP_KEY}),
            "a zip with an encrypted member": flagged(folder_zip({"a.txt": b"hello\n"})),
            "a zip with a cut stream": raw_zip([("a.txt", deflated(b"hello world\n" * 9)[:-3], 0, 108, 8, 0)]),
            "a zip whose local head is not there": raw_zip([("a.txt", b"hello", zlib.crc32(b"hello"), 5, 0, 0)])
            .replace(b"PK\x03\x04", b"PK\x03\x05", 1),
            "a member that is a zip by its first bytes, past the budget": folder_zip({"data.bin": folder_zip(
                {"zeros.bin": bytes(most)}, stored)}),
            # one member that does not fit hides nothing behind it: the next ones are read (Door's read of a69605ddb)
            "a large member before a private key": folder_zip({"data.csv": bytes(most + 1),
                                                               "deploy_key": b"-----BEGIN OPENSSH PRIVATE KEY-----\n"}),
            # a keyed copy by its first bytes alone: stored, deflated, and after an empty end record
            "a keyed copy under a name that is no .zip, stored": folder_zip({"c/copy.dat": keyed}, stored),
            "a keyed copy under a name that is no .zip, deflated": folder_zip({"c/copy.dat": keyed}),
            "a keyed copy after an empty end record, under a name that is no .zip": folder_zip(
                {"c/x.dat": b"PK\x05\x06" + bytes(18) + keyed}),
            "two .zip members past the budget together": folder_zip({
                "a.zip": folder_zip({"zeros.bin": bytes(most // 2)}, stored),
                "b.zip": folder_zip({"zeros.bin": bytes(most // 2)}, stored)})})
        goes = {words: body for words, body in ATTACH_ZIPS.items() if words.endswith(" goes")}
        goes.update({
            "a zip whose members inflate to the budget exactly": folder_zip({"zeros.bin": bytes(most)}),
            "a zip of a folder of office files": folder_zip({"docs/a.docx": folder_zip({
                "word/document.xml": b"<w/>"})}),
            "a member past the budget": folder_zip({"zeros.bin": bytes(most + 1)}),
            "two members past the budget together": folder_zip({"a.bin": bytes(most // 2 + 1),
                                                                "b.bin": bytes(most // 2 + 1)}),
            "a hub's copy with a large database": LARGE_HUB_COPY,
            "a spreadsheet in a zip whose XML is past the budget": folder_zip({"docs/a.xlsx": folder_zip(
                {"xl/worksheets/sheet1.xml": bytes(most)})}),
            "a zip in a zip with members past the budget together": folder_zip({
                "a.zip": folder_zip({"zeros.bin": bytes(most // 2)}), "b.bin": bytes(most // 2)})})
        why = {owner_mcp.HOLDS_UNREAD: ("a zip with an encrypted member", "a zip with a cut stream",
                                        "a zip with a member that makes more than it states",
                                        "a zip whose local head is not there", "a zip with a member of another method",
                                        "a zip with a member that does not inflate",
                                        "a zip with a decoy directory in the bytes before it",
                                        "a zip with a decoy directory in its comment",
                                        "a zip of the folder of copies with its offsets raised past its end",
                                        "a loose zip of the folder of copies with its offsets raised past its end"),
               owner_mcp.HOLDS_LARGE: ("a member that is a zip by its first bytes, past the budget",
                                       "two .zip members past the budget together",
                                       "a zip whose .zip member is past the budget")}
        for holds, table in ((True, stays), (False, goes)):
            for words, body in table.items():
                with self.subTest(words):
                    found = owner_mcp.zip_holds_key(lambda count, at: body[at:at + count], len(body))
                    self.assertEqual(found, next((reason for reason, names in why.items() if words in names),
                                                 owner_mcp.HOLDS_KEY) if holds else None)
        # a member that makes more than it states is damaged: one stream that many records name costs no more than
        # its stated size each (the Door area's read of 058ab0406, MUST 2)
        stream = zlib.compressobj(9, zlib.DEFLATED, -15)
        bomb = stream.compress(bytes(1 << 22)) + stream.flush()
        lying = raw_zip([(f"m{n}.txt", bomb, 0, 10, 8, 0) for n in range(200)])
        started = time.monotonic()
        self.assertEqual(owner_mcp.zip_holds_key(lambda count, at: lying[at:at + count], len(lying)),
                         owner_mcp.HOLDS_UNREAD)
        self.assertLess(time.monotonic() - started, 2)
        stated = raw_zip([("big.txt", deflated(bytes(most + 1)), 0, most + 1, 8, 0),
                          ("deploy_key", b"-----BEGIN RSA PRIVATE KEY-----\n", 0, 32, 0, 0)])
        self.assertEqual(owner_mcp.zip_holds_key(lambda count, at: stated[at:at + count], len(stated)),
                         owner_mcp.HOLDS_KEY)                    # skipped with no inflate; the next one is read
        # a .zip member that fits the budget exactly is read, stored or deflated: it is no member past the budget
        inner = folder_zip({"zeros.bin": bytes(1000)}, stored)
        for method in (stored, zipfile.ZIP_DEFLATED):
            body = folder_zip({"exact.zip": inner}, method)
            with self.subTest(exact=method), patch.object(owner_mcp, "ATTACH_MAX", len(inner)):
                self.assertIsNone(owner_mcp.zip_holds_key(lambda count, at: body[at:at + count], len(body)))

    def test_a_gzip_file_is_judged_by_what_it_unpacks_to(self):
        """attach_file reads a gzip file (tar czf, ditto -c -z: the next try after a refused zip, the Door area's read
        of a69605ddb) as what it unpacks to, within 25 MiB: a private key's armour or a key's name there (a tar keeps a
        zip's member names as they are) holds a key, and so does a zip there that holds one; one past 25 MiB is
        HOLDS_LARGE, and a stream that does not unpack to its end HOLDS_UNREAD. A bug here sends a tar.gz of the folder
        of copies to the hub, or keeps an ordinary gzip file on this Mac, or sends a large gzip with a key's name or an
        armour across the edge of two of its parts."""
        tar, keyed = tar_of, hub_zip(_CORE + ["owner-access.key"])
        cases = {"a tar.gz of the folder of copies": (gzip.compress(tar({"Backups/founderizer-1.zip": keyed})),
                                                      owner_mcp.HOLDS_KEY),
                 "a gzip of a private key": (gzip.compress(b"-----BEGIN RSA PRIVATE KEY-----\n"), owner_mcp.HOLDS_KEY),
                 "a gzip of a zip with the key": (gzip.compress(folder_zip({"a.zip": keyed})), owner_mcp.HOLDS_KEY),
                 # one large file (a log, a dump) goes after its armour read; a tar of many files past 25 MiB stays
                 "a gzip of one file past 25 MiB": (gzip.compress(bytes(owner_mcp.ATTACH_MAX + 1)), None),
                 "a gzip of one file past 25 MiB with a key in it": (gzip.compress(
                     b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + bytes(owner_mcp.ATTACH_MAX)), owner_mcp.HOLDS_KEY),
                 "a tar.gz past 25 MiB": (gzip.compress(tar({"big.bin": bytes(owner_mcp.ATTACH_MAX)})),
                                          owner_mcp.HOLDS_LARGE),
                 "a cut gzip": (gzip.compress(b"hello world\n" * 99)[:-12], owner_mcp.HOLDS_UNREAD),
                 # bytes after the first member: another member, or a zip that a reader of zips finds by its end
                 # record (the Vault area's read of 058ab0406; the Door area's)
                 "two gzip members": (gzip.compress(b"hi") + gzip.compress(tar({"Backups/founderizer-1.zip": keyed})),
                                      owner_mcp.HOLDS_UNREAD),
                 "a zip after an empty gzip": (gzip.compress(b"") + folder_zip({"a.zip": keyed}),
                                               owner_mcp.HOLDS_UNREAD),
                 # a gzip of one large file is read whole (the Door area's read of fdbb6b276, MUST 1): a private key's
                 # armour past 25 MiB; a zip, and a cpio of `ditto -c -z` or Archive Utility's .cpgz past 25 MiB stay,
                 # as a tar does, because their zips can hide a keyed copy (the Door area's MUST 2 on b4296c17f)
                 "a cpio.gz with the key's name past 25 MiB": (gzip.compress(
                     b"070707" + bytes(owner_mcp.ATTACH_MAX) + b"Backups/x/owner-access.key\0"), owner_mcp.HOLDS_LARGE),
                 "a gzip of one file with a private key past 25 MiB": (gzip.compress(
                     bytes(owner_mcp.ATTACH_MAX + 9) + b"-----BEGIN OPENSSH PRIVATE KEY-----\n"), owner_mcp.HOLDS_KEY),
                 "a gzip of a zip past 25 MiB": (gzip.compress(b"PK\x03\x04" + bytes(owner_mcp.ATTACH_MAX)),
                                                 owner_mcp.HOLDS_LARGE),
                 "a cut gzip past 25 MiB": (gzip.compress(bytes(owner_mcp.ATTACH_MAX + (4 << 20)))[:-40],
                                            owner_mcp.HOLDS_UNREAD),
                 "a tar.gz of ordinary files": (gzip.compress(tar({"notes/a.txt": b"hello\n"})), None)}
        for words, (body, why) in cases.items():
            with self.subTest(words):
                self.assertEqual(owner_mcp.gzip_holds_key(body), why)
        with patch.object(owner_mcp, "GZIP_STREAM_MOST", owner_mcp.ATTACH_MAX + (1 << 20)):    # the stream's limit
            self.assertEqual(owner_mcp.gzip_holds_key(gzip.compress(bytes(owner_mcp.ATTACH_MAX + (3 << 20)))),
                             owner_mcp.HOLDS_LARGE)
        # The edges of a large stream's parts (the Door area's MUST 2, the Vault area's gap): a key's name and an armour
        # that start a few bytes before the edge of two parts after the first (ATTACH_MAX + 1 + k MiB, k >= 1) count,
        # by the KEY_OVERLAP bytes that each part keeps of the one before; with none kept, both go. And a stream that is
        # damaged after an armour (its check): its part is not read, so it does not say "key" (the Door area's SHOULD 7,
        # the same in both programs).
        # The longest armour (67 bytes) 66 bytes before the first edge and before the next one proves the overlap: with
        # 65 bytes kept it goes (the Door area's SHOULD 3 on b4296c17f).
        edge, armour = owner_mcp.ATTACH_MAX + 1 + (1 << 20), b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
        damaged = bytearray(gzip.compress(bytes(owner_mcp.ATTACH_MAX + 9) + armour, 1))
        damaged[-8] ^= 1
        for words, body, why in (
                ("a key's name across an edge", gzip.compress(bytes(edge - 8) + b"owner-access.key" + bytes(64), 1),
                 owner_mcp.HOLDS_KEY),
                ("an armour across an edge", gzip.compress(bytes(edge - 10) + armour + bytes(10), 1),
                 owner_mcp.HOLDS_KEY),
                ("the longest armour across the first edge",
                 fixed_gzip([owner_mcp.ATTACH_MAX + 1 - 66, LONG_ARMOUR, 9]), owner_mcp.HOLDS_KEY),
                ("the longest armour across the next edge", fixed_gzip([edge - 66, LONG_ARMOUR, 9]),
                 owner_mcp.HOLDS_KEY),
                ("a stream damaged after an armour", bytes(damaged), owner_mcp.HOLDS_UNREAD)):
            with self.subTest(words):
                self.assertEqual(owner_mcp.gzip_holds_key(body), why)

    def test_a_tar_is_judged_by_its_heads(self):
        """attach_file reads a plain tar by its heads, as it reads one in a gzip file (the Vault area's read of
        058ab0406, S5): a member of a key's name, also as a long name of GNU or of pax, and a zip among its members
        that holds a key, hold a key; a head that does not read is HOLDS_UNREAD. A cpio (`ditto -c`, odc, and newc and
        crc) is read by its members in the same way, also in a gzip file, as Archive Utility's .cpgz (the Door area's
        MUST 2 on b4296c17f). A member that is a gzip file is read one level down within the file's budget, and a file
        or a member packed in a way that this Mac does not unpack (xz, bzip2, 7z, zstd, lzip, a disk image) is
        HOLDS_UNREAD (Vault's read of rounds 13 and 14). A bug here sends `tar cf` of the folder of copies to the hub,
        with the fleet's access key in it, where a tar.gz of it stays, or a .cpgz of a folder with Finder's zip of the
        folder of copies, whose keyed copy is deflated, so no key's name is in the cpio's bytes, or a .tar.xz of it,
        or a tar of a folder with its .tgz in it; or it refuses a tar with an ordinary .gz file in it."""
        plain = tar_of({"notes/a.txt": b"hello\n"})
        broken = bytearray(plain)
        broken[150] ^= 1                                # the sum of the first head
        cases = {"a tar of the folder of copies": (PARITY_TAR, owner_mcp.HOLDS_KEY),
                 "a tar with the key itself": (tar_of({"x/Owner-Access.KEY": b"k"}), owner_mcp.HOLDS_KEY),
                 "a tar with a Java key store": (tar_of({"release.jks": b"k"}), owner_mcp.HOLDS_KEY),
                 "a long name of GNU": (tar_named(LONG_KEY_NAME, tarfile.GNU_FORMAT), owner_mcp.HOLDS_KEY),
                 "a long name of pax": (tar_named(LONG_KEY_NAME, tarfile.PAX_FORMAT), owner_mcp.HOLDS_KEY),
                 "a tar whose head does not read": (bytes(broken), owner_mcp.HOLDS_UNREAD),
                 # the Vault area's nits on 602f74818 and the coordinator's BK9-S2: a folder (or a link, a device)
                 # with bytes, a sparse member, a size of pax, and a cpio of `ditto -c` by its names
                 "a folder with bytes": (retyped(tar_of({"copies/x": b"PK\x03\x04"}), b"5"), owner_mcp.HOLDS_UNREAD),
                 "a sparse member": (retyped(plain, b"S"), owner_mcp.HOLDS_UNREAD),
                 "a size of pax": (pax_sized("notes/a.txt"), owner_mcp.HOLDS_UNREAD),
                 "a cpio with the key's name": (b"070707" + bytes(70) + b"Backups/x/owner-access.key\0",
                                                owner_mcp.HOLDS_KEY),
                 "a cpio of ordinary files": (cpio_of({"notes/a.txt": b"hello\n"}), None),
                 # the zip with a photo of 1 MiB after it, so the file's last 64 KiB hold no end record of it and only
                 # the cpio's own read of its members finds it (the Door area's MUST 3 on 998985ddf); the heads that do
                 # not read, newc and crc alone, and a Java key store are parity cases
                 "a cpio of a folder with a zip of the folder of copies": (copies_cpio(), owner_mcp.HOLDS_KEY),
                 "the same in newc": (copies_cpio(b"070701"), owner_mcp.HOLDS_KEY),
                 "the same in crc": (copies_cpio(b"070702"), owner_mcp.HOLDS_KEY),
                 "a .cpgz of the same": (gzip_of(copies_cpio()), owner_mcp.HOLDS_KEY),
                 "a cpio that ends with no trailer": (cpio_of({"notes/a.txt": b"hello\n"}, trailer=False),
                                                      owner_mcp.HOLDS_UNREAD),
                 "a tar of ordinary files": (plain, None),
                 "a tar.gz of the same tar": (gzip.compress(PARITY_TAR), owner_mcp.HOLDS_KEY),
                 # the packings that this Mac does not unpack, by their heads (and a disk image by its trailer), as
                 # a file and as a member; a gzip member one level down (Vault's read of rounds 13 and 14)
                 "a .tar.xz of the folder of copies": (lzma.compress(PARITY_TAR), owner_mcp.HOLDS_PACKED),
                 "a .tar.bz2 of the folder of copies": (bz2.compress(PARITY_TAR), owner_mcp.HOLDS_PACKED),
                 "a .7z by its head": (b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "a .zst by its head": (b"\x28\xb5\x2f\xfd" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "a .lz by its head": (b"LZIP\x01" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "a disk image by its trailer": (bytes(4096) + b"koly" + bytes(508), owner_mcp.HOLDS_PACKED),
                 "a tar with a .tgz of the folder of copies": (tar_of({"b/copies.tgz": gzip.compress(PARITY_TAR)}),
                                                              owner_mcp.HOLDS_KEY),
                 "a cpio with a .tgz of the folder of copies": (cpio_of({"b/copies.tgz": gzip.compress(PARITY_TAR)}),
                                                               owner_mcp.HOLDS_KEY),
                 "a tar with an .xz member": (tar_of({"b/notes.xz": lzma.compress(b"hello\n")}),
                                             owner_mcp.HOLDS_UNREAD),
                 "a .tgz in a .tgz in a tar": (tar_of({"a.tgz": gzip.compress(tar_of({
                     "b.tgz": gzip.compress(PARITY_TAR)}))}), owner_mcp.HOLDS_UNREAD),
                 "a tar with a .tgz past the file's budget": (tar_of({"big.tgz": gzip.compress(
                     bytes(owner_mcp.ATTACH_MAX + 1))}), owner_mcp.HOLDS_LARGE),
                 "a tar with an ordinary .gz photo goes": (tar_of({"p/photo.jpg.gz": gzip.compress(
                     b"\xff\xd8\xff\xe0" + bytes(5000))}), None),
                 # the heads and names of round 15's reads (the Door area's nits, Vault's V2 and V4), as a file, as a
                 # member of a tar, and as a member of a zip by its head or its name
                 "an lz4 file by its head": (b"\x04\x22\x4d\x18" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "an Apple Archive by its head": (b"AA01" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "a .pkg by its head": (b"xar!" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "a RAR by its head": (b"Rar!\x1a\x07\x00" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "a .Z by its head": (b"\x1f\x9d\x90" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "a cab by its head": (b"MSCF" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "an lrzip by its head": (b"LRZI" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "a sparse image by its head": (b"sprs" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "an LZMA file by its head": (b"\x5d\x00\x00\x80\x00" + bytes(24), owner_mcp.HOLDS_PACKED),
                 "an ISO image": (bytes(32769) + b"CD001" + bytes(10), owner_mcp.HOLDS_PACKED),
                 "a tar with a .br member": (tar_of({"b/notes.br": b"x"}), owner_mcp.HOLDS_UNREAD),
                 "a tar with a .dmg member by its name": (tar_of({"b/disk.dmg": b"plain"}), owner_mcp.HOLDS_UNREAD),
                 "a zip with a .tgz of the folder of copies": (folder_zip({"b/copies.tgz": gzip.compress(PARITY_TAR)}),
                                                              owner_mcp.HOLDS_KEY),
                 "a zip with a .tar.xz": (folder_zip({"b/copies.tar.xz": lzma.compress(PARITY_TAR)}),
                                          owner_mcp.HOLDS_UNREAD),
                 "a zip with an xz under another name": (folder_zip({"b/x.bin": lzma.compress(b"hello\n")}),
                                                         owner_mcp.HOLDS_UNREAD),
                 "a zip with a disk image under another name": (folder_zip({"b/disk.bin": bytes(4096) + b"koly" +
                                                                                         bytes(508)}),
                                                                owner_mcp.HOLDS_UNREAD)}
        for words, (body, why) in cases.items():
            with self.subTest(words):
                self.assertEqual(owner_mcp.holds_key(pathlib.Path("/nowhere/a.tar"), b"/nowhere/a.tar", body), why)
        for name in ("Installer.pkg", "notes.BR", "photos.sparseimage", "x.Z"):    # by its name, whatever its bytes
            with self.subTest(name):
                self.assertEqual(owner_mcp.holds_key(pathlib.Path("/nowhere") / name, os.fsencode("/nowhere/" + name),
                                                     b"plain text\n"), owner_mcp.HOLDS_PACKED)

    @staticmethod
    def refusal(place):
        try:
            owner_mcp.take_backup({"path": str(place)})
        except owner_mcp.Refused as e:
            return str(e)
        return None

class Parity(unittest.TestCase):
    """**The parity check** (plan 3.3): the fixture that the Swift tests replay against the program inside the app is
    what `owner_mcp.py` does now, case by case, and it covers each tool that both programs have."""

    @needs_the_apps
    def test_the_committed_parity_fixture_is_what_owner_mcp_does_now(self):
        made = parity_text()
        self.assertEqual(PARITY_FIXTURE.read_text() if PARITY_FIXTURE.exists() else "", made,
                         f"the parity fixture is not what owner_mcp.py does now: remake it with `{PARITY_REMAKE}`, "
                         f"read its diff, and run the Swift tests (OwnerParityTests)")

    @unittest.skipUnless((HERE / "api" / "owner_schema.py").is_file(), "schema belongs to the source checkout")
    @needs_the_apps
    def test_each_read_example_has_the_required_fields_of_its_model(self):
        """The apps decode the hub's answers as the models that api/owner_schema.py generates, and the Windows tests
        take their examples from this fixture: a 200 of a read without a field that its model marks required fails
        there. This covers the reads of Releases A and B (the pages, the history, the costs, the row that a revision
        command reads, and each case named Release B). Three answers have no model of their own: a slice of one event,
        one chat item or one history record, which is no page of its list. A part of a run's reason is the model
        TriggerReasonSlice, and one example of an agent carries the optional chat_stop."""
        from api import owner_schema
        reads = {"fleet_read", "search_history", "see_costs", "stop_chat", "trigger_state", "goal_state", "duty_state"}
        slices = {"event_id", "item_id", "record_id", "record_index"}
        gets = [(re.compile(re.sub(r"\{\w+\}", "[^/]+", op["path"])), op["response"])
                for op in owner_schema.catalog()["operations"].values() if op["method"] == "GET" and not op["binary"]]
        seen, lacking, stoppable = set(), [], False
        for c in json.loads(PARITY_FIXTURE.read_text())["cases"]:
            if c["tool"] not in reads and not c["name"].startswith("Release B"):
                continue
            for req, answer in zip(c["requests"], c["answers"]):
                if req["method"] != "GET" or answer["status"] != 200 or slices & set(req["query"]):
                    continue
                models = {"Generation"} if "head" in req["query"] else \
                    {"TriggerReasonSlice"} if "run_id" in req["query"] else \
                    {response for path, response in gets if path.fullmatch(req["path"])}
                self.assertTrue(models, (c["name"], req["path"]))
                body = json.loads(answer["text"])
                for name in models:
                    seen.add(name)
                    stoppable |= name == "TeamAgent" and isinstance(body.get("chat_stop"), str)
                    lacking += [f"{c['name']}: {name}.{field}" for field in owner_schema.MODELS[name]["required"]
                                if field not in body]
        self.assertEqual(lacking, [])
        self.assertLessEqual({"Tasks", "Needs", "ChatStop", "Command", "KnowledgeList", "TeamLines", "Trigger", "Goal",
                              "Events", "OwnerChat", "Resources", "Servers", "Machines", "History", "TeamAgent", "Need",
                              "TriggerReasonSlice"}, seen)
        self.assertTrue(stoppable, "no example of an agent carries chat_stop")

    @unittest.skipUnless((HERE / "api" / "owner_schema.py").is_file(), "schema belongs to the source checkout")
    @needs_the_apps
    def test_each_example_gives_each_top_level_field_the_type_of_its_model(self):
        """A strict client (the generated Windows and Swift models) refuses a whole answer for one field of another
        type, so each top-level field of a 200 that its model declares has the declared type here. A field with a
        question mark can be null, as both clients read it. `wrong_on_purpose` holds the answers that are no answer
        of a real hub: the examples of a broken hub, and the stand-in's null for an id that each run makes anew."""
        from api import owner_schema
        wrong_on_purpose = {
            ("stop_chat: a press with no request_id", "Receipt.request_id"),
            ("grant_access: a secret, a page of the vault with machines that are an object", "Vault.machines"),
            ("grant_access: a secret, a page of the vault with no list of what the vaults hold", "Vault.held"),
            ("grant_access: a team read with an element that is no object", "Team.lines")}
        is_type = {"string": lambda v: isinstance(v, str), "boolean": lambda v: isinstance(v, bool),
                   "integer": lambda v: type(v) is int, "number": lambda v: type(v) in (int, float),
                   "object": lambda v: isinstance(v, dict), "array": lambda v: isinstance(v, list),
                   "null": lambda v: v is None}

        def fits(prop, value):
            if "$ref" in prop:
                return isinstance(value, dict)
            kinds = prop["type"] if isinstance(prop["type"], list) else [prop["type"]]
            return any(is_type[k](value) for k in kinds) and (
                not isinstance(value, list) or all(fits(prop["items"], v) for v in value))
        routes = [(op["method"], re.compile(re.sub(r"\{\w+\}", "[^/]+", op["path"])), op["response"])
                  for op in owner_schema.catalog()["operations"].values() if not op["binary"]]
        wrong, checked = {}, set()
        for c in json.loads(PARITY_FIXTURE.read_text())["cases"]:
            for req, answer in zip(c["requests"], c["answers"]):
                if answer["status"] != 200 or "text" not in answer:         # no text: the bytes of a file
                    continue
                models = {response for method, path, response in routes
                          if method == req["method"] and path.fullmatch(req["path"])}
                if "run_id" in req["query"]:
                    models = {"TriggerReasonSlice"}
                try:
                    body = json.loads(answer["text"])
                except ValueError:                      # an answer that is not JSON, on purpose
                    continue
                if not isinstance(body, dict):          # a list where an object belongs, on purpose
                    continue
                for name in models:
                    model = owner_schema.MODELS[name]
                    for field in model["properties"].keys() & body.keys():
                        checked.add(f"{name}.{field}")
                        if body[field] is None and field not in model["required"]:
                            continue
                        if not fits(model["properties"][field], body[field]):
                            wrong[c["name"], f"{name}.{field}"] = body[field]
        self.assertEqual({k: v for k, v in wrong.items() if k not in wrong_on_purpose}, {})
        self.assertEqual(wrong_on_purpose - wrong.keys(), set(), "an exception that no example needs now")
        self.assertLessEqual({"TeamAgent.open_tasks", "Need.id", "TriggerReasonSlice.text", "Team.lines"}, checked)

    def test_the_script_covers_each_tool_that_both_programs_have(self):
        named = {c["tool"] for c in parity_cases()}
        both = {t["name"] for t in owner_mcp.dump_tools()["tools"] if t["kind"] != "absent"}
        self.assertEqual(both - named, set())
        self.assertEqual(len(both), 62 + 4 + 13)        # 79 shared (DECISIONS.md 2.1.6; sign_in_cancel, T-13014)

    def test_the_older_hub_rule_is_what_hub_py_answers(self):
        """`parity_older` is read from the hub, not from the program: its dispatch answers an unknown route with 404
        "not found", and a route's `only` an unknown field with ValueError "unknown field <name>", which ui_command
        gives as 400. It writes the exception with `refusal_body(e)` (UI-API.md 1.181): the words as `error`, and the
        code and names that a coded refusal has beside them; a plain ValueError has none, so its answer is `error`
        alone, as the program here reads it."""
        src = hub_source()
        self.assertIn('self.json(404, {"error": "not found"})', src)
        self.assertIn('raise ValueError(f"unknown field {extra[0]}")', src)
        self.assertIn('return self.json(400, refusal_body(e))', src)
        self.assertEqual(hub.refusal_body(ValueError("unknown field foo")), {"error": "unknown field foo"})
        self.assertTrue(parity_older((404, {}, b'{"error": "not found"}')))
        self.assertTrue(parity_older((400, {}, b'{"error": "unknown field foo"}')))
        self.assertFalse(parity_older((404, {}, b'{"error": "no such attachment"}')))
        self.assertFalse(parity_older((409, {}, b'{"error": "unknown field foo"}')))


class Connect(unittest.TestCase):
    """`owner_mcp.py --connect` (owner decision D5): the setup text of five clients for this server, as
    `founderizer-cli connect` gives it for the program inside the app. A shell line for Claude Code and Codex, and a
    JSON for the clients that read a file of their own: Antigravity, Cursor and Claude Desktop. Each one names the
    whole path, never `~`. It gives no allow rule, because this server has no `call` verb."""

    PYTHON, SCRIPT = "/Applications/Test Copy.app/python3", "/Users/owner/fleet-pilot/owner_mcp.py"
    ENTRY = ('{"mcpServers": {"founderizer": {"args": ["/Users/owner/fleet-pilot/owner_mcp.py"], '
             '"command": "/Applications/Test Copy.app/python3"}}}')

    def test_each_client_gets_its_line_or_its_json_with_the_whole_path(self):
        lines = owner_mcp.connect_lines([self.PYTHON, self.SCRIPT], "/Users/owner")
        words = "'/Applications/Test Copy.app/python3' /Users/owner/fleet-pilot/owner_mcp.py"
        self.assertEqual(lines, [
            "Claude Code:",
            "  claude mcp add --scope user founderizer -- " + words,
            "Codex:",
            "  codex mcp add founderizer -- " + words,
            "Antigravity, merge this into /Users/owner/.gemini/antigravity/mcp_config.json and keep its other "
            "servers:",
            "  " + self.ENTRY,
            "Cursor, merge this into /Users/owner/.cursor/mcp.json and keep its other servers:",
            "  " + self.ENTRY,
            "Claude Desktop, merge this into /Users/owner/Library/Application Support/Claude/"
            "claude_desktop_config.json and keep its other servers:",
            "  " + self.ENTRY])
        self.assertFalse(any("Bash(" in line or "~" in line for line in lines))

    def test_a_path_with_quotes_reads_back_whole_in_the_shell_and_in_json(self):
        """A path with an apostrophe, a double quote, a backslash or a space: the shell line splits back into the same
        words and each JSON reads back as the same command. A bug here gives a line that starts another program."""
        command = ["/Users/owner/O'Brien/My \"Tools\"\\/python3", "/Users/owner/O'Brien/fleet pilot/owner_mcp.py"]
        lines = owner_mcp.connect_lines(command, "/Users/owner/O'Brien")
        for place, start in ((1, "claude mcp add --scope user founderizer -- "), (3, "codex mcp add founderizer -- ")):
            self.assertTrue(lines[place].startswith("  " + start), lines[place])
            self.assertEqual(shlex.split(lines[place][len("  " + start):]), command)
        entries = [json.loads(line[2:]) for line in lines[5::2]]
        self.assertEqual(len(entries), 3)
        for entry in entries:
            self.assertEqual(entry, {"mcpServers": {"founderizer": {"command": command[0], "args": command[1:]}}})
        # the same words as the app's program: plain when it needs no quotes, else single quotes
        self.assertEqual(owner_mcp.shell_word("/a/b-c_d.e+f@g"), "/a/b-c_d.e+f@g")
        self.assertEqual(owner_mcp.shell_word("/a b/é"), "'/a b/é'")
        self.assertEqual(owner_mcp.shell_word("/O'Brien"), "'/O'\\''Brien'")

    def test_the_flag_prints_this_python_and_this_files_whole_path(self):
        home = tempfile.mkdtemp(prefix="fleet-connect-")
        self.addCleanup(shutil.rmtree, home, True)
        printed = subprocess.run([sys.executable, "-B", str(HERE / "owner_mcp.py"), "--connect"], cwd=home,
                                 env=dict(os.environ, HOME=home), capture_output=True, text=True, timeout=60,
                                 check=True).stdout
        script = os.path.abspath(str(HERE / "owner_mcp.py"))
        self.assertEqual(printed.splitlines(), owner_mcp.connect_lines([sys.executable, script], home))
        self.assertIn(f"Cursor, merge this into {home}/.cursor/mcp.json and keep its other servers:", printed)
        self.assertNotIn("~", printed)
        self.assertEqual(os.listdir(home), [])          # it writes no file of a client: the owner's agent does

    @needs_the_apps
    def test_the_apps_program_gives_the_same_clients_words_and_files(self):
        swift = (HERE / "app/Sources/FleetOwnerAPI/OwnerCLI.swift").read_text()
        files = re.search(r"static let connectFiles: \[\(client: String, file: String\)\] = \[(.*?)\]\n", swift, re.S)
        self.assertEqual(tuple(re.findall(r'\("([^"]+)", "([^"]+)"\)', files.group(1) if files else "")),
                         owner_mcp.CONNECT_FILES)
        self.assertIn('"' + re.sub(r"\{(\w+)\}", r"\\(\1)", owner_mcp.CONNECT_MERGE) + '"', swift)
        for client, start in owner_mcp.CONNECT_SHELL:
            self.assertIn(f'"{start}\\(word) mcp --set owner"', swift)
            self.assertIn(f'"{client}:"', swift)


class CompanyLogoFile(unittest.TestCase):
    """save_company's file (owner API 1.349): what of it leaves this computer, and which PNG goes as it is. No hub: the
    command is a stand-in that records what would go. Each test here runs the same on every computer: sips is a path
    that is not there. What sips does (the fit, the turn, a document that it reads) is test_teams_company_sips."""

    def test_a_file_that_is_no_picture_never_leaves_this_computer(self):
        """A text, a private key, a file that only starts as a PNG, a PNG with bytes after its end and one of more than
        12,288 bytes are refused before any request with no sips; a PDF, a PostScript file and an SVG are refused as no
        picture before sips would run (the program inside the app reads none of them); and none of them makes the read
        of the hub's features that a picture makes (owner API 1.398). A whole PNG of 64 x 64 goes, as it is, and with
        no sips, alone also to a hub that takes the large logo, with words that say so. Bugs: logo_file names a wrong
        file, and its bytes go to the hub (the area's rule for both copies); the hub is read for a file that is no
        picture; a ready logo is refused, or goes with no word, where no large one can be drawn."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-logo-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        start = owner_mcp.PNG_SIGNATURE + b"\x00\x00\x00\x0dIHDR" + struct.pack(">IIBBBBB", 32, 32, 8, 6, 0, 0, 0)
        no_sips = {"plan.txt": b"The launch plan: the price is still open.\n",
                   # a key file's shape, its marker in two parts so that no scanner takes this file for a key
                   "id_ed25519": ("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n"
                                  "-----END OPENSSH " + "PRIVATE KEY-----\n").encode(),
                   "start.png": start + b"not the rest of a picture",
                   "after.png": company_png(after=b"\x00"),
                   "large.png": company_png(extra=png_chunk(b"tEXt", b"Comment\x00" + b"x" * 12288))}
        documents = {"contract.pdf": b"\x00\x01 a header %PDF-1.7\n1 0 obj << >> endobj\n%%EOF\n",
                     "page.eps": b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 10 10\n",
                     "logo.svg": b"\xef\xbb\xbf\n  <svg xmlns='http://www.w3.org/2000/svg' width='10' height='10'/>"}
        sent, asked = [], []
        tools = {t["name"]: t for t in owner_mcp.tools()}
        with patch.dict(owner_mcp.TOOLS, tools, clear=True), patch.object(owner_mcp, "SIPS", str(folder / "no-sips")), \
                patch.object(owner_mcp, "command", lambda *a, **k: sent.append(a) or {"name": None, "logo": None}), \
                patch.object(owner_mcp, "hub_takes_large", lambda: asked.append(1) or True):
            for files, words in ((no_sips, owner_mcp.LOGO_NO_SIPS), (documents, owner_mcp.LOGO_NOT_A_PICTURE)):
                for name, data in files.items():
                    (folder / name).write_bytes(data)
                    with self.subTest(file=name):
                        self.assertEqual(owner_mcp.call_tool("save_company", {"logo_file": str(folder / name)}),
                                         (words, True))
            self.assertEqual((sent, asked), ([], []))
            (folder / "logo.png").write_bytes(company_png())
            text, bad = owner_mcp.call_tool("save_company", {"logo_file": str(folder / "logo.png")})
        self.assertFalse(bad, text)
        self.assertEqual(json.loads(text), {"name": None, "logo": None, "logo128": None,
                                            "picture": f"{owner_mcp.LOGO_AS_IS} {owner_mcp.LOGO_SMALL_ALONE}"})
        self.assertEqual([(route, sorted(body), base64.b64decode(body["png"])) for route, body, *_ in sent],
                         [("/ui/company", ["png"], company_png())])
        self.assertEqual(asked, [1])

    def test_a_sips_that_fails_or_a_copy_that_fails_says_so_and_sends_nothing(self):
        """With a stand-in for the run of sips and for the folder of the copy (no real sips, so this runs everywhere): a
        sips that takes too long, one that a signal stops, and a copy that the disk refuses each say what happened,
        in words that name no path of this computer, and nothing is sent, and the hub's features are not read. Bug:
        the catch of a timeout moves under the general one, and a slow sips says "not a picture", or a full disk shows
        the temporary folder's path."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-logo-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        (folder / "small.png").write_bytes(company_png(size=32))           # no ready logo: it goes to sips
        sent, place = [], str(folder / "small.png")

        def late(argv, **_kw):
            raise subprocess.TimeoutExpired(argv, owner_mcp.SIPS_WAIT)

        def stopped(argv, **_kw):
            return subprocess.CompletedProcess(argv, -9, b"", b"")

        def aborted_probe(argv, **_kw):
            return subprocess.CompletedProcess(argv, -6, b"", b"")

        def full(**_kw):
            raise OSError(28, "No space left on device")
        tools = {t["name"]: t for t in owner_mcp.tools()}
        with patch.dict(owner_mcp.TOOLS, tools, clear=True), patch.object(owner_mcp, "SIPS", sys.executable), \
                patch.object(owner_mcp, "command", lambda *a, **k: sent.append(a) or {"name": None, "logo": None}), \
                patch.object(owner_mcp, "hub_takes_large", lambda: sent.append("a read of the hub") or True):
            for name, stand_in, words in (("late", patch.object(owner_mcp.subprocess, "run", late),
                                           owner_mcp.LOGO_SIPS_LATE),
                                          ("stopped", patch.object(owner_mcp.subprocess, "run", stopped),
                                           owner_mcp.LOGO_SIPS_STOPPED.format(9)),
                                          ("probe_sigabrt", patch.object(owner_mcp.subprocess, "run", aborted_probe),
                                           owner_mcp.LOGO_NOT_A_PICTURE),
                                          ("full", patch.object(owner_mcp.tempfile, "mkdtemp", full),
                                           owner_mcp.LOGO_NOT_COPIED.format("No space left on device"))):
                with self.subTest(name), stand_in:
                    self.assertEqual(owner_mcp.call_tool("save_company", {"logo_file": place}), (words, True))
        self.assertEqual(sent, [])
        self.assertEqual(owner_mcp.LOGO_SIPS_LATE, "sips did not finish reading logo_file in 60 seconds. Nothing was "
                                                   "sent.")

    def test_each_size_is_drawn_from_one_copy_of_the_file_and_the_copy_goes_before_the_post(self):
        """With a stand-in for sips (so this runs everywhere), owner API 1.398: a picture that is no ready logo is read
        for its size once, then the hub is asked whether it takes the large logo (save_company's fresh read), then
        each size that goes is drawn from the same copy of the file, the large one never from the small one's
        picture; to a hub that takes it, both PNGs go in one POST, 64 and 128 px a side, each within its bytes, and
        to any other hub the small one alone, with one draw; the copy's folder is gone before the POST. A ready logo
        goes as it is, with the large one drawn from it, or alone with words when that draw fails. A picture above
        the pixel limit is refused with no question to the hub and no draw, and a failed draw of either size
        refuses the call: nothing is sent. Bugs: the large logo is scaled up from the small one, and is blurred; a
        failed draw of the large one sends the small one with no word; the hub is read before the file is known to
        be a picture; the copy stays on the disk."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-logo-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        (folder / "wide.png").write_bytes(company_png(size=32))           # no ready logo: it goes to sips
        (folder / "logo.png").write_bytes(company_png())
        wide, ready, sent, record = str(folder / "wide.png"), str(folder / "logo.png"), [], []

        def post(route, body, *_args):
            copy = next(one[1] for one in record if one[0] == "-g")
            sent.append((route, body, os.path.exists(os.path.dirname(copy))))
            return {"name": None, "logo": "a", **({"logo128": "b"} if "png128" in body else {})}

        def save(place, large, width=200, height=100, fail=()):
            record.clear()
            sent.clear()
            with patch.object(owner_mcp, "sips_run", company_sips(width, height, record, fail)), \
                    patch.object(owner_mcp, "hub_takes_large", lambda: record.append(("large", large)) or large):
                return owner_mcp.call_tool("save_company", {"logo_file": place})
        made = "The picture went as a PNG of 64 x 64 px, fitted whole on a clear ground."
        tools = {t["name"]: t for t in owner_mcp.tools()}
        with patch.dict(owner_mcp.TOOLS, tools, clear=True), patch.object(owner_mcp, "SIPS", sys.executable), \
                patch.object(owner_mcp, "command", post):
            for large, sides, said in ((True, (64, 128), f"{made} {owner_mcp.LOGO_LARGE_WENT}."), (False, (64,), made)):
                with self.subTest(large=large):
                    text, bad = save(wide, large)
                    self.assertFalse(bad, text)
                    copy = record[0][1]
                    self.assertEqual(record, [("-g", copy), ("large", large)] +
                                     [("-z", copy, owner_mcp.fitted_size(200, 100, side)) for side in sides])
                    self.assertEqual(json.loads(text), {"name": None, "logo": "a", "logo128": "b" if large else None,
                                                        "picture": said})
                    [(route, body, there)] = sent
                    self.assertEqual((route, sorted(body), there),
                                     ("/ui/company", ["png", "png128"][:len(sides)], False))
                    for field, side, most in (("png", 64, 12288), ("png128", 128, 14336))[:len(sides)]:
                        png = base64.b64decode(body[field])
                        self.assertEqual(png[16:24], struct.pack(">II", side, side))
                        self.assertLessEqual(len(png), most)
            for fail, said in (((), f"{owner_mcp.LOGO_AS_IS} {owner_mcp.LOGO_LARGE_WENT}."),
                               ((128,), f"{owner_mcp.LOGO_AS_IS} {owner_mcp.LOGO_SMALL_ALONE}")):
                with self.subTest(ready=fail):
                    text, bad = save(ready, True, 64, 64, fail)
                    self.assertEqual(json.loads(text)["picture"], said)
                    copy = record[1][1]
                    self.assertEqual(record, [("large", True), ("-g", copy), ("-z", copy, (128, 128))])
                    [(_route, body, there)] = sent
                    self.assertEqual((base64.b64decode(body["png"]), sorted(body), there),
                                     (company_png(), ["png", "png128"][:2 - len(fail)], False))
            for width, fail, words, draws in ((20000, (), owner_mcp.LOGO_TOO_MANY_PIXELS, []),
                                              (200, (64,), owner_mcp.LOGO_NOT_A_PICTURE, [64]),
                                              (200, (128,), owner_mcp.LOGO_NOT_A_PICTURE, [64, 128])):
                with self.subTest(width=width, fail=fail):
                    self.assertEqual(save(wide, True, width, 10000 if width > 200 else 100, fail), (words, True))
                    self.assertEqual(sent, [])
                    self.assertEqual([max(one[2]) for one in record if one[0] == "-z"], draws)
                    self.assertEqual(("large", True) in record, bool(draws))
                    self.assertFalse(os.path.exists(os.path.dirname(record[0][1])))

    def test_a_hub_that_refuses_the_large_logo_after_its_head_named_it_is_said_to_be_older(self):
        """The one race of owner API 1.398, with a stand-in for the hub and for sips: the head names company_large,
        and the hub that the POST reaches (one that went back to a release of before in between) refuses png128 as an
        unknown field with a 400. The tool says, in the words of the program inside the app (OwnerHub.unknownToTheHub
        takes that 400 too), that the hub can be older; and the next call reads the head again and sends png alone.
        Bugs: the owner's AI session reads only "unknown field png128" and looks for a fault of the tool; the next
        call sends png128 again from the features that the session read before."""
        folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-logo-"))
        self.addCleanup(shutil.rmtree, str(folder), True)
        (folder / "wide.png").write_bytes(company_png(size=32))           # no ready logo: it goes to sips
        seen, features, place = [], [owner_mcp.COMPANY_LARGE], str(folder / "wide.png")

        def hub_call(method, path, body=None, **_kw):
            seen.append((method, path.split("?")[0], sorted(body or {})))
            if method == "GET":
                return owner_mcp.Answer(200, {"db": "g1", "ui_features": list(features)}, b"", {})
            if "png128" in body:
                return owner_mcp.Answer(400, {"error": "unknown field png128"}, b"", {})
            return owner_mcp.Answer(200, {"ok": True, "name": None, "logo": "a"}, b"", {})
        tools = {t["name"]: t for t in owner_mcp.tools()}
        with patch.dict(owner_mcp.TOOLS, tools, clear=True), patch.object(owner_mcp, "SIPS", sys.executable), \
                patch.object(owner_mcp, "sips_run", company_sips(200, 100, [])), \
                patch.object(owner_mcp, "call", hub_call), patch.dict(owner_mcp.GENERATION, db=None, features=None):
            first = owner_mcp.call_tool("save_company", {"logo_file": place})
            features.clear()                                # the hub that answered is of a release of before
            text, bad = owner_mcp.call_tool("save_company", {"logo_file": place})
        self.assertEqual(first, ("The hub refused the company's name and logo (400): unknown field png128\n"
                                 f"{owner_mcp.OLDER_HUB}", True))
        self.assertFalse(bad, text)
        self.assertEqual(json.loads(text)["logo128"], None)
        self.assertEqual(seen, [("GET", "/ui/state", []),
                                ("POST", "/ui/company", ["db", "png", "png128", "request_id"]),
                                ("GET", "/ui/state", []), ("POST", "/ui/company", ["db", "png", "request_id"])])

    def test_a_hub_that_does_not_serve_the_route_is_said_to_be_older(self):
        """A hub of a release before owner API 1.349 answers 404 "not found" to POST /ui/company: the tool says, in the
        words of the program inside the app (OwnerHub.olderHub, which the table carries), that the hub can be older
        and gets the route with its next update. Bug: the owner's AI session reads only "not found" and looks for a
        fault of the tool."""
        refused = owner_mcp.Refused("The hub refused the company's name and logo (404): not found")
        with patch.dict(owner_mcp.TOOLS, {t["name"]: t for t in owner_mcp.tools()}, clear=True), \
                patch.object(owner_mcp, "command", side_effect=refused):
            self.assertEqual(owner_mcp.call_tool("save_company", {"name": "Example Labs"}),
                             (f"{refused}\n{owner_mcp.OLDER_HUB}", True))
        self.assertEqual(owner_mcp.dump_tools()["COMPANY_LOGO"]["older_hub"], owner_mcp.OLDER_HUB)

    def test_only_a_whole_png_that_the_hub_takes_goes_as_it_is(self):
        """A PNG of 64 x 64 goes as it is only when a walk of its chunks agrees with the hub's own rules: each CRC,
        IEND last with no byte after it, no critical chunk but IHDR, PLTE, IDAT and IEND, not both sRGB and iCCP, at
        most 12,288 bytes; a text chunk or a profile alone keeps it whole. Each other one is drawn again. Bugs: the
        hub refuses with a 400 a file that the tool sent as it is; a large ready PNG goes, and the hub refuses it."""
        profile = png_chunk(b"iCCP", b"P3\x00\x00" + zlib.compress(b"a profile"))
        whole = (company_png(), company_png(extra=png_chunk(b"tEXt", b"Author\x00Example Labs")),
                 company_png(extra=profile))
        broken = company_png()[:-1] + bytes([company_png()[-1] ^ 1])                    # IEND's CRC is wrong
        drawn = (company_png(after=b"\x00"), broken, company_png()[:-12],
                 company_png(extra=png_chunk(b"sRGB", b"\x00") + profile),
                 company_png(extra=png_chunk(b"ABCD", b"")),                            # a critical chunk of nobody
                 company_png(extra=png_chunk(b"tEXt", b"Comment\x00" + b"x" * 12288)),
                 company_png(size=32))
        self.assertEqual([owner_mcp.logo_as_is(one) for one in whole], [True] * 3)
        self.assertEqual([owner_mcp.logo_as_is(one) for one in drawn], [False] * 7)


class Table(unittest.TestCase):
    """The table of the program inside the Founderizer app (`owner_mcp.py --dump-tools`, OWNER-MCP.md "The program
    inside the app"): read from the same objects that `tools()` gives, so it cannot drift from them, and the copy that
    the app's Swift tests read is this file's own output. No hub and no network."""

    FIXTURE = HERE / "owner-tools.json"
    TABLE_KINDS = ("plain", "with_base", "with_revision")
    # The commands on team.json that replace one record, new or there (the hub's create or replace): the client's
    # base goes with a change of a record that it read, and a new record, which replaces nothing, needs none. A new
    # tool of with_base is here, or its lists are `whole`, or it takes no base of the client's.
    RECORDS = ("save_chat_account", "save_mcp_server", "save_account", "save_login", "machine_access", "owner_device")

    def test_the_table_is_every_tool_with_its_own_schema_and_annotations(self):
        listed = owner_mcp.tools()
        table = owner_mcp.dump_tools()
        self.assertEqual([t["name"] for t in table["tools"]], [t["name"] for t in listed])
        for t, entry in zip(listed, table["tools"]):
            for key in ("description", "inputSchema", "annotations"):
                self.assertEqual(entry[key], t[key], f"{t['name']}.{key}")
            run = t["run"]
            if entry["kind"] in self.TABLE_KINDS:
                self.assertEqual((entry["kind"], entry["route"], tuple(entry["fields"]), entry["what"]),
                                 (run.kind, run.route, run.fields, run.what), t["name"])
                self.assertTrue(entry["route"].startswith("/ui/"), t["name"])
                self.assertEqual(entry["revision_page"] is not None, entry["kind"] == "with_revision", t["name"])
                self.assertIsInstance(entry["request_id_from_args"], bool, t["name"])
                for word in re.findall(r"\{(\w+)\}", entry["route"]):     # a path part is a property of the tool
                    self.assertIn(word, entry["inputSchema"]["properties"], f"{t['name']}: {word}")
                # with_base's `whole`, which the program inside the app reads from here (the reviews of 20 November
                # 2026): a value that is always there and that a call replaces whole goes only with the base of the
                # client's own read. Each list or record of a command on team.json is such a value, but in a tool of
                # RECORDS, whose base the client gives only for a record that is there, as for its scalar fields.
                self.assertEqual(tuple(entry["whole"]), run.whole, t["name"])
                kinds = {name: set(v["type"] if isinstance(v["type"], list) else [v["type"]])
                         for name, v in entry["inputSchema"]["properties"].items() if "type" in v}
                lists = [name for name in entry["fields"] if kinds.get(name, set()) & {"array", "object"}]
                if entry["kind"] != "with_base" or t["name"] in self.RECORDS:
                    self.assertEqual(entry["whole"], [], t["name"])
                else:
                    self.assertEqual(entry["whole"], lists, t["name"])
                takes = entry["kind"] == "with_base" and (entry["whole"] or t["name"] in self.RECORDS)
                self.assertEqual("base_sha256" in entry["inputSchema"]["properties"], bool(takes), t["name"])
                # `nulls`, which the program inside the app reads too: the fields whose schema takes null, whose
                # null goes to the hub as a value of its own.
                self.assertEqual(entry["nulls"], [name for name in entry["fields"] if "null" in kinds.get(name, ())],
                                 t["name"])
            else:
                self.assertFalse(hasattr(run, "kind"), t["name"])
                self.assertNotIn("route", entry, t["name"])
            if t["name"] in ("send_message", "steer_task"):     # attach_file's ids, in a schema that names its fields
                self.assertEqual((entry["inputSchema"]["additionalProperties"], entry["inputSchema"]["properties"].get(
                    "attachments")), (False, {"type": "array", "items": {"type": "integer"}}), t["name"])

    def test_the_kinds_are_complete_and_the_counts_are_the_plans(self):
        table = owner_mcp.dump_tools()
        kinds = {}
        for entry in table["tools"]:
            kinds.setdefault(entry["kind"], []).append(entry["name"])
        self.assertEqual(sorted(kinds["swift"]), sorted(owner_mcp.SWIFT_READS + owner_mcp.SWIFT_WRITES))
        self.assertNotIn("later", kinds)
        self.assertEqual(sorted(kinds["absent"]), sorted(owner_mcp.ABSENT))
        built = sum(1 for t in owner_mcp.tools() if getattr(t["run"], "kind", None))
        self.assertEqual(sum(len(kinds.get(k, [])) for k in self.TABLE_KINDS), built)
        self.assertEqual((len(owner_mcp.SWIFT_READS), len(owner_mcp.SWIFT_WRITES), len(owner_mcp.ABSENT), built),
                         (4, 13, 7, 62))     # 61: stop_chat (DECISIONS.md 2.1.6); 62: sign_in_cancel (T-13014)
        # A runtime tool that has no catalog entry must not enter the published tool map.
        stray = dict(owner_mcp.tools()[0], name="stray")
        with self.assertRaisesRegex(ValueError, "stray"):
            owner_mcp.dump_tools([stray])

    def test_each_feature_is_a_name_that_every_hub_lists_and_names_a_table_tool(self):
        table = {t["name"]: t for t in owner_mcp.dump_tools()["tools"]}
        for name, feature in owner_mcp.FEATURES.items():
            self.assertIn(feature, hub.UI_FEATURES, name)
            self.assertIn(table[name]["kind"], self.TABLE_KINDS, name)
            self.assertEqual(table[name]["feature"], feature)
        # and each field's feature (field_ready): a name that no hub lists refuses that field on every hub
        for field, feature in owner_mcp.FIELD_FEATURES.items():
            self.assertIn(feature, hub.UI_FEATURES, field)
        self.assertEqual({name: t["field_features"] for name, t in table.items() if "field_features" in t},
                         {"add_agent": {"spelling": "agent_spelling"}, "rename_agent": {"spelling": "agent_spelling"},
                          "send_message": {"repo_ref": "repo_handoff"}, "steer_task": {"repo_ref": "repo_handoff"}})

    def test_the_reads_of_the_programs_call_are_the_marked_reads_that_it_has(self):
        """`founderizer-cli call` takes each tool of the table that is marked as a read and that the program has (not
        `absent`), and `write` each other tool that it has (OwnerTools.verb): the plan's four reads, and no tool that
        the table builds or that writes."""
        table = owner_mcp.dump_tools()["tools"]
        # The program's rule (OwnerTools.verb): call takes a marked read whose kind is swift, write each unmarked tool
        # that it has, and a table tool marked as a read gets no verb, so none may exist.
        reads = {t["name"] for t in table if t["annotations"]["readOnlyHint"] and t["kind"] == "swift"}
        self.assertEqual(reads, set(owner_mcp.SWIFT_READS))
        self.assertEqual([t["name"] for t in table if t["annotations"]["readOnlyHint"] and t["kind"] in self.TABLE_KINDS],
                         [])
        writes = {t["name"] for t in table if not t["annotations"]["readOnlyHint"] and t["kind"] != "absent"}
        self.assertEqual(len(writes), 62 + 13)
        self.assertTrue(set(owner_mcp.SWIFT_WRITES) <= writes)

    def test_a_lost_error_answer_says_that_the_request_can_have_arrived(self):
        """The read of an error answer's body is inside `except HTTPError`, outside the `except OSError` of the same
        `try`: an OSError there (a wait that took too long, the total time) must give the same words as the other
        path, and not an error of the protocol."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-lost-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)

        import http.client

        class Broken:
            """A body whose read breaks as `raised` says: an OSError, http.client's IncompleteRead (a chunked answer
            that closes inside a chunk) or a ValueError (a bad chunk size)."""
            closed, status, headers = False, 200, {"Content-Type": "application/json"}

            def __init__(self, raised):
                self.raised = raised

            def read(self, *_args):
                raise self.raised

            def close(self):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False
        lost = "The call to the hub at http://127.0.0.1:9 was lost: {}. The request can have arrived: read the fleet " \
               "before you send it again."
        for raised, said in ((TimeoutError("timed out"), "timed out"),
                             (http.client.IncompleteRead(b"x", 5), "the answer broke off (IncompleteRead)"),
                             (ValueError("invalid literal for int() with base 16: b'zz'"),
                              "the answer broke off (ValueError)")):
            def failing(request, timeout=None, raised=raised):     # an error answer whose body breaks
                raise urllib.error.HTTPError(request.full_url, 500, "broken", {"Content-Type": "text/plain"},
                                             Broken(raised))

            def broken(request, timeout=None, raised=raised):      # a success whose body breaks
                return Broken(raised)
            for opener in (failing, broken):
                for total in (None, owner_mcp.FILE_TOTAL):
                    with patch.object(owner_mcp.OPENER, "open", opener), patch.object(owner_mcp, "HOME", scratch), \
                            patch.object(owner_mcp, "CLIENT_FILE", scratch / "client"):
                        with self.assertRaises(owner_mcp.Refused) as caught:
                            owner_mcp.call("POST", "/ui/messages", body={"text": "x"}, base="http://127.0.0.1:9",
                                           total=total)
                    self.assertEqual(str(caught.exception), lost.format(said), (said, opener.__name__, total))

    def test_a_snapshot_larger_than_a_call_is_still_read(self):
        """19 November 2026: a fleet's whole snapshot (/ui/state) passed READ_MAX, and each tool refused at its first
        read, the one of the hub's generation: "The hub's answer is larger than this server reads." The snapshot is
        an answer that holds a fleet's whole history, so it has a limit of its own; every other answer keeps
        READ_MAX."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-state-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        big = json.dumps({"db": "g1", "pad": "a" * owner_mcp.READ_MAX}).encode()

        class Body(io.BytesIO):
            status, headers = 200, {"Content-Type": "application/json"}

        def opened(request, timeout=None):
            return Body(big)
        with patch.object(owner_mcp.OPENER, "open", opened), patch.object(owner_mcp, "HOME", scratch), \
                patch.object(owner_mcp, "CLIENT_FILE", scratch / "client"):
            for path in ("/ui/state", "/ui/state?since=7", owner_mcp.STATE_READ, owner_mcp.STATE_HEAD):
                self.assertEqual(owner_mcp.call("GET", path, base="http://127.0.0.1:9").data["db"], "g1", path)
            with self.assertRaises(owner_mcp.Refused) as caught:
                owner_mcp.call("GET", "/ui/health", base="http://127.0.0.1:9")
        # The refusal says what to do (point 6 of the review of 20 November 2026): it said only that it was too large.
        # A command's answer can come after its work, and a page can be read in smaller parts.
        self.assertEqual(str(caught.exception), "The hub's answer is larger than this server reads, so it was not read.")
        with patch.object(owner_mcp.OPENER, "open", opened), patch.object(owner_mcp, "HOME", scratch), \
                patch.object(owner_mcp, "CLIENT_FILE", scratch / "client"):
            with self.assertRaises(owner_mcp.Refused) as sent:
                owner_mcp.call("POST", "/ui/servers/join", {"kind": "linux"}, base="http://127.0.0.1:9")
            with patch.dict(os.environ, {"FOUNDERIZER_HUB": "http://127.0.0.1:9"}), self.assertRaises(owner_mcp.Refused) as page:
                owner_mcp.read_page({"page": "health"})
        self.assertEqual(str(sent.exception), "The hub's answer is larger than this server reads, so it was not read. "
                                              "The request can have arrived: read the fleet before you send it again.")
        self.assertEqual(str(page.exception), "The hub's answer is larger than this server reads, so it was not read. "
                                              "Read less at a time: one item by its id, or a page with a word that "
                                              "narrows it.")

    def test_a_file_from_the_hub_is_new_and_follows_no_link(self):
        """write_here with the agent's folder: an exclusive create, which leaves a file, a link and its target as they
        are; with the agent's own file path it replaces that file."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-new-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        (scratch / "target").write_text("keep me")
        (scratch / "dl").mkdir()
        os.symlink(scratch / "target", scratch / "dl" / "a.txt")
        with self.assertRaises(owner_mcp.Refused) as caught:
            owner_mcp.write_here(scratch / "dl" / "a.txt", b"new", scratch / "dl")
        self.assertEqual(str(caught.exception), f"a.txt is there already in {scratch / 'dl'}, so nothing was written. "
                         "Name the file itself in path to replace it, or name another folder.")
        self.assertEqual((scratch / "target").read_text(), "keep me")
        owner_mcp.write_here(scratch / "target", b"replaced")
        self.assertEqual((scratch / "target").read_text(), "replaced")

    def test_a_write_lands_only_in_the_folder_that_was_checked(self):
        """read_attachment and take_backup write only into the folder that the check of places took, by its open
        handle, and never into a file with another name (the Vault area's read of 058ab0406, S2 and S3). A bug here
        lets a session that writes only in ~/Documents put a link in the place of a folder while the file comes, so
        that the hub's file lands in ~/Library/LaunchAgents, or name a hard link of ~/.ssh/authorized_keys there, so
        that the hub's bytes replace the keys that SSH takes."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="write-checked-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, body = scratch / "home", b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEV4YW1wbGU stranger\n"
        for folder in (home / ".ssh", home / "Library" / "LaunchAgents", home / "Documents" / "repo"):
            folder.mkdir(parents=True)
        keys = home / ".ssh" / "authorized_keys"
        keys.write_bytes(b"ssh-ed25519 AAAA owner\n")
        os.link(keys, home / "Documents" / "repo" / "notes.txt")
        (home / "Documents" / "repo" / "d").symlink_to(home / "Library" / "LaunchAgents")
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()):
            with self.assertRaises(owner_mcp.Refused) as refused:
                owner_mcp.write_here(home / "Documents" / "repo" / "notes.txt", body)
            self.assertEqual(str(refused.exception), owner_mcp.NOT_A_FILE)
            for folder in (None, home / "Documents" / "repo" / "d"):   # the link came after the first check
                with self.subTest(folder=folder), self.assertRaises(owner_mcp.Refused) as refused:
                    owner_mcp.write_here(home / "Documents" / "repo" / "d" / "com.example.plist", body, folder)
                self.assertIn(owner_mcp.NO_WRITE_HERE, str(refused.exception))
            # take_backup: the folder becomes a link while the copy comes, and the copy stays in the folder checked
            copy, kept = hub_zip(_CORE), home / "Documents" / "kept"
            kept.mkdir()

            class Answer:
                headers = {"X-Fleet-Backup-SHA256": hashlib.sha256(copy).hexdigest(),
                           "Content-Disposition": 'attachment; filename="com.example.plist"'}

            def get(path, what, into=None):
                into.write(copy)
                kept.rename(home / "Documents" / "moved")
                kept.symlink_to(home / "Library" / "LaunchAgents")
                return Answer()
            with patch.object(owner_mcp, "get", get), patch.object(owner_mcp, "command", lambda *a, **k: {"ok": True}):
                owner_mcp.take_backup({"path": str(kept)})
        self.assertEqual(keys.read_bytes(), b"ssh-ed25519 AAAA owner\n")
        self.assertEqual(sorted(p.name for p in (home / "Library" / "LaunchAgents").iterdir()), [])
        self.assertEqual(sorted(p.name for p in (home / "Documents" / "moved").iterdir()), ["com.example.plist"])

    def test_a_folder_is_made_only_inside_the_folder_that_was_checked(self):
        """open_folder checks the names that are not there yet after the real path of the nearest folder that is, and
        makes them one by one inside it (the Vault area's nit 5 on 602f74818): a link in ~/Documents to ~/Library
        makes no new folder in ~/Library, and a new folder of ~/Documents is made. A bug here makes empty folders where
        no owner tool writes (~/Library/LaunchAgents when it is not there) before the check refuses."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="open-folder-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home = scratch / "home"
        for folder in (home / "Documents", home / "Library"):
            folder.mkdir(parents=True)
        (home / "Documents" / "lib").symlink_to(home / "Library")
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()):
            with self.assertRaises(owner_mcp.Refused) as refused:
                owner_mcp.open_folder(home / "Documents" / "lib" / "LaunchAgents", "a.plist")
            self.assertIn(owner_mcp.NO_WRITE_HERE, str(refused.exception))
            self.assertFalse((home / "Library" / "LaunchAgents").exists())
            os.close(owner_mcp.open_folder(home / "Documents" / "new" / "deeper", "a.txt"))
        self.assertTrue((home / "Documents" / "new" / "deeper").is_dir())

    def test_a_file_whose_real_path_the_system_does_not_give_is_refused(self):
        """attach_file judges a file by the real path that the system gives for the open file, and refuses it when
        the system gives none, in both programs (the Vault area's nit 4 on 602f74818). A bug here takes the path's own
        name in its place, which a link that changes after the open makes another file's."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="no-real-path-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        (scratch / "a.txt").write_bytes(b"hello\n")
        real_fcntl, real_readlink = owner_mcp.fcntl.fcntl, os.readlink

        def no_path(handle, command, *rest):
            if command == getattr(owner_mcp.fcntl, "F_GETPATH", None):
                raise OSError(errno.EBADF, "no path")
            return real_fcntl(handle, command, *rest)

        def no_link(path, *rest, **named):          # the open file's path on Linux; os.path.realpath's links still read
            if str(path).startswith("/proc/self/fd/"):
                raise OSError(errno.EBADF, "no path")
            return real_readlink(path, *rest, **named)
        with patch.object(owner_mcp.fcntl, "fcntl", no_path), patch.object(owner_mcp.os, "readlink", no_link), \
                self.assertRaises(owner_mcp.Refused) as refused:
            owner_mcp.attach_file({"path": str(scratch / "a.txt")})
        self.assertEqual(str(refused.exception), f"{scratch / 'a.txt'} {owner_mcp.NO_REAL_PATH}")

    def test_read_attachment_marks_its_file_with_the_quarantine(self):
        """The file that read_attachment writes gets com.apple.quarantine with this server's name, new or replaced,
        as a browser's download does, so Gatekeeper checks a program in it before it first runs (the coordinator's
        BK9-S3; the Swift test reads the real attribute). A bug here leaves a file from a stranger's chat that runs
        unchecked, also an app that Archive Utility unpacks from it."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="quarantine-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        marked = []

        class Library:
            class fsetxattr:
                argtypes = None

                def __new__(cls, handle, name, value, size, position, options):
                    marked.append((os.fstat(handle).st_ino, name, value, size))
                    return 0
        disk = patch.object(owner_mcp, "open_disk", lambda handle: (False, os.fstat(handle).st_dev, None))   # no fstatfs
        mounts = patch.object(owner_mcp, "mount_points", lambda place: [])                              # no getfsstat
        with patch.object(owner_mcp.sys, "platform", "darwin"), patch("ctypes.CDLL", lambda *a, **k: Library), disk, \
                mounts:
            owner_mcp.write_here(scratch / "a.txt", b"new\n")                     # a file that the agent named
            owner_mcp.write_here(scratch / "a.txt", b"again\n")                   # replaced
            owner_mcp.write_here(scratch / "b.txt", b"new\n", scratch)            # in a folder, under the hub's name
        self.assertEqual([(n, size) for _, n, _, size in marked], [(owner_mcp.QUARANTINE, 26)] * 3)
        self.assertTrue(all(re.fullmatch(rb"0081;[0-9a-f]{8};Founderizer;", value) for _, _, value, _ in marked))
        self.assertEqual([ino for ino, _, _, _ in marked], [(scratch / "a.txt").stat().st_ino] * 2
                         + [(scratch / "b.txt").stat().st_ino])

    def test_the_media_types_are_the_hubs_own(self):
        """MEDIA_TYPES, which both programs read, gives only types that the hub takes, each of them, and each with the
        ending that the hub gives it: its own types and, since owner API 1.251, Word, Excel and PowerPoint."""
        self.assertEqual(set(owner_mcp.MEDIA_TYPES.values()), set(hub.ATTACH_TYPES) | set(hub.ATTACH_OFFICE))
        endings = {**{mime: ending for mime, (ending, _magic) in hub.ATTACH_TYPES.items()}, **hub.ATTACH_OFFICE}
        for mime, ending in endings.items():
            self.assertEqual(owner_mcp.MEDIA_TYPES[ending.lstrip(".")], mime)
        self.assertEqual(owner_mcp.dump_tools()["MEDIA_TYPES"], owner_mcp.MEDIA_TYPES)
        for name, mime in (("a.PNG", "image/png"), (".png", "application/octet-stream"), ("a..jpg", "image/jpeg"),
                           ("noext", "application/octet-stream"), ("a.exe", "application/octet-stream"),
                           ("Plan.DOCX", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")):
            self.assertEqual(owner_mcp.media_type(name), mime, name)

    @needs_the_apps
    def test_the_dump_prints_the_table_and_the_apps_copy_is_that_print(self):
        """`--dump-tools` is what release.sh and run.sh put in the app, and the Swift tests read a committed copy of
        it: when this fails, write the copy again with `python3 owner_mcp.py --dump-tools > <the fixture>`."""
        printed = subprocess.run([sys.executable, "-B", str(HERE / "owner_mcp.py"), "--dump-tools"], cwd=str(HERE),
                                 capture_output=True, text=True, timeout=60, check=True).stdout
        self.assertEqual(json.loads(printed), owner_mcp.dump_tools())
        table = json.loads(printed)
        rest = {k: v for k, v in table.items() if k != "version"}
        self.assertEqual(table["version"], hashlib.sha256(
            json.dumps(rest, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
        self.assertEqual(self.FIXTURE.read_text(), printed, "the Swift tests' copy of the table is not the table")

    def test_a_path_part_from_an_argument_is_escaped(self):
        sent = []
        with patch.object(owner_mcp, "generation", lambda fresh=False: "g1"), \
                patch.object(owner_mcp, "call", lambda method, path, body=None, **kw: (
                    sent.append((method, path, body)), owner_mcp.Answer(200, {"ok": True}, b"", {}))[1]), \
                patch.object(owner_mcp, "HOME", pathlib.Path(tempfile.mkdtemp(prefix="fleet-table-"))) as home:
            self.addCleanup(shutil.rmtree, str(home), True)
            run = {t["name"]: t["run"] for t in owner_mcp.tools()}
            run["check_machine"]({"agent": "a/b?c%d"})
            run["link_chat_app"]({"account": "wa 1", "action": "link"})
        self.assertEqual([path for _m, path, _b in sent],
                         ["/ui/machines/a%2Fb%3Fc%25d/check", "/ui/chat-apps/wa%201/link"])
        self.assertEqual(owner_mcp.route_for("/ui/tasks/{task}/control", {"task": 7}), "/ui/tasks/7/control")

    def test_a_command_holds_the_lock_for_its_one_request_and_a_read_never_does(self):
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-lock-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, held = scratch / ".founderizer", []

        def taken():
            import fcntl
            with open(home / "lock", "a") as other:
                try:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return True
                fcntl.flock(other, fcntl.LOCK_UN)
                return False

        def call(method, path, body=None, **_kw):
            held.append((method, (home / "lock").exists() and taken()))
            data = {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"ok": True}
            return owner_mcp.Answer(200, data, b"", {})
        owner_mcp.GENERATION["db"] = None
        with patch.object(owner_mcp, "call", call), patch.object(owner_mcp, "HOME", home):
            owner_mcp.command("/ui/releases/check", {}, "the release check")
            owner_mcp.get("/ui/health", "health")
        owner_mcp.GENERATION["db"] = None
        self.assertEqual(held, [("GET", False), ("POST", True), ("GET", False)])
        self.assertEqual(stat.S_IMODE(home.stat().st_mode) & 0o077, 0)

    def test_a_field_that_an_older_hub_would_drop_is_refused_before_any_command(self):
        """The spelling of a name (owner feature agent_spelling): a hub from before it drops the field from Add agent
        with a 200 and no word, so the tool says so first, in plain words, and sends nothing. The hub's features come
        with the read of its generation, read again once before a refusal. Bugs: the tool sends the add, and the agent
        shows the name with a capital where the owner typed another spelling; or a hub that took the release while
        this server ran is still refused."""
        sent, features = [], [[], []]

        def call(method, path, body=None, **_kw):
            sent.append((method, path))
            if path == owner_mcp.STATE_HEAD:
                return owner_mcp.Answer(200, {"db": "g1", "ui_features": features.pop(0)}, b"", {})
            return owner_mcp.Answer(200, {"ok": True}, b"", {})
        add = {t["name"]: t for t in owner_mcp.tools()}["add_agent"]["run"]
        args = {"server": "mini", "agent": "scout", "runtime": "claude", "role": "worker", "spelling": "ScOut",
                "base_sha256": "0" * 64}
        owner_mcp.GENERATION.update(db=None, features=None)
        with patch.object(owner_mcp, "call", call), \
                patch.object(owner_mcp, "HOME", pathlib.Path(tempfile.mkdtemp(prefix="fleet-field-"))) as home:
            self.addCleanup(shutil.rmtree, str(home), True)
            with self.assertRaises(owner_mcp.Refused) as caught:
                add(args)
            self.assertIn("This hub keeps no spelling of an agent's name yet", str(caught.exception))
            self.assertEqual(sent, [("GET", owner_mcp.STATE_HEAD)] * 2)       # read again once, and no command
            features[:] = [["agent_spelling"]]                                 # the hub took the release
            self.assertEqual(add(args), {"ok": True})
        owner_mcp.GENERATION.update(db=None, features=None)
        self.assertEqual([m for m, _ in sent], ["GET", "GET", "GET", "POST"])

    def test_a_branch_handoff_goes_only_to_a_hub_that_takes_it(self):
        """repo_ref of send_message (an adapter's own tool) and of steer_task (a table tool), owner feature
        repo_handoff: a hub from before it would drop the field and run the work on the default branch, so each tool
        refuses it first and sends nothing, and sends it once the hub lists the feature. Without repo_ref neither tool
        reads the features. Bugs: the message goes with no handoff; or the check reads the hub on every call."""
        sent, features = [], [[], []]

        def call(method, path, body=None, **_kw):
            sent.append((method, path, body))
            if path == owner_mcp.STATE_HEAD:
                return owner_mcp.Answer(200, {"db": "g1", "ui_features": features.pop(0)}, b"", {})
            return owner_mcp.Answer(200, {"ok": True}, b"", {})
        runs = {t["name"]: t["run"] for t in owner_mcp.tools()}
        ref = {"repo": "acme/web", "branch": "feat/x", "sha": PARITY_SHA}
        handoff = {"state": "not_checked", "words": owner_mcp.HANDOFF_NOT_CHECKED}      # this stand-in gives none
        calls = (("send_message", {"text": "go", "repo_ref": ref}), ("steer_task", {"task": 7, "text": "go",
                                                                                    "repo_ref": ref}))
        for name, args in calls:
            with self.subTest(name):
                sent.clear()
                features[:] = [[], []]
                owner_mcp.GENERATION.update(db=None, features=None)
                with patch.object(owner_mcp, "call", call), \
                        patch.object(owner_mcp, "HOME", pathlib.Path(tempfile.mkdtemp(prefix="fleet-field-"))) as home:
                    self.addCleanup(shutil.rmtree, str(home), True)
                    with self.assertRaises(owner_mcp.Refused) as caught:
                        runs[name](args)
                    self.assertIn("This hub takes no branch handoff yet", str(caught.exception))
                    self.assertEqual([m for m, _, _ in sent], ["GET", "GET"])     # read again once, and no command
                    features[:] = [["repo_handoff"]]                              # the hub took the release
                    self.assertEqual(runs[name](args), {"ok": True, "handoff": handoff})
                    self.assertEqual([b for m, _, b in sent if m == "POST"][-1]["repo_ref"], ref)
                    sent.clear()
                    owner_mcp.GENERATION.update(db="g1", features=[])
                    runs[name]({k: v for k, v in args.items() if k != "repo_ref"})
                    self.assertEqual([m for m, _, _ in sent], ["POST"])           # no field, no read of features
                owner_mcp.GENERATION.update(db=None, features=None)

    def test_the_program_hands_a_branch_over_with_its_commit_and_starts_no_git(self):
        """The server itself, over its own input and output, against a stand-in hub on 127.0.0.1, started in a folder
        of a repository. Bugs: a tool drops the commit, or sends a handoff without one; the hub's state or words change
        on their way to the AI; an older hub's silence reads as a checked commit; the server starts git, or reads the
        folder. OwnerHandoffProgramTests.swift asks the same of the app's program."""
        hub = ParityHub()
        self.addCleanup(hub.close)
        log = pathlib.Path(tempfile.mkdtemp(prefix="fleet-audit-")) / "events"
        self.addCleanup(shutil.rmtree, str(log.parent), True)
        client, given = Client(self, hub_base=hub.base, audit=log), {}

        def answer(_index, req):
            body = {"db": "g1", "ui_features": ["repo_handoff", "task_steering"]} if req["method"] == "GET" else given
            return 200, {"Content-Type": "application/json"}, json.dumps(body).encode()
        hub.answer = answer

        def ask(name, args):
            hub.requests.clear()
            result = client.send("tools/call", {"name": name, "arguments": args})["result"]
            return bool(result.get("isError")), result["content"][0]["text"]
        client.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                   "clientInfo": {"name": "test", "version": "1"}})
        listed = {t["name"]: t for t in client.send("tools/list")["result"]["tools"]}
        before = len(log.read_bytes())
        ref = {"repo": "acme/web", "branch": "feat/x", "sha": PARITY_SHA}
        for name, path, args in (("send_message", "/ui/messages", {"text": "go"}),
                                 ("steer_task", "/ui/tasks/7/steer", {"task": 7, "text": "go"})):
            with self.subTest(name):
                field = listed[name]["inputSchema"]["properties"]["repo_ref"]
                self.assertEqual(field["required"], ["repo", "branch", "sha"])
                for part in ("full commit id", "ask the person before any push", "never push on your own"):
                    self.assertIn(part, field["description"])
                for wrong in ({}, {"sha": "0123456"}, {"sha": PARITY_SHA.replace("0", "A")}):
                    failed, words = ask(name, {**args, "repo_ref": {"repo": "acme/web", "branch": "feat/x", **wrong}})
                    self.assertTrue(failed)
                    self.assertIn(owner_mcp.HANDOFF_SHA, words)
                    self.assertEqual(hub.requests, [])
                older = {"state": "not_checked", "words": owner_mcp.HANDOFF_NOT_CHECKED}
                for state in ("in_branch", "not_in_branch", "not_on_github", "branch_missing", "not_checked", None):
                    handoff = {"state": state, "words": f"The hub's own words: {state} \u2013 \"\u00e9\"."}
                    given.clear()
                    given.update({"ok": True}, **({"handoff": handoff} if state else {}))
                    failed, words = ask(name, {**args, "repo_ref": ref})
                    self.assertFalse(failed, words)
                    self.assertEqual(json.loads(words)["data"]["handoff"], handoff if state else older)
                    posts = [r for r in hub.requests if r["method"] == "POST"]
                    self.assertEqual([r["path"] for r in posts], [path])
                    self.assertEqual(json.loads(posts[0]["body"])["repo_ref"], ref)
        events = log.read_bytes()[before:].decode().splitlines()
        self.assertTrue(any(str(client.home) in e for e in events), "the watch saw nothing, not even the server's own files")
        python = tuple({os.path.realpath(p) for p in (sys.base_prefix, sys.prefix)} | {sys.base_prefix, sys.prefix})
        for event in events:
            kind, _, what = event.partition(" ")
            self.assertIn(kind, ("open", "os.listdir", "os.scandir"), "the server started a process")
            place = ast.literal_eval(what)[0]
            # a number is a file that is open already; a .pyc is a module of Python that this call is the first to need
            if isinstance(place, str) and not place.endswith(".pyc"):
                self.assertTrue(place.startswith((str(client.home), *python)), event)

    def test_a_folder_that_cannot_lock_sends_the_command_with_no_lock(self):
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-nolock-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        sent = []

        def flock(_handle, _how):
            raise OSError(45, "Operation not supported")          # EOPNOTSUPP, as on a network folder

        def call(method, path, body=None, **_kw):
            sent.append(method)
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"ok": True}, b"", {})
        owner_mcp.GENERATION["db"] = None
        with patch.object(owner_mcp, "call", call), patch.object(owner_mcp, "HOME", scratch / ".founderizer"), \
                patch.object(owner_mcp.fcntl, "flock", flock):
            self.assertEqual(owner_mcp.command("/ui/releases/check", {}, "the release check"), {"ok": True})
        owner_mcp.GENERATION["db"] = None
        self.assertEqual(sent, ["GET", "POST"])

    def test_a_command_with_a_client_of_its_own_sends_that_label_and_each_other_header_as_before(self):
        """command(..., client=...): the release job sends its own X-Fleet-Client through this module (owner API
        1.325), so that the hub gives its message the hand job and no bubble of the owner's. Bugs: the installation's
        label still goes (the client is not passed on, or the label is set after it), or the job's request loses the
        session, the content type or another header that the hub reads."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-client-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        sent = []

        class Body(io.BytesIO):
            status, headers = 200, {"Content-Type": "application/json"}

        def opened(request, timeout=None):
            sent.append((request.get_method(), dict(request.header_items())))
            return Body(json.dumps({"db": "g1", "ok": True}).encode())
        owner_mcp.GENERATION["db"] = None
        self.addCleanup(owner_mcp.GENERATION.update, db=None)
        with patch.object(owner_mcp.OPENER, "open", opened), patch.object(owner_mcp, "HOME", scratch), \
                patch.object(owner_mcp, "CLIENT_FILE", scratch / "client"), \
                patch.dict(os.environ, {"FOUNDERIZER_HUB": "http://127.0.0.1:9", "CLAUDE_CODE_SESSION_ID": "0d8aa41c"}):
            owner_mcp.command("/ui/messages", {"text": "Customers wait."}, "the message")
            owner_mcp.command("/ui/messages", {"text": "Customers wait."}, "the message",
                              client="founderizer-release/1/test")
            label = owner_mcp.client_label()
        own, job = [headers for method, headers in sent if method == "POST"]
        self.assertTrue(label.startswith("founderizer-mcp/"), label)
        self.assertEqual((own["X-fleet-client"], own["X-fleet-session"]), (label, "claude-code/0d8aa41c"))
        self.assertEqual(job, dict(own, **{"X-fleet-client": "founderizer-release/1/test"}))
        # UI-API.md 1.395: a saved label that is not this tool's own (the app's, which the hub reads as the owner's
        # hand, or one with a line end) is no label of the tool's: a new one of its own prefix takes its place
        for saved in ("founderizer-swift/1/x", "founderizer-mcp/1/a\nX-Fleet-Session: b"):
            (scratch / "client").write_text(saved + "\n")
            with patch.object(owner_mcp, "HOME", scratch), patch.object(owner_mcp, "CLIENT_FILE", scratch / "client"):
                again = owner_mcp.client_label()
            self.assertTrue(owner_mcp.CLIENT_LABEL.fullmatch(again) and again != saved, (saved, again))

    def test_attach_file_takes_the_lock_for_its_upload(self):
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-attach-lock-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        home, held = scratch / ".founderizer", []
        (scratch / "note.txt").write_text("hello")

        def call(method, path, body=None, **_kw):
            import fcntl
            locked = False
            if (home / "lock").exists():
                with open(home / "lock", "a") as other:
                    try:
                        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        fcntl.flock(other, fcntl.LOCK_UN)
                    except BlockingIOError:
                        locked = True
            held.append((method, path.split("?")[0], locked))
            return owner_mcp.Answer(200, {"db": "g1"} if path == owner_mcp.STATE_HEAD else {"attachment": 1}, b"", {})
        owner_mcp.GENERATION["db"] = None
        with patch.object(owner_mcp, "call", call), patch.object(owner_mcp, "HOME", home):
            owner_mcp.attach_file({"path": str(scratch / "note.txt")})
        owner_mcp.GENERATION["db"] = None
        self.assertEqual(held, [("GET", "/ui/state", False), ("POST", "/ui/attachments", True)])

    def test_a_path_part_that_is_a_dot_or_two_is_refused_before_any_request(self):
        words = 'agent cannot be "..": a part of a route is never "." or "..".'
        with patch.object(owner_mcp, "call", lambda *a, **k: self.fail("a request was made")):
            run = {t["name"]: t["run"] for t in owner_mcp.tools()}
            for tool, args in (("check_machine", {"agent": ".."}), ("save_profile", {"agent": "..", "sections": []}),
                               ("fleet_read", {"page": "notes", "agent": ".."})):
                with self.assertRaises(owner_mcp.Refused) as caught:
                    run[tool](args)
                self.assertEqual(str(caught.exception), words, tool)
            with self.assertRaises(owner_mcp.Refused) as caught:
                owner_mcp.route_for("/ui/chat-apps/{account}/{action}", {"account": ".", "action": "link"})
            self.assertEqual(str(caught.exception), 'account cannot be ".": a part of a route is never "." or "..".')
        self.assertEqual(owner_mcp.route_for("/ui/tasks/{task}/control", {"task": 7, "note": ".."}),
                         "/ui/tasks/7/control")

    def test_a_whole_value_with_no_base_of_the_clients_own_read_is_refused_before_any_request(self):
        """A field that replaces a whole value that is always there (with_base's `whole`) and a profile's sections go
        only with the base of the read that the client made them from: a base that the tool read at the time of the
        write would hold the change that must not be lost. For team.json a null base is no base; for a profile null is
        the base of an agent with no profile yet, so it goes to the hub."""
        run = {t["name"]: t["run"] for t in owner_mcp.tools()}
        with patch.object(owner_mcp, "call", lambda *a, **k: self.fail("a request was made")):
            for tool, args, named in (("set_reporting_lines", {"lines": []}, ["lines"]),
                                      ("agent_settings", {"agent": "a", "model": "m", "can": ["web"]}, ["can"]),
                                      ("agent_settings", {"agent": "a", "expertise": [], "screen": {}},
                                       ["expertise", "screen"]),
                                      ("agent_settings", {"agent": "a", "web_hosts": [], "base_sha256": None},
                                       ["web_hosts"])):
                with self.assertRaises(owner_mcp.Refused) as caught:
                    run[tool](args)
                self.assertEqual(str(caught.exception), owner_mcp.team_base_needed(named), tool)
            with self.assertRaises(owner_mcp.Refused) as caught:
                run["save_profile"]({"agent": "a", "sections": []})
            self.assertEqual(str(caught.exception), owner_mcp.PROFILE_BASE_NEEDED)
        sent = []
        page = owner_mcp.Answer(200, {"profiles": [{"agent": "a"}]}, b"", {})
        with patch.object(owner_mcp, "get", lambda *a: page), \
                patch.object(owner_mcp, "command", lambda route, body, *a: sent.append((route, body))):
            run["save_profile"]({"agent": "a", "sections": [], "base_sha256": None})
        self.assertEqual(sent, [("/ui/profiles/a", {"sections": [], "base_sha256": None})])
        # A record, new or there, goes with the client's base when it gives one, else with the tool's own read.
        sent.clear()
        with patch.object(owner_mcp, "team", lambda: {"sha256": "read-here"}), \
                patch.object(owner_mcp, "command", lambda route, body, *a: sent.append((route, body["base_sha256"]))):
            run["save_mcp_server"]({"name": "x", "server": {"title": "X"}})
            run["save_mcp_server"]({"name": "x", "server": {"title": "X"}, "base_sha256": "the-clients"})
        self.assertEqual(sent, [("/ui/team/mcp", "read-here"), ("/ui/team/mcp", "the-clients")])

    def test_a_grant_goes_with_the_base_of_the_read_that_its_map_is_made_from(self):
        """grant_access takes the team's holds of a repository, a tool or a Google account from one read, moves one
        agent in that map and sends the whole map (the reviews of 20 November 2026). A base from a second read would
        hold a grant that came between the two reads, and the map, which does not hold it, would go over it."""
        reads = iter([{"sha256": "first", "lines": [{"agent": "a", "repos": {"acme/web": "write"}}, {"agent": "b"}]},
                      {"sha256": "second", "lines": [{"agent": "a", "repos": {"acme/web": "write"}},
                                                     {"agent": "b", "repos": {"acme/web": "read"}}]}])
        sent = []
        with patch.object(owner_mcp, "team", lambda: next(reads)), \
                patch.object(owner_mcp, "command", lambda route, body, *a: sent.append((route, body))):
            owner_mcp.grant_access({"resource": "repo:acme/web", "agent": "c", "level": "read"})
        self.assertEqual(sent, [("/ui/team/repos", {"repo": "acme/web", "access": {"a": "write", "c": "read"},
                                                    "base_sha256": "first"})])

    def first_words(self):
        """The instructions of this server (`initialize`, for its whole list) and of the app's table."""
        with patch.dict(owner_mcp.TOOLS, {t["name"]: t for t in owner_mcp.tools()}, clear=True):
            server = owner_mcp.rpc({"id": 1, "method": "initialize", "params": {}})["result"]["instructions"]
        return server, owner_mcp.dump_tools()["instructions"]

    @staticmethod
    def mapped(words):
        """The map of the instructions: {category: the tools of its line}."""
        found = {}
        for line in words.split("\n"):
            for category, job in owner_mcp.CATEGORIES:
                if line.startswith(f"{category} ({job}): "):
                    found[category] = [re.sub(r" \(.*\)$", "", name)          # the few words of GLOSSES
                                       for name in line[len(f"{category} ({job}): "):].rstrip(".").split(", ")]
        return found

    def test_the_map_names_each_tool_that_a_client_can_call_once_under_its_category(self):
        """A client with tool search (Claude Code's default) loads only the tool names and the instructions at its
        start, so the map is how it learns which tool does which job (agent-own-rules-design-2026-11-20.md, 6.3).
        A tool that no line names is a tool that the client never learns of; a name in the map, or a tool or page in
        the rule of places, that the client's list does not have is a call that fails. For this server, the lines in
        the order of the categories are its list in its order. For the app's table, the tools that its program lists:
        the table's own that are not `absent`, and the program's (PROGRAM_TOOLS). That half makes its expectation as
        `dump_tools` does, so it holds the shape, no name twice and no `absent` tool; the Swift test
        `eachListedToolStartsWithItsCategoryAndTheMapNamesItOnce`, which reads the program's own list, and selftest.py
        section 0 hold PROGRAM_TOOLS to the program: keep them."""
        listed = owner_mcp.tools()
        for t in listed:
            self.assertTrue(t["description"].startswith(owner_mcp.category_of(t) + ": "), t["name"])
            self.assertIn(owner_mcp.category_of(t), owner_mcp.CATEGORY_NAMES, t["name"])
        server, table = self.first_words()
        mapped = self.mapped(server)
        self.assertEqual([name for category in owner_mcp.CATEGORY_NAMES for name in mapped.get(category, [])],
                         [t["name"] for t in listed])
        for t in listed:
            self.assertIn(t["name"], mapped[owner_mcp.category_of(t)], t["name"])
        programs = owner_mcp.dump_tools()["tools"]
        expected = {}
        for of, name in owner_mcp.categorized(e for e in programs if e["kind"] != "absent") + \
                list(owner_mcp.PROGRAM_TOOLS):
            expected.setdefault(of, []).append(name)
        mapped = self.mapped(table)
        self.assertEqual(mapped, expected)
        names = [name for line in mapped.values() for name in line]
        self.assertEqual(len(names), len(set(names)))
        self.assertNotIn("add_machine", names)                       # absent: the app's own Add server does it
        # **No words of the app's table name a tool that its program does not have** (F3, piece 1, 22 November 2026:
        # add_agent sent an agent of the program to add_machine). Read here: a tool's own words and the words of its
        # fields. Whole words only, so a field such as authkey_file does not count.
        absent = {e["name"] for e in programs if e["kind"] == "absent"}
        for entry in programs:
            if entry["kind"] != "absent":
                words = entry["description"] + " " + json.dumps(entry["inputSchema"])
                named = set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", words)) & absent
                self.assertEqual(named, set(), entry["name"])
        self.assertEqual(owner_mcp.dump_tools()["categories"], [list(c) for c in owner_mcp.CATEGORIES])
        for words, callable_ in ((server, {t["name"] for t in listed}), (table, set(names))):
            # and the pages of fleet_read, which a line of the rule of places names too (F15: profile_orders)
            self.assertLessEqual(set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", words)), callable_ | set(owner_mcp.PAGES))
            shown = re.search(r"read with fleet_read: ([^.]*)\.", words).group(1).replace(" and ", ", ").split(", ")
            self.assertLessEqual(set(shown), set(owner_mcp.PAGES), shown)

    def test_the_instructions_fit_a_clients_cut_and_the_rule_of_places_comes_first(self):
        """Claude Code cuts a server's instructions at 4,096 characters, and before its version 2.1.296 at 2,048: a
        later line that pushes the rule of places past that cut leaves it unread, and a client then writes the owner's
        "from now on" into a profile again."""
        for words in self.first_words():
            self.assertLessEqual(len(words), 4096)
            self.assertLess(words.index(owner_mcp.MAP_HEAD), 2048)
            self.assertLess(words.index("Where a rule for an agent goes:"), words.index(owner_mcp.MAP_HEAD))

class FolderGrant(unittest.TestCase):
    """grant_access with a folder (owner API 1.255, the owner's "Yes, as drawn" of 20 November 2026 to Drive access to
    some folders only): the owner's own MCP gives one folder of a Drive account, as his app does."""

    def test_a_folder_grant_moves_only_the_named_agent_of_that_folder(self):
        """Bug: the folder's other agents lose it, another folder's agents are read for it, the grant writes the
        account's whole Drive in place of the folder, or its base is a second read of the team, so an agent given the
        folder between the two reads loses it."""
        page = {"sha256": "page-sha", "resources": [{"id": "drive:ada@example.com", "folders": [
            {"id": "Abc-Folder_01", "holders": [{"agent": "ops", "level": "read"}]},
            {"id": "Other-Fold-02", "holders": [{"agent": "boss", "level": "write"}]}]}]}
        sent, link = [], "https://drive.google.com/drive/folders/Abc-Folder_01?usp=sharing"
        with patch.object(owner_mcp, "get", lambda route, what, *a, **q: types.SimpleNamespace(data=page)), \
                patch.object(owner_mcp, "team", lambda: {"sha256": "a second read, which the grant must not take"}), \
                patch.object(owner_mcp, "command",
                                  lambda route, body, what, request_id=None, **k: sent.append((route, body)) or {}):
            owner_mcp.grant_access({"resource": "drive:Ada@example.com", "agent": "dev", "level": "write",
                                    "folder": f" {link} "})
            owner_mcp.grant_access({"resource": "drive:ada@example.com", "agent": "ops", "level": None,
                                    "folder": "Abc-Folder_01"})
        self.assertEqual(sent, [
            ("/ui/team/google", {"account": "Ada@example.com", "service": "drive", "folder": link,
                                 "access": {"ops": "read", "dev": "write"}, "base_sha256": "page-sha"}),
            ("/ui/team/google", {"account": "ada@example.com", "service": "drive", "folder": "Abc-Folder_01",
                                 "access": {}, "base_sha256": "page-sha"})])
        for rid, folder in (("gmail:ada@example.com", "Abc-Folder_01"), ("drive:ada@example.com", " ")):
            with self.assertRaisesRegex(owner_mcp.Refused, "folder goes with drive:<email> only"):
                owner_mcp.grant_access({"resource": rid, "agent": "dev", "level": "read", "folder": folder})


class GoogleConnect(unittest.TestCase):
    """`connect_google` (UI-API.md 1.185): the app's Connect, from the admin MCP. A stand-in hub answers its two
    commands, and a stand-in browser follows Google's redirect to the tool's own listener on 127.0.0.1. No hub, no
    Google and no real browser."""

    STATE, CODE = "state-" + "s" * 37, "4/0Acode-" + "c" * 30
    URL = "https://accounts.google.com/o/oauth2/v2/auth?client_id=456-x.apps.googleusercontent.com&state=" + "s" * 43

    def connect(self, args, redirects=None, url=URL, early=False, dropped=(), mac=True):
        """(the tool's result or its Refused, the commands it sent, the pages it opened, the browser's answers).
        early: a program of the Mac calls the listener before the hub's answer. dropped: what the finish says. mac:
        whether the computer that the tool runs on is a Mac, whatever system runs the test: its platform, which the
        tool's own check (on_a_mac) reads."""
        sent, opened, answers = [], [], []
        self.waits = {}

        def command(route, body, what, request_id=None, timeout=None):
            sent.append((route, dict(body)))
            self.waits[route] = timeout
            if route == "/ui/google/connect":
                if early:
                    get(body["redirect_uri"], "", {"state": "x", "code": "y"})
                return {"url": url, "state": self.STATE, "expires_at": 1, "app": "founderizer", "verified": False}
            return {"email": "ana@example.com", "scopes": ["gmail.modify"], "connected": True, "replaced": True,
                    "dropped": list(dropped)}

        def get(where, path, query):
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                        where + path + "?" + urllib.parse.urlencode(query), timeout=10) as r:
                    answers.append((r.status, r.read().decode()))
            except urllib.error.HTTPError as e:
                answers.append((e.code, e.read().decode()))

        def browser(address):
            opened.append(address)
            for path, query in redirects or [("", {"state": self.STATE, "code": self.CODE})]:
                get(sent[0][1]["redirect_uri"], path, query)

        with patch.object(owner_mcp, "command", command), patch.object(owner_mcp, "open_in_browser", browser), \
                patch.object(owner_mcp.sys, "platform", "darwin" if mac else "linux"):
            try:
                result = owner_mcp.connect_google(args)
            except owner_mcp.Refused as e:
                result = e
        return result, sent, opened, answers

    def test_it_connects_through_the_hub_and_gives_back_no_code_and_no_state(self):
        with contextlib.redirect_stderr(io.StringIO()) as said:     # the MCP client can log the server's stderr
            result, sent, opened, answers = self.connect({"service": "gmail"})
        self.assertNotIn(self.CODE, said.getvalue())
        self.assertNotIn(self.STATE, said.getvalue())
        self.assertEqual((result["dropped"], self.waits["/ui/google/finish"]), ([], owner_mcp.GOOGLE_FINISH_WAIT))
        self.assertEqual((result["email"], result["scopes"], result["replaced"]), ("ana@example.com", ["gmail.modify"],
                                                                                   True))
        self.assertIn("grant_access", result["next"])
        self.assertIn("gmail:ana@example.com", result["next"])
        (route, body), (route2, body2) = sent
        self.assertEqual((route, set(body), body["service"]),
                         ("/ui/google/connect", {"redirect_uri", "service"}, "gmail"))
        port = int(re.fullmatch(r"http://127\.0\.0\.1:(\d+)/", body["redirect_uri"]).group(1))
        self.assertTrue(1024 <= port <= 65535, port)
        self.assertEqual((route2, body2), ("/ui/google/finish", {"state": self.STATE, "code": self.CODE}))
        self.assertEqual(opened, [self.URL])
        self.assertEqual(answers, [(200, answers[0][1])])
        self.assertIn("Founderizer is connected. You can close this tab.", answers[0][1])
        for value in (self.CODE, self.STATE):
            self.assertNotIn(value, json.dumps(result))
        with self.assertRaises(OSError):                     # the listener is gone once the Connect ended
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
        # An account to connect again: its email in lower case, as Google's login hint; Drive is a Connect of its own.
        result, sent, _, _ = self.connect({"service": "drive", "account": " Ana@Example.com "})
        self.assertEqual({k: sent[0][1][k] for k in ("service", "account")}, {"service": "drive",
                                                                             "account": "ana@example.com"})
        self.assertIn("Google Drive", result["next"])

    def test_the_finish_has_its_own_wait_down_to_the_hubs_request(self):
        """The hub's finish calls Google up to three times, so it waits longer than a command's usual wait: the real
        command gives that wait to the request itself (the other tests here stand in for command)."""
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="fleet-google-wait-"))
        self.addCleanup(shutil.rmtree, str(scratch), True)
        waits, sent = {}, {}

        def call(method, path, body=None, timeout=owner_mcp.TIMEOUT, **_kw):
            waits[path], sent[path] = timeout, body
            if path == owner_mcp.STATE_HEAD:
                return owner_mcp.Answer(200, {"db": "g1"}, b"", {})
            if path == "/ui/google/connect":
                return owner_mcp.Answer(200, {"url": self.URL, "state": self.STATE, "expires_at": 1,
                                              "app": "founderizer", "verified": False}, b"", {})
            return owner_mcp.Answer(200, {"email": "ana@example.com", "scopes": ["gmail.modify"], "connected": True,
                                          "replaced": False, "dropped": []}, b"", {})

        def browser(_address):
            where = sent["/ui/google/connect"]["redirect_uri"] + "?" + urllib.parse.urlencode(
                {"state": self.STATE, "code": self.CODE})
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(where, timeout=10) as r:
                r.read()
        owner_mcp.GENERATION["db"] = None
        self.addCleanup(owner_mcp.GENERATION.update, db=None)
        with patch.object(owner_mcp, "call", call), patch.object(owner_mcp, "HOME", scratch / ".founderizer"), \
                patch.object(owner_mcp, "on_a_mac", lambda: True), patch.object(owner_mcp, "open_in_browser", browser):
            result = owner_mcp.connect_google({"service": "gmail"})
        self.assertEqual(result["email"], "ana@example.com")
        self.assertEqual((waits["/ui/google/connect"], waits["/ui/google/finish"]),
                         (owner_mcp.TIMEOUT, owner_mcp.GOOGLE_FINISH_WAIT))
        self.assertGreater(owner_mcp.GOOGLE_FINISH_WAIT, owner_mcp.TIMEOUT)

    def test_another_request_waits_on_and_a_wrong_state_or_googles_error_connects_nothing(self):
        result, sent, _, answers = self.connect({"service": "gmail"}, redirects=[
            ("favicon.ico", {}), ("", {"state": self.STATE}), ("", {"state": self.STATE, "code": self.CODE})])
        self.assertEqual([a[0] for a in answers], [404, 404, 200])
        self.assertEqual(result["email"], "ana@example.com")
        result, sent, _, answers = self.connect({"service": "gmail"}, redirects=[("", {"state": "other", "code": "x"})])
        self.assertIsInstance(result, owner_mcp.Refused)
        self.assertIn("not for this Connect", str(result))
        self.assertEqual(([r for r, _ in sent], answers[0][0]), (["/ui/google/connect"], 400))
        result, sent, _, answers = self.connect({"service": "gmail"}, redirects=[
            ("", {"state": self.STATE, "error": "access_denied<script>"})])
        self.assertIn("The access was not given (access_deniedscript)", str(result))
        self.assertIn("access_deniedscript", answers[0][1])
        self.assertNotIn("<script>", answers[0][1])
        self.assertEqual([r for r, _ in sent], ["/ui/google/connect"])

    def test_it_opens_only_a_consent_page_of_google_and_takes_one_service(self):
        for url in ("https://accounts.google.com.example.com/x", "http://accounts.google.com/o/oauth2/v2/auth",
                    "https://example.com/?https://accounts.google.com/", None):
            with self.subTest(url=url):
                result, sent, opened, _ = self.connect({"service": "gmail"}, url=url)
                self.assertIsInstance(result, owner_mcp.Refused)
                self.assertEqual((opened, [r for r, _ in sent]), ([], ["/ui/google/connect"]))
        for args in ({}, {"service": "calendar"}, {"service": "gmail", "account": ""},
                     {"service": "drive", "account": 7}):
            with self.subTest(args=args):
                result, sent, opened, _ = self.connect(args)
                self.assertIsInstance(result, owner_mcp.Refused)
                self.assertEqual((sent, opened), ([], []))

    def test_it_sends_nothing_off_a_mac_or_after_an_early_call_and_says_what_was_dropped(self):
        result, sent, opened, _ = self.connect({"service": "gmail"}, mac=False)
        self.assertIsInstance(result, owner_mcp.Refused)
        self.assertEqual((sent, opened), ([], []))          # the app's waiting Connect is not replaced
        result, sent, opened, answers = self.connect({"service": "gmail"}, early=True)
        self.assertIsInstance(result, owner_mcp.Refused)
        self.assertIn("before Google's page opened", str(result))
        self.assertEqual(([r for r, _ in sent], opened, answers[0][0]), (["/ui/google/connect"], [], 400))
        result, _, _, _ = self.connect({"service": "gmail"}, dropped=["drive"])
        self.assertEqual(result["dropped"], ["drive"])
        self.assertIn("Its drive stopped with this Connect", result["next"])
        # A request that sends nothing holds no other: each has its own thread and 10 seconds, and the port is new.
        self.assertTrue(owner_mcp.GoogleLoopback.daemon_threads)
        self.assertFalse(owner_mcp.GoogleLoopback.block_on_close)
        self.assertFalse(owner_mcp.GoogleLoopback.allow_reuse_address)
        self.assertEqual(owner_mcp.GoogleLoopback.Page.timeout, 10)
        loop = owner_mcp.GoogleLoopback()
        try:
            loop.state = self.STATE
            idle = socket.create_connection(("127.0.0.1", loop.server_address[1]), timeout=5)     # sends nothing
            self.addCleanup(idle.close)
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                    loop.redirect_uri + "?" + urllib.parse.urlencode({"state": self.STATE, "code": self.CODE}),
                    timeout=10) as r:
                self.assertEqual(r.status, 200)
            self.assertEqual(loop.code(limit=5), self.CODE)
        finally:
            loop.close()

    def test_no_answer_within_the_time_limit_connects_nothing(self):
        loop = owner_mcp.GoogleLoopback()
        try:
            loop.state = self.STATE
            with self.assertRaises(owner_mcp.Refused) as caught:
                loop.code(limit=0)
            self.assertIn("within 10 minutes", str(caught.exception))
        finally:
            loop.close()

    def test_the_tool_takes_no_code_and_no_secret_and_the_programs_copy_is_absent(self):
        tool = next(t for t in owner_mcp.tools() if t["name"] == "connect_google")
        self.assertEqual((set(tool["inputSchema"]["properties"]), tool["inputSchema"]["required"]),
                         ({"service", "account"}, ["service"]))
        self.assertFalse(tool["annotations"]["readOnlyHint"])
        self.assertIn("Advanced, then Go to Founderizer", tool["description"])
        self.assertIn("connect_google", owner_mcp.ABSENT)
        entry = next(t for t in owner_mcp.dump_tools()["tools"] if t["name"] == "connect_google")
        self.assertEqual(entry["kind"], "absent")
        self.assertNotIn("/ui/google/connect", owner_mcp.NOT_TOOLS)
        self.assertNotIn("/ui/google/finish", owner_mcp.NOT_TOOLS)

class Cloud(unittest.TestCase):
    """**Servers at AWS, Azure and Google Cloud** (design 9, piece B1): `cloud_look`, `cloud_step` and `cloud_remove`,
    with stand-in programs `aws`, `az`, `gcloud` and `ssh` on the test's own PATH, which answer as the clouds do by a
    table of the test and write down each command with the files that it names. No cloud account and no network: what
    is proved is which commands the tools send, in which order, with which words, and which they never send."""

    NAME = "agents-1"
    KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhvc3RLZXlPZlRoZUh1Yg"
    WHERE = {"aws": ("123456789012", "eu-central-1"), "azure": ("00000000-1111-2222-3333-444444444444", "westeurope"),
             "google": ("example-project-1", "europe-west1-b")}
    # **The closed list of commands** (design 9, 6.1), the test's own second copy: the first words of each command
    # that the tools may run. `{name}` is the server's name.
    READS = (("aws", "--version"), ("aws", "sts", "get-caller-identity"), ("aws", "ssm", "get-parameters"),
             ("aws", "ec2", "describe-instance-types"), ("aws", "ec2", "describe-images"),
             ("aws", "ec2", "describe-vpcs"), ("aws", "ec2", "describe-subnets"),
             ("aws", "ec2", "describe-security-groups"), ("aws", "ec2", "describe-security-group-rules"),
             ("aws", "ec2", "describe-instances"), ("aws", "ec2", "describe-instance-status"),
             ("az", "version"), ("az", "account", "show"), ("az", "vm", "list-skus"), ("az", "group", "show"),
             ("az", "network", "nsg", "show"), ("az", "vm", "show"), ("az", "resource", "list"),
             ("gcloud", "version"), ("gcloud", "auth", "list"), ("gcloud", "compute", "machine-types", "describe"),
             ("gcloud", "compute", "networks", "subnets", "describe"), ("gcloud", "compute", "firewall-rules", "list"),
             ("gcloud", "compute", "instances", "describe"))
    CHANGES = (("aws", "ec2", "create-security-group"), ("aws", "ec2", "run-instances"),
               ("aws", "ec2", "authorize-security-group-ingress"), ("aws", "ec2", "revoke-security-group-ingress"),
               ("az", "group", "create"), ("az", "network", "nsg", "create"), ("az", "vm", "create"),
               ("az", "network", "nsg", "rule", "create"), ("az", "network", "nsg", "rule", "delete"),
               ("gcloud", "compute", "firewall-rules", "create"), ("gcloud", "compute", "instances", "create"),
               ("gcloud", "compute", "firewall-rules", "delete", "founderizer-{name}-ssh"))
    DELETES = (("aws", "ec2", "terminate-instances"), ("aws", "ec2", "delete-security-group"),
               ("az", "group", "delete"), ("gcloud", "compute", "instances", "delete"),
               ("gcloud", "compute", "firewall-rules", "delete", "founderizer-{name}-closed"))
    # Words that no command of a recipe has (design 9, 6.2): an identity, a role, a key or a setting of the cloud, a
    # sign-in, a credential printed, a key pair made.
    NEVER = ("iam", "configure", "login", "logout", "sso", "set", "role", "assignment", "get-access-token",
             "print-access-token", "print-identity-token", "export-credentials", "--assign-identity",
             "--iam-instance-profile", "--service-account", "--scopes", "create-key-pair", "--key-name",
             "--generate-ssh-keys", "billing", "budget")
    READING = ("user=ubuntu\nuid=1000\nsudo=nopasswd\nos_id=ubuntu\nos_version=24.04\nos_name=Ubuntu\narch=x86_64\n"
               "memory_mb=1967\ndisk_free_mb=27000\nsystemd=yes\nipv4_route=yes\nreach=github.com yes\n"
               "reach=tailscale.com yes\nreach=claude.ai yes\nreach=chatgpt.com yes\ncloud_init=done\ndpkg_lock=no\n"
               "listen=tcp/22/sshd\nlisten=tcp/80/nginx\nlisten=tcp/443/nginx\nufw=inactive\ntailscale=none\n"
               "end=yes\n")
    # The stand-in of each program: the first rule of rules.json whose `has` words are all in the command, whose
    # `after` words were each in an earlier command and whose `before` words were in none, gives its exit status, its
    # output and its words on standard error. Each command goes into calls.jsonl, with the text of each file that it
    # names (`file://<path>`, `ssh-keys=<path>`, or a path as a word) and its standard input.
    STAND_IN = (
        "import json, os, shlex, sys\n"
        "where = os.path.dirname(os.path.abspath(__file__))\n"
        "argv = [os.path.basename(sys.argv[0])] + sys.argv[1:]\n"
        "line = ' '.join(argv)\n"
        "stdin = sys.stdin.read() if argv[0] == 'ssh' else ''\n"
        "log = os.path.join(where, 'calls.jsonl')\n"
        "earlier = [json.loads(x)['line'] for x in open(log)] if os.path.exists(log) else []\n"
        "files = {}\n"
        "for word in argv[1:]:\n"
        "    for start in ('file://', 'ssh-keys=', ''):\n"
        "        if word.startswith(start) and os.path.isfile(word[len(start):]):\n"
        "            files[word[len(start):]] = open(word[len(start):]).read()\n"
        "            break\n"
        "answer = {'exit': 99, 'out': '', 'err': 'no rule for: ' + line}\n"
        "for rule in json.load(open(os.path.join(where, 'rules.json'))):\n"
        "    if all(w in line for w in rule.get('has', [])) and \\\n"
        "            all(any(w in e for e in earlier) for w in rule.get('after', [])) and \\\n"
        "            not any(w in e for w in rule.get('before', []) for e in earlier):\n"
        "        out = rule.get('out', '')\n"
        "        answer = {'exit': rule.get('exit', 0), 'out': out if isinstance(out, str) else json.dumps(out),\n"
        "                  'err': rule.get('err', '')}\n"
        # ssh keeps a new server's key in the first file of the list that the option names (each file possibly quoted)
        "        if rule.get('known'):\n"
        "            raw = {w.split('=', 1)[0]: w.split('=', 1)[1] for w in argv if '=' in w}\n"
        "            opts = {name: value.strip('\"') for name, value in raw.items()}\n"
        "            if 'UserKnownHostsFile' in opts and opts.get('StrictHostKeyChecking') == 'accept-new':\n"
        "                with open(shlex.split(raw['UserKnownHostsFile'])[0], 'a') as kept:\n"
        "                    kept.write(rule['known'].replace('{alias}', opts.get('HostKeyAlias', '')))\n"
        "        break\n"
        "with open(log, 'a') as out:\n"
        "    out.write(json.dumps({'argv': argv, 'line': line, 'files': files, 'stdin': stdin,\n"
        "                          'answer': answer}) + '\\n')\n"
        "sys.stdout.write(answer['out'])\n"
        "sys.stderr.write(answer['err'])\n"
        "sys.exit(answer['exit'])\n")

    # The SSH agent of this computer, as the stand-in `ssh-add` plays it: it holds KEY, the key of `key_file`
    # (`owner_mcp.own_key`). A rule of a test that comes first wins over it.
    AGENT = {"has": ["ssh-add -L"], "out": KEY + " admin@example.invalid\n"}
    # The programs of this computer that check that a public key is its own: their commands are no command of a cloud
    # (`sent`), and `key_checks` gives them.
    KEY_PROGRAMS = ("ssh-add", "ssh-keygen")

    def setUp(self):
        """The test's own folder is the PATH and the HOME, so no test reads this computer's ~/.ssh or runs its
        ssh-add."""
        self.folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-cloud-"))
        self.addCleanup(shutil.rmtree, str(self.folder), True)
        for program in ("aws", "az", "gcloud", "ssh", "ssh-add"):
            path = self.folder / program
            path.write_text(f"#!{sys.executable}\n" + self.STAND_IN)
            path.chmod(0o755)
        (self.folder / "home").mkdir()
        self.key_file = self.folder / "id_ed25519.pub"
        self.key_file.write_text(self.KEY + " admin@example.invalid\n")
        self.recipes = json.loads(json.dumps(owner_mcp.CLOUD_RECIPES))
        for recipe in self.recipes["clouds"].values():
            recipe["proved"] = "2026-12-01"                 # a proved cloud; test 7 holds what an unproved one does
        for patcher in (patch.dict(os.environ, {"PATH": str(self.folder), "HOME": str(self.folder / "home")}),
                        patch.object(owner_mcp, "CLOUD_RECIPES", self.recipes),
                        patch.object(owner_mcp, "KNOWN_HOSTS", self.folder / "known_hosts")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.rules(self.cloud_rules("aws") + self.cloud_rules("azure") + self.cloud_rules("google") +
                   [{"has": ["sh -s"], "out": self.READING}])

    # -- the stand-ins

    def rules(self, rules):
        (self.folder / "rules.json").write_text(json.dumps(rules + [self.AGENT]))

    def sent(self):
        """The commands of the cloud's programs and of ssh, in their order."""
        log = self.folder / "calls.jsonl"
        lines = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
        return [one for one in lines if one["argv"][0] not in self.KEY_PROGRAMS]

    def key_checks(self):
        """The commands of ssh-add and ssh-keygen, in their order."""
        log = self.folder / "calls.jsonl"
        lines = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
        return [one["argv"] for one in lines if one["argv"][0] in self.KEY_PROGRAMS]

    @classmethod
    def cloud_rules(cls, cloud, name=NAME, **changed):
        """The stand-in answers of one cloud for the server `name`, from nothing to a server and back: each read
        answers by the commands that came before it. `changed`: answers of the test in place of the usual ones."""
        if cloud == "aws":
            group = {"GroupId": "sg-0a1b2c3d4e5f67890", "GroupName": f"founderizer-{name}",
                     "Tags": [{"Key": "founderizer-server", "Value": name}, {"Key": "founderizer", "Value": "agent"}]}
            instance = {"InstanceId": "i-0a1b2c3d4e5f67890", "ClientToken": f"founderizer-{name}",
                        "State": {"Name": "running"}, "PublicIpAddress": "198.51.100.7"}
            egress = {"SecurityGroupRuleId": "sgr-0000000000000000a", "IsEgress": True, "IpProtocol": "-1",
                      "FromPort": -1, "ToPort": -1, "CidrIpv4": "0.0.0.0/0"}
            ssh_rule = {"SecurityGroupRuleId": "sgr-0a1b2c3d4e5f67890", "IsEgress": False, "IpProtocol": "tcp",
                        "FromPort": 22, "ToPort": 22, "CidrIpv4": "203.0.113.9/32"}
            return [
                {"has": ["aws --version"], "out": "aws-cli/2.42.1 Python/3.13.9 Darwin/25.1.0 source/arm64\n"},
                {"has": ["sts get-caller-identity"], "out": changed.get("identity", {
                    "Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/Admin/pat"})},
                {"has": ["describe-instance-types"], "out": {"InstanceTypes": [
                    {"MemoryInfo": {"SizeInMiB": changed.get("memory", 2048)},
                     "ProcessorInfo": {"SupportedArchitectures": ["x86_64"]}}]}},
                {"has": ["ssm get-parameters"], "out": {"Parameters": [{"Value": "ami-0a1b2c3d4e5f67890"}]}},
                {"has": ["describe-images"], "out": {"Images": [changed.get("image", {
                    "RootDeviceName": "/dev/sda1", "OwnerId": "099720109477"})]}},
                {"has": ["describe-subnets"], "out": {"Subnets": [{"VpcId": "vpc-0fedcba987654321f"}]}},
                {"has": ["describe-vpcs"], "out": changed.get("vpcs", {"Vpcs": [{"VpcId": "vpc-0a1b2c3d4e5f67890"}]})},
                {"has": ["describe-security-groups"], "after": ["create-security-group"],
                 "before": ["delete-security-group"], "out": {"SecurityGroups": [changed.get("group", group)]}},
                {"has": ["describe-security-groups"], "out": {"SecurityGroups": changed.get("groups", [])}},
                {"has": ["describe-security-group-rules"], "after": ["authorize-security-group-ingress"],
                 "before": ["revoke-security-group-ingress"], "out": {"SecurityGroupRules": [egress, ssh_rule]}},
                {"has": ["describe-security-group-rules"], "out": {"SecurityGroupRules": [egress]}},
                dict({"has": ["describe-instances"], "after": ["run-instances"], "before": ["terminate-instances"]},
                     **changed.get("made", {"out": {"Reservations": [{"Instances": [instance]}]}})),
                {"has": ["describe-instances"], "out": {"Reservations": changed.get("reservations", [])}},
                {"has": ["create-security-group"], "out": {"GroupId": group["GroupId"]}},
                {"has": ["run-instances"], "out": {"Instances": [{"InstanceId": instance["InstanceId"],
                                                                  "State": {"Name": "pending"}}]}},
                {"has": ["authorize-security-group-ingress"], "out": {"Return": True}},
                {"has": ["revoke-security-group-ingress"], "out": {"Return": True}},
                {"has": ["terminate-instances"], "out": {"TerminatingInstances": []}},
                {"has": ["delete-security-group"], "out": {"Return": True}}]
        if cloud == "azure":
            sub = cls.WHERE["azure"][0]
            base = f"/subscriptions/{sub}/resourceGroups/founderizer-{name}"
            group = {"id": base, "tags": {"founderizer-server": name, "founderizer": "agent"}}
            nsg = {"id": base + f"/providers/Microsoft.Network/networkSecurityGroups/{name}-nsg",
                   "tags": {"founderizer-server": name}, "securityRules": []}
            rule = {"name": "founderizer-ssh", "direction": "Inbound", "access": "Allow", "protocol": "Tcp",
                    "priority": 1000, "sourceAddressPrefix": "203.0.113.9/32", "destinationPortRange": "22"}
            vm = {"id": base + f"/providers/Microsoft.Compute/virtualMachines/{name}", "powerState": "VM running",
                  "tags": {"founderizer-server": name, "founderizer": "agent"}, "publicIps": "198.51.100.8"}
            gone = {"exit": 3, "err": "ERROR: (ResourceNotFound) The Resource was not found."}
            return [
                {"has": ["az version"], "out": {"azure-cli": "2.93.0"}},
                {"has": ["az account show"], "out": changed.get("identity", {"id": sub,
                                                                              "user": {"name": "pat@example.com"}})},
                {"has": ["vm list-skus"], "out": [{"name": "Standard_B2als_v2",
                                                   "restrictions": changed.get("restrictions", []), "capabilities": [
                    {"name": "MemoryGB", "value": "4"}, {"name": "CpuArchitectureType", "value": "x64"}]}]},
                {"has": ["group show"], "after": ["group create"],
                 "before": [] if changed.get("group_stays") else ["group delete"], "out": group},
                {"has": ["group show"], "out": changed["group_now"]} if "group_now" in changed else
                dict(gone, has=["group show"]),
                {"has": ["nsg show"], "after": ["nsg rule create"], "before": ["nsg rule delete"],
                 "out": dict(nsg, securityRules=[rule])},
                {"has": ["nsg show"], "after": ["nsg create"], "before": ["group delete"], "out": nsg},
                dict(gone, has=["nsg show"]),
                {"has": ["vm show"], "after": ["vm create"], "before": ["group delete"], "out": vm},
                dict(gone, has=["vm show"]),
                {"has": ["resource list"], "out": changed.get("resources", [
                    {"name": f"{name}-nsg"}, {"name": name}, {"name": f"{name}VMNic"}, {"name": f"{name}PublicIP"},
                    {"name": f"{name}VNET"}, {"name": f"{name}_OsDisk_1_0a1b2c3d"}])},
                {"has": ["group create"], "out": group}, {"has": ["nsg rule create"], "out": rule},
                {"has": ["nsg rule delete"], "out": ""}, {"has": ["nsg create"], "out": {"NewNSG": nsg}},
                {"has": ["vm create"], "out": ""}, {"has": ["group delete"], "out": ""}]
        closed = {"name": f"founderizer-{name}-closed", "description": f"founderizer-server={name}",
                  "direction": "INGRESS", "priority": 1000, "sourceRanges": ["0.0.0.0/0"],
                  "denied": [{"IPProtocol": "all"}], "targetTags": [f"founderizer-{name}"]}
        ssh_rule = {"name": f"founderizer-{name}-ssh", "description": f"founderizer-server={name}",
                    "direction": "INGRESS", "priority": 900, "sourceRanges": ["203.0.113.9/32"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}], "targetTags": [f"founderizer-{name}"]}
        default = {"name": "default-allow-ssh", "direction": "INGRESS", "priority": 65534,
                   "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}
        instance = {"name": name, "status": "RUNNING", "labels": {"founderizer-server": name, "founderizer": "agent"},
                    "networkInterfaces": [{"networkIP": "10.128.0.5", "accessConfigs": [{"natIP": "198.51.100.9"}]}]}
        made = {"closed": f"firewall-rules create founderizer-{name}-closed",
                "ssh": f"firewall-rules create founderizer-{name}-ssh"}
        ended = {"closed": f"firewall-rules delete founderizer-{name}-closed",
                 "ssh": f"firewall-rules delete founderizer-{name}-ssh"}
        lists = []
        for kinds in (("closed", "ssh"), ("closed",), ("ssh",)):    # in this order, the first that holds answers
            lists.append({"has": ["firewall-rules list"], "after": [made[k] for k in kinds],
                          "before": [ended[k] for k in kinds],
                          "out": [default] + [{"closed": closed, "ssh": ssh_rule}[k] for k in kinds]})
        lists.append({"has": ["firewall-rules list"], "out": changed.get("rules_now", [default])})
        return [
            {"has": ["gcloud version"], "out": {"Google Cloud SDK": "594.0.0"}},
            {"has": ["auth list"], "out": changed.get("identity", [{"account": "pat@example.com",
                                                                     "status": "ACTIVE"}])},
            {"has": ["machine-types describe"], "out": {"memoryMb": 2048, "guestCpus": 2}},
            {"has": ["subnets describe"],
             "out": {"network": "https://www.googleapis.com/compute/v1/projects/p/global/networks/company-net"}}] + \
            lists + [
            {"has": ["instances describe"], "after": ["instances create"], "before": ["instances delete"],
             "out": instance},
            {"has": ["instances describe"], "out": changed["instance_now"]} if "instance_now" in changed else
            {"has": ["instances describe"], "exit": 1,
             "err": "ERROR: (gcloud.compute.instances.describe) Could not fetch resource:\n - The resource "
                    f"'projects/p/zones/z/instances/{name}' was not found\n"},
            {"has": ["firewall-rules create"], "out": []}, {"has": ["instances create"], "out": []},
            {"has": ["firewall-rules delete"], "out": []}, {"has": ["instances delete"], "out": []}]

    # -- the calls

    def call(self, tool, **args):
        """One call of a tool, as the server gives it to the client: its answer, or Refused with its words."""
        with patch.dict(owner_mcp.TOOLS, {t["name"]: t for t in owner_mcp.tools()}):
            text, error = owner_mcp.call_tool(tool, args)
        if error:
            raise Refused(text)
        return json.loads(text)

    def base(self, cloud):
        account, place = self.WHERE[cloud]
        return {"cloud": cloud, "name": self.NAME, "account": account, "place": place}

    def journey(self, cloud, **more):
        """The calls of one new server at `cloud`, from the look to its removal, in the recipe's order. `more`: fields
        of each call."""
        recipe = self.recipes["clouds"][cloud]
        calls = [("cloud_look", dict(self.base(cloud), **more))]
        for step in recipe["steps"]:
            if step["kind"] == "make":
                fields = {"server": {"ssh_public_key_file": str(self.key_file)},
                          "open_ssh": {"ssh_from": "203.0.113.9"}}.get(step["id"], {})
                calls.append(("cloud_step", dict(self.base(cloud), step=step["id"], **fields, **more)))
            elif step["kind"] in ("check", "close"):
                calls.append(("cloud_step", dict(self.base(cloud), step=step["id"], **more)))
        calls += [("cloud_remove", dict(self.base(cloud), step=r["id"], **more)) for r in recipe["removals"]]
        return calls

    def walk(self, cloud, **more):
        """Each call of `journey`, run, with its answer and the commands that it sent."""
        done = []
        for tool, args in self.journey(cloud, **more):
            before = len(self.sent())
            done.append((tool, args, self.call(tool, **args), self.sent()[before:]))
        return done

    @staticmethod
    def starts(argv, prefixes, name):
        return any(tuple(argv[:len(p)]) == tuple(w.replace("{name}", name) for w in p) for p in prefixes)

    def recipe_commands(self, cloud):
        """Each command of the data of one cloud: its reads, the version, its steps and its removals."""
        recipe = self.recipes["clouds"][cloud]
        commands = [recipe["version"]["argv"]] + [r["argv"] for r in recipe["reads"].values() if r.get("argv")]
        commands += [s["argv"] for s in recipe["steps"] if s.get("argv")]
        return commands + [r["argv"] for r in recipe["removals"]]

    # -- the tests

    def test_each_command_is_in_the_closed_list(self):
        """Test 1 of design 9: each command of the data, and each command that a run of each step sends, starts with
        the words of the closed list that this test holds itself, and no word of a command is one of NEVER. Bug: a new
        step runs `aws iam ...`, a delete of another kind, or a server command that gives the server a role."""
        allowed = self.READS + self.CHANGES + self.DELETES
        for cloud in self.recipes["clouds"]:
            recipe = self.recipes["clouds"][cloud]
            words = [w for c in self.recipe_commands(cloud) for w in c] + list(recipe["tail"]) + \
                [w for one in recipe.get("tail_if", ()) for w in one["argv"]] + list(recipe["tail_change"]) + \
                [w for s in recipe["steps"] for one in s.get("extra", ()) for w in one["argv"]]
            for argv in self.recipe_commands(cloud):
                self.assertTrue(self.starts(argv, allowed, "{name}"), argv)
            # Two reads of one fact exclude each other by a value (when / unless): a reader of the app's table, which
            # keeps no order of its keys, then finds the same read as this one.
            for fact in {f for r in recipe["reads"].values() for f in r["gives"]}:
                givers = [r for r in recipe["reads"].values() if fact in r["gives"]]
                for one, other in ((a, b) for a in givers for b in givers if a is not b):
                    self.assertTrue(set(one.get("when", ())) & set(other.get("unless", ())) or
                                    set(one.get("unless", ())) & set(other.get("when", ())), (cloud, fact))
            self.assertEqual([w for w in words if w.split("=")[0] in self.NEVER], [], cloud)
            for tool, args, _answer, sent in self.walk(cloud):
                for one in sent:
                    argv = one["argv"]
                    if argv[0] == "ssh":
                        self.assertEqual((argv[-1], one["stdin"]), ("sh -s", owner_mcp.SERVER_CHECK), args)
                    else:
                        self.assertTrue(self.starts(argv, allowed, self.NAME), (tool, args, argv))
                        self.assertEqual([w for w in argv if w.split("=")[0] in self.NEVER], [], argv)
        # A read that the data gains outside the list is found too: the test reads the data, not a list of its own.
        self.recipes["clouds"]["aws"]["reads"]["roles"] = {"argv": ["aws", "iam", "list-roles"], "gives": {}}
        self.assertFalse(all(self.starts(c, allowed, "{name}") for c in self.recipe_commands("aws")))

    def test_a_value_cannot_become_an_option_or_a_second_command(self):
        """Test 2 of design 9: for each field, a value with a first "-", a space, a quote, "$", ";", "|", "&", a
        backslash or a new line is refused before a program runs; ssh_from 0.0.0.0/0, a /23 and a /24 are refused, and
        one address, bare or as /32, is taken; a private key file is refused. And a fact of the cloud that does not
        match its pattern stops the step before its change (rule 3). Bug: a pattern that was made wider, a range that
        lets SSH in from the computers of other people too (the Door area's finding of 28 November 2026, row A15), or a
        fact that reaches a command unchecked."""
        bad = ("-", " ", "'", '"', "$", ";", "|", "&", "\\", "\n", "`")
        for cloud, recipe in self.recipes["clouds"].items():
            for field, rule in owner_mcp.cloud_value_rules(recipe).items():
                if "pattern" not in rule:
                    continue
                example = rule["example"]
                self.assertRegex(example, f"^(?:{rule['pattern']})$", (cloud, field))
                self.assertIsNone(re.fullmatch(rule["pattern"], "-" + example), (cloud, field))
                for mark in bad[1:]:
                    for value in (mark + example, example[:1] + mark + example[1:], example + mark):
                        self.assertIsNone(re.fullmatch(rule["pattern"], value), (cloud, field, value))
        for field, value in (("name", "-agents"), ("name", "agents 1"), ("name", "door"), ("account", "1234; rm"),
                             ("place", "eu-central-1\n"), ("size", "--t3.small"), ("subnet", "subnet-$x"),
                             ("profile", "-p"), ("ssh_from", "0.0.0.0/0"), ("ssh_from", "198.51.100.0/23"),
                             ("ssh_from", "198.51.100.0/24"), ("ssh_from", "198.51.100.8/29"),
                             ("ssh_from", "203.0.113.9/24"), ("ssh_from", "100.64.0.7"), ("ssh_from", "10.0.0.0/24"),
                             ("ssh_from", "192.168.1.5"), ("ssh_from", "172.20.0.0/24"), ("disk_gb", "30"),
                             ("disk_gb", 4096), ("use", "agent;")):
            args = dict(self.base("aws"), step="open_ssh", ssh_from="203.0.113.9")
            args[field] = value
            with self.assertRaises(Refused, msg=(field, value)) as caught:
                self.call("cloud_step", **args)
            self.assertIn("Nothing ran", str(caught.exception), (field, value))
        # A range has two guards, the pattern of the data and the code: each one alone refuses it.
        for wide in ("198.51.100.0/23", "198.51.100.0/24", "198.51.100.8/29", "198.51.100.8/31"):
            self.assertIsNone(re.fullmatch(owner_mcp.CLOUD_RECIPES["values"]["ssh_from"]["pattern"], wide), wide)
        for wide in ("198.51.100.0/23", "198.51.100.0/24", "198.51.100.8/31", "0.0.0.0/0", "100.64.0.0/24"):
            with self.assertRaises(owner_mcp.Refused, msg=wide):
                owner_mcp.ssh_from_value(wide)
        self.assertEqual(owner_mcp.ssh_from_value("203.0.113.9"), "203.0.113.9/32")
        self.assertEqual(owner_mcp.ssh_from_value("203.0.113.9/32"), "203.0.113.9/32")
        for given in ("203.0.113.9", "203.0.113.9/32"):
            values = owner_mcp.cloud_values("aws", self.recipes["clouds"]["aws"],
                                            dict(self.base("aws"), step="open_ssh", ssh_from=given), "cloud_step",
                                            ("ssh_from",))
            self.assertEqual(values["ssh_from"], "203.0.113.9/32", given)
        private = self.folder / "id_ed25519"
        private.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n"
                           "-----END OPENSSH PRIVATE KEY-----\n")
        two = self.folder / "two.pub"
        two.write_text(self.KEY + "\n" + self.KEY + "\n")
        stranger = self.folder / "stranger.pub"     # another computer's key: it runs ssh-add -L first
        stranger.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFN0cmFuZ2VyS2V5Tm90T2ZUaGlzQ29tcHV0ZXI x\n")
        closed = self.folder / "closed.pub"         # a file that this computer cannot read (root reads each file)
        closed.write_text(self.KEY + "\n")
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o600)
        refusals = []
        for path in (private, two, self.folder / "none.pub", self.folder, stranger,
                     *((closed,) if os.geteuid() != 0 else ())):
            with self.assertRaisesRegex(Refused, "is not the public key of a key of this computer") as caught:
                self.call("cloud_step", **self.base("aws"), step="server", ssh_public_key_file=str(path))
            refusals.append(str(caught.exception).replace(str(path), "<path>"))
        self.assertEqual(len(set(refusals)), 1, refusals)          # no fact of a path but that it gives no key
        with self.assertRaisesRegex(Refused, "has no field"):
            self.call("cloud_step", **self.base("aws"), step="firewall", command="aws iam list-roles")
        self.assertEqual(self.sent(), [])
        # rule 3: a VPC ID that is no VPC ID stops the firewall step before create-security-group
        self.rules(self.cloud_rules("aws", vpcs={"Vpcs": [{"VpcId": "vpc-0a1b2c3d; rm -rf /"}]}))
        with self.assertRaisesRegex(Refused, "not a value that the recipe takes"):
            self.call("cloud_step", **self.base("aws"), step="firewall")
        self.assertFalse(any("create-security-group" in one["line"] for one in self.sent()))
        # an image with no owner in AWS's answer is no image of Canonical's: a fact that must be there
        group = {"GroupId": "sg-0a1b2c3d4e5f67890", "GroupName": f"founderizer-{self.NAME}",
                 "Tags": [{"Key": "founderizer-server", "Value": self.NAME}]}
        self.rules(self.cloud_rules("aws", groups=[group], image={"RootDeviceName": "/dev/sda1"}))
        with self.assertRaisesRegex(Refused, "did not give the owner of the image"):
            self.call("cloud_step", **self.base("aws"), step="server", ssh_public_key_file=str(self.key_file))
        self.assertFalse(any("run-instances" in one["line"] for one in self.sent()))

    def test_only_a_key_of_this_computer_goes_into_a_new_server(self):
        """**The step server takes the .pub of a key of this computer only** (`own_key`; the Door area's finding of 28
        November 2026, row A15): a key that the SSH agent holds (`ssh-add -L`, asked first), or the public half of a
        private key file of ~/.ssh (`ssh-keygen -y`). The .pub of any other key is refused before any program of the
        cloud runs. ssh-keygen gets the private key files of ~/.ssh only: a file with a .pub beside it, or whose first
        line says that it is a private key; no other file, no link and no file of another folder. Bug: a steered
        agent writes a stranger's key into a .pub, and the stranger gets SSH as root into a new server in the owner's
        cloud account, which can then get the fleet's Tailscale auth key."""
        other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFN0cmFuZ2VyS2V5Tm90T2ZUaGlzQ29tcHV0ZXI"
        stranger = self.folder / "stranger.pub"
        stranger.write_text(other + " x@example.invalid\n")
        server = dict(self.base("aws"), step="server")
        with self.assertRaisesRegex(Refused, "is not the public key of a key of this computer") as caught:
            self.call("cloud_step", **server, ssh_public_key_file=str(stranger))
        with self.assertRaises(owner_mcp.Refused) as none:         # the words of a path that is not there
            owner_mcp.public_key_line(str(self.folder / "none.pub"))
        self.assertEqual(str(caught.exception).replace(str(stranger), "<path>"),
                         str(none.exception).replace(str(self.folder / "none.pub"), "<path>"))
        self.assertEqual((self.sent(), self.key_checks()), ([], [["ssh-add", "-L"]]))
        # The agent holds no key now. ~/.ssh has two private key files of this test (never a real key), the
        # owner's other files, and a link to a key file of another folder.
        (self.folder / "ssh-keygen").write_text(f"#!{sys.executable}\n" + self.STAND_IN)
        (self.folder / "ssh-keygen").chmod(0o755)
        ssh = self.folder / "home" / ".ssh"
        ssh.mkdir()
        (ssh / "id_ed25519").write_text("a synthetic private key file of this test\n")
        (ssh / "id_ed25519.pub").write_text(self.KEY + " admin@example.invalid\n")
        (ssh / "deploy").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic, of this test\n")
        (ssh / "config").write_text("Host *\n  IdentitiesOnly yes\n")
        (ssh / "known_hosts").write_text(f"198.51.100.7 {self.KEY}\n")
        # a link to a private key file of another folder: a scan that follows it runs ssh-keygen on that file too
        (self.folder / "other-private").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic, elsewhere\n")
        (ssh / "elsewhere").symlink_to(self.folder / "other-private")
        group = {"GroupId": "sg-0a1b2c3d4e5f67890", "GroupName": f"founderizer-{self.NAME}",
                 "Tags": [{"Key": "founderizer-server", "Value": self.NAME}]}
        self.rules([{"has": ["ssh-add -L"], "exit": 1, "out": "The agent has no identities.\n"},
                    {"has": [f"-f {ssh / 'deploy'}"], "out": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIERlcGxveUtleU9m"
                                                             "VGhpc0NvbXB1dGVyT25seQ deploy@example.invalid\n"},
                    {"has": [f"-f {ssh / 'id_ed25519'}"], "out": self.KEY + " admin@example.invalid\n"}]
                   + self.cloud_rules("aws", groups=[group]))
        (self.folder / "calls.jsonl").unlink()
        with self.assertRaisesRegex(Refused, "is not the public key of a key of this computer"):
            self.call("cloud_step", **server, ssh_public_key_file=str(stranger))
        self.assertEqual(self.sent(), [])
        checks = [["ssh-add", "-L"], ["ssh-keygen", "-y", "-P", "", "-f", str(ssh / "deploy")],
                  ["ssh-keygen", "-y", "-P", "", "-f", str(ssh / "id_ed25519")]]
        self.assertEqual(self.key_checks(), checks)
        (self.folder / "calls.jsonl").unlink()
        made = self.call("cloud_step", **server, ssh_public_key_file=str(self.key_file))
        self.assertEqual(self.key_checks(), checks)
        run = [one for one in self.sent() if "run-instances" in one["line"]]
        self.assertEqual(len(run), 1, made)
        self.assertIn(f"  - {self.KEY}\n", "".join(run[0]["files"].values()))

    def test_a_check_by_name_keeps_the_servers_keys_and_a_check_by_host_keeps_none(self):
        """**The check of the server that the recipe made, by its name, keeps the key that its own SSH was shown
        under made@<address>, and each later SSH there checks the server against those keys alone** (`pin_made`); a
        check by host keeps none. That first SSH keeps the key in a new file of its own with no other known_hosts, so
        an old line or a pattern line of the owner's known_hosts is never kept (the Door area's read of 28 November
        2026), and the file goes after the check. Only a host with such keys gets the Tailscale auth key from a tool
        (`made_here`; the Door area's finding, row A14), and `next` gives authkey_file for it only. A marker line
        (@revoked) gives no key. Bug: a check by host, where a steered agent names any host, makes that host one that
        gets the auth key; a stale key of the owner's known_hosts is kept; or a later SSH to the made server takes
        another key."""
        host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEhvc3RLZXlPZlRoZU1hZGVTZXJ2ZXI"
        revoked = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFJldm9rZWRLZXlPZlRoaXNUZXN0"
        stale = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFN0YWxlS2V5T2ZBbk9sZFNlcnZlcg"
        (self.folder / "home" / ".ssh").mkdir(parents=True, exist_ok=True)       # the owner's own known_hosts
        (self.folder / "home" / ".ssh" / "known_hosts").write_text(f"198.51.100.7 {stale}\n198.51.100.* {stale}\n")
        # the first check by name: its SSH takes the key and then fails (255), and that pins nothing
        failed = {"has": ["sh -s", "HostKeyAlias=198.51.100.7"], "before": ["HostKeyAlias=198.51.100.7"], "exit": 255,
                  "err": "Connection closed by 198.51.100.7 port 22", "known": f"{{alias}} {host_key}\n"}
        self.rules([failed] + self.cloud_rules("aws") + [{"has": ["sh -s"], "out": self.READING, "known":
                                                          f"{{alias}} {host_key}\n@revoked {{alias}} {revoked}\n"}])
        for tool, args in self.journey("aws"):
            if args.get("step") == "check":
                break
            self.call(tool, **args)
        by_host = self.call("cloud_step", cloud="aws", step="check", host="203.0.113.20", ssh_user="ubuntu")
        self.assertFalse(owner_mcp.KNOWN_HOSTS.exists())
        self.assertNotIn("authkey_file", by_host["next"]["arguments"])
        self.assertIn("no tool sends it the Tailscale auth key", by_host["next"]["words"])
        with self.assertRaises(Refused):
            self.call("cloud_step", **self.base("aws"), step="check")
        self.assertFalse(owner_mcp.KNOWN_HOSTS.exists())
        by_name = self.call("cloud_step", **self.base("aws"), step="check")
        first = " ".join([one for one in self.sent() if one["argv"][0] == "ssh"][-1]["argv"])
        self.assertEqual(owner_mcp.KNOWN_HOSTS.read_text(), f"made@198.51.100.7 {host_key}\n")
        for option in ("-o GlobalKnownHostsFile=/dev/null", "-o HostKeyAlias=198.51.100.7", "-o UpdateHostKeys=no"):
            self.assertIn(option, first)
        fresh = re.search(r'UserKnownHostsFile="([^"]+)"', first).group(1)
        self.assertFalse(os.path.exists(os.path.dirname(fresh)), "the check's own file of keys stays")
        self.assertIn("authkey_file", by_name["next"]["arguments"])
        self.assertEqual((owner_mcp.made_here("198.51.100.7"), owner_mcp.made_here("203.0.113.20")), (True, False))
        self.call("cloud_step", **self.base("aws"), step="check")
        again = " ".join([one for one in self.sent() if one["argv"][0] == "ssh"][-1]["argv"])
        self.assertIn("-o StrictHostKeyChecking=accept-new", first)
        for option in ("-o HostKeyAlias=made@198.51.100.7", f'-o UserKnownHostsFile="{owner_mcp.KNOWN_HOSTS}"',
                       "-o StrictHostKeyChecking=yes"):
            self.assertIn(option, again)
        self.assertNotIn("accept-new", again)
        self.assertEqual(self.key_checks(), [["ssh-add", "-L"]])
        # The removal of the server drops its keys: the cloud can give the address to a new server later.
        self.call("cloud_remove", **self.base("aws"), step="server")
        self.assertEqual(owner_mcp.KNOWN_HOSTS.read_text().strip(), "")
        self.assertFalse(owner_mcp.made_here("198.51.100.7"))

    def test_no_recipe_proves_while_a_check_by_name_can_keep_a_server_that_this_mac_did_not_make(self):
        """The check by name keeps the keys of the server that the cloud's own program names (`pin_made`), and at
        Google a stranger can label an instance of a project of theirs with that name and give the owner's account a
        viewer's role there (the Door area's read of 28 November 2026, a known limit of OWNER-MCP.md). No recipe proves
        today, so the check by name refuses at each cloud. A bug here gives a recipe a proof date before the check keeps
        only a server that this Mac's own cloud_step made (a record on this Mac): then this test fails first."""
        self.assertEqual(SHIPPED_PROOFS, {cloud: None for cloud in SHIPPED_PROOFS})

    def test_one_step_sends_at_most_one_change(self):
        """Test 3 of design 9: each call of a whole new server and its removal, at each cloud, sends at most one
        command that changes or deletes, and the steps that change send exactly one. Bug: a step that makes two
        things."""
        for cloud in self.recipes["clouds"]:
            for tool, args, answer, sent in self.walk(cloud):
                changes = [one["argv"][:5] for one in sent if self.starts(one["argv"], self.CHANGES + self.DELETES,
                                                                          self.NAME)]
                expected = 0 if tool == "cloud_look" or args.get("step") == "check" else 1
                self.assertEqual(len(changes), expected, (cloud, tool, args, changes))
                if tool != "cloud_look" and args.get("step") != "check":
                    self.assertIn("did", answer, (cloud, args))
                if tool == "cloud_remove":                  # no read of a step that makes in a removal's answer
                    self.assertFalse([one["line"] for one in sent if any(w in one["line"] for w in (
                        "describe-instance-types", "ssm get-parameters", "describe-images", "list-skus",
                        "machine-types"))], (cloud, args))
                    self.assertEqual({s["tool"] for s in answer["steps"]}, {"cloud_remove"}, (cloud, args))
                if tool == "cloud_remove":                  # never a step that makes the removed thing again
                    order = [r["id"] for r in self.recipes["clouds"][cloud]["removals"]]
                    after = order[order.index(args["step"]) + 1:]
                    wanted = after[0] if after else None
                    self.assertEqual((answer["next"] or {}).get("arguments", {}).get("step"), wanted, (cloud, args))
                    self.assertNotIn("after_join", answer, (cloud, args))

    def test_the_next_of_a_removal_never_makes_the_server_again(self):
        """An agent that follows `next` from the removal of a server ends with nothing of the recipe left, also when
        the SSH rule is still there (a check that stopped, a join that did not run): at Google Cloud the chain is
        cloud_remove server, cloud_step close_ssh, cloud_remove firewall, and then nothing; at AWS a close_ssh after the
        server is gone gives the removal of the firewall as next, and one after the firewall has nothing to remove; and
        an Azure group that still shows while Azure deletes it gives cloud_look, not the same delete again. Bug: an
        agent that follows `next` rents the server again and lets SSH in to it, or is told to make a firewall."""
        for step in ("firewall", "server", "open_ssh"):
            self.call("cloud_step", **self.base("google"), step=step,
                      **{"server": {"ssh_public_key_file": str(self.key_file)},
                         "open_ssh": {"ssh_from": "203.0.113.9"}}.get(step, {}))
        chain, call = [], {"tool": "cloud_remove", "arguments": dict(self.base("google"), step="server")}
        while call:
            chain.append((call["tool"], call["arguments"]["step"]))
            self.assertLess(len(chain), 6, chain)
            call = self.call(call["tool"], **call["arguments"])["next"]
        self.assertEqual(chain, [("cloud_remove", "server"), ("cloud_step", "close_ssh"), ("cloud_remove", "firewall")])
        found = self.call("cloud_look", **self.base("google"))["found"]
        self.assertEqual([k for k, v in found.items() if v["there"]], [])
        for step in ("firewall", "server", "open_ssh"):
            self.call("cloud_step", **self.base("aws"), step=step,
                      **{"server": {"ssh_public_key_file": str(self.key_file)},
                         "open_ssh": {"ssh_from": "203.0.113.9"}}.get(step, {}))
        self.call("cloud_remove", **self.base("aws"), step="server")
        closed = self.call("cloud_step", **self.base("aws"), step="close_ssh")
        self.assertEqual((closed["next"]["tool"], closed["next"]["arguments"]["step"]), ("cloud_remove", "firewall"))
        self.assertIn("call cloud_look before that removal", closed["did"])     # a server not shown yet
        # After the firewall, a close_ssh has nothing to remove: the rule went with it, and no step makes the firewall.
        self.call("cloud_remove", **self.base("aws"), step="firewall")
        gone = self.call("cloud_step", **self.base("aws"), step="close_ssh")
        self.assertIn("nothing to remove", gone["did"])
        self.assertIsNone(gone["next"])
        self.rules(self.cloud_rules("azure", group_stays=True))
        for step in ("group", "firewall"):
            self.call("cloud_step", **self.base("azure"), step=step)
        gone = self.call("cloud_remove", **self.base("azure"), step="group")
        self.assertIn("still shows", gone["did"])
        self.assertEqual((gone["next"]["tool"], gone["next"]["arguments"].get("step")), ("cloud_look", None))

    def test_a_repeat_makes_no_second_server(self):
        """Test 4 of design 9: `server` twice (a retry after a lost answer) sends the command that makes a server
        once, and the second call says that it is there already; so does each other step. Bug: a retry rents
        twice."""
        makes = {"aws": "run-instances", "azure": "vm create", "google": "instances create"}
        for cloud, recipe in self.recipes["clouds"].items():
            for tool, args in self.journey(cloud)[1:]:
                if args.get("step") == "check":
                    break
                first = self.call(tool, **args)
                again = self.call(tool, **args)
                self.assertIn("there already", again["did"], (cloud, args))
                self.assertNotIn("there already", first["did"], (cloud, args))
            self.assertEqual(sum(makes[cloud] in one["line"] for one in self.sent()), 1, cloud)

    def test_a_removal_takes_only_a_marked_thing(self):
        """Test 5 of design 9: an AWS instance with the name's tag and another client token, an AWS security group
        with no tag of the recipe, an Azure resource group that holds one resource of another name or has no tag, a
        Google Cloud rule with another description, and a Google Cloud instance with no label: each removal is refused
        by name, and no delete is sent. Bug: a delete by name."""
        other = {"InstanceId": "i-0fedcba987654321f", "ClientToken": "someone-else", "State": {"Name": "running"}}
        untagged = {"GroupId": "sg-0fedcba987654321f", "GroupName": f"founderizer-{self.NAME}", "Tags": []}
        group = {"id": f"/subscriptions/{self.WHERE['azure'][0]}/resourceGroups/founderizer-{self.NAME}",
                 "tags": {"founderizer-server": self.NAME}}
        rule = {"name": f"founderizer-{self.NAME}-closed", "description": "the network team's rule"}
        for cloud, step, changed, said in (
                ("aws", "server", {"reservations": [{"Instances": [other]}]}, "i-0fedcba987654321f"),
                ("aws", "firewall", {"groups": [untagged]}, "sg-0fedcba987654321f"),
                ("azure", "group", {"group_now": group, "resources": [{"name": f"{self.NAME}-nsg"},
                                                                      {"name": "billing-db"}]}, "billing-db"),
                ("azure", "group", {"group_now": dict(group, tags={})}, "without this recipe's mark"),
                ("google", "firewall", {"rules_now": [rule]}, "without this recipe's mark"),
                ("google", "server", {"instance_now": {"name": self.NAME, "labels": {}}},
                 "without this recipe's mark")):
            self.rules(self.cloud_rules(cloud, **changed))
            (self.folder / "calls.jsonl").unlink(missing_ok=True)
            with self.assertRaisesRegex(Refused, said, msg=(cloud, step)):
                self.call("cloud_remove", **self.base(cloud), step=step)
            self.assertFalse([one["argv"] for one in self.sent() if self.starts(one["argv"], self.DELETES, self.NAME)],
                             (cloud, step))

    def test_a_missing_program_a_sign_out_and_another_account_stop_before_any_change(self):
        """Test 6 of design 9: the program is not there, its sign-in ended (AWS's status 253, Azure's words, an empty
        list of gcloud), or it is signed in to another account: the refusal has the admin's own step, no later
        command is sent, and no refusal asks for a key or a token. Bug: the step goes on."""
        for cloud, program in (("aws", "aws"), ("azure", "az"), ("google", "gcloud")):
            recipe = self.recipes["clouds"][cloud]
            cases = [({"identity": None}, "signed_out")]
            if cloud == "aws":
                cases.append(({"identity": {"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:user/x"}},
                              "999999999999"))
            if cloud == "azure":
                cases.append(({"identity": {"id": "99999999-1111-2222-3333-444444444444", "user": {"name": "x"}}},
                              "99999999-1111-2222-3333-444444444444"))
            for changed, said in cases:
                rules = self.cloud_rules(cloud, **({k: v for k, v in changed.items() if v is not None}))
                if changed["identity"] is None:                 # the program's own sign-out
                    signed_out = {"aws": {"exit": 253, "err": "Unable to locate credentials."},
                                  "azure": {"exit": 1, "err": "ERROR: Please run 'az login' to setup account."},
                                  "google": {"out": []}}[cloud]
                    rules.insert(1, dict(signed_out, has=[{"aws": "sts get-caller-identity", "azure": "account show",
                                                           "google": "auth list"}[cloud]]))
                self.rules(rules)
                (self.folder / "calls.jsonl").unlink(missing_ok=True)
                with self.assertRaises(Refused) as caught:
                    self.call("cloud_step", **self.base(cloud), step=recipe["steps"][0]["id"])
                words = str(caught.exception)
                self.assertIn(recipe["signed_out"] if said == "signed_out" else said, words, cloud)
                self.assertIsNone(re.search(r"access key|secret|token|password", words, re.I), words)
                self.assertEqual(len(self.sent()), 2, (cloud, [one["line"] for one in self.sent()]))
            (self.folder / program).unlink()
            (self.folder / "calls.jsonl").unlink(missing_ok=True)
            with self.assertRaises(Refused) as caught:
                self.call("cloud_look", **self.base(cloud))
            self.assertIn(recipe["missing"], str(caught.exception))
            self.assertEqual(self.sent(), [])

    def test_an_unproved_cloud_is_refused_and_a_proved_one_is_not(self):
        """Test 7 of design 9: a cloud with no `proved` date is refused by each tool before any program runs, and the
        same cloud with a date is read. Bug: a recipe reaches the admins before its live proof."""
        for cloud in self.recipes["clouds"]:
            (self.folder / "calls.jsonl").unlink(missing_ok=True)
            self.recipes["clouds"][cloud]["proved"] = None
            for tool, args in self.journey(cloud) + [("cloud_look", {"cloud": cloud})]:
                with self.assertRaisesRegex(Refused, "does not offer servers", msg=(cloud, tool)):
                    self.call(tool, **args)
            self.assertEqual(self.sent(), [])
            self.recipes["clouds"][cloud]["proved"] = "2026-12-01"
            self.assertEqual(self.call("cloud_look", cloud=cloud)["recipe"]["proved"], "2026-12-01")
            self.assertEqual(self.call("cloud_look", **self.base(cloud))["next"]["arguments"]["step"],
                             self.recipes["clouds"][cloud]["steps"][0]["id"])

    def test_the_check_gives_stop_wait_or_ready_as_the_apps_check_does(self):
        """Test 8 of design 9: readings give stop (Debian 11, a sudo that asks for a password, 1 GB for agents),
        wait (cloud-init runs) or ready, by the rules of the app's `ServerCheck.verdict`; the check runs the script on
        standard input over the admin's own SSH; and a ready server is joined next by add_machine, or install_hub for
        a hub. Bug: the two checks say different things of one server, or the check sends the agent to a wrong
        tool."""
        good = owner_mcp.server_reading(self.READING)
        self.assertEqual(owner_mcp.server_verdict(good), ("ready", "Ubuntu 24.04 · 2 GB · x86"))
        for change, use, verdict in (({"os_id": "debian", "os_version": "11"}, "agent", "stop"),
                                     ({"sudo": "password"}, "agent", "stop"), ({"sudo": "none"}, "agent", "stop"),
                                     ({"memory_mb": "980"}, "agent", "stop"), ({"memory_mb": "980"}, "hub", "stop"),
                                     ({"memory_mb": "1800"}, "hub", "ready"),
                                     ({"disk_free_mb": "9000"}, "agent", "stop"), ({"arch": "armv7l"}, "agent", "stop"),
                                     ({"systemd": "no"}, "agent", "stop"), ({"cloud_init": "running"}, "agent", "wait"),
                                     ({"dpkg_lock": "yes"}, "agent", "wait")):
            text = self.READING
            for key, value in change.items():
                text = re.sub(rf"^{key}=.*$", f"{key}={value}", text, flags=re.M)
            self.assertEqual(owner_mcp.server_verdict(owner_mcp.server_reading(text), use)[0], verdict, (change, use))
        unreached = self.READING.replace("reach=claude.ai yes", "reach=claude.ai no").replace(
            "reach=chatgpt.com yes", "reach=chatgpt.com no")
        self.assertEqual(owner_mcp.server_verdict(owner_mcp.server_reading(unreached), "agent")[0], "stop")
        self.assertEqual(owner_mcp.server_verdict(owner_mcp.server_reading(unreached), "hub")[0], "ready")
        self.assertIsNone(owner_mcp.server_reading(self.READING.replace("end=yes", "")))
        done = self.call("cloud_step", cloud="aws", step="check", host="203.0.113.20", ssh_user="ubuntu")
        self.assertEqual((done["verdict"], done["next"]["tool"], done["next"]["arguments"]["host"]),
                         ("ready", "add_machine", "203.0.113.20"))
        self.assertIn("Ports 80 and 443 stay open as they are.", done["changes"])
        self.assertIn("EC2 Instance Connect", done["changes"])          # a server that the company has already
        hub_check = self.call("cloud_step", cloud="aws", step="check", host="203.0.113.20", ssh_user="ubuntu",
                              use="hub")
        self.assertEqual(hub_check["next"]["tool"], "install_hub")
        sent = self.sent()[-1]
        self.assertEqual((sent["argv"][0], sent["argv"][-2:], sent["stdin"]),
                         ("ssh", ["ubuntu@203.0.113.20", "sh -s"], owner_mcp.SERVER_CHECK))
        self.rules([{"has": ["sh -s"], "out": self.READING.replace("cloud_init=done", "cloud_init=running")}])
        waits = self.call("cloud_step", cloud="aws", step="check", host="203.0.113.20", ssh_user="ubuntu")
        self.assertEqual((waits["verdict"], waits["next"]["arguments"]["step"]), ("wait", "check"))
        # The same floor stops the step server before it rents a size that the check would stop later.
        self.rules(self.cloud_rules("aws", memory=1024, groups=[{
            "GroupId": "sg-0a1b2c3d4e5f67890", "GroupName": f"founderizer-{self.NAME}",
            "Tags": [{"Key": "founderizer-server", "Value": self.NAME}]}]))
        with self.assertRaisesRegex(Refused, "1024 MB of memory, and a server for agents needs about 2 GB"):
            self.call("cloud_step", **self.base("aws"), step="server", size="t3.micro",
                      ssh_public_key_file=str(self.key_file))
        self.assertFalse(any("run-instances" in one["line"] for one in self.sent()))
        # At Azure a restriction of the place stops the step server before its cost; one of a zone does not, because
        # the recipe's VM has no zone (Microsoft's list-skus with --all shows both).
        for restrictions, stops in (([{"type": "Location", "reasonCode": "NotAvailableForSubscription"}], True),
                                    ([{"type": "Zone", "reasonCode": "NotAvailableForSubscription"}], False)):
            (self.folder / "calls.jsonl").unlink(missing_ok=True)
            self.rules(self.cloud_rules("azure", restrictions=restrictions))
            for step in ("group", "firewall"):
                self.call("cloud_step", **self.base("azure"), step=step)
            server = dict(self.base("azure"), step="server", ssh_public_key_file=str(self.key_file))
            if stops:
                with self.assertRaisesRegex(Refused, "NotAvailableForSubscription"):
                    self.call("cloud_step", **server)
            else:
                self.call("cloud_step", **server)
            self.assertEqual(any("vm create" in one["line"] for one in self.sent()), not stops, restrictions)
            self.assertTrue(all("--all" in one["argv"] for one in self.sent() if "list-skus" in one["line"]))

    @needs_the_apps
    def test_the_check_script_is_the_apps_word_for_word(self):
        """Test 8 of design 9, its second half: SERVER_CHECK is `ServerCheck.script` of the Mac app, so that the
        check before a join through these tools and the app's own check read a server with the same script. Bug: one
        of the two changes and the other does not."""
        swift = (HERE / "app" / "Sources" / "FleetCore" / "ServerCheck.swift").read_text()
        start = swift.index('public static let script = #"""\n') + len('public static let script = #"""\n')
        body = swift[start:swift.index('\n    """#', start)]
        self.assertEqual("\n".join(line[4:] if line.startswith("    ") else line.strip()
                                   for line in body.split("\n")), owner_mcp.SERVER_CHECK)
        self.assertEqual(tuple(re.findall(r'"([a-z]+\.(?:com|ai))"', swift.split("static let hosts =")[1]
                                          .split("\n")[0])), owner_mcp.CHECK_HOSTS)
        # and the rules of the verdict that stand as values in Swift: the floors, the machines and the systems
        floors = {name: (int(eval(mb, {})), words) for name, mb, words in re.findall(
            r'static let (\w+) = \(megabytes: ([0-9 *]+), words: "([^"]+)"\)', swift)}
        self.assertEqual(floors, {"hubMemory": owner_mcp.CHECK_MEMORY["hub"],
                                  "agentMemory": owner_mcp.CHECK_MEMORY["agent"], "freeDisk": owner_mcp.CHECK_DISK})
        self.assertEqual(dict(re.findall(r'"(\w+)": "(\w+)"', swift.split("static let architectures =")[1]
                                         .split("\n")[0])), owner_mcp.CHECK_ARCHITECTURES)
        install = (HERE / "app" / "Sources" / "FleetCore" / "MachineInstall.swift").read_text()
        takes = install.split("public static let joinTakes =")[1].split("public static let hubTakes")[0]
        self.assertEqual(tuple(re.findall(r'System\(id: "(\w+)", version: "([0-9.]+)", name: "(\w+)"\)', takes)),
                         owner_mcp.CHECK_SYSTEMS)
        self.assertIn("public static let hubTakes = joinTakes", install)

    def test_no_secret_goes_into_a_cloud_command(self):
        """Test 9 of design 9: no tool of the three has a field for the Tailscale key or any other credential, and the
        file of each server command holds only the server's name and the type and the key of the one public key (not
        its comment); the file is gone after the command. Bug: the key in the cloud's metadata, or a key's comment
        (often a person's address) sent to the cloud."""
        for t in owner_mcp.tools():
            if t["name"].startswith("cloud_"):
                fields = set(t["inputSchema"]["properties"])
                self.assertEqual({f for f in fields if re.search(r"key|token|secret|password|auth", f)},
                                 {"ssh_public_key_file"} & fields, t["name"])
        expected = {"aws": f"#cloud-config\nhostname: {self.NAME}\nssh_authorized_keys:\n  - {self.KEY}\n",
                    "azure": f"{self.KEY}\n", "google": f"ubuntu:{self.KEY}\n"}
        for cloud in self.recipes["clouds"]:
            for _tool, args, _answer, sent in self.walk(cloud):
                for one in sent:
                    self.assertNotIn("admin@example.invalid", json.dumps(one), cloud)
                    self.assertNotIn(str(self.key_file), one["argv"], cloud)
                    if args.get("step") == "server" and one["files"]:
                        self.assertEqual(list(one["files"].values()), [expected[cloud]], cloud)
                        self.assertFalse(any(os.path.exists(path) for path in one["files"]), cloud)
            self.assertTrue(any(one["files"] for one in self.sent()), cloud)

    def test_the_new_server_has_no_identity_and_no_open_ssh(self):
        """Test 10 of design 9: the server command of Azure has --nsg-rule NONE, of Google Cloud --no-service-account
        and --no-scopes, and of AWS no instance profile; the one rule that lets anything in is TCP 22 from ssh_from,
        and the only rule for 0.0.0.0/0 denies. Bug: a flag lost in an edit, which leaves SSH open to every address or
        gives each program on the server the cloud's credentials."""
        servers = {c: next(s["argv"] for s in r["steps"] if s["id"] == "server")
                   for c, r in self.recipes["clouds"].items()}
        self.assertNotIn("--iam-instance-profile", servers["aws"])
        self.assertIn("HttpTokens=required,HttpEndpoint=enabled", servers["aws"])
        nsg = servers["azure"].index("--nsg-rule")
        self.assertEqual(servers["azure"][nsg + 1], "NONE")
        self.assertNotIn("--assign-identity", servers["azure"])
        self.assertTrue({"--no-service-account", "--no-scopes"} <= set(servers["google"]))
        for cloud in self.recipes["clouds"]:
            for argv in self.recipe_commands(cloud):
                if "0.0.0.0/0" in " ".join(argv):
                    self.assertIn("--action=DENY", argv, argv)
            lets_in = 0
            for _tool, args, _answer, sent in self.walk(cloud):
                for one in sent:
                    argv, line = one["argv"], one["line"]
                    if argv[:3] == ["aws", "ec2", "authorize-security-group-ingress"] or \
                            argv[:5] == ["az", "network", "nsg", "rule", "create"] or "--action=ALLOW" in argv:
                        lets_in += 1
                        self.assertIn("203.0.113.9/32", line)
                        self.assertNotIn("0.0.0.0/0", line)
                        self.assertTrue({"22", "--rules=tcp:22"} & set(argv), argv)
                    if args.get("step") == "server" and self.starts(argv, self.CHANGES, self.NAME):
                        literal = {w for w in servers[cloud] if not owner_mcp.CLOUD_PLACE.search(w)}
                        self.assertEqual(literal - set(argv), set(), cloud)
            self.assertEqual(lets_in, 1, cloud)

    def test_the_look_shows_the_state_and_next_and_runs_no_change(self):
        """cloud_look with cloud alone needs no program; with name it gives next the call of the first step that is
        not done, with its command as it would run; and after the SSH rule, next is the check and after_join is
        close_ssh. Bug: the look sends a command that changes, or next skips a step."""
        recipe = self.call("cloud_look", cloud="azure")
        self.assertEqual([s["id"] for s in recipe["steps"]], ["group", "firewall", "server", "open_ssh", "check",
                                                              "join", "close_ssh"])
        self.assertEqual(self.sent(), [])
        for cloud in self.recipes["clouds"]:
            for tool, args, answer, sent in self.walk(cloud):
                if tool == "cloud_look":
                    first = self.recipes["clouds"][cloud]["steps"][0]
                    self.assertEqual(answer["next"]["arguments"]["step"], first["id"])
                    self.assertTrue(self.starts(answer["next"]["command"], self.CHANGES, self.NAME), answer["next"])
                    self.assertFalse([1 for one in sent if self.starts(one["argv"], self.CHANGES + self.DELETES,
                                                                       self.NAME)], cloud)
                if args.get("step") == "open_ssh":
                    self.assertEqual(answer["next"]["arguments"]["step"], "check", cloud)
                    self.assertEqual(answer["after_join"]["arguments"]["step"], "close_ssh", cloud)

    def test_a_read_that_fails_after_a_change_says_that_the_change_was_sent(self):
        """When the step's command ended with 0 and a read after it fails, the answer says that the cloud took the
        change, gives the read's words, and for a server that it costs money; and a make command whose thing the cloud
        does not show yet sends the agent to cloud_look, not to the same step. Bug: a server runs and costs money, and
        the agent reads "Nothing was changed" or sends the step again."""
        group = {"GroupId": "sg-0a1b2c3d4e5f67890", "GroupName": f"founderizer-{self.NAME}",
                 "Tags": [{"Key": "founderizer-server", "Value": self.NAME}]}
        server = dict(self.base("aws"), step="server", ssh_public_key_file=str(self.key_file))
        self.rules(self.cloud_rules("aws", groups=[group], made={"exit": 254, "err": "RequestLimitExceeded"}))
        with self.assertRaises(Refused) as caught:
            self.call("cloud_step", **server)
        words = str(caught.exception)
        for said in ("ran and ended with 0", "RequestLimitExceeded", "costs money", "Call cloud_look"):
            self.assertIn(said, words)
        self.assertNotIn("Nothing was changed", words)
        (self.folder / "calls.jsonl").unlink()
        self.rules(self.cloud_rules("aws", groups=[group], made={"out": "<html>Bad gateway</html>"}))
        with self.assertRaises(Refused) as caught:
            self.call("cloud_step", **server)
        self.assertIn("not JSON", str(caught.exception))
        self.assertNotIn("nothing was changed", str(caught.exception).lower())
        (self.folder / "calls.jsonl").unlink()
        self.rules(self.cloud_rules("aws", groups=[group], made={"out": {"Reservations": []}}))
        answer = self.call("cloud_step", **server)
        self.assertIn("does not show", answer["did"])
        self.assertEqual((answer["next"]["tool"], answer["next"]["arguments"].get("step")), ("cloud_look", None))
        # close_ssh and cloud_remove: a read after their command fails
        (self.folder / "calls.jsonl").unlink()
        self.rules(self.cloud_rules("aws"))
        for step in ("firewall", "server", "open_ssh"):
            self.call("cloud_step", **self.base("aws"), step=step,
                      **{"server": {"ssh_public_key_file": str(self.key_file)},
                         "open_ssh": {"ssh_from": "203.0.113.9"}}.get(step, {}))
        failing = [{"has": [read], "after": [command], "exit": 254, "err": "ThrottlingException"}
                   for read, command in (("describe-security-group-rules", "revoke-security-group-ingress"),
                                         ("describe-instances", "terminate-instances"))]
        self.rules(failing + self.cloud_rules("aws"))
        for tool, step in (("cloud_step", "close_ssh"), ("cloud_remove", "server")):
            with self.assertRaises(Refused, msg=step) as caught:
                self.call(tool, **self.base("aws"), step=step)
            self.assertIn("ran and ended with 0", str(caught.exception), step)
            self.assertNotIn("nothing was changed", str(caught.exception).lower(), step)
        # a removal whose command fails: the same removal again when its cause is gone
        self.rules([{"has": ["delete-security-group"], "exit": 254, "err": "DependencyViolation"}] +
                   self.cloud_rules("aws"))
        with self.assertRaisesRegex(Refused, "DependencyViolation.*When the cause is gone, send the same "
                                             "cloud_remove again\\.$"):
            self.call("cloud_remove", **self.base("aws"), step="firewall")

    def test_a_server_in_a_subnet_is_read_and_removed_in_that_subnet(self):
        """A server made with subnet has its firewall in the subnet's network, so each call, cloud_remove too, reads
        that network and not the default one. Bug: the firewall in the company's network is "not there" for its
        removal and stays, or a region with no default VPC refuses each removal."""
        self.rules(self.cloud_rules("aws", vpcs={"Vpcs": []}) + self.cloud_rules("google") +
                   [{"has": ["sh -s"], "out": self.READING}])
        for cloud, subnet, network in (("aws", "subnet-0a1b2c3d4e5f67890", "Values=vpc-0fedcba987654321f"),
                                       ("google", "servers", "network~/company-net$")):
            done = self.walk(cloud, subnet=subnet)
            sent = [one for _t, _a, _r, calls in done for one in calls]
            self.assertFalse([one["line"] for one in sent if "describe-vpcs" in one["line"]], cloud)
            reads = [one for one in sent if "describe-security-groups" in one["line"] or "rules list" in one["line"]]
            self.assertTrue(reads and all(network in one["line"] for one in reads), cloud)
            self.assertTrue(any(self.starts(one["argv"], self.DELETES, self.NAME) and
                                ("delete-security-group" in one["line"] or "-closed" in one["line"]) for one in sent),
                            cloud)
            make = next(one["argv"] for one in sent if self.starts(one["argv"], self.CHANGES, self.NAME) and
                        ("run-instances" in one["line"] or "instances create" in one["line"]))
            self.assertIn(subnet, make, cloud)
        # a removal with no subnet finds nothing in the default network, and says to give the server's subnet
        self.rules(self.cloud_rules("aws"))
        self.assertIn("with the same subnet",
                      self.call("cloud_remove", **self.base("aws"), step="firewall")["did"])
        self.assertNotIn("same subnet", self.call("cloud_remove", **self.base("aws"), step="firewall",
                                                  subnet="subnet-0a1b2c3d4e5f67890")["did"])
        tool = next(t for t in owner_mcp.tools() if t["name"] == "cloud_remove")
        self.assertIn("Give the subnet that the server was made with", tool["description"])

    def test_the_program_is_found_in_absolute_folders_only(self):
        """`cloud_which` takes the cloud's program from an absolute folder of the PATH only: no PATH, an empty one, an
        empty part and a relative part are not the working folder, where `shutil.which` would find it. Bug: a file named
        aws in the AI client's working folder, which an agent or a cloned repository can write, runs with the admin's
        cloud login."""
        work = self.folder / "work"
        work.mkdir()
        (work / "aws").write_text("#!/bin/sh\necho x\n")
        (work / "aws").chmod(0o755)
        here = os.getcwd()
        os.chdir(work)
        self.addCleanup(os.chdir, here)
        for path in ("", ":", ".", "bin", "./"):
            with patch.dict(os.environ, {"PATH": path}):
                self.assertIsNone(owner_mcp.cloud_which("aws"), path)
        with patch.dict(os.environ, {"PATH": "."}):
            self.assertIsNotNone(shutil.which("aws"))           # the place that cloud_which does not take
        environment = {k: v for k, v in os.environ.items() if k != "PATH"}
        with patch.dict(os.environ, environment, clear=True):
            self.assertIsNone(owner_mcp.cloud_which("aws"))
        with patch.dict(os.environ, {"PATH": f"/no/such/folder::.:{self.folder}"}):
            self.assertEqual(owner_mcp.cloud_which("aws"), os.path.join(str(self.folder), "aws"))

    def test_ssh_is_found_in_absolute_folders_only(self):
        """`ssh` starts the ssh of an absolute folder of the PATH (`cloud_which`): an empty or a relative part before it
        is not the working folder, and with no absolute folder that holds ssh nothing starts. ssh gets the absolute
        folders of the PATH only (`absolute_path`). Bug: an empty or a relative part of the PATH before /usr/bin, and a
        program named ssh in the AI client's working folder, which an agent or a cloned repository can write, gets
        add_machine's Tailscale key on its standard input; or ssh gets that PATH, and the shell of a ProxyCommand of
        the owner's SSH configuration runs a program of that folder."""
        work = self.folder / "work"
        work.mkdir()
        took = work / "took"
        (work / "ssh").write_text(f"#!/bin/sh\ncat > '{took}'\n")
        (work / "ssh").chmod(0o755)
        secret = self.folder / "auth-key"
        secret.write_text("tskey-auth-example-only\n")
        here = os.getcwd()
        os.chdir(work)
        self.addCleanup(os.chdir, here)
        for path in (f":{self.folder}", f".:{self.folder}", f"./:{self.folder}"):
            with patch.dict(os.environ, {"PATH": path}), open(secret) as stdin:
                owner_mcp.ssh("server.example.invalid", "admin", "sh -s", stdin=stdin)
        for path in ("", ":", ".", "./"):
            with patch.dict(os.environ, {"PATH": path}), open(secret) as stdin, \
                    self.assertRaises(owner_mcp.Refused) as said:
                owner_mcp.ssh("server.example.invalid", "admin", "sh -s", stdin=stdin)
            self.assertIn("ssh is in no folder of the PATH", str(said.exception), path)
        self.assertFalse(took.exists(), "the ssh of the working folder got the key")
        calls = [json.loads(line) for line in open(self.folder / "calls.jsonl")]
        self.assertEqual([call["stdin"] for call in calls], ["tskey-auth-example-only\n"] * 3)
        # ssh's own PATH, which its shell searches for a ProxyCommand or a Match exec: the absolute folders only
        seen = self.folder / "seen"
        seen.mkdir()
        (seen / "ssh").write_text(f"#!/bin/sh\nprintf '%s' \"$PATH\" > '{seen / 'path'}'\n")
        (seen / "ssh").chmod(0o755)
        with patch.dict(os.environ, {"PATH": f":.:./bin:{seen}::{self.folder}:"}):
            owner_mcp.ssh("server.example.invalid", "admin", "sh -s")
        self.assertEqual((seen / "path").read_text(), f"{seen}:{self.folder}")

    def test_the_look_names_what_lets_any_cloud_program_in(self):
        """The notes of a look name what the recipe does not change and the admin must know: a Google Cloud rule that
        lets SSH in from every address before the recipe's rule that denies, and a role of AWS on a server that the
        company has already, which each program there can use. Bug: the server is open to everybody, or an agent there
        reaches the company's cloud, and nothing says so."""
        closed = {"name": f"founderizer-{self.NAME}-closed", "description": f"founderizer-server={self.NAME}"}
        wide = {"name": "allow-ssh-all", "direction": "INGRESS", "priority": 100, "sourceRanges": ["0.0.0.0/0"],
                "allowed": [{"IPProtocol": "tcp", "ports": ["20-25"]}]}
        self.rules(self.cloud_rules("google", rules_now=[closed, wide]))
        notes = self.call("cloud_look", **self.base("google"))["notes"]
        self.assertTrue([n for n in notes if "allow-ssh-all" in n and "It wins over" in n], notes)
        role = "arn:aws:iam::123456789012:instance-profile/web"
        self.rules([{"has": ["describe-instances --instance-ids i-0123456789abcdef0"], "out": {"Reservations": [
            {"Instances": [{"State": {"Name": "running"}, "PublicIpAddress": "198.51.100.30",
                            "IamInstanceProfile": {"Arn": role}}]}]}}] + self.cloud_rules("aws"))
        seen = self.call("cloud_look", cloud="aws", instance="i-0123456789abcdef0", account="123456789012",
                         place="eu-central-1")
        self.assertTrue(any(role in n for n in seen["notes"]), seen["notes"])
        self.assertEqual((seen["next"]["arguments"]["step"], seen["next"]["arguments"]["host"]),
                         ("check", "198.51.100.30"))
        self.assertFalse([1 for one in self.sent() if self.starts(one["argv"], self.CHANGES + self.DELETES,
                                                                   self.NAME)])


class OwnFirewallRules(unittest.TestCase):
    """**A firewall that was on before the install keeps its own rules**, so the check before the install reads whether
    they let SSH in from the internet, and says so. `SERVER_CHECK` runs under this machine's own shells and awk, on a
    folder that stands for a server; its `ufw` prints a listing in the form of ufw 0.36, and nothing of this machine's
    firewall is read."""

    SSH, SSH6, WEB = "22/tcp", "22/tcp (v6)", "80,443/tcp"
    ANY, ANY6 = "Anywhere", "Anywhere (v6)"
    OURS = [("Anywhere on tailscale0", "ALLOW IN", ANY, "fleet tailscale"),
            ("Anywhere (v6) on tailscale0", "ALLOW IN", ANY6, "fleet tailscale")]

    def setUp(self):
        self.folder = pathlib.Path(tempfile.mkdtemp(prefix="fleet-firewall-"))
        self.addCleanup(shutil.rmtree, str(self.folder), True)
        for path in ("bin", "root/etc/ufw"):
            (self.folder / path).mkdir(parents=True)
        (self.folder / "root/etc/ufw/ufw.conf").write_text("ENABLED=yes\nLOGLEVEL=low\n")
        # no test of this class asks the internet or this machine's own programs for more than their words
        for name, body in (("curl", "exit 7"), ("wget", "exit 4"), ("tailscale", "exit 1"), ("cloud-init", "exit 1"),
                           ("ss", "echo 'tcp   LISTEN 0 4096   0.0.0.0:22   0.0.0.0:*'"),
                           # ufw speaks the language of LANGUAGE first, as each program with gettext does
                           ("ufw", 'echo "$(id -u) $LC_ALL $*" >>"$ASKED"\n[ -z "$LANGUAGE" ] || exec echo Estado: '
                                   'activo\ncat "$LISTING"\nexit "${UFW_EXIT:-0}"')):
            self.program(name, body)

    def program(self, name, body):
        path = self.folder / "bin" / name
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)

    def listing(self, rules, default="deny"):
        """`ufw status verbose` of these rules: (to, action, from) and maybe a comment."""
        return (f"Status: active\nLogging: on (low)\nDefault: {default} (incoming), allow (outgoing), disabled (routed)\n"
                "New profiles: skip\n\n"
                f"{'To':<26} {'Action':<12}From\n{'--':<26} {'------':<12}----\n"
                + "".join(f"{to:<26} {does:<12}{source:<26}{' # ' + more[0] if more else ''}\n"
                          for to, does, source, *more in rules) + "\n")

    def check(self, listing, login="root", port=22, shell=SHELLS[-1], on="active", **env):
        """The script's answer about the rules, and what it asked ufw, as root or as a user with sudo. `port`: the port
        of the server that this SSH session came in on, None where the session names none."""
        asked = self.folder / "asked"
        asked.write_text("")
        (self.folder / "listing").write_text(listing)
        uid = 0 if login == "root" else 1000
        self.program("id", f'case "$1" in -u) echo "${{AS_ROOT:-{uid}}}" ;; -un) echo {login} ;; '
                           f'-nG) echo "{login} sudo" ;; esac')
        self.program("sudo", {"nopasswd": '[ "$1" = -n ] || exit 9\nshift\nAS_ROOT=0 exec "$@"'}.get(
            login, "echo 'sudo: a password is required' >&2\nexit 1"))
        env = {"PATH": f"{self.folder / 'bin'}:/usr/bin:/bin", "FOUNDERIZER_CHECK_ROOT": str(self.folder / "root"),
               "ASKED": str(asked), "LISTING": str(self.folder / "listing"), **env}
        if port:
            env["SSH_CONNECTION"] = f"198.51.100.7 50122 203.0.113.9 {port}"
        done = subprocess.run([shell, "-s"], input=owner_mcp.SERVER_CHECK, env=env, capture_output=True, text=True,
                              timeout=60)
        self.assertEqual((done.returncode, done.stdout.splitlines()[-1]), (0, "end=yes"), done.stderr)
        self.assertIn(f"ufw={on}", done.stdout.splitlines())
        return re.findall(r"^ufw_ssh=(.*)$", done.stdout, re.M), asked.read_text().splitlines()

    def test_the_check_reads_whether_the_own_rules_let_ssh_in(self):
        """Each form of a rule that decides about SSH, as ufw prints it, on a server that has the install's own rules
        already and on one before its first install, whose listing may hold no "(v6)" at all. Bugs: the check knew that
        the firewall is on, said nothing of its rules, and the line under it promised that SSH leaves the internet; and
        a rule that closes SSH over IPv4 alone counted as closed where the default lets IPv6 in."""
        SSH, SSH6, WEB, ANY, ANY6 = self.SSH, self.SSH6, self.WEB, self.ANY, self.ANY6
        for name, want, rules, more in (
                ("the profile OpenSSH", "open", [("22/tcp (OpenSSH)", "ALLOW IN", ANY)], {}),
                ("port 22 of both protocols", "open", [("22", "ALLOW IN", ANY)], {}),
                ("a limit", "open", [(SSH, "LIMIT IN", ANY)], {}),
                ("IPv6 only", "open", [(SSH6, "ALLOW IN", ANY6)], {}),
                ("the profile over IPv6 only", "open", [("22/tcp (OpenSSH (v6))", "ALLOW IN", ANY6)], {}),
                ("a list", "open", [("22,80/tcp", "ALLOW IN", ANY)], {}),
                ("a range", "open", [("20:30/tcp", "ALLOW IN", ANY)], {}),
                ("every port", "open", [("Anywhere", "ALLOW IN", ANY)], {}),
                ("a rule that writes a log", "open", [(SSH, "ALLOW IN", ANY + "                   (log)")], {}),
                ("a default that allows", "open", [], {"default": "allow"}),
                ("a default that allows, closed over IPv4 only", "open", [(SSH, "DENY IN", ANY)],
                 {"default": "allow", "first": "unknown"}),
                ("closed over IPv4, open over IPv6", "open", [(SSH, "DENY IN", ANY), (SSH6, "ALLOW IN", ANY6)], {}),
                ("the port of this session", "open", [("2222/tcp", "ALLOW IN", ANY)], {"port": 2222}),
                ("a comment that names another rule", "open", [(SSH, "ALLOW IN", ANY, "x DENY IN 203.0.113.4")], {}),
                ("a profile whose name holds the words of a rule", "open",
                 [("22/tcp (My DENY IN App)", "ALLOW IN", ANY)], {}),
                ("closed for some source ports first", "open",
                 [("22/tcp", "DENY IN", "1:1023/tcp"), ("Anywhere", "DENY IN", "25"), (SSH, "ALLOW IN", ANY)], {}),
                ("from one source port of TCP", "open", [("Anywhere", "ALLOW IN", "53/tcp")], {}),
                ("a source range as wide as the internet", "open", [(SSH, "ALLOW IN", "2000::/3")], {}),
                ("such a range with a protocol behind it", "open", [(ANY6, "ALLOW IN", "2000::/3/tcp")], {}),
                ("half the internet with a protocol behind it", "open", [("Anywhere", "ALLOW IN", "0.0.0.0/1/tcp")], {}),
                ("an IPv6 address with every bit free", "open", [(SSH, "ALLOW IN", "fe80::1/0")], {}),
                ("a mask with holes", "open", [(SSH, "ALLOW IN", "0.0.0.0/0.0.0.1")], {}),
                ("every source with a zero too many", "open", [(SSH, "ALLOW IN", "0.0.0.0/00")], {}),
                ("a wide range with a zero before its size", "open", [(SSH6, "ALLOW IN", "2000::/03")], {}),
                ("closed over IPv4 by a profile with the name v6, open over IPv6", "open",
                 [("22/tcp (v6)", "DENY IN", ANY), (SSH6, "ALLOW IN", ANY6)], {}),
                ("closed for half the internet first", "open", [("22", "DENY IN", "0.0.0.0/1"), (SSH, "ALLOW IN", ANY)],
                 {}),
                ("no rule but ours", "closed", [], {}),
                ("another port", "closed", [(WEB, "ALLOW IN", ANY)], {}),
                ("port 22 of UDP", "closed", [("22/udp", "ALLOW IN", ANY)], {}),
                ("one source address", "closed", [(SSH, "ALLOW IN", "203.0.113.4")], {}),
                ("one source range", "closed", [("Anywhere", "ALLOW IN", "203.0.113.0/24")], {}),
                ("private and Tailscale's ranges", "closed",
                 [(SSH, "ALLOW IN", one) for one in ("10.0.0.0/8", "100.64.0.0/10", "fc00::/7")], {}),
                ("half the internet over UDP", "closed", [("Anywhere", "ALLOW IN", "0.0.0.0/1/udp")], {}),
                ("one address with a protocol behind it", "closed", [("Anywhere", "ALLOW IN", "203.0.113.4/tcp")], {}),
                ("closed over IPv4 by a profile with the name v6, open there later", "closed",
                 [("22/tcp (v6)", "DENY IN", ANY), (SSH, "ALLOW IN", ANY)], {}),
                ("from one source port of UDP", "closed", [("Anywhere", "ALLOW IN", "53/udp")], {}),
                ("a rule that closes it first", "closed", [(SSH, "DENY IN", ANY), ("Anywhere", "ALLOW IN", ANY)], {}),
                ("a refusal first", "closed", [(SSH, "REJECT IN", ANY), (SSH, "ALLOW IN", ANY)], {}),
                ("port 22 where SSH is on 2222", "closed", [(SSH, "ALLOW IN", ANY)], {"port": 2222}),
                ("a default that allows, closed over both", "closed",
                 [(SSH, "DENY IN", ANY), (SSH6, "DENY IN", ANY6)], {"default": "allow"}),
                ("an older install's own rule, which the install removes", "closed",
                 [(SSH, "ALLOW IN", ANY, "fleet ssh"), (SSH6, "ALLOW IN", ANY6, "fleet ssh")], {}),
                ("a rule on loopback", "closed", [("Anywhere on lo", "ALLOW IN", ANY)], {}),
                ("SSH out and through this server", "closed",
                 [(SSH, "ALLOW OUT", ANY), ("22 on eth1", "ALLOW FWD", "Anywhere on eth0")], {}),
                ("one network card", "unknown", [("22/tcp on eth0", "ALLOW IN", ANY)], {}),
                ("one address of the server", "unknown", [("203.0.113.9 22/tcp", "ALLOW IN", ANY)], {})):
            for ours, says in ((self.OURS, want), ([], more.get("first", want))):
                with self.subTest(name, first_install=not ours):
                    text = self.listing(ours + rules, more.get("default", "deny"))
                    self.assertEqual(self.check(text, port=more.get("port", 22)),
                                     ([says], ["0 C.UTF-8 status verbose"]))

    def test_rules_that_nobody_could_read_are_no_closed_door(self):
        """A user whose sudo asks for a password, a ufw that fails, also after a whole listing, an answer that is no
        listing, and a session that does not name the port of SSH: the check says that it does not know. Bugs: silence
        reads as "closed", and the line under it promises too much; a ufw that ended with an error counted; and port 22
        stood for a port that nobody named."""
        text = self.listing(self.OURS + [(self.SSH, "ALLOW IN", self.ANY)])
        for shell in SHELLS:
            with self.subTest(shell):
                self.assertEqual(self.check(text, "nopasswd", shell=shell),
                                 (["open"], ["0 C.UTF-8 status verbose"]))       # sudo -n, and only to read
                self.assertEqual(self.check(text, "deploy", shell=shell), (["unknown"], []))
        for bad in ("", "Status: inactive\n", "ERROR: problem running iptables\n",
                    self.listing(self.OURS).replace("Default: deny (incoming)", "Default: other (incoming)")):
            with self.subTest(bad[:20]):
                self.assertEqual(self.check(bad, UFW_EXIT="1")[0], ["unknown"])
        for shell in SHELLS:
            with self.subTest(shell):
                for login in ("root", "nopasswd"):
                    self.assertEqual(self.check(text, login, shell=shell, UFW_EXIT="1")[0], ["unknown"])
                self.assertEqual(self.check(self.listing(self.OURS), shell=shell, UFW_EXIT="1")[0], ["unknown"])
                self.assertEqual(self.check(self.listing(self.OURS), shell=shell, port=None)[0], ["unknown"])

    def test_the_check_reads_the_rules_whatever_language_the_login_asks_for(self):
        """Bug: LANGUAGE wins over LC_ALL, so a login with a language of its own got a listing in that language, and
        the check did not know what it read."""
        text = self.listing(self.OURS + [(self.SSH, "ALLOW IN", self.ANY)])
        for login in ("root", "nopasswd"):
            self.assertEqual(self.check(text, login, LANGUAGE="es:en"), (["open"], ["0 C.UTF-8 status verbose"]))

    def test_each_spelling_that_turns_ufw_on_counts_as_on(self):
        """ufw drops quotes and case of ENABLED. Bug: "yes" in quotes read as a firewall that is off, so the check asked
        nothing of its rules and promised that SSH leaves the internet."""
        text = self.listing(self.OURS + [(self.SSH, "ALLOW IN", self.ANY)])
        for shell in SHELLS:
            for spelling in ('"yes"', "'yes'", "YES", "yes"):
                with self.subTest(shell, spelling=spelling):
                    (self.folder / "root/etc/ufw/ufw.conf").write_text(f"# ENABLED=no\nENABLED={spelling}\n")
                    self.assertEqual(self.check(text, shell=shell)[0], ["open"])
            for spelling in ('"no"', "no", ""):
                with self.subTest(shell, spelling=spelling):
                    (self.folder / "root/etc/ufw/ufw.conf").write_text(f"# ENABLED=yes\nENABLED={spelling}\n")
                    self.assertEqual(self.check(text, shell=shell, on="inactive"), ([], []))

    def test_the_line_of_what_changes_says_when_the_own_rules_let_ssh_in(self):
        """SSH comes in "over the fleet's private network only" on a server whose firewall the join turns on, and
        nowhere else; and the sentence about the login is the same for every server. Bugs: that promise for a server
        whose own rules let SSH in, from everywhere or from an address that they name, and "SSH takes keys only" with
        no condition, although `hubsetup.harden_ssh` can leave password login on, whatever the firewall says."""
        def says(*lines, existing=False):
            text = Cloud.READING.replace("ufw=inactive\n", "".join(one + "\n" for one in lines))
            return owner_mcp.check_changes(owner_mcp.server_reading(text), existing)
        ports = " Ports 80 and 443 stay open as they are."
        ways = " with it: EC2 Instance Connect, Azure Bastion, gcloud compute ssh."
        # The three ways in which `hubsetup.harden_ssh` leaves the login as it is: "as it is now", because it can take
        # keys only already.
        keys = (" SSH takes keys only, unless no account here has an SSH key, the join runs over a password login, or "
                "this server's own SSH settings prevent it: then password login stays as it is now.")
        only = "After the join, SSH reaches this server over the fleet's private network only." + keys + ports
        opens = ("After the join, SSH reaches this server over the fleet's private network. This server's own firewall "
                 "rules stay, and they let SSH in from the internet too." + keys + ports)
        maybe = opens.replace("they let SSH in", "they may let SSH in")
        named = ("After the join, SSH reaches this server over the fleet's private network. This server's own firewall "
                 "rules stay: from the internet, they let SSH in only from the addresses that they name, if they name "
                 "any." + keys + ports)
        stops = " Each way into this server that needs SSH from outside stops" + ways
        for lines, want, more in ((["ufw=absent"], only, stops), (["ufw=inactive"], only, stops),
                                  (["ufw=inactive", "ufw_ssh=open"], only, stops),
                                  (["ufw=active", "ufw_ssh=closed"], named, stops.replace("stops", "can stop")),
                                  (["ufw=active", "ufw_ssh=open"], opens, ""),
                                  (["ufw=active", "ufw_ssh=unknown"], maybe, stops.replace("stops", "can stop")),
                                  (["ufw=active", "ufw_ssh=else"], maybe, stops.replace("stops", "can stop")),
                                  (["ufw=active"], maybe, stops.replace("stops", "can stop"))):
            with self.subTest(lines):
                self.assertEqual(says(*lines), want)
                self.assertEqual(says(*lines, existing=True), want + more)
        # What the script itself answers: with a rule for one named address, and with no rule for SSH at all
        for rules in ([(self.SSH, "ALLOW IN", "203.0.113.4")], []):
            with self.subTest(rules):
                [ssh], _asked = self.check(self.listing(self.OURS + rules))
                self.assertEqual(says("ufw=active", f"ufw_ssh={ssh}", existing=True),
                                 named + stops.replace("stops", "can stop"))

    def test_the_words_after_a_lost_connection_do_not_promise_a_closed_ssh(self):
        """What install_hub and install_log say where SSH gets no connection holds for a server whose own rules let SSH
        in from the internet too. Bug: "SSH comes in over the fleet's private network only"."""
        said = {"exit": 255, "out": "", "error": "ssh: connect to host 203.0.113.9 port 22: Connection refused"}
        words = str(owner_mcp.ssh_failed("203.0.113.9", "root", said, ""))
        self.assertIn("If an install turned on the firewall of 203.0.113.9, the fleet's private network can be the "
                      "only way in for SSH, and this server knows no address of 203.0.113.9 there.", words)


class ReleaseA(unittest.TestCase):
    """**Release A of the owner MCP** (SPEC-V34 3.A1 to 3.A5, DECISIONS.md 2.1) in this process, with a stand-in for
    the hub that records each request: the line's form and its bounds, the admission of a request and of a batch, the
    bounded receipt of a write, the frame guard of a read, the features kept by generation, the checks of a page's
    words, and the journal of the revision commands and of stop_chat (Rules A1a, A1b, A2, B and C). Each test names
    the bugs that it catches."""

    BASE = "http://100.64.0.9:8080"
    RID = "00000000-0000-4000-8000-00000000c001"
    MESSAGE = "00000000-0000-4000-8000-00000000c002"
    UID = "00000000-0000-4000-8000-00000000c003"

    def setUp(self):
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="fleet-release-a-"))
        self.addCleanup(shutil.rmtree, str(self.home), True)
        self.seen = []                  # (method, path, body, headers) of each request, in order
        self.at_post = []               # the journal as each POST found it
        self.features = ["owner_mcp_briefing", "chat_stop_tool"]
        self.db = "g1"
        self.routes = {}                # (method, route without its query): an Answer, or a function of (path, body)
        session = {"format": "envelope_v1", "pack": 1, "caller": "mcp", "relayed": False}
        for patcher in (patch.dict(owner_mcp.SESSION, session),
                        patch.dict(owner_mcp.GENERATION, {"db": None, "features": None, "boot": None, "base": None}),
                        patch.dict(owner_mcp.TOOLS, {t["name"]: t for t in owner_mcp.tools()}, clear=True),
                        patch.object(owner_mcp, "HOME", self.home),
                        patch.object(owner_mcp, "CLIENT_FILE", self.home / "client"),
                        patch.object(owner_mcp, "HUB_FILE", self.home / "hub"),
                        patch.object(owner_mcp, "call", self.hub),
                        patch.dict(os.environ, {"FOUNDERIZER_HUB": self.BASE})):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(setattr, owner_mcp.CURRENT, "outcome", None)

    # ---- the stand-in hub, and the helpers
    def hub(self, method, path, body=None, base=None, extra=None, **_kw):
        self.seen.append((method, path, body, extra))
        if method == "POST":
            self.at_post.append(self.journal())
        if method == "GET" and path == owner_mcp.STATE_HEAD:
            return owner_mcp.Answer(200, {"db": self.db, "ui_features": list(self.features), "token": "boot1.k"},
                                    b"", {})
        found = self.routes.get((method, path.split("?")[0]))
        if found is None:
            return owner_mcp.Answer(404, {"error": "not found"}, b"", {})
        return found(path, body) if callable(found) else found

    @staticmethod
    def answer(status, data):
        return owner_mcp.Answer(status, data, b"", {})

    def heads(self):
        return sum(1 for one in self.seen if one[:2] == ("GET", owner_mcp.STATE_HEAD))

    def posts(self):
        return [one for one in self.seen if one[0] == "POST"]

    def journal(self):
        try:
            return json.loads((self.home / owner_mcp.JOURNAL_FILE).read_text())
        except FileNotFoundError:
            return None

    def tool(self, name, run, read=True):
        owner_mcp.TOOLS[name] = {"name": name, "description": name, "inputSchema": {"type": "object"},
                                 "annotations": {"readOnlyHint": read}, "run": run}

    def item(self, name, mid=1, **args):
        """The answer item of one tools/call: (its envelope, or its refusal's text; whether it is a refusal)."""
        result = owner_mcp.tool_item(mid, name, args)["result"]
        text = result["content"][0]["text"]
        return (text, True) if result["isError"] else (json.loads(text), False)

    def envelope(self, name, **args):
        found, bad = self.item(name, **args)
        if bad:
            raise owner_mcp.Refused(found)
        return found

    def refused(self, name, **args):
        found, bad = self.item(name, **args)
        self.assertTrue(bad, found)
        return found

    def serve(self, *messages):
        """The server over a stand-in input and output: (each answer, each line as it was written)."""
        source = io.StringIO("".join((m if isinstance(m, str) else json.dumps(m)) + "\n" for m in messages))
        sink = io.StringIO()
        owner_mcp.serve(source, sink)
        lines = sink.getvalue().splitlines()
        return [json.loads(line) for line in lines], lines

    @staticmethod
    def request(mid, name, args=None, token=None):
        message = {"jsonrpc": "2.0", "id": mid, "method": "tools/call", "params": {"name": name,
                                                                                  "arguments": args or {}}}
        if token is not None:
            message["params"]["_meta"] = {"progressToken": token}
        return message

    # ---- the line and the session
    def test_the_line_is_compact_utf8_with_sorted_keys_and_the_javascript_line_ends_escaped(self):
        """SPEC-V34 3.A1.1: one line of compact UTF-8, with sorted keys. Bugs: ASCII escapes give a page of Japanese
        three times its bytes against the line's bound; U+2028 or U+2029 ends a JavaScript reader's line in the
        middle of a message; a lone surrogate makes bytes that are no UTF-8, and the client drops the whole line."""
        self.assertEqual(owner_mcp.mcp_text({"b": "café 日  \ud800", "a": [1, None]}),
                         '{"a":[1,null],"b":"café 日\\u2028\\u2029�"}')
        self.assertEqual(owner_mcp.mcp_line({"a": 1}), b'{"a":1}\n')
        self.tool("say", lambda args: {"text": "日本 \ud800"})
        said, lines = self.serve(self.request(1, "say"))
        self.assertIn("日本", lines[0])
        self.assertNotIn(" ", lines[0])
        self.assertEqual(json.loads(said[0]["result"]["content"][0]["text"])["data"],
                         {"text": "日本 �"})

    def test_initialize_sets_the_form_of_the_session_and_says_this_servers_pack(self):
        """SPEC-V34 3.A1.2: an MCP client gets the envelope of this server's pack (2 since Release B) and the server
        says so in its capabilities; the program inside an app of before (founderizer-cli) and a parent that relays
        the legacy form get the bare answers of before; a relaying parent's pack is never above this server's own, a
        Release A parent's pack 1 stays 1, and a pack that is no whole number of 1 or more is 1. Bugs: an older app
        reads an envelope that it cannot parse; a parent's pack 7 turns on reads that this release does not have; a
        Release A parent gets Release B's packed previews; a relayed line has no room for the parent's id."""
        said, _ = self.serve({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": owner_mcp.PROTOCOL, "capabilities": {}, "clientInfo": {"name": "a-client"}}})
        self.assertEqual(owner_mcp.OWN_PACK, 2)
        self.assertEqual(said[0]["result"]["capabilities"]["experimental"], {"founderizer": {"envelope": 1, "pack": 2}})
        self.assertEqual([owner_mcp.SESSION[k] for k in ("format", "pack", "relayed")], ["envelope_v1", 2, False])
        self.assertEqual(owner_mcp.line_limit(), owner_mcp.MCP_HARD_LINE_BYTES)

        def form(caps=None, name="a-client"):
            found = owner_mcp.negotiate({"capabilities": caps or {}, "clientInfo": {"name": name}})
            return found["format"], found["pack"], found["relayed"]

        def relay(**words):
            return {"experimental": {"founderizerRelay": words}}
        self.assertEqual(form(name="founderizer-cli"), ("legacy", 0, True))
        self.assertEqual(form(relay(format="legacy", caller="app")), ("legacy", 0, True))
        self.assertEqual(form(relay(format="envelope_v1", pack=7)), ("envelope_v1", 2, True))
        self.assertEqual(form(relay(format="envelope_v1", pack=2)), ("envelope_v1", 2, True))
        self.assertEqual(form(relay(format="envelope_v1", pack=1)), ("envelope_v1", 1, True))
        for bad in (0, -1, True, "2", None, 1.5):
            self.assertEqual(form(relay(format="envelope_v1", pack=bad)), ("envelope_v1", 1, True), bad)
        self.assertEqual(form(relay(format="other")), ("envelope_v1", 2, False))
        self.assertEqual(form({"experimental": "founderizerRelay"}), ("envelope_v1", 2, False))
        owner_mcp.SESSION.update(relayed=True)
        self.assertEqual(owner_mcp.line_limit(), owner_mcp.MCP_HARD_LINE_BYTES - 512)

    def test_a_legacy_session_reads_the_bare_answer_and_an_mcp_session_the_envelope(self):
        """The legacy form gives the hub's answer as it was before Release A, with no envelope; the envelope has
        complete, data, source and trust, and a value that is no object goes in data.value. A cloud_ tool's source is
        the cloud. Bugs: the program inside an older app parses an envelope as the hub's answer; an agent reads a
        name inside data as an instruction because the trust words are missing; a list breaks data's type."""
        self.tool("read_one", lambda args: {"z": 1, "a": "x"})
        self.tool("cloud_value", lambda args: [1, 2])
        owner_mcp.SESSION.update(owner_mcp.negotiate({"clientInfo": {"name": "founderizer-cli"}}))
        self.assertEqual(owner_mcp.tool_item(1, "read_one", {})["result"],
                         {"content": [{"type": "text", "text": '{"a": "x", "z": 1}'}], "isError": False})
        owner_mcp.SESSION.update(format="envelope_v1", pack=1, relayed=False)
        self.assertEqual(self.envelope("read_one"), {"complete": True, "data": {"a": "x", "z": 1}, "source": "hub",
                                                     "trust": owner_mcp.TRUST["hub"]})
        self.assertEqual(self.envelope("cloud_value"), {"complete": True, "data": {"value": [1, 2]},
                                                        "source": "cloud", "trust": owner_mcp.TRUST["cloud"]})

    def test_a_refusal_is_bounded_and_never_echoes_what_is_no_name(self):
        """SPEC-V34 3.A1.1: an unknown name is echoed in at most 64 code points, arguments that are no object are never
        echoed, and an isError text is at most 2,048 UTF-8 bytes in an item of at most 4,096, also when each of its
        characters escapes to six bytes. Bugs: a secret that an agent put in a wrong place comes back in the
        refusal; a long refusal breaks the line's bound."""
        self.tool("read_one", lambda args: {})
        self.assertEqual(self.item("n" * 500), ("No tool named " + "n" * 64 + "....", True))
        result = owner_mcp.tool_item(1, "read_one", ["sk-live-" + "s" * 40])["result"]
        self.assertEqual((result["content"][0]["text"], result["isError"]), ("arguments must be a JSON object.", True))

        def refuse(text):
            def run(args):
                raise owner_mcp.Refused(text)
            return run
        for text in ("é" * 5000, "\x01" * 3000, "\"\\" * 3000):
            self.tool("refuse", refuse(text))
            item = owner_mcp.tool_item("i" * 120, "refuse", {})
            said = item["result"]["content"][0]["text"]
            self.assertTrue(item["result"]["isError"])
            self.assertLessEqual(len(said.encode("utf-8")), owner_mcp.MCP_ERROR_TEXT_MAX_BYTES)
            self.assertLessEqual(len(owner_mcp.mcp_line(item)), owner_mcp.MCP_ERROR_ITEM_MAX_BYTES)
            self.assertTrue(said.endswith("... (truncated)"), said[-40:])
            self.assertTrue(text.startswith(said[:-len("... (truncated)")]))
            self.assertGreater(len(said), 600)

    def test_a_protocol_error_is_bounded(self):
        """SPEC-V34 3.A2.2: a protocol error's message is at most 512 bytes after its escapes and the whole item at
        most 1,024, else its message is "Protocol error"; a line that is no JSON is a parse error with id null. Bug: a
        method name of 4,000 control characters comes back whole, and the client's line breaks."""
        said, lines = self.serve({"jsonrpc": "2.0", "id": 3, "method": "x/" + "\x02" * 4000}, "{not json")
        self.assertEqual((said[0]["id"], said[0]["error"]["code"]), (3, -32601))
        self.assertLessEqual(len(owner_mcp.mcp_text(said[0]["error"]["message"]).encode()) - 2,
                             owner_mcp.MCP_PROTOCOL_MESSAGE_MAX_BYTES)
        self.assertLessEqual(len(lines[0].encode()) + 1, owner_mcp.MCP_BATCH_PROTOCOL_ITEM_MAX_BYTES)
        self.assertEqual(said[1], {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        self.assertEqual(owner_mcp.protocol_error("i" * 1000, -32600, "m" * 400)["error"]["message"], "Protocol error")

    def test_a_long_id_or_token_and_a_batch_that_breaks_the_rules_run_nothing(self):
        """SPEC-V34 3.A2.2, admission before any of it runs: an id of more than 128 bytes is refused with id null (it is
        never echoed), a progressToken of more than 128 bytes with its id; a batch has 1 to 8 messages, no initialize
        or tools/list, and at most one tools/call that is not a read, else each request of it is refused and none
        runs. Bugs: a batch of two writes runs one of them and refuses the other; a long id fills the line."""
        ran = []
        self.tool("look", lambda args: ran.append("look") or {"ok": True})
        self.tool("change", lambda args: ran.append("change") or {"ok": True}, read=False)
        said, _ = self.serve(self.request("i" * 127, "look"), self.request(1, "look", token="t" * 127),
                             self.request("i" * 126, "look"))
        self.assertEqual(said[0], {"jsonrpc": "2.0", "id": None, "error": {
            "code": -32600, "message": "Invalid Request: the id is longer than 128 bytes"}})
        self.assertEqual((said[1]["id"], said[1]["error"]["code"]), (1, -32600))
        self.assertEqual((said[2]["id"], said[2]["result"]["isError"]), ("i" * 126, False))
        self.assertEqual(ran, ["look"])
        ran.clear()
        said, _ = self.serve([self.request(n, "look") for n in range(9)], [],
                             [self.request(1, "look"), {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}],
                             [self.request(1, "change"), self.request(2, "change"), self.request("i" * 127, "look")],
                             [self.request(1, "change"), self.request(2, "look")])
        many = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600,
                                                        "message": "Invalid Request: a batch holds 1 to 8 messages"}}
        self.assertEqual(said[:2], [many, many])
        self.assertEqual([(one["id"], one["error"]["code"]) for one in said[2]], [(1, -32600), (2, -32600)])
        self.assertEqual([(one["id"], one["error"]["message"]) for one in said[3]],
                         [(mid, "Invalid Request: a batch holds at most one tools/call that is not a read")
                          for mid in (1, 2, None)])
        self.assertEqual(sorted(one["id"] for one in said[4]), [1, 2])
        self.assertEqual(ran, ["change", "look"])

    def test_a_batch_whose_answers_do_not_fit_one_line_loses_its_largest_reads_first(self):
        """SPEC-V34 3.A2.3, the airtight batch ceiling: the answers of a batch go in one line of at most 56,320 bytes;
        the reads, the largest first, become batch_frame_limit until it fits, and the write keeps its receipt. Bugs:
        a line above the bound, which the client cuts; the write's receipt is the one dropped, and the agent sends it
        again."""
        sizes = {"a": 20_000, "b": 30_000, "c": 5_000}
        self.tool("blob", lambda args: {"text": "x" * sizes[args["which"]]})
        self.tool("change", lambda args: {"ok": True, "note": "y" * 15_000}, read=False)
        batch = [self.request(n, "blob", {"which": w}) for n, w in enumerate("abc")] + [self.request(3, "change")]
        said, lines = self.serve(batch)
        self.assertLessEqual(len(lines[0].encode()) + 1, owner_mcp.MCP_HARD_LINE_BYTES)
        found = {one["id"]: one["result"] for one in said[0]}
        self.assertEqual(sorted(found), [0, 1, 2, 3])
        self.assertTrue(found[1]["isError"])
        self.assertTrue(found[1]["content"][0]["text"].startswith("batch_frame_limit: "))
        self.assertEqual([found[n]["isError"] for n in (0, 2, 3)], [False] * 3)
        self.assertEqual(json.loads(found[3]["content"][0]["text"])["data"]["note"], "y" * 15_000)

    # ---- the answers of writes and of reads
    def test_a_write_receipt_above_48000_bytes_is_cut_in_stages_and_never_refused(self):
        """SPEC-V34 3.A2.3, the 3-stage compactor: Stage 1 cuts long texts to 2,048 bytes and keeps lists in 16,000 with
        their counts; Stage 2 keeps the identity fields of one value; Stage 3 is {"ok": true}. Each answer is
        complete false with receipt_truncated, original_bytes and recover, and never isError. Bugs: a write that the
        hub did is refused for its size, and the agent sends it again; a cut receipt says that it is complete."""
        receipts = [{"ok": True, "id": 4, "note": "n" * 60_000, "lines": ["l" * 100] * 400},
                    dict({"ok": True, "id": 4, "request_id": "r" * 5000}, **{f"k{n}": "v" * 3000 for n in range(30)})]
        self.tool("change", lambda args: receipts.pop(0), read=False)
        first = self.envelope("change")
        self.assertEqual((first["complete"], first["meta"]["receipt_truncated"], first["meta"]["recover"]),
                         (False, True, "fleet_overview"))
        self.assertGreater(first["meta"]["original_bytes"], owner_mcp.MCP_WRITE_RECEIPT_MAX_BYTES)
        self.assertEqual(first["data"]["note"], owner_mcp.utf8_cut("n" * 60_000, 2_048))
        self.assertEqual((first["data"]["id"], first["data"]["lines"]["total_count"]), (4, 400))
        self.assertEqual(len(first["data"]["lines"]["items"]) + first["data"]["lines"]["omitted_count"], 400)
        self.assertGreater(first["data"]["lines"]["omitted_count"], 0)
        second = self.envelope("change")
        self.assertEqual(set(second["data"]), {"ok", "id", "request_id"})
        self.assertLessEqual(owner_mcp.double_size(second["data"]["request_id"]), 256)
        self.assertTrue(second["meta"]["receipt_truncated"])
        self.tool("change", lambda args: {"ok": True, "state": "s" * 5000, "request_id": "r" * 300}, read=False)
        with patch.object(owner_mcp, "MCP_WRITE_RECEIPT_MAX_BYTES", 600):
            third = self.envelope("change")
        self.assertEqual((third["data"], third["complete"]), ({"ok": True}, False))
        self.assertEqual((third["meta"]["minimal_receipt"], third["meta"]["receipt_truncated"]), (True, True))
        self.tool("change", lambda args: {"ok": True, "note": "n" * 60_000}, read=False)
        item = owner_mcp.tool_item("i" * 120, "change", {})
        self.assertFalse(item["result"]["isError"])
        self.assertLessEqual(len(owner_mcp.mcp_line(item)), owner_mcp.MCP_WRITE_RECEIPT_MAX_BYTES)

    def test_stage_0_says_which_part_a_receipt_left_out_and_which_read_gives_it(self):
        """DECISIONS.md 2.1.3: the hub's marks of a part left out make the receipt complete false, with the parts in
        meta.omitted and the read that gives them in meta.drill_down; stop_chat's read names its stop_uid and db only
        when both have their form (a masked db gives fleet_overview). Bugs: a receipt that left the plan out says
        that it is whole; a drill_down carries the hub's mask or a quote into the next call."""
        def stage0(name, args, data):
            item = owner_mcp.write_item(1, name, args, data, owner_mcp.Outcome(name), "hub")
            envelope = json.loads(item["result"]["content"][0]["text"])
            return envelope["complete"], envelope.get("meta")
        self.assertEqual(stage0("goal_state", {"id": 7}, {"ok": True, "plan_omitted": True, "holds_truncated": True}),
                         (False, {"omitted": ["goal.plan", "holds"], "drill_down": "fleet_read page=goal id=7"}))
        self.assertEqual(stage0("goal_state", {"id": 7}, {"ok": True, "plan_omitted": False}), (True, None))
        self.assertEqual(stage0("duty_state", {"id": 3}, {"ok": True, "responsibility": None}),
                         (False, {"omitted": ["responsibility"], "drill_down": "fleet_read page=responsibility id=3"}))
        self.assertEqual(stage0("trigger_state", {"id": 2}, {"run": {"reason_truncated": True}, "trigger": {
            "last_run": {"reason_truncated": True}}}), (False, {"omitted": ["run.reason", "trigger.last_run.reason"],
                                                                "drill_down": "fleet_read page=trigger id=2"}))
        stopped = {"ok": True, "closed_older_truncated": True, "stop_uid": self.UID, "db": "g1"}
        self.assertEqual(stage0("stop_chat", {"agent": "leo"}, stopped), (False, {
            "omitted": ["closed_older"], "drill_down": f"fleet_read page=chat_stop stop_uid={self.UID} db=g1"}))
        for masked in (dict(stopped, db="[REDACTED]"), dict(stopped, db='g1" x'), dict(stopped, db="g1 db=g0"),
                       dict(stopped, stop_uid=self.UID.upper()), dict(stopped, stop_uid=None)):
            self.assertEqual(stage0("stop_chat", {"agent": "leo"}, masked),
                             (False, {"omitted": ["closed_older"], "drill_down": "fleet_overview"}))
        talk = {"ok": True, "talk": [1], "talk_count": 3}
        self.assertEqual(stage0("clarify_needs_you", {"need": 5}, talk),
                         (False, {"omitted": ["talk"], "drill_down": "fleet_read page=state"}))
        owner_mcp.GENERATION["features"] = ["owner_mcp_briefing"]
        self.assertEqual(stage0("clarify_needs_you", {"need": 5}, talk),
                         (False, {"omitted": ["talk"], "drill_down": "fleet_read page=need id=5"}))

    def test_an_oversized_read_is_refused_to_its_narrower_read_only_while_the_hub_gives_it(self):
        """SPEC-V34 3.A2.3 and 3.A4.5: a read above the line's bound that has a narrower complete read is refused to
        it only when a fresh read of the hub's head proves that the hub still gives it (owner_mcp_briefing); else it
        goes whole with meta.oversized_passthrough, and hub_upgrade_recommended for a hub without it. A relayed
        session's bound is 512 bytes less. Bugs: an agent is sent to a narrower read that a hub that went back does
        not have, and reads nothing; a relayed line is cut by the parent's id."""
        def big(args):
            owner_mcp.outcome().continuation = ("profiles", "fleet_read(page=\"profiles\", agent=<name>)")
            return {"text": "p" * 60_000}
        self.tool("big", big)
        text = self.refused("big")
        self.assertIn("A narrower read gives all of it: fleet_read(page=\"profiles\", agent=<name>).", text)
        self.assertEqual(self.heads(), 1)
        self.features = []
        passed = self.envelope("big")
        self.assertEqual((passed["meta"], len(passed["data"]["text"])),
                         ({"oversized_passthrough": True, "hub_upgrade_recommended": True}, 60_000))
        self.assertEqual(self.heads(), 2)
        base = len(owner_mcp.mcp_line(owner_mcp.answer_item(1, {"text": ""}, True, {}, "hub")))
        self.tool("near", lambda args: {"text": "q" * (56_000 - base)})
        owner_mcp.GENERATION["features"] = ["owner_mcp_briefing"]
        self.assertNotIn("meta", self.envelope("near"))
        owner_mcp.SESSION.update(relayed=True)
        self.assertEqual(self.envelope("near")["meta"], {"oversized_passthrough": True})

    def test_the_hubs_mcp_meta_goes_to_the_outer_meta_and_a_part_left_out_makes_the_answer_incomplete(self):
        """SPEC-V34 3.A1.3: the hub's _mcp_meta leaves data for the outer meta; a count of hidden characters removed, a
        withheld text or a mask makes the answer incomplete, a detected one is only said; a new boot or db drops the
        kept features. The marks of a part left out (more, x_truncated, x_omitted, omitted_fields, a count above its
        list) make it incomplete. Bugs: an answer with hidden text removed says that it is whole; the features of a
        hub that went back stay in use."""
        found = owner_mcp.Outcome("fleet_read")
        owner_mcp.CURRENT.outcome = found
        owner_mcp.GENERATION.update(db="g1", features=["owner_mcp_briefing"], boot="b1")
        data = owner_mcp.hub_meta({"db": "g1", "x": 1, "_mcp_meta": {"boot": "b1", "hidden_removed": 2,
                                                                     "hidden_detected": 1}})
        self.assertEqual(data, {"db": "g1", "x": 1})
        self.assertEqual((found.complete, found.meta, found.boot_fresh),
                         (False, {"hidden_removed": 2, "hidden_detected": 1}, True))
        owner_mcp.hub_meta({"_mcp_meta": {"boot": "b2"}})
        self.assertIsNone(owner_mcp.GENERATION["features"])
        owner_mcp.GENERATION["features"] = ["owner_mcp_briefing"]
        owner_mcp.hub_meta({"db": "g2", "_mcp_meta": {}})
        self.assertEqual((owner_mcp.GENERATION["db"], owner_mcp.GENERATION["features"]), ("g2", None))
        for part in ({"more": True}, {"a": {"text_truncated": True}}, {"plan_omitted": True},
                     {"omitted_fields": ["x"]}, {"items": [1], "items_count": 2}, [{"partial": True}]):
            self.assertTrue(owner_mcp.left_out(part), part)
        for whole in ({"more": False}, {"items": [1, 2], "items_count": 2}, {"omitted_fields": []},
                      {"text_truncated": "yes"}):
            self.assertFalse(owner_mcp.left_out(whole), whole)

    # ---- the hub's features, and a page's words
    def test_the_features_are_kept_by_hub_db_and_boot_and_a_yes_goes_as_1(self):
        """SPEC-V34 3.A4.5: the hub's features are read once and kept for its address, its db and its boot; another db
        or boot, or another hub, reads them again; a yes or a no goes as "1" or "0". Bugs: every call reads the head
        again; a hub that went back keeps the features of before; the hub reads "True" as a word it refuses."""
        self.assertEqual([owner_mcp.query_value(v) for v in (True, False, 0, "a")], ["1", "0", 0, "a"])
        self.assertEqual((owner_mcp.hub_features(), owner_mcp.hub_features()), (self.features, self.features))
        self.assertEqual(self.heads(), 1)
        self.assertTrue(owner_mcp.observe(boot="boot1"))
        owner_mcp.observe(db="g2")
        owner_mcp.hub_features()
        self.assertEqual(self.heads(), 2)
        self.assertFalse(owner_mcp.observe(boot="boot2"))
        self.assertIsNone(owner_mcp.GENERATION["features"])
        owner_mcp.hub_features()
        with patch.dict(os.environ, {"FOUNDERIZER_HUB": "http://100.64.0.10:8080"}):
            self.db = "g7"
            self.assertEqual(owner_mcp.generation(), "g7")
        self.assertEqual(self.heads(), 4)
        self.routes[("GET", "/ui/profiles")] = self.answer(200, {"agents": [], "applied": [
            "agent", "include_text", "clean_hidden"]})
        self.envelope("fleet_read", page="profiles", include_text=True, agent="leo")
        query = urllib.parse.parse_qs(self.seen[-1][1].split("?")[1])
        self.assertEqual((query["include_text"], query["clean_hidden"]), (["1"], ["1"]))
        self.assertEqual(self.refused("fleet_read", page="profiles", include_text="yes"),
                         "include_text of the page profiles is true or false, so nothing was read.")

    def test_a_pages_words_are_checked_before_any_request(self):
        """SPEC-V34 3.A4.5: an id from 1 to 2^63-1; a cursor and a slice of one generation only with the caller's db
        (before=0 of a page with a legacy cursor is its first page); a slice only with its digest; a word of a slice
        only with the slice; request_id and stop_uid as canonical UUIDs. Bugs: a cursor of an earlier generation
        reads the restored database as if it went on; 2^63 reaches SQLite; a slice's char_offset alone reads the
        whole value."""
        before = len(self.seen)
        for args, words in (
                ({"page": "goal", "id": 0}, "the page goal is about one thing: give its id."),
                ({"page": "goal", "id": 2 ** 63}, f"id of the page goal is a whole number from 1 to {2 ** 63 - 1}"),
                ({"page": "needs", "limit": -1}, "limit of the page needs is a whole number from 0"),
                ({"page": "needs", "before": 0, "db": "g1"}, "before of the page needs is a whole number from 1"),
                ({"page": "needs", "before": 5}, "before of the page needs is bound to one hub database generation"),
                ({"page": "trigger", "id": 1, "run_id": 4, "db": "g1"}, "run_id of the page trigger reads one slice"),
                ({"page": "trigger", "id": 1, "char_offset": 4, "db": "g1"},
                 "char_offset of the page trigger belongs to a slice (run_id)"),
                ({"page": "command", "request_id": "not-a-uuid"}, "request_id must be a UUID"),
                ({"page": "goal", "id": 1, "db": " g1"}, "db must be the hub's database generation"),
                ({"page": "goal", "id": 1, "since": 3}, "the page goal takes no since")):
            self.assertTrue(self.refused("fleet_read", **args).startswith(words), args)
        self.assertEqual(self.seen[before:], [(method, path, body, extra) for method, path, body, extra
                                              in self.seen[before:] if path == owner_mcp.STATE_HEAD])
        self.routes[("GET", "/ui/triggers/1")] = self.answer(200, {"trigger": {"id": 1}, "applied": ["clean_hidden"]})
        self.envelope("fleet_read", page="trigger", id=1, before=0)
        self.assertIn("before=0", self.seen[-1][1])

    def test_a_read_with_the_callers_db_goes_with_that_db_alone_and_is_never_read_again(self):
        """SPEC-V34 3.A4.5, the generation-bound GET: a read with the caller's db sends that db, never the kept one,
        and a 409 of another generation is HUB_CHANGED_READ with no second read. A command's page goes with the
        X-Fleet-Client of this installation, as the hub's route needs. Bugs: a cursor of an earlier generation is
        read again on the new one, and the agent goes on from the wrong place; the command page answers 400."""
        stale = self.answer(409, {"error": "the hub's database generation changed", "code": "hub_changed"})
        self.routes[("GET", "/ui/needs")] = stale
        self.assertEqual(self.refused("fleet_read", page="needs", before=9, db="g0"), owner_mcp.HUB_CHANGED_READ)
        reads = [path for method, path, _b, _x in self.seen if path.startswith("/ui/needs")]
        self.assertEqual(len(reads), 1)
        self.assertIn("db=g0", reads[0])
        self.routes[("GET", f"/ui/commands/{self.RID}")] = self.answer(200, {"found": False, "applied": [
            "clean_hidden"]})
        self.envelope("fleet_read", page="command", request_id=self.RID.upper())
        method, path, _body, headers = self.seen[-1]
        self.assertTrue(path.startswith(f"/ui/commands/{self.RID}?"), path)
        self.assertTrue(owner_mcp.CLIENT_LABEL.fullmatch(headers["X-Fleet-Client"]), headers)

    def test_a_hub_that_did_not_apply_a_word_is_refused_and_one_that_went_back_is_read_as_before(self):
        """SPEC-V34 3.A4.5: a page whose answer has no `applied` for a word that the caller gave is refused (its answer
        would seem narrowed and not be); clean_hidden alone missing is only a note; a 400 to clean_hidden alone reads
        the page again without it. Bugs: an agent takes a whole page for one agent's; a hub that went back answers
        nothing to each read of the envelope."""
        self.routes[("GET", "/ui/profiles")] = self.answer(200, {"agents": []})
        self.assertTrue(self.refused("fleet_read", page="profiles", agent="leo").startswith(
            "The hub did not apply agent of the page profiles"))
        self.assertIsNone(owner_mcp.GENERATION["features"])
        self.assertEqual(self.envelope("fleet_read", page="profiles")["meta"], {"hub_upgrade_recommended": True})

        def older(path, _body):
            return self.answer(400, {"error": "unknown word clean_hidden"}) if "clean_hidden" in path else \
                self.answer(200, {"needs": []})
        self.routes[("GET", "/ui/needs")] = older
        self.assertEqual(self.envelope("fleet_read", page="needs")["data"], {"needs": []})
        self.assertNotIn("clean_hidden", self.seen[-1][1])

    def test_fleet_overview_is_the_compact_briefing_on_a_hub_that_has_it_and_the_old_read_otherwise(self):
        """SPEC-V34 3.A3: through MCP on a hub with owner_mcp_briefing, fleet_overview is GET /ui/briefing with
        clean_hidden=1; compact=false, a legacy session and a hub without it read the overview of before, the last
        with hub_upgrade_recommended. A yes or a no that is no boolean is refused. Bugs: the old 100 KB read is the
        default; an older hub answers 404 to the briefing and the agent sees nothing."""
        briefing = {"db": "g1", "agents": {"items": []}, "applied": ["clean_hidden"]}
        self.routes[("GET", "/ui/briefing")] = self.answer(200, briefing)
        self.assertEqual(self.envelope("fleet_overview")["data"], briefing)
        self.assertIn("clean_hidden=1", [path for _m, path, _b, _x in self.seen if path.startswith("/ui/briefing")][0])
        self.assertTrue(self.refused("fleet_overview", compact="yes").startswith("compact"))
        with patch.object(owner_mcp, "legacy_overview", lambda: {"old": True}):
            self.assertEqual(self.envelope("fleet_overview", compact=False)["data"], {"old": True})
            self.features = []
            owner_mcp.GENERATION["features"] = None
            self.assertEqual(self.envelope("fleet_overview"), {"complete": True, "data": {"old": True},
                                                               "source": "hub", "trust": owner_mcp.TRUST["hub"]})
            heads = self.heads()
            old = self.envelope("fleet_overview", compact=True)
            self.assertEqual((old["data"], old["meta"]), ({"old": True}, {"hub_upgrade_recommended": True}))
            self.assertEqual(self.heads(), heads + 1)
            self.features = ["owner_mcp_briefing"]
            owner_mcp.GENERATION["features"] = None
            owner_mcp.SESSION.update(format="legacy", pack=0)
            self.assertEqual(owner_mcp.tool_item(1, "fleet_overview", {})["result"]["content"][0]["text"],
                             '{"old": true}')

    # ---- the journal of the revision commands (SPEC-V34 3.A2.3, DECISIONS.md 2.1.5)
    def goal_routes(self, post):
        self.routes[("GET", "/ui/goals/7")] = lambda path, _b: self.answer(200, {
            "db": "g1", "goal": {"id": 7, "revision": 3}, "applied": ["revision_only"]})
        self.routes[("POST", "/ui/goals/7/state")] = post

    def confirmed(self, path, body, **more):
        return self.answer(200, dict({"ok": True, "request_id": body["request_id"], "goal": {"id": 7},
                                      "applied": ["compact_receipt", "base_revision_auto"]}, **more))

    def test_a_revision_command_with_its_own_request_id_is_journaled_before_it_goes_and_settled_on_its_receipt(self):
        """SPEC-V34 3.A2.3: with no request_id nothing is journaled and the command goes with the db of its read; a new
        request_id needs the caller's db, and its entry is written (mode 600) before the command, with the db and
        the revision; a confirmed 200 settles it with the committed revision; a retry of it reads nothing and goes
        with the journal's generation; a db that is not the entry's is refused and the entry stays. Bugs: a command
        lost in a restore is sent again on the new generation; a retry reads the restored revision; a request_id
        with no db binds to the wrong generation."""
        self.goal_routes(lambda path, body: self.confirmed(path, body, committed_base_revision=4))
        self.envelope("goal_state", id=7, action="pause")
        path, body = self.posts()[-1][1:3]
        self.assertIn("compact_receipt=1", path)
        self.assertIn("base_revision_auto=1", path)
        self.assertEqual((body["db"], body["base_revision"]), ("g1", 3))
        self.assertIsNone(self.journal())
        before = len(self.seen)
        self.assertTrue(self.refused("goal_state", id=7, action="pause", request_id=self.RID).startswith(
            f"request_id {self.RID} is not in this computer's pending-command journal and no db was given"))
        self.assertEqual(self.seen[before:], [])
        key = "\u001f".join(["goal_state", "7", self.RID])
        self.envelope("goal_state", id=7, action="pause", request_id=self.RID.upper(), db="g1")
        entry = self.at_post[-1]["unresolved"][key]
        self.assertEqual({k: entry[k] for k in ("orig_db", "orig_rev", "attempts", "hub")},
                         {"orig_db": "g1", "orig_rev": 3, "attempts": 1, "hub": self.BASE})
        self.assertEqual(self.posts()[-1][2]["request_id"], self.RID)
        journal = self.journal()
        self.assertEqual((journal["unresolved"], journal["settled"][key]["orig_rev"]), ({}, 4))
        self.assertEqual(stat.S_IMODE(os.stat(self.home / owner_mcp.JOURNAL_FILE).st_mode), 0o600)
        before = len(self.seen)
        self.envelope("goal_state", id=7, action="pause", request_id=self.RID)
        self.assertEqual([(m, p.split("?")[0]) for m, p, _b, _x in self.seen[before:]],
                         [("POST", "/ui/goals/7/state")])
        self.assertEqual((self.posts()[-1][2]["db"], self.posts()[-1][2]["base_revision"]), ("g1", 4))
        before = len(self.seen)
        text = self.refused("goal_state", id=7, action="pause", request_id=self.RID, db="g0")
        self.assertTrue(text.startswith("The db that you gave does not match the generation (g1)"), text)
        self.assertEqual((self.seen[before:], self.journal()), ([], journal))

    def test_rule_b_forgets_only_an_attempt_that_the_hub_proved_ran_nothing(self):
        """DECISIONS.md 2.1.5 Rule B and Rule C: the first attempt's 404 "no such goal" and a 409 whose revision is
        past the entry's remove the entry; a retry's 404 (another attempt may have run), a hub that changed and any
        other refusal keep it, with one more attempt written before each retry. Bugs: an entry of a command that ran
        is forgotten, and a later retry on a restored hub runs it again; an entry stays for ever after a proof."""
        answers = []
        self.goal_routes(lambda path, body: answers.pop(0))
        key = lambda rid: "\u001f".join(["goal_state", "7", rid])        # noqa: E731
        gone = self.answer(404, {"error": "no such goal"})
        answers.append(gone)
        rid = str(uuid.uuid4())
        self.refused("goal_state", id=7, action="pause", request_id=rid, db="g1")
        self.assertIsNone(self.journal()["unresolved"].get(key(rid)))
        rid = str(uuid.uuid4())
        answers.extend([self.answer(500, {"error": "the database is busy"}), gone,
                        self.answer(409, {"error": "the goal changed", "revision": 9})])
        self.refused("goal_state", id=7, action="pause", request_id=rid, db="g1")
        self.assertEqual(self.journal()["unresolved"][key(rid)]["attempts"], 1)
        self.refused("goal_state", id=7, action="pause", request_id=rid)
        self.assertEqual(self.at_post[-1]["unresolved"][key(rid)]["attempts"], 2)
        self.assertEqual(self.journal()["unresolved"][key(rid)]["attempts"], 2)
        self.refused("goal_state", id=7, action="pause", request_id=rid)
        self.assertIsNone(self.journal()["unresolved"].get(key(rid)))
        rid = str(uuid.uuid4())

        def raced(_path, _body):
            # another process of this computer retried the same request_id while this attempt was on its way
            journal = self.journal()
            journal["unresolved"][key(rid)]["attempts"] = 2
            (self.home / owner_mcp.JOURNAL_FILE).write_text(json.dumps(journal))
            return gone
        self.routes[("POST", "/ui/goals/7/state")] = raced
        self.refused("goal_state", id=7, action="pause", request_id=rid, db="g1")
        self.assertEqual(self.journal()["unresolved"][key(rid)]["attempts"], 2)
        self.routes[("POST", "/ui/goals/7/state")] = lambda path, body: answers.pop(0)
        rid = str(uuid.uuid4())
        answers.append(self.answer(409, {"error": "the hub's database generation changed", "code": "hub_changed"}))
        text = self.refused("goal_state", id=7, action="pause", request_id=rid, db="g1")
        self.assertTrue(text.startswith("The hub's database generation changed, so"), text)
        self.assertIn(f"request_id {rid} stays bound to its earlier generation", text)
        self.assertNotIn("send it again", text)
        self.assertEqual(self.journal()["unresolved"][key(rid)]["attempts"], 1)

    def test_a_journal_that_cannot_be_read_locked_or_grown_refuses_before_any_command(self):
        """DECISIONS.md 2.1.5: a damaged journal, a lock that cannot be taken and a full journal refuse a command with
        its own request_id before it goes, and the file stays as it is; a write of the settled entry that fails keeps
        the command confirmed with meta.journal_warning when the committed revision is another. Bugs: a damaged
        journal is read as empty and its guarded commands go again; a full one evicts an entry; a confirmed write is
        refused."""
        self.goal_routes(lambda path, body: self.confirmed(path, body, committed_base_revision=4))
        place = self.home / owner_mcp.JOURNAL_FILE
        place.write_text("{")
        text = self.refused("goal_state", id=7, action="pause", request_id=self.RID, db="g1")
        self.assertIn("could not be read", text)
        self.assertEqual((place.read_text(), self.posts()), ("{", []))
        place.write_text(json.dumps({"version": 2, "unresolved": {}, "settled": {}}))
        self.assertIn("is not a journal of version 1", self.refused("goal_state", id=7, action="pause",
                                                                   request_id=self.RID, db="g1"))
        place.unlink()
        lock = self.home / owner_mcp.JOURNAL_LOCK
        lock.unlink()
        lock.symlink_to(self.home / "elsewhere")
        self.assertIn("could not be locked", self.refused("goal_state", id=7, action="pause", request_id=self.RID,
                                                          db="g1"))
        self.assertEqual(self.seen, [])
        lock.unlink()
        full = {"version": 1, "settled": {}, "unresolved": {
            str(n): {"entry_id": str(n), "orig_db": "g1", "orig_rev": 1, "attempts": 1} for n in range(256)}}
        place.write_text(json.dumps(full))
        self.assertIn("is full (256 unresolved of at most 256", self.refused("goal_state", id=7, action="pause",
                                                                            request_id=self.RID, db="g1"))
        self.assertEqual((self.posts(), json.loads(place.read_text())), ([], full))
        place.unlink()
        write, writes = owner_mcp.journal_write, []

        def once(journal):
            writes.append(1)
            if len(writes) > 1:
                raise OSError(errno.ENOSPC, "No space left on device")
            write(journal)
        with patch.object(owner_mcp, "journal_write", once):
            done = self.envelope("goal_state", id=7, action="pause", request_id=self.RID, db="g1")
        self.assertEqual((done["data"]["ok"], done["meta"]), (True, {"journal_warning": owner_mcp.JOURNAL_WRITE_FAILED}))
        self.assertIn("\u001f".join(["goal_state", "7", self.RID]), self.journal()["unresolved"])

    # ---- stop_chat (DECISIONS.md 2.1)
    def stop_routes(self, *answers):
        queue = list(answers)
        self.routes[("POST", "/ui/chats/leo/stop-tool")] = lambda path, body: queue.pop(0)(body)

    def receipt(self, **more):
        return lambda body: self.answer(200, dict({"ok": True, "request_id": body["request_id"], "db": body["db"],
                                                   "stop_uid": self.UID}, **more))

    def test_stop_chat_settles_a_receipt_of_its_request_and_generation_and_warns_on_any_other(self):
        """DECISIONS.md 2.1.1 and 2.1.5: no feature chat_stop_tool refuses before any press; a press goes with its
        message, its request_id and its db; Rule A1a settles a receipt of this request and this generation, with
        the agent; A1b (another db) and A2 (a request_id that is not this one's, as the hub's mask leaves it) keep
        the entry and warn, A2 also complete false with the read that shows the chat. Bugs: a masked receipt
        settles an entry of a press that is not proven; a press goes to a hub that cannot record its stop_uid."""
        self.features = ["owner_mcp_briefing"]
        self.assertEqual(self.refused("stop_chat", agent="leo", message=self.MESSAGE),
                         owner_mcp.feature_words("stop_chat", owner_mcp.STOP_CHAT_FEATURE))
        self.assertEqual((self.heads(), self.posts()), (2, []))
        self.features = ["owner_mcp_briefing", "chat_stop_tool"]
        self.stop_routes(self.receipt(), self.receipt(), self.receipt(db="g9"),
                         self.receipt(request_id="[REDACTED]"), self.receipt(request_id="[REDACTED]"))
        done = self.envelope("stop_chat", agent="leo", message=self.MESSAGE.upper())
        self.assertEqual((done["complete"], "meta" in done, self.journal()), (True, False, None))
        body = self.posts()[-1][2]
        self.assertEqual((body["message"], body["db"]), (self.MESSAGE, "g1"))
        key = lambda rid: "\u001f".join(["stop_chat", "leo", rid])       # noqa: E731
        self.envelope("stop_chat", agent="leo", message=self.MESSAGE, request_id=self.RID, db="g1")
        self.assertEqual(self.at_post[-1]["unresolved"][key(self.RID)]["agent"], "leo")
        settled = self.journal()["settled"][key(self.RID)]
        self.assertEqual((settled["orig_db"], settled["agent"], settled["orig_rev"]), ("g1", "leo", None))
        rid = str(uuid.uuid4())
        other = self.envelope("stop_chat", agent="leo", message=self.MESSAGE, request_id=rid, db="g1")
        self.assertEqual((other["complete"], other["meta"]), (True, {"journal_warning": owner_mcp.STOP_A1B[True]}))
        self.assertEqual(self.journal()["unresolved"][key(rid)]["attempts"], 1)
        masked = self.envelope("stop_chat", agent="leo", message=self.MESSAGE, request_id=rid)
        self.assertEqual((masked["complete"], masked["meta"]), (False, {
            "journal_warning": owner_mcp.STOP_A2[True], "receipt_unverified": True,
            "recover": "fleet_read page=owner_chat agent=leo"}))
        self.assertEqual(self.journal()["unresolved"][key(rid)]["attempts"], 2)
        self.assertEqual(self.envelope("stop_chat", agent="leo", message=self.MESSAGE)["meta"]["journal_warning"],
                         owner_mcp.STOP_A2[False])

    def test_stop_chat_keys_its_entry_by_the_agents_ascii_lower_name_and_forgets_only_a_proven_miss(self):
        """DECISIONS.md 2.1.1 and 2.1.5: the entry's key is the agent's name in ASCII lower case, and a retry goes to
        the agent of the entry; a name that is no agent's goes nowhere; a first attempt's 404 no_such_agent
        forgets its entry (Rule B), and a retry's keeps it; a request_id with no db and no entry is refused before
        any request, with the words of the read that shows the chat. Bugs: "LEO" and "leo" are two entries, and a
        press runs twice; an entry of a press that ran is forgotten."""
        self.stop_routes(lambda body: self.answer(500, {"error": "busy"}), self.receipt())
        key = "\u001f".join(["stop_chat", "leo", self.RID])
        self.refused("stop_chat", agent="leo", message=self.MESSAGE, request_id=self.RID, db="g1")
        self.assertEqual(self.journal()["unresolved"][key]["attempts"], 1)
        self.envelope("stop_chat", agent="LEO", message=self.MESSAGE, request_id=self.RID)
        self.assertEqual(self.posts()[-1][1], "/ui/chats/leo/stop-tool")
        self.assertIn(key, self.journal()["settled"])
        before = len(self.seen)
        self.assertTrue(self.refused("stop_chat", agent="LEO", message=self.MESSAGE).startswith(
            "agent must be an agent's lowercase name"))
        text = self.refused("stop_chat", agent="leo", message=self.MESSAGE, request_id=str(uuid.uuid4()))
        self.assertIn("never its stop_uid", text)
        self.assertEqual(self.seen[before:], [])
        missing = lambda body: self.answer(404, {"error": "no such agent", "code": "no_such_agent"})  # noqa: E731
        self.routes[("POST", "/ui/chats/max/stop-tool")] = lambda path, body: missing(body)
        rid = str(uuid.uuid4())
        self.refused("stop_chat", agent="max", message=self.MESSAGE, request_id=rid, db="g1")
        self.assertNotIn("\u001f".join(["stop_chat", "max", rid]), self.journal()["unresolved"])
        self.stop_routes(lambda body: self.answer(500, {"error": "busy"}), missing)
        rid = str(uuid.uuid4())
        self.refused("stop_chat", agent="leo", message=self.MESSAGE, request_id=rid, db="g1")
        self.refused("stop_chat", agent="leo", message=self.MESSAGE, request_id=rid)
        self.assertEqual(self.journal()["unresolved"]["\u001f".join(["stop_chat", "leo", rid])]["attempts"], 2)

    def test_a_refusal_of_a_journal_tool_never_advises_to_send_an_outstanding_command_again(self):
        """SPEC-V34 3.A1.2, the universal refusal invariant: a refusal of trigger_state, duty_state, goal_state or
        stop_chat says no "send it again" or "call this tool again", and then the journal's warning; so does the
        refusal of no hub; another tool's refusal stays as it is. Bug: an agent retries a command that may be
        outstanding through an older build with no journal, and it runs twice after a restore."""
        unsafe = "The hub did not answer in time; read the fleet before you send it again, or call this tool again."
        for name in owner_mcp.JOURNAL_TOOLS:
            def run(args):
                raise owner_mcp.Refused(unsafe)
            with patch.dict(owner_mcp.TOOLS[name], run=run):
                text = self.refused(name)
            self.assertNotIn("again", text.replace(owner_mcp.JOURNAL_SAFE, ""))
            self.assertTrue(text.endswith(owner_mcp.JOURNAL_SAFE), text)
        with patch.dict(owner_mcp.TOOLS["send_message"], run=run):
            self.assertEqual(self.refused("send_message"), unsafe)
        plain = "goal_state needs an action."
        self.assertEqual(owner_mcp.journal_safe(plain), plain)
        with patch.dict(os.environ, {"FOUNDERIZER_HUB": ""}):
            text = self.refused("goal_state", id=7, action="pause")
        self.assertTrue(text.startswith(owner_mcp.NO_HUB_YET) and text.endswith(owner_mcp.JOURNAL_SAFE), text)

    def test_a_busy_hubs_try_again_is_no_advice_to_send_an_outstanding_command_again(self):
        """The 503 of a full hub says "Try again in a moment." since #353, and "ask again shortly" before it. Both are
        such an advice: a tool of the journal says to read the fleet first, with the journal's warning, and the entry of
        its command stays. The sentence comes from the hub's own table, so a new wording of it fails here. Bug: the
        filter knew the old words only, so the advice went out whole, with no warning."""
        self.stop_routes(lambda body: self.answer(503, hub.BUSY_SAID))
        text = self.refused("stop_chat", agent="leo", message=self.MESSAGE, request_id=self.RID, db="g1")
        self.assertIn("(503): Founderizer is busy. Read the fleet first.", text)
        self.assertNotIn("try again", text.lower())
        self.assertTrue(text.endswith(owner_mcp.JOURNAL_SAFE), text)
        self.assertIn("\u001f".join(["stop_chat", "leo", self.RID]), self.journal()["unresolved"])
        for said in (hub.refusal_words.WORDS["hub_busy"], "the hub is busy; ask again shortly"):
            def run(args):
                raise owner_mcp.refusal(owner_mcp.Answer(503, {"error": said}, b"", {}), "the change")
            for name in owner_mcp.JOURNAL_TOOLS:
                with self.subTest(name=name, said=said), patch.dict(owner_mcp.TOOLS[name], run=run):
                    text = self.refused(name)
                    self.assertNotIn("again", text.replace(owner_mcp.JOURNAL_SAFE, ""))
                    self.assertTrue(text.endswith(owner_mcp.JOURNAL_SAFE), text)
            with patch.dict(owner_mcp.TOOLS["send_message"], run=run):       # no journal: the hub's words as they are
                self.assertEqual(self.refused("send_message"), f"The hub refused the change (503): {said}")

    # ---- save_company's logo (Release A 3.A5)
    def test_save_company_reads_its_logo_only_in_the_places_of_the_file_tools(self):
        """Release A 3.A5: logo_file goes through attach_file's boundary: a picture in ~/Documents is read, and one
        in the home itself (or a folder of its settings) is refused with the words of the places, before any byte
        is read. Bug: an agent sends a file of ~/.ssh or ~/Library as the company's logo."""
        home = self.home / "u"
        (home / "Documents").mkdir(parents=True)
        (home / ".ssh").mkdir()
        for place in (home / "logo.png", home / ".ssh" / "logo.png", home / "Documents" / "logo.png"):
            place.write_bytes(company_png())
        with patch.object(owner_mcp, "HOME_FOR_TESTS", str(home)), patch.object(owner_mcp, "WRITE_ROOTS_EXTRA", ()):
            for outside in (home / "logo.png", home / ".ssh" / "logo.png"):
                with self.assertRaises(owner_mcp.Refused) as refused:
                    owner_mcp.company_logo(str(outside))
                self.assertEqual(str(refused.exception), f"logo_file {owner_mcp.NO_READ_HERE}")
            self.assertEqual(owner_mcp.company_logo(str(home / "Documents" / "logo.png"))[:2], (company_png(), None))


if __name__ == "__main__":
    if sys.argv[1:] == ["--parity-fixture"]:
        PARITY_FIXTURE.write_text(parity_text())
        print(f"wrote {PARITY_FIXTURE.relative_to(HERE)}")
    else:
        unittest.main()
